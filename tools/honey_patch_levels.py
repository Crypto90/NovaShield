# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build novashield/honeypatches.json: the patch levels of the honeypots' invented Ubuntu servers.

A patch level is what a real Ubuntu server had installed on one day. The base system and the kernel come from the
Ubuntu cloud image manifests of that day; the services an invented machine may run (MySQL, nginx, PHP, ...) are not in
the image, so their versions come from the Launchpad publishing history: the newest version published to the release,
updates or security pocket before that day.

Run it by hand before a release (or wherever the list is to be refreshed) and commit the result:

    python tools/honey_patch_levels.py            # renews novashield/honeypatches.json, keeping its days
    python tools/honey_patch_levels.py --fresh    # chooses all days anew (machines move to other levels)
    python tools/honey_patch_levels.py --check    # only fetch and validate, print a summary

It needs internet access; NovaShield itself never runs it. The kernel packages of 22.04 and later are compressed with
zstd: install the `zstandard` module for it (`pip install zstandard`).
"""
from __future__ import annotations

import argparse
import json
import lzma
import re
import struct
import sys
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from novashield import honeypatches, honeysys  # noqa: E402

IMAGES = "https://cloud-images.ubuntu.com/releases/{code}/"
MANIFEST = IMAGES + "release-{day}/ubuntu-{rid}-server-cloudimg-amd64.manifest"
LP = "https://api.launchpad.net/1.0/ubuntu"
LP_DEVEL = "https://api.launchpad.net/devel/ubuntu"  # binaryFileUrls is not in 1.0
LEVELS = 10
WINDOW = 365  # days before a release's newest image
GAPS = (21, 14, 7)  # days between two levels: the widest that still gives ten
APPEND_GAP = 14  # days after the newest level before a newer image is added to an existing list
POCKETS = {"Release", "Updates", "Security"}
# what an invented machine shows of its base system (python3 stays out: the machines have no interpreters)
BASE = ("openssh-server", "openssh-client", "openssh-sftp-server", "bash", "dash", "coreutils", "procps", "sudo", "curl", "wget", "openssl",
        "ca-certificates", "systemd", "apt", "dpkg", "base-files", "lsb-release", "cloud-init", "ufw", "vim", "nano", "less", "tmux", "screen",
        "rsync", "tar", "gzip", "grep", "sed", "util-linux", "iproute2", "iptables", "netplan.io", "snapd", "git", "perl-base", "tzdata",
        "linux-image-virtual")
BASE_RE = re.compile(r"libssl\d[\w.]*")  # libssl1.1, libssl3, libssl3t64
# binary package -> source packages that built it (newest wins); {php}/{pg} per release
SERVICES = {"mysql-server-8.0": ("mysql-8.0",), "mysql-client-8.0": ("mysql-8.0",), "nginx": ("nginx",), "vsftpd": ("vsftpd",), "postfix": ("postfix",), "apache2": ("apache2",),
            "redis-server": ("redis",), "docker.io": ("docker.io-app", "docker.io"), "php{php}-fpm": ("php{php}",), "php{php}-cli": ("php{php}",),
            "postgresql-{pg}": ("postgresql-{pg}",)}
# OpenSSH builds before the fix for CVE-2024-6387 (remote code execution): never offer them
FIRST_FIXED = {"22.04": (0, 10), "24.04": (13, 3)}


def get(c: httpx.Client, url: str, **params) -> httpx.Response:
    """A GET that tries again on a busy server or a broken connection; the fourth failure is the caller's."""
    for attempt in range(4):
        last = attempt == 3
        try:
            r = c.get(url, params=params or None)
        except httpx.TransportError:
            if last:
                raise
        else:
            if last or (r.status_code < 500 and r.status_code != 429):
                r.raise_for_status()
                return r
        time.sleep(2 ** attempt * 3)
    raise AssertionError("not reached")


def utc(text: str) -> datetime:
    return datetime.fromisoformat(text).astimezone(timezone.utc)


def image_days(c: httpx.Client, code: str) -> list[date]:
    html = get(c, IMAGES.format(code=code)).text
    return sorted({datetime.strptime(d, "%Y%m%d").date() for d in re.findall(r"release-(\d{8})/", html)})


def pick(days: list[date], kept: list[date] = ()) -> list[date]:
    """The image days the levels are taken from. With an earlier list (`kept`): its days stay as long as they are within
    the last year - a machine never moves to another level because the list was renewed - and newer images are added,
    at least APPEND_GAP days apart. Without one: ten days of the last year, as far apart as possible."""
    start = days[-1] - timedelta(days=WINDOW)
    out = sorted(d for d in set(kept) if d >= start and d in days)
    if len(out) >= 2:
        for d in days:
            if d > out[-1] and (d - out[-1]).days >= APPEND_GAP:
                out.append(d)
        return out
    recent = [d for d in days if d >= start]
    for gap in GAPS:
        out = [recent[-1]]
        for d in reversed(recent[:-1]):
            if (out[-1] - d).days >= gap:
                out.append(d)
            if len(out) == LEVELS:
                return sorted(out)
    raise SystemExit(f"only {len(recent)} images in the last {WINDOW} days")


def manifest(c: httpx.Client, code: str, rid: str, day: date) -> dict[str, str]:
    text = get(c, MANIFEST.format(code=code, rid=rid, day=day.strftime("%Y%m%d"))).text
    return {name.split(":")[0]: version for name, _, version in (line.partition("\t") for line in text.splitlines()) if version}


def history(c: httpx.Client, code: str, source: str, version: str | None = None) -> list[dict]:
    """Every publication of a source package in a release (all pockets, all states), from Launchpad."""
    params = {"ws.op": "getPublishedSources", "source_name": source, "exact_match": "true", "distro_series": f"{LP}/{code}",
              "ws.size": "300"}
    if version:
        params["version"] = version
    out, url = [], f"{LP}/+archive/primary"
    while url:
        d = get(c, url, **params).json()
        out += d["entries"]
        url, params = d.get("next_collection_link"), {}
    return out


def published(entries: list[dict]) -> list[tuple[datetime, str]]:
    """(first day in a public pocket, version), oldest first."""
    first: dict[str, datetime] = {}
    for e in entries:
        if e["pocket"] in POCKETS and e.get("date_published") and e["status"] != "Deleted":
            t = utc(e["date_published"])
            v = e["source_package_version"]
            first[v] = min(first.get(v, t), t)
    return sorted((t, v) for v, t in first.items())


def at(pubs: list[tuple[datetime, str]], day: datetime) -> tuple[datetime, str] | None:
    before = [p for p in pubs if p[0] <= day]
    return before[-1] if before else None


def point_releases(c: httpx.Client, code: str, rid: str) -> list[tuple[date, str]]:
    ms = get(c, f"{LP}/{code}/all_milestones").json()["entries"]
    out = [(date.fromisoformat(m["date_targeted"]), m["name"].removeprefix("ubuntu-")) for m in ms
           if m.get("date_targeted") and re.fullmatch(rf"ubuntu-{re.escape(rid)}(\.\d+)?", m["name"])]
    return sorted(out)


def deb_url(c: httpx.Client, name: str, version: str) -> str:
    """Where Launchpad keeps the amd64 .deb of a binary package version (also once the archive has dropped it)."""
    pubs = get(c, f"{LP}/+archive/primary", **{"ws.op": "getPublishedBinaries", "binary_name": name, "exact_match": "true",
                                                "version": version}).json()["entries"]
    for e in pubs:
        urls = get(c, e["self_link"].replace(LP, LP_DEVEL), **{"ws.op": "binaryFileUrls"}).json()
        hit = [u for u in urls if u.endswith("_amd64.deb")]
        if hit:
            return hit[0]
    raise LookupError(f"{name} {version}: no amd64 package")


def _decompressor(member: str):
    if member.endswith(".xz"):
        return lzma.LZMADecompressor()
    if member.endswith(".zst"):
        try:
            import zstandard
        except ImportError:
            raise SystemExit("this package is compressed with zstd: pip install zstandard") from None
        return zstandard.ZstdDecompressor().decompressobj()
    raise ValueError(f"{member}: compression not known")


def deb_file(chunks, wanted, limit: int) -> bytes:
    """The first `limit` bytes of the first file in a .deb whose path `wanted(path)` accepts. Reads the package as a stream
    and stops there, so a kernel package costs a few hundred kilobytes, not its full size."""
    it, raw = iter(chunks), bytearray()

    def chunk() -> bytes:
        data = next(it, None)
        if data is None:
            raise LookupError("package ends early")
        return data

    def pull(n: int) -> None:
        while len(raw) < n:
            raw.extend(chunk())

    pull(8)
    if bytes(raw[:8]) != b"!<arch>\n":
        raise ValueError("not a .deb")
    del raw[:8]
    while True:  # ar members: debian-binary, control.tar.*, data.tar.*
        pull(60)
        name, size = raw[:16].decode().strip().rstrip("/"), int(raw[48:58])
        del raw[:60]
        if name.startswith("data.tar"):
            break
        pull(size + size % 2)
        del raw[:size + size % 2]
    dec, tar = _decompressor(name), bytearray()

    def more(n: int) -> None:
        while len(tar) < n:
            if raw:
                data = bytes(raw)
                raw.clear()
            else:
                data = chunk()
            tar.extend(dec.decompress(data))

    while True:  # tar members, 512-byte headers
        more(512)
        head = bytes(tar[:512])
        if not head.strip(b"\0"):
            raise LookupError("file not in package")
        path = head[:100].rstrip(b"\0").decode()
        prefix = head[345:500].rstrip(b"\0").decode()
        path = f"{prefix}/{path}" if prefix else path
        size = int(head[124:136].rstrip(b"\0 ") or b"0", 8)
        del tar[:512]
        if head[156:157] in (b"0", b"\0") and wanted(path):
            more(min(size, limit))
            return bytes(tar[:min(size, limit)])
        more((size + 511) // 512 * 512)
        del tar[:(size + 511) // 512 * 512]


def bzimage_banner(head: bytes) -> str:
    """The version string in the setup header of an x86 kernel image (uncompressed): `uname -r (builder) #build...`."""
    if head[0x202:0x206] != b"HdrS":
        raise ValueError("not a bzImage")
    at = struct.unpack_from("<H", head, 0x20E)[0] + 0x200
    return head[at:head.index(b"\0", at)].decode("ascii")


_kernels: dict[str, tuple[str, str]] = {}


def kernel_build(c: httpx.Client, kernel: str, version: str) -> tuple[str, str]:
    """(banner, gcc) of a kernel: the image's own version string - builder, build number, build time to the second -
    and the Debian version of the compiler that built it (linux-buildinfo)."""
    if version not in _kernels:
        def stream(name: str, wanted, limit: int) -> bytes:
            with c.stream("GET", deb_url(c, name, version)) as r:
                r.raise_for_status()
                return deb_file(r.iter_bytes(65536), wanted, limit)

        image = stream(f"linux-image-{kernel}-generic", lambda p: "/boot/vmlinuz-" in "/" + p.lstrip("./"), 0x10000)
        info = stream(f"linux-buildinfo-{kernel}-generic", lambda p: p.endswith("/compiler"), 4096).decode("ascii")
        gcc = re.fullmatch(r"GCC: \(Ubuntu ([^)]+)\) [\d.]+\s*", info)
        if not gcc:
            raise ValueError(f"{kernel}: compiler {info[:80]!r}")
        _kernels[version] = bzimage_banner(image), gcc.group(1)
    return _kernels[version]


def level(c: httpx.Client, rel: dict, day: date, pubs: dict[str, list], points: list[tuple[date, str]]) -> dict | None:
    """The patch level of one image day, None if its OpenSSH is one never to offer."""
    rid, code = rel["id"], rel["code"]
    m = manifest(c, code, rid, day)
    end = datetime(day.year, day.month, day.day, 23, 59, 59, tzinfo=timezone.utc)
    image = next(n for n in m if re.fullmatch(r"linux-image-\d+\.\d+\.\d+-\d+-generic", n))
    kernel = image.removeprefix("linux-image-").removesuffix("-generic")
    ssh = m["openssh-server"]
    if rid in FIRST_FIXED:
        fixed = re.fullmatch(r"1:[\d.]+p1-3ubuntu(\d+)\.(\d+)", ssh)
        if not fixed or tuple(map(int, fixed.groups())) < FIRST_FIXED[rid]:
            print(f"  {rid} {day}: OpenSSH {ssh} skipped (CVE-2024-6387)", file=sys.stderr)
            return None
    pk = {n: m[n] for n in BASE if n in m}
    pk.update({n: v for n, v in m.items() if BASE_RE.fullmatch(n) or n in (image, f"linux-modules-{kernel}-generic")})
    for b, p in pubs.items():
        hit = at(p, end)
        if hit:
            pk[b] = hit[1]
    point = [v for d, v in points if d <= day][-1]
    banner, gcc = kernel_build(c, kernel, m[image])
    print(f"  {rid} {day}: kernel {kernel}, OpenSSH {ssh}, {len(pk)} packages", file=sys.stderr)
    return {"date": day.isoformat(), "pretty": f"Ubuntu {point} LTS", "kernel": kernel, "banner": banner, "gcc": gcc,
            "packages": dict(sorted(pk.items()))}


def release(c: httpx.Client, rel: dict, kept: list[date] = ()) -> list[dict]:
    """The levels of a release. A day whose OpenSSH is skipped is not simply missing: the days are chosen again
    without it, so the list keeps its length and spacing."""
    code, rid = rel["code"], rel["id"]
    points = point_releases(c, code, rid)
    services = {b.format(**rel): [s.format(**rel) for s in srcs] for b, srcs in SERVICES.items()}
    pubs = {b: sorted(p for s in srcs for p in published(history(c, code, s))) for b, srcs in services.items()}
    days, skipped, done = image_days(c, code), set(), {}
    while True:
        chosen = pick([d for d in days if d not in skipped], kept)
        for day in chosen:
            if day not in done:
                done[day] = level(c, rel, day, pubs, points)
                if done[day] is None:
                    skipped.add(day)
                    break
        else:
            return [done[d] for d in chosen]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="fetch and validate only, write nothing")
    ap.add_argument("--out", type=Path, default=honeypatches.BUILTIN)
    ap.add_argument("--fresh", action="store_true", help="choose all days anew instead of keeping those of the list in --out")
    ap.add_argument("--version", type=int, default=int(date.today().strftime("%Y%m%d")) * 100,
                    help="version of the list, higher than every list published before (default: YYYYMMDD00 of today)")
    args = ap.parse_args()
    kept: dict[str, list[date]] = {}
    if not args.fresh and args.out.exists():
        try:
            old = json.loads(args.out.read_text())
            honeypatches.check(old)
            kept = {rid: [date.fromisoformat(x["date"]) for x in ls] for rid, ls in old["releases"].items()}
        except (OSError, ValueError, KeyError) as exc:
            print(f"{args.out}: not used ({exc}), choosing all days anew", file=sys.stderr)
    with httpx.Client(timeout=60, follow_redirects=True, headers={"User-Agent": "NovaShield honey_patch_levels"}) as c:
        doc = {"format": honeypatches.FORMAT, "version": args.version, "generated": date.today().isoformat(),
               "source": "Ubuntu cloud image manifests (cloud-images.ubuntu.com) and the Launchpad publishing history",
               "releases": {}}
        for rel in honeysys.RELEASES:
            print(f"{rel['id']} ({rel['code']})", file=sys.stderr)
            doc["releases"][rel["id"]] = release(c, rel, kept.get(rel["id"], []))
    levels = honeypatches.check(doc)  # never write what NovaShield would refuse
    for rid, ls in levels.items():
        print(f"{rid}: {len(ls)} levels, {ls[0]['pretty']} .. {ls[-1]['pretty']}, "
              f"{datetime.fromtimestamp(ls[0]['date'], timezone.utc).date()} .. {datetime.fromtimestamp(ls[-1]['date'], timezone.utc).date()}")
    if not args.check:
        args.out.write_text(json.dumps(doc, indent=1, ensure_ascii=True) + "\n")
        print(f"written: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
