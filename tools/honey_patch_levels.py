# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build novashield/honeypatches.json: the patch levels of the honeypots' invented Ubuntu servers.

A patch level is what a real Ubuntu server had installed on one day. The base system and the kernel come from the
Ubuntu cloud image manifests of that day; the services an invented machine may run (MySQL, nginx, PHP, ...) are not in
the image, so their versions come from the Launchpad publishing history: the newest version published to the release,
updates or security pocket before that day.

Run it by hand before a release (or wherever the list is to be refreshed) and commit the result:

    python tools/honey_patch_levels.py            # writes novashield/honeypatches.json
    python tools/honey_patch_levels.py --check    # only fetch and validate, print a summary

It needs internet access; NovaShield itself never runs it.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from novashield import honeypatches, honeysys  # noqa: E402

IMAGES = "https://cloud-images.ubuntu.com/releases/{code}/"
MANIFEST = IMAGES + "release-{day}/ubuntu-{rid}-server-cloudimg-amd64.manifest"
LP = "https://api.launchpad.net/1.0/ubuntu"
LEVELS = 10
WINDOW = 365  # days before a release's newest image
GAPS = (21, 14, 7)  # days between two levels: the widest that still gives ten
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
    for attempt in range(4):
        r = c.get(url, params=params or None)
        if r.status_code < 500 and r.status_code != 429:
            r.raise_for_status()
            return r
        time.sleep(2 ** attempt * 3)
    r.raise_for_status()
    return r


def utc(text: str) -> datetime:
    return datetime.fromisoformat(text).astimezone(timezone.utc)


def image_days(c: httpx.Client, code: str) -> list[date]:
    html = get(c, IMAGES.format(code=code)).text
    return sorted({datetime.strptime(d, "%Y%m%d").date() for d in re.findall(r"release-(\d{8})/", html)})


def pick(days: list[date]) -> list[date]:
    """Ten image days of the last year, newest first in the walk, as far apart as possible."""
    recent = [d for d in days if d >= days[-1] - timedelta(days=WINDOW)]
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


def kernel_built(c: httpx.Client, code: str, version: str) -> datetime:
    """When the kernel was built: the date of its changelog entry (the upload's .changes file), shortly before the build.
    Kernels built elsewhere and copied in have no such file: then their first day in the archive."""
    entries = history(c, code, "linux", version)
    for e in entries:
        url = get(c, e["self_link"], **{"ws.op": "changesFileUrl"}).json()
        if url:
            stamp = re.search(r"^Date: (.+)$", get(c, url).text, re.M)
            if stamp:
                return parsedate_to_datetime(stamp.group(1)).astimezone(timezone.utc)
    return min(utc(e["date_created"]) for e in entries)


def release(c: httpx.Client, rel: dict) -> list[dict]:
    rid, code = rel["id"], rel["code"]
    points = point_releases(c, code, rid)
    services = {b.format(**rel): [s.format(**rel) for s in srcs] for b, srcs in SERVICES.items()}
    pubs = {b: sorted(p for s in srcs for p in published(history(c, code, s))) for b, srcs in services.items()}
    levels = []
    for day in pick(image_days(c, code)):
        m = manifest(c, code, rid, day)
        end = datetime(day.year, day.month, day.day, 23, 59, 59, tzinfo=timezone.utc)
        image = next(n for n in m if re.fullmatch(r"linux-image-\d+\.\d+\.\d+-\d+-generic", n))
        kernel = image.removeprefix("linux-image-").removesuffix("-generic")
        ssh = m["openssh-server"]
        if rid in FIRST_FIXED:
            fixed = re.fullmatch(r"1:[\d.]+p1-3ubuntu(\d+)\.(\d+)", ssh)
            if not fixed or tuple(map(int, fixed.groups())) < FIRST_FIXED[rid]:
                print(f"  {rid} {day}: OpenSSH {ssh} skipped (CVE-2024-6387)", file=sys.stderr)
                continue
        pk = {n: m[n] for n in BASE if n in m}
        pk.update({n: v for n, v in m.items() if BASE_RE.fullmatch(n) or n in (image, f"linux-modules-{kernel}-generic")})
        for b, p in pubs.items():
            hit = at(p, end)
            if hit:
                pk[b] = hit[1]
        point = [v for d, v in points if d <= day][-1]
        start = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
        built = min(kernel_built(c, code, m[image]), start)
        levels.append({"date": day.isoformat(), "pretty": f"Ubuntu {point} LTS", "kernel": kernel,
                       "kernel_built": built.isoformat(timespec="seconds"), "packages": dict(sorted(pk.items()))})
        print(f"  {rid} {day}: kernel {kernel}, OpenSSH {ssh}, {len(pk)} packages", file=sys.stderr)
    return levels


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="fetch and validate only, write nothing")
    ap.add_argument("--out", type=Path, default=honeypatches.BUILTIN)
    ap.add_argument("--version", type=int, default=int(date.today().strftime("%Y%m%d")) * 100,
                    help="version of the list, higher than every list published before (default: YYYYMMDD00 of today)")
    args = ap.parse_args()
    with httpx.Client(timeout=60, follow_redirects=True, headers={"User-Agent": "NovaShield honey_patch_levels"}) as c:
        doc = {"format": honeypatches.FORMAT, "version": args.version, "generated": date.today().isoformat(),
               "source": "Ubuntu cloud image manifests (cloud-images.ubuntu.com) and the Launchpad publishing history",
               "releases": {}}
        for rel in honeysys.RELEASES:
            print(f"{rel['id']} ({rel['code']})", file=sys.stderr)
            doc["releases"][rel["id"]] = release(c, rel)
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
