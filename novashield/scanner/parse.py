# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parse collector output into structured facts."""
from __future__ import annotations

import json
import re
import struct
from typing import Any

from ..connectors.ssh import OutputTooLarge
from . import synology

SECTION_RE = re.compile(r"@@NS(?:-([0-9a-f]{8,32}))?:(\w{1,40})", re.A)  # HEADER finds exactly the same lines
META_RE = re.compile(r"^@@NS(?:-[0-9a-f]{8,32})?:meta\s*$", re.M)
DOMAIN_RE = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?")
WILDCARD_ADDRS = {"0.0.0.0", "::", "*", "[::]", ""}
# What stands in the logs is written by whoever talks to the server: it never decides whether a report is read. Of a log only the
# newest megabytes and lines are kept, shared between its files (a collector sends 48,000 lines of up to 41 web logs). Of any
# other section that is too long the beginning and the end are kept: most have some kilobytes, the longest some hundred.
LOGS = {"ssh_log": 8, "web_log": 64, "app_log": 8}  # name -> megabytes
LOG_LINES, LOG_FILES = 60_000, 200
MAX_SECTION, MAX_LINES, MAX_LINE = 1_000_000, 20_000, 4096  # of every other section: bytes, lines, characters of a line
LONG_LINES = {  # one line with all published ports of a container, all banned addresses of a jail, all processes that hold a socket
    "containers": MAX_SECTION, "fail2ban": 400_000, "listening": 400_000}
MAX_BYTES, MAX_SECTIONS = 10_000_000, 100  # of a report without its logs: one with more is not evaluated
# the header of a section, or the line in front of each file of a log
HEADER = re.compile(rb"\n(?:@@NS(?:-([0-9a-f]{8,32}))?:(\w{1,40})\r?(?=\n)|#(?:file|docker|source)=)")


def has_meta(output: str) -> bool:
    return bool(META_RE.search(output or ""))


def split_lines(text: str) -> list[str]:
    """Text from a server as lines. Only a newline ends a line there; str.splitlines() also cuts at form feeds, U+0085,
    U+2028 and others, which are ordinary characters inside a log line."""
    lines = text.split("\n")
    if not lines[-1]:
        lines.pop()
    return [x[:-1] if x.endswith("\r") else x for x in lines]


class CutOff(Exception):
    """A report that ends too early: its collector was stopped, or there was no room to write it."""


def check_end(output: str, mode: str) -> None:
    """Raises CutOff when the report of a push agent ends too early. (Over SSH the exit status tells.) A probe that ends in its logs is
    complete enough: everything about the server's health stands in front of them."""
    tag = re.search(r"^@@NS-([0-9a-f]{8,32}):meta\s*$", output, re.M)
    if tag is None:  # headers without a tag are from before there were push agents
        return
    found = list(re.finditer(rf"^@@NS-{tag.group(1)}:(\w{{1,40}})\r?$", output, re.M | re.A))
    names = [m.group(1) for m in found]
    named = len(found) > 1 and "\nend=notes\n" in output[found[0].end():found[1].start()]  # (collectors before 0.6.2 end with the data of "proxmox")
    if "notes" in names or (mode == "probe" and "processes" in names) or (names[-1] == "proxmox" and not named):
        return
    raise CutOff(f"the report ends in the middle (in its part \"{names[-1].replace('_', ' ')}\"): the collector on the server was stopped, or there "
                 "was no room left for its output (df /run)")


def split_sections(output: str) -> dict[str, list[str]]:
    """Split collector output into sections.

    The first header fixes the run's tag; afterwards only headers with exactly that tag count, and every
    section only once. Anything else that looks like a header (e.g. a process named "@@NS:meta") is data.
    Output of older collectors (no tag) is still read, without that protection.
    """
    sections: dict[str, list[str]] = {}
    current = "_preamble"
    tag: str | None = None
    for line in split_lines(output):
        m = SECTION_RE.fullmatch(line)
        if m:
            if tag is None:
                tag = m.group(1) or ""
            if (m.group(1) or "") == tag and m.group(2) not in sections:
                current = m.group(2)
                sections[current] = []
                continue
        sections.setdefault(current, []).append(line)
    return sections


def _share(sizes: list[int], limit: int) -> int:
    """How much each may have so that all together have at most ``limit``: only the largest have to give something up."""
    for i, size in enumerate(sorted(sizes)):
        left = len(sizes) - i
        if size * left > limit:
            return limit // left
        limit -= size
    return max(sizes, default=0)


class Report:
    """Collector output as it arrives (in place of a bytearray, see Connection.run). Whatever a section is too long by is left
    out at once: the oldest lines of the longest files of a log, the middle of any other section."""

    def __init__(self) -> None:
        self.parts: list[tuple[str, bytearray]] = [("_preamble", bytearray())]  # (section, text) as they came; every file of a log is a part
        self._files = 0  # parts of the log that arrives
        self.cut: list[str] = []  # sections that were longer
        self.ended = False  # not read to its end
        self._tag: bytes | None = None
        self._seen: set[bytes] = set()
        self._held = b"\n"  # the beginning of a line that may become a header, with the newline in front of it
        self._skip = False  # the beginning of the line that arrives was left out: its rest is as well

    def extend(self, data: bytes) -> None:
        data = self._held + data
        last = data.rfind(b"\n")
        end = last if last >= 0 and len(data) - last <= 100 else len(data)
        done = 0
        for m in HEADER.finditer(data):
            if m.start() >= end:
                break
            section = self.parts[-1][0]
            if m.group(2) is None:
                if section not in LOGS or self._files >= LOG_FILES:
                    continue
                self._files += 1
            else:  # the same rules as in split_sections
                tag, name = m.group(1) or b"", m.group(2)
                self._tag = tag if self._tag is None else self._tag
                if tag != self._tag or name in self._seen:
                    continue
                self._seen.add(name)
                if len(self._seen) > MAX_SECTIONS:
                    raise OutputTooLarge(f"{MAX_SECTIONS} sections")
                section, self._files = name.decode(), 0
            self._add(data[done:m.start()])
            self.parts.append((section, bytearray()))
            done = m.start()
        self._add(data[done:end])
        self._held = data[end:]

    def _add(self, data: bytes) -> None:
        if self._skip:
            start = data.find(b"\n")
            if start < 0:
                return
            data, self._skip = data[start:], False
        name, part = self.parts[-1]
        part += data
        if sum(len(p) for n, p in self.parts if n == name) > self._most(name) * 5 // 4:  # not at every piece
            self._shorten(name)
        if name not in LOGS and sum(min(len(p), MAX_SECTION) for n, p in self.parts if n not in LOGS) > MAX_BYTES:
            raise OutputTooLarge(f"{MAX_BYTES // 1_000_000} MB besides its logs")

    @staticmethod
    def _most(name: str) -> int:
        return LOGS[name] * 1_000_000 if name in LOGS else MAX_SECTION

    def _shorten(self, name: str) -> None:
        parts = [p for n, p in self.parts if n == name]
        size = _share([len(p) for p in parts], self._most(name))
        lines = _share([p.count(b"\n") for p in parts], LOG_LINES if name in LOGS else MAX_LINES)
        for part in parts:  # every line has its newline in front
            many = part.count(b"\n") > lines
            if len(part) <= size and not many:
                continue
            # what stays in front: the header of a log or the name of its file, the first half of anything else
            keep = max(0, part.find(b"\n", 1, size // 2) if name in LOGS else part.rfind(b"\n", 0, size // 2))
            start = part.find(b"\n", max(keep, len(part) - size + keep))
            if start < 0:  # one endless line
                start, self._skip = len(part), part is self.parts[-1][1]
            if many:
                front, after, end = 1 if name in LOGS else lines // 2, 0, len(part)
                for _ in range(front):
                    after = part.find(b"\n", after + 1)
                for _ in range(lines - front):
                    end = part.rfind(b"\n", 0, end)
                keep, start = min(keep, after), max(start, end)
            part[keep:start] = b""
            if name not in self.cut:
                self.cut.append(name)

    def in_logs(self) -> bool:
        """Is a log the last thing that arrived, and the report up to there one that can be read?"""
        return self.parts[-1][0] in LOGS and len(self._seen) <= MAX_SECTIONS

    def decode(self, *how: str) -> str:
        """The report as text."""
        self._add(self._held)
        self._held = b""
        for name in dict.fromkeys(name for name, _ in self.parts):
            self._shorten(name)
        return b"".join(part for _, part in self.parts)[1:].decode(*how)

    def lists(self) -> list[str]:
        """The sections besides the logs that were too long."""
        return [name.replace("_", " ").strip() for name in self.cut if name not in LOGS]

    def note(self) -> str:
        """What was left out, for the status line of the system."""
        logs = {"ssh_log": "SSH log", "web_log": "web logs", "app_log": "logs of mail and other services"}
        logs = [text for name, text in logs.items() if name in self.cut]
        notes = [f"Very long logs: only the newest part of the {' and the '.join(logs)} was read."] if logs else []
        notes += [f"Very long lists: only the beginning and the end of {', '.join(self.lists())} was read."] if self.lists() else []
        return " ".join(notes + ["The logs could not be read to their end."] * self.ended)


def limit_sections(sections: dict[str, list[str]]) -> list[str]:
    """Cut the sections to these limits. Returns the names of those that were longer."""
    cut = []
    for name, lines in sections.items():
        longest = LONG_LINES.get(name, MAX_LINE)
        if name not in LOGS and (len(lines) > MAX_LINES or any(len(l) > longest for l in lines)):
            sections[name] = [l[:longest] for l in lines[:MAX_LINES]]
            cut.append(name)
    return cut


def kv(lines: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in lines:
        if "=" in line and not line.startswith("#"):
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip()
    return out


def kv_multi(lines: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in lines:
        if "=" in line and not line.startswith("#"):
            k, _, v = line.partition("=")
            out.setdefault(k.strip(), []).append(v.strip())
    return out


NUM_MAX = 2 ** 63 - 1  # the largest number the database can hold


def _int(v: Any, default: int | None = None, low: int = -NUM_MAX, high: int = NUM_MAX) -> int | None:
    """The first word of a value as a number - the default if it is none or outside the range."""
    try:
        n = int(str(v).strip().split()[0])
    except (ValueError, IndexError, AttributeError):
        return default
    return n if low <= n <= high else default


def _float(v: Any, default: float | None = None, low: float = -1e15, high: float = 1e15) -> float | None:
    try:
        n = float(str(v).strip().split()[0])
    except (ValueError, IndexError, AttributeError):
        return default
    return n if low <= n <= high else default  # nan is in no range


def _pct(part: float) -> float:
    return round(max(0.0, min(100.0, part * 100)), 1)


# --------------------------------------------------------------------------- sections


def parse_os(lines: list[str]) -> dict[str, str]:
    data = {}
    for line in lines:
        if "=" in line:
            k, _, v = line.partition("=")
            data[k.strip().lower()] = v.strip().strip('"').strip("'")
    return {
        "id": data.get("id", ""),
        "id_like": data.get("id_like", ""),
        "version_id": data.get("version_id", ""),
        "name": data.get("name", ""),
        "pretty": data.get("pretty_name", data.get("name", "")),
        "codename": data.get("version_codename", ""),
    }


def conntrack(text: str | None) -> dict[str, int] | None:
    """`<connections>/<limit>` of the connection tracking table. None: not measured, or without a limit (0)."""
    count, _, most = (text or "").partition("/")
    n, m = _int(count, None, 0, 2**32), _int(most, None, 1, 2**32)
    return None if n is None or m is None else {"count": n, "max": m, "pct": _pct(min(1, n / m))}


def parse_health(lines: list[str]) -> dict[str, Any]:
    d = kv(lines)
    h: dict[str, Any] = {}
    if "reboot_required" in d:
        h["reboot_required"] = d["reboot_required"] == "1"
    la = (d.get("loadavg") or "").split()
    if len(la) >= 3:
        h["load1"], h["load5"], h["load15"] = (_float(x, None, 0, 1e6) for x in la[:3])
    h["nproc"] = _int(d.get("nproc"), 1, 1, 65536)
    cpu = [_float(x) for x in (d.get("cpu") or "").split()]
    if len(cpu) == 4 and None not in cpu:
        t1, i1, t2, i2 = cpu
        dt = t2 - t1
        h["cpu_pct"] = _pct(1 - (i2 - i1) / dt) if dt > 0 else 0.0
    total = _int(d.get("mem_MemTotal"), 0, 0)
    if total:
        avail = _int(d.get("mem_MemAvailable"), None, 0)
        if avail is None:
            avail = sum(_int(d.get(k), 0, 0) for k in ("mem_MemFree", "mem_Buffers", "mem_Cached"))
        h["mem_total_mb"] = round(total / 1024)
        h["mem_pct"] = _pct(1 - avail / total)
    st = _int(d.get("mem_SwapTotal"), 0, 0)
    if st:
        sf = _int(d.get("mem_SwapFree"), 0, 0)
        h["swap_total_mb"] = round(st / 1024)
        h["swap_pct"] = _pct(1 - sf / st)
    else:
        h["swap_total_mb"] = 0
        h["swap_pct"] = 0.0
    if table := conntrack(d.get("conntrack")):
        h["conntrack"] = table
    if d.get("rootfs_opts"):
        h["rootfs_ro"] = "ro" in d["rootfs_opts"].split(",")
    if "failed_units" in d:
        h["failed_units"] = [u for u in d["failed_units"].split() if u]
    for k in ("system_state",):
        if k in d:
            h[k] = d[k]
    for k in ("zombies", "dstate", "procs", "oom_24h", "kernel_err_24h"):
        if d.get(k, "") != "":
            h[k] = _int(d.get(k), None, 0)
    return h


IGNORED_FS = {"tmpfs", "devtmpfs", "overlay", "squashfs", "shm", "udev", "none", "efivarfs", "nsfs", "cgroup", "cgroup2"}


def parse_df(lines: list[str]) -> list[dict[str, Any]]:
    out = []
    for line in lines[1:] if lines and lines[0].lower().startswith("filesystem") else lines:
        parts = line.split()
        if len(parts) < 6 or not parts[4].endswith("%"):
            continue
        fs, mount = parts[0], " ".join(parts[5:])
        if fs in IGNORED_FS or fs.startswith(("/dev/loop",)) or mount.startswith(("/snap/", "/proc", "/sys", "/run", "/dev")):
            continue
        if mount.startswith("/var/lib/docker") or mount.startswith("/var/lib/containers"):
            continue
        pct = _int(parts[4].rstrip("%"), None, 0)
        if pct is None:
            continue
        out.append({"fs": fs, "size": _int(parts[1], 0), "used": _int(parts[2], 0), "avail": _int(parts[3], 0),
                    "pct": min(pct, 100), "mount": mount})
    # de-duplicate bind mounts of the same device, keep shortest mount path
    seen: dict[str, dict] = {}
    for d in out:
        if d["fs"] not in seen or len(d["mount"]) < len(seen[d["fs"]]["mount"]):
            seen[d["fs"]] = d
    return sorted(seen.values(), key=lambda d: d["mount"])


def parse_processes(lines: list[str]) -> dict[str, list[dict[str, Any]]]:
    top_cpu, top_mem, cur = [], [], "cpu"
    for line in lines:
        if line.strip() == "--mem--":
            cur = "mem"
            continue
        parts = line.split(None, 6)
        pid = _int(parts[0], None, 0) if len(parts) == 7 else None
        if pid is not None:
            row = {"pid": pid, "user": parts[1], "cpu": _float(parts[2], 0.0), "mem": _float(parts[3], 0.0),
                   "etimes": _int(parts[4], 0), "stat": parts[5], "comm": parts[6]}
            (top_cpu if cur == "cpu" else top_mem).append(row)
    return {"top_cpu": top_cpu, "top_mem": top_mem}


def parse_restarts(lines: list[str]) -> list[dict[str, Any]]:
    out, cur = [], {}
    for line in lines + [""]:
        if not line.strip():
            if cur.get("Id"):
                out.append({"unit": cur["Id"], "restarts": _int(cur.get("NRestarts"), 0), "state": cur.get("ActiveState", "")})
            cur = {}
            continue
        k, _, v = line.partition("=")
        cur[k] = v
    return out


def parse_fail2ban(lines: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {"installed": bool(lines), "active": False, "jails": {}}
    jail = None
    for line in lines:
        if line.startswith("active="):
            out["active"] = line.split("=", 1)[1].strip() == "active"
        elif line.startswith("jail="):
            jail = line.split("=", 1)[1].strip()
            out["jails"][jail] = []
        elif line.startswith("banned=") and jail:
            out["jails"][jail] = line.split("=", 1)[1].split()
    return out


def parse_sshd(lines: list[str]) -> dict[str, Any]:
    mode = "file"
    cfg: dict[str, Any] = {}
    multi: dict[str, dict[str, None]] = {k: {} for k in ("hostkey", "listenaddress", "port", "acceptenv", "subsystem")}  # each value once, in order
    for line in lines:
        s = line.strip()
        if s.startswith("#mode="):
            mode = s[6:]
            continue
        if not s or s.startswith("#"):
            continue
        if s.lower().startswith("match "):
            # Match blocks only apply conditionally - ignore them for the baseline.
            if mode == "file":
                continue
        key, _, val = s.partition(" ")
        if "=" in key and not val:
            key, _, val = key.partition("=")
        key = key.lower()
        val = val.strip().strip('"')
        if key == "port" and not (val.isascii() and _int(val, None, 1, 65535)):
            continue
        if key in multi:
            multi[key][val] = None
        elif key not in cfg:  # first value wins (sshd semantics)
            cfg[key] = val
    return {"mode": mode, "config": {**cfg, **{k: list(v) for k, v in multi.items() if v}}}


def _split_addr(addr: str) -> tuple[str, int | None]:
    addr = addr.strip()
    host, _, port = addr.rpartition(":")
    host = host.split("%")[0].strip("[]")
    return host, _int(port, None, 0, 65535)


def is_loopback(host: str) -> bool:
    return host.startswith("127.") or host in {"::1", "localhost"}


def _proc_addr(hexaddr: str) -> tuple[str, int]:
    import ipaddress
    import socket

    host_hex, port_hex = hexaddr.split(":")
    raw = bytes.fromhex(host_hex)
    if len(raw) == 4:
        host = socket.inet_ntop(socket.AF_INET, struct.pack("<I", struct.unpack(">I", raw)[0]))
    else:
        words = struct.unpack(">4I", raw)
        host = str(ipaddress.IPv6Address(b"".join(struct.pack("<I", w) for w in words)))
        mapped = ipaddress.IPv6Address(host).ipv4_mapped
        if mapped:
            host = str(mapped)
    return host, int(port_hex, 16) & 0xFFFF


def parse_listening(lines: list[str]) -> list[dict[str, Any]]:
    out = []
    seen = set()
    if lines and lines[0].strip() == "#proc":
        for line in lines[1:]:
            parts = line.split()
            if len(parts) != 3:
                continue
            proto, addr, state = parts
            if (proto.startswith("tcp") and state != "0A") or (proto.startswith("udp") and state != "07"):
                continue
            try:
                host, port = _proc_addr(addr)
            except (ValueError, OSError, struct.error):
                continue
            host = "*" if host in ("0.0.0.0", "::") else host
            key = (proto[:3], host, port)
            if key in seen:
                continue
            seen.add(key)
            out.append({"proto": proto[:3], "addr": host, "port": port, "process": "",
                        "family": "6" if proto.endswith("6") else "4", "exposed": not is_loopback(host)})
        return sorted(out, key=lambda r: (r["proto"], r["port"]))
    for line in lines:
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        if proto.startswith("tcp") or proto.startswith("udp"):
            pass
        else:
            continue
        held: list[tuple[int, str]] = []  # by which processes, the one that has it longest first (as far as their numbers tell)
        if "users:((" in line:  # ss
            held = sorted((int(pid), name) for name, pid in re.findall(r'"([^"]+)",(?:pid=)?(\d{1,10})', line.partition("users:((")[2]))
            local = parts[4] if parts[1] in ("LISTEN", "UNCONN") else parts[3]
            state = parts[1]
        else:  # ss without process info or netstat
            if parts[1] in ("LISTEN", "UNCONN", "ESTAB"):
                local, state = parts[4], parts[1]
            else:  # netstat: proto recvq sendq local foreign [state] pid/prog
                local = parts[3]
                state = parts[5] if len(parts) > 5 and parts[5].isupper() else "UNCONN"
                last = parts[-1]
                if "/" in last:
                    held = [(0, last.split("/", 1)[1])]
        if proto.startswith("tcp") and state not in ("LISTEN",):
            continue
        host, port = _split_addr(local)
        if port is None:
            continue
        family = "6" if (":" in host or proto.endswith("6") or local.startswith("[")) else "4"
        key = (proto[:3], host, port)
        if key in seen:
            continue
        seen.add(key)
        programs = list(dict.fromkeys(name for _, name in held))
        out.append({
            "proto": proto[:3], "addr": host or "*", "port": port, "family": family, "exposed": not is_loopback(host),
            "process": next((name for pid, name in held if pid != 1), held[0][1] if held else ""),  # (systemd only keeps it open for another one)
            **({"processes": programs} if len(programs) > 1 else {}),
        })
    return sorted(out, key=lambda r: (r["proto"], r["port"]))


def _closed(rules: list[str]) -> bool:
    """Does a list of iptables deny by default: by its policy, or by a last rule that takes everything?"""
    rules = [l for l in rules if l.startswith(("-P INPUT", "-A INPUT"))]
    return any(l.startswith(("-P INPUT DROP", "-P INPUT REJECT")) for l in rules) or bool(rules and re.match(r"-A INPUT -j (DROP|REJECT)( |$)", rules[-1]))


def parse_firewall(lines: list[str]) -> dict[str, Any]:
    """The state of the firewall. IPv4 decides about "default_deny"; IPv6 has lists of its own, easily forgotten: "ipv6_open" when nothing
    denies there by default and the server has a public IPv6 address (collectors before 0.6.4 do not say)."""
    text = "\n".join(lines)
    four, _, rest = text.partition("#ip6tables")
    six = False
    fw: dict[str, Any] = {"backends": [], "active": False, "default_deny": False, "details": {}}
    if "#ufw" in text:
        fw["backends"].append("ufw")
        if re.search(r"^Status: active", text, re.M):
            fw["active"] = True
            fw["details"]["ufw"] = "active"
            if re.search(r"Default: (deny|reject) \(incoming\)", text):
                fw["default_deny"] = six = True  # (also with IPV6=no: ufw closes it then)
        else:
            fw["details"]["ufw"] = "inactive"
    m = re.search(r"#firewalld state=(\S*)", text)
    if m:
        fw["backends"].append("firewalld")
        fw["details"]["firewalld"] = m.group(1) or "not running"
        if m.group(1) == "running":
            fw["active"] = True
            fw["default_deny"] = six = True  # firewalld zones reject unlisted services by default
    m = re.search(r"#nft rules=(\d+)", text)
    if m:
        fw["backends"].append("nftables")
        fw["details"]["nft_rules"] = _int(m.group(1), 0)
        drops = [l.partition(":")[0] for l in lines if "policy drop" in l.partition("hook input ")[2]]  # families of the tables
        six = six or "ip6" in drops or "inet" in drops
        if any(f != "ip6" for f in drops):
            fw["active"] = True
            fw["default_deny"] = True
    if "#iptables" in text:
        fw["backends"].append("iptables")
        ipt = [l for l in lines if l.startswith("-P INPUT") or l.startswith("-A INPUT")]
        rules = [l for l in ipt if l.startswith("-A INPUT")]
        fw["details"]["iptables_input_rules"] = len(rules)
        six = six or _closed(rest.splitlines())
        if _closed(four.splitlines()):
            fw["active"] = True
            fw["default_deny"] = True
        # rules that are not just fail2ban/docker/kubernetes/novashield plumbing
        elif any(not any(x in l for x in ("f2b-", "DOCKER", "novashield", "cali-", "KUBE-")) for l in ipt if not l.startswith("-P INPUT ACCEPT")):
            fw["active"] = True
    # A chain of nftables with the policy "accept" may still end with a rule that drops everything: nothing is claimed then. (The one
    # of ip6tables is known, its rules are in the list above.)
    chains = [l for l in lines if l.startswith(("ip6:", "inet:")) and not ("-P INPUT" in rest and l.startswith("ip6: filter INPUT "))]
    if fw["default_deny"] and not six and "#public_ipv6" in lines and not chains:
        fw["ipv6_open"] = True
    return fw


def parse_kv_section(lines: list[str]) -> dict[str, str]:
    return kv(lines)


APT_INST = re.compile(r"^Inst (\S+) (?:\[([^\]]+)\] )?\((\S+) (.*?)\)")


def parse_updates(lines: list[str]) -> dict[str, Any]:
    pm = ""
    pending: list[dict[str, Any]] = []
    refresh_failed = False
    in_security = False
    security_adv: dict[str, dict[str, str]] = {}
    tokens: list[str] = []
    for line in lines:
        if line.startswith("#pm="):
            pm = line[4:].strip()
            continue
        if line.startswith("#refresh=failed"):
            refresh_failed = True
            continue
        if line.startswith("#security"):
            in_security = True
            continue
        if pm == "apt":
            m = APT_INST.match(line)
            if m:
                origin = m.group(4)
                pending.append({"name": m.group(1), "current": m.group(2) or "", "new": m.group(3),
                                "security": "-security" in origin.lower(),
                                "origin": origin.split("[")[0].strip()})
        elif pm in ("dnf", "yum"):
            if in_security:
                parts = line.split()
                if len(parts) >= 3 and re.match(r"^[A-Z][A-Z0-9-]*-\d{4}[:\-]", parts[0]):
                    sev = next((p.split("/")[0] for p in parts[1:] if p.split("/")[0] in ("Critical", "Important", "Moderate", "Low")), "")
                    pkg = next((p for p in reversed(parts) if re.search(r"\.(x86_64|noarch|aarch64|i686|ppc64le|s390x|armv7hl)$", p)), parts[-1])
                    name = re.sub(r"-(\d+:)?[^-]+-[^-]+$", "", pkg)
                    security_adv[name] = {"advisory": parts[0], "severity": sev}
            else:
                tokens.extend(line.split())
        elif pm == "apk":
            parts = line.split()  # musl-1.2.4-r1 < 1.2.4-r2
            m = re.match(r"(\S+?)-(\d\S*)$", parts[0]) if len(parts) >= 3 and parts[1] == "<" else None
            if m:
                pending.append({"name": m.group(1), "current": m.group(2), "new": parts[2], "security": False})
        elif pm == "zypper":
            cols = [c.strip() for c in line.split("|")]
            if in_security:
                if len(cols) >= 5 and cols[0] and cols[0] not in ("Repository",) and not set(cols[0]) <= set("-+"):
                    security_adv[cols[1]] = {"advisory": cols[1], "severity": cols[3] if len(cols) > 3 else ""}
            elif len(cols) >= 6 and cols[0] == "v":
                pending.append({"name": cols[2], "current": cols[3], "new": cols[4], "security": False})
        elif pm == "pacman":
            m = re.match(r"^(\S+) (\S+) -> (\S+)", line)
            if m:
                pending.append({"name": m.group(1), "current": m.group(2), "new": m.group(3), "security": False})
    if pm in ("dnf", "yum"):
        # check-update output: name.arch version repo (may wrap across lines)
        for i in range(0, len(tokens) - 2, 3):
            name_arch, ver, repo = tokens[i], tokens[i + 1], tokens[i + 2]
            name = name_arch.rsplit(".", 1)[0]
            adv = security_adv.get(name)
            pending.append({"name": name, "current": "", "new": ver, "security": bool(adv),
                            "advisory": adv["advisory"] if adv else "", "severity": adv["severity"] if adv else ""})
        # security advisories for packages not seen in check-update (wrapping issues)
        names = {p["name"] for p in pending}
        for name, adv in security_adv.items():
            if name not in names:
                pending.append({"name": name, "current": "", "new": "", "security": True, **adv})
    if pm == "zypper" and security_adv:
        pending.append({"name": f"{len(security_adv)} security patches", "current": "", "new": "", "security": True,
                        "advisory": ", ".join(list(security_adv)[:10])})
    return {"pm": pm, "pending": pending, "refresh_failed": refresh_failed,
            "security_count": sum(1 for p in pending if p.get("security")), "total": len(pending)}


def _version(text: str) -> list[tuple[int, Any]]:
    """A version of dpkg, rpm or apk to compare: the epoch, then numbers as numbers; "~" comes before the end of a part, letters after it."""
    epoch, _, rest = text.rpartition(":")
    ranks = {"~": (0, ""), "-": (1, "")}
    return [(3, _int(epoch, 0)), *(ranks.get(x) or ((3, int(x)) if x.isdigit() else (2, x)) for x in re.findall(r"[~-]|[0-9]{1,18}|[A-Za-z]+", rest)), (1, "")]


def parse_packages(lines: list[str]) -> dict[str, Any]:
    """Name -> version. Of a package that is installed more than once (kernels) the newest; that an older one still runs is UPD-004's business."""
    fmt = ""
    pkgs: dict[str, str] = {}

    def add(name: str, ver: str) -> None:
        if name not in pkgs or _version(pkgs[name]) < _version(ver):
            pkgs[name] = ver

    for line in lines:
        if line.startswith("#fmt="):
            fmt = line[5:]
            continue
        if fmt in ("dpkg", "rpm"):
            parts = line.split()
            if len(parts) == 2:
                name, ver = parts
                if fmt == "rpm" and ver.startswith("0:"):
                    ver = ver[2:]
                add(name, ver)
        elif fmt == "synopkg":
            continue  # parsed by parse_all (needs the display names too)
        elif fmt == "apk":
            # musl-1.2.4-r2 x86_64 {musl} (MIT) [installed]
            m = re.match(r"^(\S+)-(\d[^-\s]*-r\d+)\s+\S+\s+\{([^}]+)\}", line)
            if m:
                add(m.group(3), m.group(2))
    return {"fmt": fmt, "packages": pkgs}


def parse_accounts(lines: list[str]) -> dict[str, Any]:
    m = kv_multi(lines)
    return {
        "uid0": m.get("uid0", []),
        "shell_users": [s.split(":")[0] for s in m.get("shell", [])],
        "people": [s.split(":")[0] for s in m.get("shell", []) if (uid := _int((s.split(":") + [""])[1], -1)) == 0 or 1000 <= uid < 60000],
        "empty_password": m.get("emptypw", []),
        "shadow_readable": bool(m.get("shadow_readable")),
        "nopasswd": m.get("nopasswd", []),
        "root_keys": _int((m.get("root_keys") or [None])[0]),
    }


def parse_files(lines: list[str]) -> dict[str, Any]:
    m = kv_multi(lines)
    perms = {}
    for p in m.get("perm", []):
        parts = p.split()
        if len(parts) == 4:
            perms[parts[3]] = {"mode": parts[0], "owner": parts[1], "group": parts[2]}
    return {"perms": perms, "tmp_opts": (m.get("tmp_opts") or [""])[0], "world_writable": m.get("ww", []),
            "tmp_executables": m.get("tmpexec", [])}


def _json_object(raw: str) -> dict[str, Any]:
    """A JSON file of the server, only with values that can be stored and shown (no nan, no half character pairs)."""
    try:
        text = json.dumps(json.loads(raw, parse_int=_int, parse_float=_float, parse_constant=lambda _: None), ensure_ascii=False)
        out = json.loads(text.encode("utf-8", "replace"))
    except (ValueError, RecursionError):
        out = None
    return out if isinstance(out, dict) else {"_unparsable": True}


PUBLISHED = re.compile(r"(.*):(\d{1,5})->(\d{1,5})/(\w+)")


def published_ports(text: str) -> list[str]:
    """The published ports of a container (0.0.0.0:8080->80/tcp). Many of them are written like docker ps does, ports in a row
    as one range: 0.0.0.0:20000-20999->20000-20999/udp."""
    ports = [p for p in text.split(",") if p]
    if len(ports) <= 20:
        return ports
    out: list[str] = []
    groups: dict[tuple[str, str, int], set[int]] = {}  # address, protocol and distance between the two ports -> ports outside
    for p in ports:
        m = PUBLISHED.fullmatch(p)
        if m:
            groups.setdefault((m[1], m[4], int(m[3]) - int(m[2])), set()).add(int(m[2]))
        else:
            out.append(p)
    for (addr, proto, apart), outside in groups.items():
        rows: list[list[int]] = []
        for n in sorted(outside):
            if rows and n == rows[-1][1] + 1:
                rows[-1][1] = n
            else:
                rows.append([n, n])
        out += [f"{addr}:{a}->{a + apart}/{proto}" if a == b else f"{addr}:{a}-{b}->{a + apart}-{b + apart}/{proto}" for a, b in rows]
    return out


def parse_containers(lines: list[str]) -> dict[str, Any]:
    m = kv_multi(lines)
    runtimes = {}
    for r in m.get("runtime", []):
        name, _, ver = r.partition("|")
        runtimes[name] = ver
    images: dict[str, dict[str, Any]] = {}
    for i in m.get("img", []):
        parts = i.split("|")
        if len(parts) >= 4:
            images[parts[1]] = {"runtime": parts[0], "id": parts[1], "created": parts[2],
                                "tags": [t for t in parts[3].split(",") if t],
                                "digests": [d for d in (parts[4] if len(parts) > 4 else "").split(",") if d]}
    containers = []
    unread = {n for n, v in runtimes.items() if v == "unreachable"} | set(m.get("unread", []))  # runtimes whose containers are not all in the list
    for c in m.get("ctr", []):
        p = c.split("|")
        if len(p) < 20 or _int(p[18]) is None:  # the runtime gave up in the middle of the line
            unread.add(p[0])
            continue
        mounts = []
        for mnt in p[10].split(";"):
            if mnt:
                src, _, rest = mnt.partition(":")
                dst, _, rw = rest.rpartition(":")
                mounts.append({"src": src, "dst": dst, "rw": rw == "true"})
        img = images.get(p[16], {})
        containers.append({
            "runtime": p[0], "name": p[1].lstrip("/"), "image": p[2], "state": p[3], "health": p[4],
            "restarts": _int(p[5], 0), "privileged": p[6] == "true", "network": p[7], "pid": p[8],
            "cap_add": [x for x in p[9].split(",") if x], "mounts": mounts, "user": p[11],
            "readonly": p[12] == "true", "memory": _int(p[13], 0), "restart_policy": p[14], "created": p[15],
            "image_id": p[16], "ports": published_ports(p[17]), "exit_code": _int(p[18], 0),
            "started": p[19], "image_created": img.get("created", ""), "image_tags": img.get("tags", []),
        })
    drift: dict[str, dict[str, Any]] = {}
    for line in m.get("drift", []):
        p = line.split("|")
        if len(p) >= 4:
            drift[p[1]] = {"changes": _int(p[2], 0), "suspicious": _int(p[3], 0),
                           "sample": [x for x in (p[4] if len(p) > 4 else "").split(",") if x]}
    for c in containers:
        if c["name"] in drift:
            c["drift"] = drift[c["name"]]
    trivy = {}
    for t in m.get("trivy", []):
        image, _, data = t.partition("|")
        vulns = []
        for item in data.split(";"):
            parts = item.split()
            if len(parts) >= 3:
                vulns.append({"severity": parts[0].lower(), "id": parts[1], "pkg": parts[2],
                              "fixed": parts[3] if len(parts) > 3 else ""})
        trivy[image] = vulns
    daemon = {}
    for raw in m.get("daemon_json", []):
        daemon = _json_object(raw)
    return {"runtimes": runtimes, "containers": containers, "sock": (m.get("sock") or [""])[0], "swarm": (m.get("swarm") or [""])[0],
            "daemon": daemon, "trivy": trivy, "kubernetes": m.get("k8s", []), "unread": sorted(unread)}


def parse_kernel(lines: list[str]) -> dict[str, Any]:
    m = kv_multi(lines)
    first = lambda k: (m.get(k) or [""])[0]  # noqa: E731
    cpu = {}
    for c in m.get("cpuvuln", []):
        name, _, status = c.partition("|")
        cpu[name] = status
    return {"running": first("running"), "version": first("version"), "tainted": _int(first("tainted"), 0),
            "lockdown": first("lockdown"), "livepatch": first("livepatch"), "kpatch": first("kpatch"),
            "cpu_vulns": cpu, "installed": first("installed").split(), "cpu_model": first("cpu_model")}


def parse_ssh_keys(lines: list[str]) -> list[dict[str, Any]]:
    out, bound = [], set()
    for line in lines:
        user, _, rest = line.partition("|")
        parts = rest.split()
        if len(parts) >= 2:
            # "256 SHA256:abc comment (ED25519)"
            fp = parts[1]
            if parts[0] == "command":  # such a line of this key only starts one command
                bound.add((user, fp))
                continue
            ktype = parts[-1].strip("()") if parts[-1].startswith("(") else ""
            comment = " ".join(parts[2:-1]) if ktype else " ".join(parts[2:])
            out.append({"user": user, "fingerprint": fp, "type": ktype, "comment": comment[:120]})
    return [{**k, "command": True} if (k["user"], k["fingerprint"]) in bound else k for k in out]


def parse_persistence(lines: list[str]) -> dict[str, Any]:
    m = kv_multi(lines)
    return {"cron": sorted(m.get("cron", [])), "enabled_units": sorted(m.get("enabled", [])),
            "suid": sorted(m.get("suid", [])),
            # files that start programs and are not as a package brought them (missing: this collector does not list them)
            **({"starts": sorted({"|".join(x.partition("|")[::-2]) for x in m.get("start", [])})} if "starts" in m else {})}


def parse_incomplete(lines: list[str]) -> dict[str, list[str]]:
    """Lists that are not complete: accounts whose keys could not be read, parts of "persistence", protocols of the open ports."""
    known = {"persistence": {"enabled_units", "suid", "starts"}, "listening": {"tcp", "udp"}}
    return {k: v for k, words in kv_multi(lines).items() if k == "ssh_keys" or k in known
            if (v := sorted({w for w in words if k == "ssh_keys" or w in known[k]}))}


MAX_PORTS = 12000  # entries of the port list; the collector sends 11000 at most


def complete_from(facts: dict[str, Any], previous: dict[str, Any] | None) -> None:
    """What an incomplete list lacks comes from the previous scan: the next comparison must not take it for new. A list no scan
    has seen completely yet stays marked, and the comparison leaves it out."""
    marks = facts.get("incomplete")
    if not marks:
        return
    prev = previous if previous and "sshd" in previous else {}
    unknown = prev.get("incomplete") or {} if prev else marks
    lists = prev.get("persistence") or {}  # (a list the collector of that scan did not know is not in there)
    facts["incomplete"] = {k: left for k, v in marks.items() if (left := [x for x in v if x in unknown.get(k, []) or k == "persistence" and x not in lists])}
    if users := marks.get("ssh_keys"):
        have = {(k["user"], k["fingerprint"]) for k in facts["ssh_keys"]}
        facts["ssh_keys"] += [k for k in prev.get("ssh_keys", []) if k["user"] in users and (k["user"], k["fingerprint"]) not in have]
    for name in marks.get("persistence", []):
        facts["persistence"][name] = sorted({*facts["persistence"].get(name, []), *(prev.get("persistence") or {}).get(name, [])})
    if protos := marks.get("listening"):
        have = {(l["proto"], l["addr"], l["port"]) for l in facts["listening"]}
        old = [l for l in prev.get("listening", []) if l["proto"] in protos and (l["proto"], l["addr"], l["port"]) not in have]
        old.sort(key=lambda l: not l.get("exposed"))  # when it gets too long: the ports only the server itself can reach go first
        facts["listening"] = sorted(facts["listening"] + old[:max(0, MAX_PORTS - len(have))], key=lambda l: (l["proto"], l["port"]))


def _web_rules(values: list[str]) -> dict[str, dict[str, int]] | None:
    """NovaShield's own files in the web servers: {playbook: {web server: layout}} (None: this collector does not know or could not read all)."""
    if "read" not in values:
        return None
    out: dict[str, dict[str, int]] = {}
    for m in filter(None, (re.fullmatch(r"([a-z_]{1,40})\|(nginx|apache)\|([0-9]{1,4})", v) for v in values)):
        out.setdefault(m[1], {})[m[2]] = int(m[3])
    return out


def parse_websites(lines: list[str]) -> dict[str, Any]:
    m = kv_multi(lines)
    domains = sorted({d.lower() for d in m.get("domain", []) if d != "localhost" and DOMAIN_RE.fullmatch(d.lower())})
    return {"servers": m.get("server", []), "domains": domains, "ns_protect": bool(m.get("ns_protect")),
            "rules": _web_rules(m.get("webrules", [])),
            "waf": m.get("waf", []), "waf_mode": (m.get("waf_mode") or [""])[0], "waf_policy": (m.get("waf_policy") or [""])[0],
            "waf_own": bool(m.get("waf_own") or m.get("waf_policy")),  # NovaShield's file is there (an older gate only names its policy)
            "waf_edited": (m.get("waf_edited") or [""])[0] == "1", "waf_first": (m.get("waf_first") or [""])[0] == "1",
            "samba": (m.get("samba") or [""])[0], "samba_min_protocol": (m.get("samba_min_protocol") or [""])[0]}


def parse_certs(lines: list[str]) -> dict[str, Any]:
    from datetime import datetime, timezone

    certs = []
    m = kv_multi(lines)
    for v in m.get("cert", []):
        path, _, rest = v.partition("|")
        end, _, subject = rest.partition("|")
        try:
            exp = datetime.strptime(" ".join(end.split()), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
        except ValueError:
            days = None
        certs.append({"path": path, "not_after": end.strip(), "days_left": days, "subject": subject.strip()[:200]})
    return {"certs": certs, "letsencrypt": bool(m.get("letsencrypt")), "renew": m.get("renew", []), "acmesh": bool(m.get("acmesh"))}


def bare(path: str) -> str:
    """The path of a program without the /usr it got when /bin became /usr/bin: some packages still know it without."""
    return path.removeprefix("/usr")


def parse_integrity(lines: list[str]) -> dict[str, Any]:
    """Hashes of critical files/binaries, /etc/ld.so.preload and package verification results.

    dpkg --verify / rpm -V lines look like "??5??????   /usr/bin/ls" or "S.5....T.  c /etc/ssh/sshd_config";
    the 3rd flag (5) means the file content differs from the package. Config files ("c") change legitimately.
    """
    files: dict[str, str] = {}
    bins: dict[str, str] = {}
    preload: list[str] = []
    modified: list[dict[str, Any]] = []
    owners: dict[str, str] = {}
    tool, done, verified = "", False, None
    for line in lines:
        key, _, val = line.partition("=")
        if key in ("f", "b") and "|" in val:
            h, _, path = val.partition("|")
            if re.fullmatch(r"[0-9a-f]{64}", h):
                (files if key == "f" else bins)[path] = h
        elif key == "preload":
            preload.append(val.strip()[:200])
        elif key == "verify_tool":
            tool = val.strip()
        elif key == "verify_done":
            done = True
        elif key == "verified":
            verified = val.split()
        elif key == "o":
            path, _, owner = val.partition("|")
            owners[bare(path)] = owner.strip()
        elif key == "v":
            m = re.match(r"^(missing|[.?A-Za-z0-9]{8,9})\s+(?:([cdglr])\s+)?(/\S.*)$", val.strip())
            if not m:
                continue
            flags, attr, path = m.group(1), m.group(2) or "", m.group(3)
            content = len(flags) >= 3 and flags[2] == "5"
            modified.append({"path": path, "flags": flags, "config": attr == "c", "content": content})
        elif key == "a":
            st, _, path = val.partition(" ")
            modified.append({"path": "/" + path.lstrip("/"), "flags": st, "config": False, "content": st in ("U", "D")})
    out = {"files": files, "bins": bins, "preload": preload, "verify_tool": tool, "verify_done": done, "modified": modified}
    # which packages were verified, and "<package> <version>" of each program (missing: this collector does not say)
    return out if verified is None else {**out, "verified": verified, "owners": owners}


def parse_proxmox(lines: list[str]) -> dict[str, Any]:
    m = kv_multi(lines)
    if not m.get("version"):
        return {}
    guests = lambda key: [dict(zip(("id", "name", "status"), (v.split("|") + ["", "", ""])[:3])) for v in m.get(key, [])]  # noqa: E731
    return {"version": m["version"][0], "enterprise_repo": m.get("enterprise_repo", []), "subscription": (m.get("subscription") or [""])[0],
            "backup_jobs": _int((m.get("backup_jobs") or ["0"])[0], 0), "backup_cron": _int((m.get("backup_cron") or ["0"])[0], 0),
            "tfa_root": (_int((m.get("tfa_root") or ["0"])[0], 0) or 0) > 0, "fw_cluster": (m.get("fw_cluster") or [""])[0],
            "vms": guests("vm"), "cts": guests("ct")}


def parse_all(output: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (facts, raw) where raw holds bulky data not stored with the scan (logs, packages)."""
    s = split_sections(output)
    cut = limit_sections(s)
    meta = {k: v for k, v in kv(s.get("meta", [])).items() if not k.startswith("_")}  # those are NovaShield's own notes
    if "uptime" in meta:
        meta["uptime"] = str(_float(meta["uptime"], 0.0, 0, 1e10))
    facts: dict[str, Any] = {
        "meta": meta,
        "os": parse_os(s.get("os_release", [])),
        "health": parse_health(s.get("health", [])),
        "disks": parse_df(s.get("disks", [])),
        "inodes": parse_df(s.get("inodes", [])),
        "processes": parse_processes(s.get("processes", [])),
        "process_names": [l.strip() for l in s.get("process_names", []) if l.strip()],
        "restarts": parse_restarts(s.get("restarts", [])),
        "fail2ban": parse_fail2ban(s.get("fail2ban", [])),
        # ({}: a report that ends before this part)
        "shield": {"nft": "nft=1" in s["shield"], "lines": [l for l in s["shield"] if l != "nft=1" and l != "nft=0"]} if "shield" in s else {},
    }
    if "sshd" in s:
        facts.update({
            "sshd": parse_sshd(s.get("sshd", [])),
            "ssh_version": " ".join(s.get("ssh_version", [])).strip(),
            "listening": parse_listening(s.get("listening", [])),
            "all_programs": True,  # (of a port that several hold are in that list; before 0.6.4 it was any one)
            "firewall": parse_firewall(s.get("firewall", [])),
            "firewall_raw": "\n".join(s.get("firewall_raw", []))[:20000],
            "intrusion": kv(s.get("intrusion", [])),
            "updates": parse_updates(s.get("updates", [])),
            "reboot": kv_multi(s.get("reboot", [])),
            "autoupdates": {**kv(s.get("autoupdates", [])),
                            "_lines": [l for l in s.get("autoupdates", []) if l.startswith("APT::")]},
            "accounts": parse_accounts(s.get("accounts", [])),
            "sysctl": kv(s.get("sysctl", [])),
            "mac": kv(s.get("mac", [])),
            "services": kv(s.get("services", [])),
            "files": parse_files(s.get("files", [])),
            "containers": parse_containers(s.get("containers", [])),
            "kernel": parse_kernel(s.get("kernel", [])),
            "ssh_keys": parse_ssh_keys(s.get("ssh_keys", [])),
            "persistence": parse_persistence(s.get("persistence", [])),
            "websites": parse_websites(s.get("websites", [])),
            "proxmox": parse_proxmox(s.get("proxmox", [])),
            "release": kv(s.get("release", [])),
        })
        if "integrity" in s:
            facts["integrity"] = parse_integrity(s["integrity"])
        if "certs" in s:
            facts["certs"] = parse_certs(s["certs"])
        facts["incomplete"] = parse_incomplete(s.get("incomplete", []))
    # what the collector had to leave out: the system's status line until the next probe, and a finding of the scan
    if notes := [l.strip()[:200] for l in s.get("notes", []) if l.strip()]:
        facts["meta"]["_warning"] = "; ".join(notes[:5])
        facts["notes"] = notes[:20]
    raw = {
        **{name: s.get(name, []) for name in LOGS},  # read line by line elsewhere, with limits of their own (shield.newest_lines)
        "packages": parse_packages(s.get("packages", [])) if "packages" in s else {"fmt": "", "packages": {}},
    }
    if "synology" in s:
        syno = synology.parse_section(s["synology"])
        dsm = synology.os_facts(syno["version"])
        if dsm:  # DSM has no os-release; its VERSION file is authoritative
            facts["os"] = dsm
        facts["synology"] = syno
        if raw["packages"]["fmt"] == "synopkg":
            vers, names = synology.parse_packages([l for l in s.get("packages", []) if not l.startswith("#")])
            raw["packages"] = {"fmt": "synopkg", "packages": vers, "names": names}
            syno["packages"] = [{"id": k, "name": names.get(k, k), "version": v} for k, v in sorted(vers.items())][:400]
    if "packages" in s:
        facts["package_count"] = len(raw["packages"]["packages"])
    if cut:
        facts["meta"]["_cut"] = cut
    return facts, raw
