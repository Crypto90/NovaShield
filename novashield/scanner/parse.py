# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parse collector output into structured facts."""
from __future__ import annotations

import re
from typing import Any

from . import synology

SECTION_RE = re.compile(r"^@@NS(?:-([0-9a-f]{8,32}))?:(\w+)\s*$")
META_RE = re.compile(r"^@@NS(?:-[0-9a-f]{8,32})?:meta\s*$", re.M)
WILDCARD_ADDRS = {"0.0.0.0", "::", "*", "[::]", ""}


def has_meta(output: str) -> bool:
    return bool(META_RE.search(output or ""))


def split_sections(output: str) -> dict[str, list[str]]:
    """Split collector output into sections.

    The first header fixes the run's tag; afterwards only headers with exactly that tag count, and every
    section only once. Anything else that looks like a header (e.g. a process named "@@NS:meta") is data.
    Output of older collectors (no tag) is still read, without that protection.
    """
    sections: dict[str, list[str]] = {}
    current = "_preamble"
    tag: str | None = None
    for line in output.splitlines():
        m = SECTION_RE.match(line)
        if m:
            if tag is None:
                tag = m.group(1) or ""
            if (m.group(1) or "") == tag and m.group(2) not in sections:
                current = m.group(2)
                sections[current] = []
                continue
        sections.setdefault(current, []).append(line)
    return sections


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


def _int(v: Any, default: int | None = None) -> int | None:
    try:
        return int(str(v).strip().split()[0])
    except (ValueError, IndexError, AttributeError):
        return default


def _float(v: Any, default: float | None = None) -> float | None:
    try:
        return float(str(v).strip().split()[0])
    except (ValueError, IndexError, AttributeError):
        return default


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


def parse_health(lines: list[str]) -> dict[str, Any]:
    d = kv(lines)
    h: dict[str, Any] = {}
    if "reboot_required" in d:
        h["reboot_required"] = d["reboot_required"] == "1"
    la = (d.get("loadavg") or "").split()
    if len(la) >= 3:
        h["load1"], h["load5"], h["load15"] = (_float(x) for x in la[:3])
    h["nproc"] = _int(d.get("nproc"), 1) or 1
    cpu = (d.get("cpu") or "").split()
    if len(cpu) == 4:
        t1, i1, t2, i2 = (float(x) for x in cpu)
        dt = t2 - t1
        h["cpu_pct"] = round(max(0.0, min(100.0, (1 - (i2 - i1) / dt) * 100)), 1) if dt > 0 else 0.0
    total = _int(d.get("mem_MemTotal"))
    if total:
        avail = _int(d.get("mem_MemAvailable"))
        if avail is None:
            avail = sum(_int(d.get(k), 0) or 0 for k in ("mem_MemFree", "mem_Buffers", "mem_Cached"))
        h["mem_total_mb"] = round(total / 1024)
        h["mem_pct"] = round((1 - avail / total) * 100, 1)
    st = _int(d.get("mem_SwapTotal"), 0) or 0
    if st:
        sf = _int(d.get("mem_SwapFree"), 0) or 0
        h["swap_total_mb"] = round(st / 1024)
        h["swap_pct"] = round((1 - sf / st) * 100, 1)
    else:
        h["swap_total_mb"] = 0
        h["swap_pct"] = 0.0
    opts = (d.get("rootfs_opts") or "").split(",")
    h["rootfs_ro"] = "ro" in opts
    if "failed_units" in d:
        h["failed_units"] = [u for u in d["failed_units"].split() if u]
    for k in ("system_state",):
        if k in d:
            h[k] = d[k]
    for k in ("zombies", "dstate", "procs", "oom_24h", "kernel_err_24h"):
        if d.get(k, "") != "":
            h[k] = _int(d.get(k))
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
        pct = _int(parts[4].rstrip("%"))
        if pct is None:
            continue
        out.append({"fs": fs, "size": _int(parts[1], 0), "used": _int(parts[2], 0), "avail": _int(parts[3], 0),
                    "pct": pct, "mount": mount})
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
        if len(parts) == 7 and parts[0].isdigit():
            row = {"pid": int(parts[0]), "user": parts[1], "cpu": _float(parts[2], 0.0), "mem": _float(parts[3], 0.0),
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
    multi = {"hostkey", "listenaddress", "port", "acceptenv", "subsystem"}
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
        if key in multi:
            cfg.setdefault(key, [])
            if val not in cfg[key]:
                cfg[key].append(val)
        elif key not in cfg:  # first value wins (sshd semantics)
            cfg[key] = val
    return {"mode": mode, "config": cfg}


def _split_addr(addr: str) -> tuple[str, int | None]:
    addr = addr.strip()
    host, _, port = addr.rpartition(":")
    host = host.split("%")[0].strip("[]")
    try:
        return host, int(port)
    except ValueError:
        return host, None


def is_loopback(host: str) -> bool:
    return host.startswith("127.") or host in {"::1", "localhost"}


def _proc_addr(hexaddr: str) -> tuple[str, int]:
    import ipaddress
    import socket
    import struct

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
    return host, int(port_hex, 16)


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
            except (ValueError, OSError):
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
        process = ""
        if "users:((" in line:  # ss
            m = re.search(r'users:\(\("([^"]+)"', line)
            process = m.group(1) if m else ""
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
                    process = last.split("/", 1)[1]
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
        out.append({
            "proto": proto[:3], "addr": host or "*", "port": port, "process": process, "family": family,
            "exposed": not is_loopback(host),
        })
    return sorted(out, key=lambda r: (r["proto"], r["port"]))


def parse_firewall(lines: list[str]) -> dict[str, Any]:
    text = "\n".join(lines)
    fw: dict[str, Any] = {"backends": [], "active": False, "default_deny": False, "details": {}}
    if "#ufw" in text:
        fw["backends"].append("ufw")
        if re.search(r"^Status: active", text, re.M):
            fw["active"] = True
            fw["details"]["ufw"] = "active"
            if re.search(r"Default: (deny|reject) \(incoming\)", text):
                fw["default_deny"] = True
        else:
            fw["details"]["ufw"] = "inactive"
    m = re.search(r"#firewalld state=(\S*)", text)
    if m:
        fw["backends"].append("firewalld")
        fw["details"]["firewalld"] = m.group(1) or "not running"
        if m.group(1) == "running":
            fw["active"] = True
            fw["default_deny"] = True  # firewalld zones reject unlisted services by default
    m = re.search(r"#nft rules=(\d+)", text)
    if m:
        fw["backends"].append("nftables")
        fw["details"]["nft_rules"] = int(m.group(1))
        if re.search(r"hook input .*policy drop", text):
            fw["active"] = True
            fw["default_deny"] = True
    if "#iptables" in text:
        fw["backends"].append("iptables")
        ipt = [l for l in lines if l.startswith("-P INPUT") or l.startswith("-A INPUT")]
        policy_drop = any(l.startswith("-P INPUT DROP") or l.startswith("-P INPUT REJECT") for l in ipt)
        rules = [l for l in ipt if l.startswith("-A INPUT")]
        fw["details"]["iptables_input_rules"] = len(rules)
        if policy_drop:
            fw["active"] = True
            fw["default_deny"] = True
        else:
            # rules that are not just fail2ban/docker/kubernetes/novashield plumbing
            meaningful = [l for l in rules if not any(x in l for x in ("f2b-", "DOCKER", "novashield", "cali-", "KUBE-"))]
            if meaningful:
                fw["active"] = True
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
                if len(parts) >= 3 and re.match(r"^[A-Z]+[A-Z0-9-]*-\d{4}[:\-]", parts[0]):
                    sev = next((p.split("/")[0] for p in parts[1:] if p.split("/")[0] in ("Critical", "Important", "Moderate", "Low")), "")
                    pkg = next((p for p in reversed(parts) if re.search(r"\.(x86_64|noarch|aarch64|i686|ppc64le|s390x|armv7hl)$", p)), parts[-1])
                    name = re.sub(r"-(\d+:)?[^-]+-[^-]+$", "", pkg)
                    security_adv[name] = {"advisory": parts[0], "severity": sev}
            else:
                tokens.extend(line.split())
        elif pm == "apk":
            m = re.match(r"^(\S+?)-(\d\S*)\s+<\s+(\S+)", line)
            if m:
                pending.append({"name": m.group(1), "current": m.group(2), "new": m.group(3), "security": False})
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


def parse_packages(lines: list[str]) -> dict[str, Any]:
    fmt = ""
    pkgs: dict[str, str] = {}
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
                pkgs[name] = ver
        elif fmt == "synopkg":
            continue  # parsed by parse_all (needs the display names too)
        elif fmt == "apk":
            # musl-1.2.4-r2 x86_64 {musl} (MIT) [installed]
            m = re.match(r"^(\S+)-(\d[^-\s]*-r\d+)\s+\S+\s+\{([^}]+)\}", line)
            if m:
                pkgs[m.group(3)] = m.group(2)
    return {"fmt": fmt, "packages": pkgs}


def parse_accounts(lines: list[str]) -> dict[str, Any]:
    m = kv_multi(lines)
    return {
        "uid0": m.get("uid0", []),
        "shell_users": [s.split(":")[0] for s in m.get("shell", [])],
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
    for c in m.get("ctr", []):
        p = c.split("|")
        if len(p) < 20:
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
            "image_id": p[16], "ports": [x for x in p[17].split(",") if x], "exit_code": _int(p[18], 0),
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
        try:
            import json as _json
            daemon = _json.loads(raw)
        except ValueError:
            daemon = {"_unparsable": True}
    return {"runtimes": runtimes, "containers": containers, "sock": (m.get("sock") or [""])[0],
            "daemon": daemon, "trivy": trivy, "kubernetes": m.get("k8s", [])}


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


def parse_ssh_keys(lines: list[str]) -> list[dict[str, str]]:
    out = []
    for line in lines:
        user, _, rest = line.partition("|")
        parts = rest.split()
        if len(parts) >= 2:
            # "256 SHA256:abc comment (ED25519)"
            fp = parts[1]
            ktype = parts[-1].strip("()") if parts[-1].startswith("(") else ""
            comment = " ".join(parts[2:-1]) if ktype else " ".join(parts[2:])
            out.append({"user": user, "fingerprint": fp, "type": ktype, "comment": comment[:120]})
    return out


def parse_persistence(lines: list[str]) -> dict[str, Any]:
    m = kv_multi(lines)
    return {"cron": sorted(m.get("cron", [])), "enabled_units": sorted(m.get("enabled", [])),
            "suid": sorted(m.get("suid", []))}


def parse_websites(lines: list[str]) -> dict[str, Any]:
    m = kv_multi(lines)
    domains = sorted({d.lower() for d in m.get("domain", []) if not d.startswith("*") and d not in ("localhost", "_")})
    return {"servers": m.get("server", []), "domains": domains, "ns_protect": bool(m.get("ns_protect")),
            "waf": m.get("waf", []), "waf_mode": (m.get("waf_mode") or [""])[0], "waf_policy": (m.get("waf_policy") or [""])[0],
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


def parse_integrity(lines: list[str]) -> dict[str, Any]:
    """Hashes of critical files/binaries, /etc/ld.so.preload and package verification results.

    dpkg --verify / rpm -V lines look like "??5??????   /usr/bin/ls" or "S.5....T.  c /etc/ssh/sshd_config";
    the 3rd flag (5) means the file content differs from the package. Config files ("c") change legitimately.
    """
    files: dict[str, str] = {}
    bins: dict[str, str] = {}
    preload: list[str] = []
    modified: list[dict[str, Any]] = []
    tool, done = "", False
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
    return {"files": files, "bins": bins, "preload": preload, "verify_tool": tool, "verify_done": done, "modified": modified}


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
    facts: dict[str, Any] = {
        "meta": kv(s.get("meta", [])),
        "os": parse_os(s.get("os_release", [])),
        "health": parse_health(s.get("health", [])),
        "disks": parse_df(s.get("disks", [])),
        "inodes": parse_df(s.get("inodes", [])),
        "processes": parse_processes(s.get("processes", [])),
        "process_names": [l.strip() for l in s.get("process_names", []) if l.strip()],
        "restarts": parse_restarts(s.get("restarts", [])),
        "fail2ban": parse_fail2ban(s.get("fail2ban", [])),
        "shield": {"nft": "nft=1" in s.get("shield", []), "lines": [l for l in s.get("shield", []) if l != "nft=1" and l != "nft=0"]},
    }
    if "sshd" in s:
        facts.update({
            "sshd": parse_sshd(s.get("sshd", [])),
            "ssh_version": " ".join(s.get("ssh_version", [])).strip(),
            "listening": parse_listening(s.get("listening", [])),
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
    raw = {
        "ssh_log": s.get("ssh_log", []),
        "web_log": s.get("web_log", []),
        "app_log": s.get("app_log", []),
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
    return facts, raw
