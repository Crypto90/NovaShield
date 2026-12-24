# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Windows hosts via OpenSSH + PowerShell (no agent, no WinRM)."""
from __future__ import annotations

import base64
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from ..integrations.base import section_kv, section_table
from ..values import clean, number

SCRIPT = (Path(__file__).parent / "collect_windows.ps1").read_text(encoding="utf-8")


def command(since: int = 0) -> str:
    """Small bootstrap that reads the full collector from stdin and runs it as one script."""
    boot = f"$env:NS_SINCE='{int(since)}'; $s=[Console]::In.ReadToEnd(); Invoke-Expression $s"
    enc = base64.b64encode(boot.encode("utf-16-le")).decode()
    return f"powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {enc}"


# end of (home/pro) support for client releases, end of extended support for servers
CLIENT_EOL = {("10", "22H2"): "2025-10-14", ("11", "21H2"): "2023-10-10", ("11", "22H2"): "2024-10-08", ("11", "23H2"): "2025-11-11",
              ("11", "24H2"): "2026-10-13", ("11", "25H2"): "2027-10-12"}
SERVER_EOL = {"2012": "2023-10-10", "2016": "2027-01-12", "2019": "2029-01-09", "2022": "2031-10-14", "2025": "2034-10-10"}
ENTERPRISE_EXTRA = {("11", "24H2"): "2027-10-12", ("11", "23H2"): "2026-11-10", ("11", "22H2"): "2025-10-14"}


def eol(caption: str, display: str, edition: str) -> date | None:
    cap = caption or ""
    if "Server" in cap:
        for year, d in SERVER_EOL.items():
            if year in cap:
                return date.fromisoformat(d)
        return None
    major = "11" if "Windows 11" in cap else "10" if "Windows 10" in cap else ""
    if not major:
        return None
    if major == "10" and display != "22H2":
        return date(2023, 6, 13)  # every older Windows 10 release is out of support
    if (edition or "").lower().startswith(("enterprise", "education")) and (major, display) in ENTERPRISE_EXTRA:
        return date.fromisoformat(ENTERPRISE_EXTRA[(major, display)])
    d = CLIENT_EOL.get((major, display))
    return date.fromisoformat(d) if d else None


def items(value: Any, kind: type) -> list:
    """A list of the collector with entries of one kind only: PowerShell also writes null, one bare entry or mixed ones."""
    out = value if isinstance(value, list) else [] if value is None else [value]
    return [str(v) if kind is str else v for v in out if isinstance(v, (str, int, float) if kind is str else kind)]


LISTS = {"av": str, "admins": str, "pwNeverExpires": str, "stoppedAuto": str, "firewall": dict, "bitlocker": dict,
         "pending": dict, "listening": dict, "failedLogons": dict}
OBJECTS = ("os", "defender", "rdp", "smb", "uac", "builtinAdmin", "lastHotfix", "autoUpdate", "health")


def tidy(w: dict[str, Any]) -> dict[str, Any]:
    """The collector's JSON with the types the checks expect; what does not fit counts as not reported."""
    w = clean(w)
    w.update({k: items(w[k], kind) for k, kind in LISTS.items() if w.get(k) is not None})
    w.update({k: None for k in OBJECTS if not isinstance(w.get(k), (dict, type(None)))})
    if w.get("health"):
        h = w["health"]
        disks = [{**d, "size": int(number(d.get("size"), 0, 1e18)), "free": int(number(d.get("free"), 0, 1e18))}
                 for d in items(h.get("disks"), dict)]
        w["health"] = {**h, "disks": disks, **{k: number(h[k], 0, high, None) for k, high in
                       (("cpu", 100), ("nproc", 100_000), ("memTotalMB", 1e12), ("memFreeMB", 1e12)) if h.get(k) is not None}}
    if w.get("defender"):
        w["defender"] = {**w["defender"], "sigAgeDays": number(w["defender"].get("sigAgeDays"), 0, 1e6, None)}
    if w.get("listening"):
        w["listening"] = [{**l, "port": int(number(l.get("port"), 1, 65535))} for l in w["listening"] if number(l.get("port"), 1, 65535)]
    return w


def to_facts(w: dict[str, Any]) -> dict[str, Any]:
    w = tidy(w)
    o = w.get("os") or {}
    h = w.get("health") or {}
    total, free = h.get("memTotalMB") or 0, h.get("memFreeMB") or 0
    disks = []
    for d in h.get("disks") or []:
        size, fr = int(d.get("size") or 0), int(d.get("free") or 0)
        if size:
            disks.append({"fs": d.get("name"), "mount": d.get("name"), "size": size // 1024, "used": (size - fr) // 1024,
                          "avail": fr // 1024, "pct": round((1 - fr / size) * 100)})
    try:
        boot = datetime.fromisoformat(str(o.get("lastBoot")).replace("Z", "+00:00"))
        uptime = (datetime.now(timezone.utc) - boot).total_seconds()
    except (TypeError, ValueError):
        uptime = 0
    pretty = f"{o.get('caption', 'Windows')} {o.get('displayVersion') or ''}".strip()
    facts = {
        "os": {"id": "windows", "pretty": pretty, "version_id": o.get("displayVersion") or o.get("build", ""), "name": "Windows"},
        "meta": {"hostname": w.get("hostname", ""), "kernel": f"{o.get('version', '')}.{o.get('ubr', '')}", "ssh_client": w.get("ssh_client") or "",
                 "uptime": str(int(uptime)), "arch": o.get("arch", "")},
        "windows": w,
        "health": {"cpu_pct": h.get("cpu"), "nproc": h.get("nproc") or 1, "mem_total_mb": total,
                   "mem_pct": round((1 - free / total) * 100, 1) if total else None, "failed_units": w.get("stoppedAuto") or []},
        "disks": disks,
        "listening": [{"proto": "tcp", "addr": l.get("addr", ""), "port": l.get("port"), "process": l.get("process", ""),
                       "family": "6" if ":" in str(l.get("addr", "")) else "4", "exposed": l.get("addr") not in ("127.0.0.1", "::1")}
                      for l in w.get("listening") or []],
    }
    if facts["health"]["mem_pct"] is None:
        facts["health"].pop("mem_pct")
    pend = w.get("pending") or []
    d = w.get("defender") or {}
    facts["inventory"] = {"sections": [
        section_kv("System", {"OS": pretty, "Build": f"{o.get('build')}.{o.get('ubr')}", "Edition": o.get("edition"), "Last boot": o.get("lastBoot"),
                              "Last update installed": f"{(w.get('lastHotfix') or {}).get('id', '')} {(w.get('lastHotfix') or {}).get('installed', '')}"}),
        section_kv("Protection", {"Defender": "on" if d.get("enabled") else "off", "Real-time": "on" if d.get("realtime") else "off",
                                  "Signature age (days)": d.get("sigAgeDays"), "Tamper protection": "on" if d.get("tamper") else "off",
                                  "Other antivirus": ", ".join(w.get("av") or []) or "-",
                                  "Firewall": ", ".join(f"{p['name']}: {'on' if p['enabled'] else 'OFF'}" for p in w.get("firewall") or []),
                                  "RDP": ("on" + (" (NLA)" if (w.get("rdp") or {}).get("nla") else " (no NLA!)")) if (w.get("rdp") or {}).get("enabled") else "off",
                                  "SMBv1": "ON" if (w.get("smb") or {}).get("v1") else "off", "UAC": "on" if (w.get("uac") or {}).get("enabled") else "OFF",
                                  "BitLocker": ", ".join(f"{b['mount']} {b['status']}" for b in w.get("bitlocker") or []) or "-"}),
        section_table("Pending Windows updates", ["Update", "Severity", "KB", "Security"],
                      [[u.get("title"), u.get("severity") or "", u.get("kb"), "yes" if u.get("security") else ""] for u in pend]),
        section_table("Administrators", ["Account"], [[a] for a in w.get("admins") or []]),
        section_table("Listening TCP ports", ["Port", "Address", "Process"], [[l["port"], l["addr"], l["process"]] for l in facts["listening"]]),
    ]}
    return facts
