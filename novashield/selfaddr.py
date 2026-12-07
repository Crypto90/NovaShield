# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""NovaShield's own addresses: its own traffic is never scored or blocked as an attack.

The external scan probes the servers' websites for leaked files (/.git/config, /backup.sql ...). On the server
that looks exactly like an attacker. Over IPv4 the server sees the address NovaShield connects from over SSH
(observed_source_ip, protected). Over IPv6 the request leaves from one of the machine's addresses - with privacy
extensions a new one every day - that nothing protected.

Known as NovaShield's own:
- the global addresses of the machine NovaShield runs on (with host networking: the host's, privacy addresses
  included) and the source address the system picks for outbound traffic,
- the local address of every connection of the external scan (recorded while it runs),
- the times of the external scans: lines with the scanner's user agent in that window are NovaShield's own probes
  even when a NAT hides the address. The user agent alone is never trusted - anyone can send it.

IPv4: single addresses. IPv6: the /64 they live in (privacy addresses rotate within it), so no block of
NovaShield's network - with the IPv6 /64 grouping that would be every device of a home network - is possible.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import socket
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, AsyncIterator

from .netutil import IPNet, ip_obj

log = logging.getLogger("novashield.selfaddr")
SCANNER_UA = "NovaShield-Scanner/"  # prefix of external.UA
KEEP_ADDR_S = 14 * 86400  # privacy addresses stay valid for a week
KEEP_WINDOW_S = 3 * 86400  # web logs are read at the next scan at the latest
SLACK_S = 120  # clock difference between NovaShield and the server
MAX_ADDRS, MAX_WINDOWS = 64, 400

_lock = threading.Lock()
_recorded: set[str] = set()  # local addresses seen during the running scans, written at their end
_cache: dict[str, Any] = {"t": 0.0, "nets": [], "windows": []}
_running: dict[int, float] = {}  # running scan windows (id -> start)
_seq = 0


def usable(value: Any) -> str | None:
    """A canonical address that can be one of NovaShield's outbound addresses (no loopback, link-local ...)."""
    a = ip_obj(value)
    if a is None or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified:
        return None
    if a.version == 6 and a.ipv4_mapped is not None:
        return None
    return str(a)


def network_of(addr: str) -> IPNet | None:
    a = ip_obj(addr)
    if a is None:
        return None
    return ipaddress.ip_network(f"{a}/64" if a.version == 6 else f"{a}/32", strict=False)


# --------------------------------------------------------------------------------------- this machine

def interface_addresses() -> list[str]:
    """Global addresses of this machine (Linux /proc; with host networking: the host's)."""
    out: list[str] = []
    try:
        with open("/proc/net/if_inet6", encoding="ascii") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 4 and parts[3] == "00":  # scope: global
                    a = usable(str(ipaddress.IPv6Address(bytes.fromhex(parts[0]))))
                    if a:
                        out.append(a)
    except (OSError, ValueError):
        pass
    try:  # IPv4: local host routes ("/32 host LOCAL") follow their address in the FIB trie
        with open("/proc/net/fib_trie", encoding="ascii") as f:
            prev = ""
            for line in f:
                s = line.strip()
                if s.startswith("|--"):
                    prev = s[3:].strip()
                elif s.startswith("/32 host LOCAL") and prev:
                    a = usable(prev)
                    if a and a not in out:
                        out.append(a)
    except OSError:
        pass
    return out


def default_sources() -> list[str]:
    """The source address the system picks for outbound IPv4/IPv6 traffic (a UDP connect sends nothing)."""
    out = []
    for fam, dest in ((socket.AF_INET6, "2001:4860:4860::8888"), (socket.AF_INET, "8.8.8.8")):
        try:
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.connect((dest, 53))
                a = usable(s.getsockname()[0])
                if a:
                    out.append(a)
        except OSError:
            continue
    return out


# --------------------------------------------------------------------------------------- scans

def record(addr: Any) -> None:
    """Local address of one of NovaShield's outbound connections (external scan)."""
    a = usable(addr[0] if isinstance(addr, tuple) else addr)
    if a:
        with _lock:
            if len(_recorded) < MAX_ADDRS:
                _recorded.add(a)


async def record_response(response: Any) -> None:
    """httpx response hook: remember the local address the request left from."""
    try:
        ns = response.extensions.get("network_stream")
        if ns is not None:
            record(ns.get_extra_info("client_addr"))
    except Exception:  # noqa: BLE001 - only a hint, never break the scan
        pass


@asynccontextmanager
async def scan_window() -> AsyncIterator[None]:
    """Around an external scan: its time span and source addresses are NovaShield's own."""
    global _seq
    with _lock:
        _seq += 1
        sid = _seq
        _running[sid] = time.time()
    try:
        yield
    finally:
        with _lock:
            start = _running.pop(sid, time.time())
            addrs = set(_recorded)
            if not _running:  # parallel scans share the set: the last one empties it
                _recorded.clear()
        _store(start, time.time(), addrs)


def _store(start: float, end: float, addrs: set[str]) -> None:
    from .db import session_scope
    from .models import Setting

    now = time.time()
    try:
        with session_scope() as db:
            row = db.get(Setting, "own_addresses")
            cur = dict(row.value) if row is not None and isinstance(row.value, dict) else {}
            known = {k: float(v) for k, v in (cur.get("addrs") or {}).items() if now - float(v) < KEEP_ADDR_S}
            for a in addrs:
                known[a] = now
            known = dict(sorted(known.items(), key=lambda kv: -kv[1])[:MAX_ADDRS])
            wins = [w for w in (cur.get("windows") or []) if isinstance(w, list) and len(w) == 2 and now - float(w[1]) < KEEP_WINDOW_S]
            wins = (wins + [[round(start, 1), round(end, 1)]])[-MAX_WINDOWS:]
            value = {"addrs": known, "windows": wins}
            if row is None:
                db.add(Setting(key="own_addresses", value=value))
            else:
                row.value = value
    except Exception as exc:  # noqa: BLE001
        log.warning("could not store NovaShield's own addresses: %s", exc)
    invalidate()


def invalidate() -> None:
    _cache["t"] = 0.0


def _load() -> None:
    if time.time() - _cache["t"] < 60:
        return
    from .db import session_scope
    from .models import Setting

    now = time.time()
    stored: dict[str, float] = {}
    wins: list[tuple[float, float]] = []
    try:
        with session_scope() as db:
            row = db.get(Setting, "own_addresses")
            if row is not None and isinstance(row.value, dict):
                stored = {k: float(v) for k, v in (row.value.get("addrs") or {}).items() if now - float(v) < KEEP_ADDR_S}
                wins = [(float(a), float(b)) for a, b in (row.value.get("windows") or []) if now - float(b) < KEEP_WINDOW_S]
    except Exception as exc:  # noqa: BLE001
        log.debug("own addresses not readable: %s", exc)
    nets: dict[str, tuple[IPNet, str]] = {}
    for a in interface_addresses() + default_sources():
        n = network_of(a)
        if n is not None:
            nets.setdefault(str(n), (n, "NovaShield's own address" if n.version == 4 else "NovaShield's own IPv6 network"))
    for a in stored:
        n = network_of(a)
        if n is not None:
            nets.setdefault(str(n), (n, "NovaShield's own address (used by its scans)" if n.version == 4
                                     else "NovaShield's own IPv6 network (used by its scans)"))
    _cache.update(t=now, nets=list(nets.values()), windows=wins)


def own_networks() -> list[tuple[IPNet, str]]:
    """(network, why) for every address NovaShield uses itself - IPv4 per address, IPv6 per /64."""
    _load()
    return list(_cache["nets"])


def in_scan_window(ts: datetime) -> bool:
    """Was one of NovaShield's external scans running at this (naive UTC) time?"""
    t = ts.replace(tzinfo=timezone.utc).timestamp()
    with _lock:
        if any(start - SLACK_S <= t for start in _running.values()):
            return True
    _load()
    return any(a - SLACK_S <= t <= b + SLACK_S for a, b in _cache["windows"])


def own_probe(ip: str, ts: datetime, ua: str) -> bool:
    """A web request with the scanner's user agent from NovaShield's own address or during one of its scans.
    The user agent alone proves nothing: from elsewhere and at other times it is an attacker like any other."""
    if not ua.startswith(SCANNER_UA):
        return False
    return is_own(ip) or in_scan_window(ts)


def is_own(ip: str) -> bool:
    a = ip_obj(ip)
    return a is not None and any(a.version == n.version and a in n for n, _ in own_networks())


def own_traffic(ip: str, ts: datetime) -> bool:
    """From NovaShield's own address while one of its scans ran: its port scan, TLS and SMB checks."""
    return in_scan_window(ts) and is_own(ip)


# --------------------------------------------------------------------------------------- from= advice
# The gate can bind NovaShield's key to the address the servers see NovaShield at (authorized_keys from=). On a
# home connection that address changes - a key bound to it would lock NovaShield out after the next change.

KEEP_SEEN_S = 90 * 86400
_rdns: dict[str, tuple[float, str]] = {}
_ULA = ipaddress.ip_network("fc00::/7")
# a label (letters only) starting with one of these: pools, dynamicip, dhcp-pool, dialup, cable-customers ...
_DYN_PREFIXES = ("dyn", "dip", "dhcp", "pool", "dsl", "adsl", "vdsl", "xdsl", "cable", "kabel", "cust", "dial", "ppp",
                 "broadband", "residential", "cpe", "hsi", "ftth", "fttb", "fttx", "mobile", "lte", "cgnat", "wwan")
# ... or containing one of these anywhere (ipdynamic, kabeldsl ...)
_DYN_WORDS = ("dynamic", "dialup", "broadband", "residential", "customer", "pppoe", "cgnat", "pool")


def note_seen(db: Any, ip: str) -> None:
    """Remember NovaShield's address as a server saw it (in the caller's session) - to notice when it changes."""
    from .models import Setting

    a = usable(ip)
    if a is None:
        return
    now = time.time()
    row = db.get(Setting, "observed_sources")
    cur = {k: v for k, v in (row.value if row is not None and isinstance(row.value, dict) else {}).items()
           if isinstance(v, list) and len(v) == 2 and now - float(v[1]) < KEEP_SEEN_S}
    first = cur.get(a, [now, now])[0]
    if a in cur and now - float(cur[a][1]) < 3600:
        return  # recorded within the hour
    cur[a] = [round(float(first)), round(now)]
    cur = dict(sorted(cur.items(), key=lambda kv: -kv[1][1])[:50])
    if row is None:
        db.add(Setting(key="observed_sources", value=cur))
    else:
        row.value = cur


def seen_addresses(db: Any) -> list[str]:
    from .models import Setting

    row = db.get(Setting, "observed_sources")
    now = time.time()
    val = row.value if row is not None and isinstance(row.value, dict) else {}
    return [k for k, v in val.items() if isinstance(v, list) and len(v) == 2 and now - float(v[1]) < KEEP_SEEN_S]


def reverse_name(ip: str, timeout: float = 2.0) -> str:
    """PTR name of an address ("" if none or too slow); cached for a day."""
    hit = _rdns.get(ip)
    if hit and time.time() - hit[0] < 86400:
        return hit[1]
    out: list[str] = []

    def run() -> None:
        try:
            out.append(socket.gethostbyaddr(ip)[0])
        except (OSError, UnicodeError):
            out.append("")

    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(timeout)
    name = (out[0] if out else "").lower().rstrip(".")
    _rdns[ip] = (time.time(), name)
    return name


def looks_dynamic(name: str, ip: str) -> bool:
    """Reverse DNS typical of a consumer line: pool keywords, or the address itself in the name (unless "static")."""
    name = (name or "").lower()
    if not name:
        return False
    labels = [re.sub(r"[^a-z]", "", t) for t in re.split(r"[.\-_]", name)]
    if any(t.startswith("static") or t in ("fixed", "stat") for t in labels):
        return False
    if any(t.startswith(_DYN_PREFIXES) or any(w in t for w in _DYN_WORDS) for t in labels if t):
        return True
    a = ip_obj(ip)
    if a is None or a.version != 4:
        return False
    if a.packed.hex() in name:  # p5db8d823.dip0... - the address in hex
        return True
    # the four octets in a row, forwards or backwards, numerically: ip-176-199-229-055 (zero-padded) counts too
    octets = [int(x) for x in str(a).split(".")]
    nums = [int(g) if len(g) <= 3 else -1 for g in re.findall(r"\d+", name)]
    runs = [nums[i:i + 4] for i in range(len(nums) - 3)]
    return octets in runs or octets[::-1] in runs


def from_advice(db: Any, addr: str) -> dict[str, str]:
    """What to bind NovaShield's key to (from=) for an address a server sees NovaShield at, and why not the address.

    {"value": from= value or "", "warning": text or ""}"""
    a = ip_obj(addr)
    if a is None:
        return {"value": "", "warning": ""}
    if a.version == 6:
        if a in _ULA or a.is_link_local:
            return {"value": str(a), "warning": ""}
        net = ipaddress.ip_network(f"{a}/64", strict=False)
        nets = {str(ipaddress.ip_network(f"{x}/64", strict=False)) for x in seen_addresses(db) if ":" in x}
        nets.add(str(net))
        if len(nets) > 1:
            return {"value": "", "warning": f"NovaShield's IPv6 network changed recently ({', '.join(sorted(nets)[:3])}) - a key bound "
                                            "to it would lock NovaShield out after the next change. Left empty: enter a fixed "
                                            "address or network if you have one."}
        return {"value": str(net), "warning": f"NovaShield reaches the servers over IPv6 ({a}). Such addresses change "
                                              f"daily (privacy extensions), so the key is bound to their network {net}."}
    if not a.is_global:  # LAN, VPN, CGNAT: stays as it is
        return {"value": str(a), "warning": ""}
    others = sorted(x for x in seen_addresses(db) if x != str(a) and (ip_obj(x) is not None and ip_obj(x).version == 4
                                                                   and ip_obj(x).is_global))
    if others:
        return {"value": "", "warning": f"NovaShield's public address changed recently ({', '.join([str(a)] + others[:3])}) - a key "
                                        "bound to it would lock NovaShield out after the next change. Left empty: use a fixed "
                                        "address (static IP, VPN) to bind the key."}
    name = reverse_name(str(a))
    if looks_dynamic(name, str(a)):
        return {"value": "", "warning": f"{a} looks like a dynamic home connection (reverse DNS {name}) - a key bound to it "
                                        "would lock NovaShield out after the next address change. Left empty: enter it "
                                        "yourself only if the address is fixed."}
    return {"value": str(a), "warning": ""}
