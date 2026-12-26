# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""NovaShield's own addresses: its own traffic is never scored or blocked as an attack.

The external scan probes the servers' websites for leaked files (/.git/config, /backup.sql ...). On the server
that looks exactly like an attacker. Over IPv4 the server sees the address NovaShield connects from over SSH
(observed_source_ip, see below). Over IPv6 the request leaves from one of the machine's addresses - with privacy
extensions a new one every day - that nothing protected.

Known as NovaShield's own:
- the global addresses of the machine NovaShield runs on (with host networking: the host's, privacy addresses
  included) and the source address the system picks for outbound traffic,
- the local address of every connection of the external scan (recorded while it runs),
- the requests of the external scans: every scan has a random tag in its user agent. For a few minutes, a log line
  with exactly that user agent and one of the pages the scan asks for is NovaShield's own even when a NAT or a proxy
  hides the address - on every server, because a website may be behind the proxy of another one, but from one address
  only as often as the scan has asked. The user agent alone is never trusted - anyone can send it.

IPv4: single addresses. IPv6: the /64 they live in (privacy addresses rotate within it), so no block of
NovaShield's network - with the IPv6 /64 grouping that would be every device of a home network - is possible.

Behind NAT, NovaShield learns its public address from the servers it logs in to: each of them sees where the connection
comes from (observed_source_ip). One server's word counts for that server: what its logs say about the address is not
scored, and its own blocklist never contains it. For all servers an address is NovaShield's own when two servers with
different host keys and addresses name it (confirmed_networks), when it is one of the addresses above, the internet
address of a router NovaShield manages (Fritz!Box), or when an admin says so (answer). A push agent is never asked:
NovaShield does not log in there, so it cannot know.

What a single server names and nobody confirms (unconfirmed) is not blocked automatically either, nor by hand
(open_question) - with one SSH server, or when only one is reached over IPv4, nobody else could know. It lifts no block and
takes nothing out of a feed, and when such an address reaches the block threshold the admin is asked whose it is. That ends
when the admin answers, or some minutes after the server began to name it when others still see NovaShield at its known
address of that IP version. The address the servers in the same LAN or VPN see is no such address: it tells nothing about
the one on the internet.

The systems NovaShield manages are never blocked at the address they were added with, nor at the one NovaShield logged in
to under their name (system_addresses). What else the DNS names for them (dns_networks) is treated like an address only
one server names: not blocked automatically, by hand only by an admin, and the admin is asked when it matters - many servers
update their name themselves.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import socket
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from itertools import combinations
from typing import Any, AsyncIterator, Callable, Iterable, NamedTuple

from .netutil import IPNet, ip_obj, single_host_net

log = logging.getLogger("novashield.selfaddr")
SCANNER_UA = "NovaShield-Scanner/"  # prefix of external.UA
KEEP_ADDR_S = 14 * 86400  # privacy addresses stay valid for a week
KEEP_WINDOW_S = 3 * 86400  # web logs are read at the next scan at the latest
SLACK_S = 120  # clock difference between NovaShield and the server
MAX_SCAN_S = 300  # a scan is over by then (external.SCAN_S)
MAX_ADDRS, MAX_WINDOWS = 64, 400
MAX_PATH = 2048  # characters of a path the log parser reads (shield.MAX_SCAN): a longer one is not known as a whole
FOLDERS = re.compile(r"(/[A-Za-z0-9_-][A-Za-z0-9_.-]*){0,4}")  # in front of a file, on the way through a proxy
LOG_COPIES = 6  # lines of one request: a proxy, the web server behind it and a WAF write one each, the live stream may read them too

_lock = threading.Lock()
_recorded: set[str] = set()  # local addresses seen during the running scans, written at their end
_cache: dict[str, Any] = {"t": 0.0, "nets": [], "outbound": [], "windows": []}
_running: dict[int, list[Any]] = {}  # running scan windows (id -> [start, tag, pages, requests sent])
_counted: dict[tuple, int] = {}  # (tag, server, source network) -> log lines that were taken for requests of that scan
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


# --------------------------------------------------------------------------------------- what the servers see

def host_rows(db: Any) -> list[Any]:
    """The columns of every system that say which addresses are NovaShield's own or those of its systems."""
    from .models import Host

    return db.query(Host.id, Host.name, Host.kind, Host.address, Host.host_key, Host.last_seen, Host.options, Host.observed_source_ip,
                    Host.observed_since, Host.observed_before, Host.observed_at, Host.own_ips, Host.dns_ips).all()


def is_agent(h: Any) -> bool:
    return ((h.options or {}).get("access") or {}).get("mode") == "agent"


def view_network(value: Any) -> IPNet | None:
    return network_of(usable(value) or "")


def view_of(h: Any) -> IPNet | None:
    """Where a server sees NovaShield's connections come from (IPv4 address, IPv6 /64)."""
    return None if is_agent(h) else view_network(h.observed_source_ip)


KEEP_VIEW = timedelta(days=7)  # a server NovaShield has not reached for longer names an address of the past
NEW_VIEW = timedelta(minutes=15)  # the time the other servers have to confirm an address one of them names
RENEW = timedelta(hours=1)  # one server that keeps contradicting the others gets that time once an hour, not again and again
ANSWERS = "own_address_answers"


class Named(NamedTuple):
    """An address that belongs to NovaShield or to one of its systems - as far as one server or the DNS says."""

    net: IPNet
    host: Any
    ask: bool  # may the admin be asked? Not while the other servers may still confirm it
    system: bool = False  # an address of this server itself, as its DNS name says


def _viewed(h: Any) -> datetime | None:
    """When the server last said where it sees NovaShield (stored since 0.6.2)."""
    return h.observed_at or h.last_seen


def _views(hosts: Iterable[Any]) -> dict[IPNet, list[Any]]:
    """Where the servers NovaShield logs in to over SSH see it, each address with the servers that name it."""
    from .models import utcnow

    views: dict[IPNet, list[Any]] = {}
    for h in hosts:
        n = view_of(h) if h.host_key and (_viewed(h) is None or utcnow() - _viewed(h) < KEEP_VIEW) else None
        if n is not None:
            views.setdefault(n, []).append(h)
    return views


def _private(n: IPNet) -> bool:
    """An address of a LAN or VPN."""
    from .shield import PRIVATE

    return any(n.version == p.version and n.overlaps(p) for p in PRIVATE)


def _same_sort(a: IPNet, b: IPNet) -> bool:
    """Of the same IP version, and both on the internet or both in a LAN or VPN: only then one tells about the other."""
    return a.version == b.version and _private(a) == _private(b)


def note_view(db: Any, h: Any, ip: str) -> None:
    """NovaShield logged in to a server, which saw it come from this address (stored in the caller's session). The time the others
    have to confirm it begins when the server names it after another one, whether NovaShield had it before or not - or names it
    again after the others saw NovaShield elsewhere (a line that was away for a while), but that at most once an hour."""
    from .models import utcnow

    now, n, last = utcnow(), view_network(ip), _viewed(h) or datetime.min
    if n is None:
        return

    def back() -> bool:
        hosts = [x for x in host_rows(db) if x.id != h.id]
        views = _views(hosts)
        return any(s != n and _same_sort(s, n) and any((_viewed(x) or now) > last for x in views[s]) for s, _ in confirmed_networks(hosts, answers(db)))
    if h.observed_source_ip and n != view_network(h.observed_source_ip):
        h.observed_before = h.observed_source_ip
    if h.observed_since is None or n != view_network(h.observed_source_ip) or (now - h.observed_since > RENEW and back()):
        h.observed_since = now
    h.observed_source_ip, h.observed_at = ip, now
    note_seen(db, ip)  # notices when NovaShield's address changes (dynamic connection)


def confirmed_networks(hosts: Iterable[Any], said: dict[str, bool]) -> list[tuple[IPNet, str]]:
    """NovaShield's address as at least two independent servers see it - or one, and an admin has confirmed it (said)."""
    out = []
    for n, seen in _views(hosts).items():
        pair = next(((a, b) for a, b in combinations(seen, 2) if a.host_key != b.host_key
                     and not set(system_addresses(a)) & set(system_addresses(b))), None)
        if pair:
            out.append((n, f"NovaShield's address as {pair[0].name}, {pair[1].name}{' and others' if len(seen) > 2 else ''} see it"))
        elif said.get(str(n)):
            out.append((n, f"NovaShield's address as {seen[0].name} sees it, confirmed by an admin"))
    return out


def way_in(h: Any) -> tuple[str, bool]:
    """How NovaShield logs in to a server: the account, and whether with a key (or a password)."""
    return h.username or "root", h.credential is None or h.credential.kind == "ssh_key"


def ways_in(h: Any) -> list[tuple[str, bool, datetime]]:
    """How NovaShield logs in now and how it did before (engine.renamed), each with the time until which."""
    user, with_key, until = (h.log_cursors or {}).get("account_before") or ("", True, 0)
    return [(*way_in(h), datetime.max), (user, with_key, datetime.fromtimestamp(until, timezone.utc).replace(tzinfo=None) + timedelta(seconds=SLACK_S))]


def login_sources(db: Any, h: Any) -> Callable[[Any], str]:
    """For the logins a server reports: "own" - NovaShield itself; "key" - with its key and account, but from an address it is not known
    to have (only of a server that says where it sees NovaShield); "shared" - somebody else from the address NovaShield has there, a
    device behind the same router for example; "" - from anywhere else. The address is where the server sees NovaShield - or saw it
    then, a log may be read after the address has changed. NovaShield itself may also come from every other address in the /64 of
    these (IPv6), from what this machine uses, and from what two servers or an admin say."""
    if is_agent(h):
        return lambda ev: ""  # NovaShield does not log in there
    before = (h.observed_since or datetime.min) + timedelta(seconds=SLACK_S) if h.observed_before else datetime.min
    nets = [n for n, _ in own_networks() + confirmed_networks(host_rows(db), answers(db))]
    ways, key_fp = ways_in(h), h.credential.fingerprint if h.credential is not None and h.observed_source_ip else None

    def source(ev: Any) -> str:
        a, seen = ip_obj(ev.ip), [h.observed_source_ip, *([h.observed_before] if ev.ts <= before else [])]
        with_key = ev.extra.get("method", "publickey") == "publickey"
        if any((ev.user, with_key) == (user, key) and ev.ts <= until for user, key, until in ways):
            if ev.ip in seen or (a is not None and any(n is not None and a.version == n.version and a in n for n in [*nets, *map(view_network, seen)])):
                return "own"
            if key_fp and ev.extra.get("key") == key_fp:
                return "key"
        return "shared" if ev.ip in seen else ""
    return source


def unconfirmed(db: Any) -> list[Named]:
    """The addresses only one server or the DNS names, and no admin has confirmed or denied. At most one per server is NovaShield's
    own, and that one only as long as the other servers do not say otherwise."""
    from .models import utcnow

    hosts, said, now = host_rows(db), answers(db), utcnow()
    views = _views(hosts)
    sure = {n for n, _ in confirmed_networks(hosts, said)}
    mine, out = [n for n, _ in own_networks()], []
    for n in views:
        if n in sure or n in mine or said.get(str(n)) is not None:
            continue
        h = max(views[n], key=lambda x: _viewed(x) or now)  # the one reached last
        # from then on a known address of the same sort tells that this one is wrong
        until = (h.observed_since or _viewed(h) or datetime.min) + NEW_VIEW
        # known: two servers saw NovaShield there since, or this machine leaves with a public address itself (no router gives it another one)
        if any(_same_sort(s, n) and (_viewed(x) or now) > until for s in sure for x in views[s]) or (
                now > until and any(o is not None and _same_sort(o, n) and not _private(o) for o in _cache["outbound"])):
            continue
        # another server has just begun to name another address instead: this one gets the same time to do so
        moved = any(x.observed_since and now - x.observed_since < NEW_VIEW and view_network(x.observed_before) == n for x in hosts)
        out.append(Named(n, h, now > until and not moved))
    return out + [Named(n, h, True, True) for h in hosts for n in dns_networks(h) if said.get(str(n)) is None]


def open_question(db: Any, ip: str, admin: bool = False) -> str:
    """Why nobody blocks this address by hand yet: one server names it as NovaShield's, or the DNS for a system ("": no such thing).
    What only the DNS says does not keep an admin from it."""
    from .shield import is_protected

    x = next((x for x in unconfirmed(db) if is_protected(ip, [x.net]) and not (x.system and admin)), None)
    if x is None:
        return ""
    if x.system:
        return f"the DNS names this address for the managed system {x.host.name} ({x.host.address}) - only an admin can block it"
    return f"{x.host.name} sees NovaShield itself connect from this address - " + (
        "answer the question on the Active Shield page first" if x.ask else
        "within 15 minutes the other servers confirm or correct that, or the Active Shield page asks whose address it is")


def answers(db: Any) -> dict[str, bool]:
    """What an admin said about addresses only one server names: network -> is it NovaShield's own?"""
    from .models import Setting

    row = db.get(Setting, ANSWERS)
    return {k: bool(v[0]) for k, v in row.value.items()} if row is not None and isinstance(row.value, dict) else {}


def answer(db: Any, network: IPNet, own: bool) -> None:
    from .models import Setting

    row = db.get(Setting, ANSWERS)
    cur = {**(row.value if row is not None and isinstance(row.value, dict) else {}), str(network): [bool(own), round(time.time())]}
    db.merge(Setting(key=ANSWERS, value=dict(sorted(cur.items(), key=lambda kv: -kv[1][1])[:50])))


def _stored(h: Any, known: list[str] | None) -> list[str]:
    """What is stored for the address or name the system has now (the first entry says for which one)."""
    return known[1:] if known and known[0] == h.address else []


def _proven(h: Any) -> bool:
    """Has NovaShield verified the server's host key, or has its agent reported?"""
    return h.kind in ("linux", "windows") and bool(h.host_key or (is_agent(h) and h.last_seen))


def system_addresses(h: Any) -> list[str]:
    """The addresses of a managed system: the one it was added with, the one NovaShield logged in to under its name, the
    internet address of a router."""
    if h.kind in ("linux", "windows"):
        return [h.address, *_stored(h, h.own_ips)] if _proven(h) else []
    return _stored(h, h.own_ips)


def dns_networks(h: Any) -> list[IPNet]:
    """What else the DNS names for a managed system. Whoever can change its name decides that - often the server itself."""
    nets = [single_host_net(a) for a in _stored(h, h.dns_ips)] if _proven(h) else []
    return [n for n in nets if n is not None]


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


async def record_request(request: Any) -> None:
    """httpx request hook: count the requests of a scan and remember its pages exactly as they are sent (not the files that
    every scan asks for)."""
    from .scanner.external import FILES, user_agent

    path = request.url.raw_path.decode("ascii", "replace")
    with _lock:
        for w in _running.values():
            if w[1] and request.headers.get("User-Agent") == user_agent(w[1]):
                w[3] += 1
                if len(path) < MAX_PATH and not _below(path, FILES) and path not in w[2]:
                    w[2].append(path)


def _below(path: str, files: Iterable[str]) -> bool:
    """One of these files, below at most a few ordinary folders: a proxy may put its own in front."""
    from .shield import EXPLOIT_PATHS, INJECTION

    fronts = (path[:-len(f)] for f in files if path.endswith(f))
    return any(FOLDERS.fullmatch(f) and not EXPLOIT_PATHS.search(f + "/") and not INJECTION.search(f) for f in fronts)


@asynccontextmanager
async def scan_window(tag: str = "") -> AsyncIterator[None]:
    """Around an external scan: its time span, its requests and its source addresses are NovaShield's own. ``tag``: the
    random part of its user agent."""
    global _seq
    with _lock:
        _seq += 1
        sid = _seq
        _running[sid] = [time.time(), tag, *(([], 0) if tag else (["/"], None))]
    try:
        yield
    finally:
        with _lock:
            start, *what = _running[sid]
            addrs = set(_recorded)
        _store([round(start, 1), round(min(time.time(), start + MAX_SCAN_S), 1), *what], addrs)
        with _lock:  # only now: log lines that are read in the meantime still find the scan
            del _running[sid]
            if not _running:  # parallel scans share the set: the last one empties it
                _recorded.clear()


def _store(window: list[Any], addrs: set[str]) -> None:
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
            wins = [w for w in (cur.get("windows") or []) if isinstance(w, list) and len(w) >= 2 and now - float(w[1]) < KEEP_WINDOW_S]
            wins = (wins + [window])[-MAX_WINDOWS:]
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
    wins: list[list[Any]] = []
    try:
        with session_scope() as db:
            row = db.get(Setting, "own_addresses")
            if row is not None and isinstance(row.value, dict):
                stored = {k: float(v) for k, v in (row.value.get("addrs") or {}).items() if now - float(v) < KEEP_ADDR_S}
                wins = [[float(w[0]), float(w[1]), *(w[2:5] if len(w) == 5 else ["", ["/"], None])]  # before 0.6.2: no tag, no number
                        for w in (row.value.get("windows") or []) if now - float(w[1]) < KEEP_WINDOW_S]
    except Exception as exc:  # noqa: BLE001
        log.debug("own addresses not readable: %s", exc)
    nets: dict[str, tuple[IPNet, str]] = {}
    outbound = default_sources()
    for a in interface_addresses() + outbound:
        n = network_of(a)
        if n is not None:
            nets.setdefault(str(n), (n, "NovaShield's own address" if n.version == 4 else "NovaShield's own IPv6 network"))
    for a in stored:
        n = network_of(a)
        if n is not None:
            nets.setdefault(str(n), (n, "NovaShield's own address (used by its scans)" if n.version == 4
                                     else "NovaShield's own IPv6 network (used by its scans)"))
    _cache.update(t=now, nets=list(nets.values()), outbound=[network_of(a) for a in outbound], windows=wins)


def own_networks() -> list[tuple[IPNet, str]]:
    """(network, why) for every address NovaShield uses itself - IPv4 per address, IPv6 per /64."""
    _load()
    return list(_cache["nets"])


def _windows(ts: datetime) -> list[list[Any]]:
    """[start, end, tag, pages, requests sent] of the external scans that ran at this (naive UTC) time."""
    t = ts.replace(tzinfo=timezone.utc).timestamp()
    with _lock:
        running = [[w[0], w[0] + MAX_SCAN_S, *w[1:]] for w in _running.values()]
    _load()
    return [w for w in running + _cache["windows"] if w[0] - SLACK_S <= t <= w[1] + SLACK_S]


def in_scan_window(ts: datetime) -> bool:
    """Was one of NovaShield's external scans running at this (naive UTC) time?"""
    return bool(_windows(ts))


def own_probe(ip: str, ts: datetime, ua: str, path: str = "/", method: str = "GET", host: int | None = None) -> bool:
    """A new line in the web log of a server (``host``) that is a request of NovaShield's external scan: the scanner's
    user agent from NovaShield's own address, or exactly that of a scan which ran at this time, for a page this scan asks
    for (``path``: the whole one) and, per source address, not more often than it did. The user agent alone proves nothing:
    from elsewhere and at other times it is an attacker like any other."""
    if not ua.startswith(SCANNER_UA):
        return False
    if is_own(ip):
        return True
    from .scanner.external import FILES, user_agent

    if method != "GET" or len(path) >= MAX_PATH:
        return False
    for _, _, tag, pages, sent in _windows(ts):
        if ua == user_agent(tag) and (path in pages or _below(path, (*FILES, *(p for p in pages if p.endswith(FILES))))):
            return sent is None or _count((tag, host, str(network_of(ip)))) <= LOG_COPIES * sent
    return False


def _count(key: tuple) -> int:
    with _lock:
        if len(_counted) > 10_000:
            _counted.clear()
        _counted[key] = _counted.get(key, 0) + 1
        return _counted[key]


def is_own(ip: str) -> bool:
    a = ip_obj(ip)
    return a is not None and any(a.version == n.version and a in n for n, _ in own_networks())


# what a port scan and TLS checks look like in the logs and on a decoy port
PROBE_KINDS = ("ssh_probe", "ssh_preauth", "web_probe", "honeypot")


class ScanTraffic:
    """NovaShield's own scans in what a server reports: its port scan, TLS and SMB checks carry no user agent.

    They come from NovaShield's own address while one of its scans ran. Connection tests alone also count as its own when
    any server sees NovaShield at that address - it may be the only one that knows it - and no admin said it is not."""

    def __init__(self, db: Any) -> None:
        views, said = {view_of(h) for h in host_rows(db)}, answers(db)
        self.views = [n for n in views if n is not None and said.get(str(n)) is not False]
        self.known: dict[str, tuple[bool, bool]] = {}

    def own(self, ip: str, ts: datetime, kind: str) -> bool:
        known = self.known.get(ip)
        if known is None:
            a = ip_obj(ip)
            known = self.known[ip] = (is_own(ip), a is not None and any(a.version == n.version and a in n for n in self.views))
        return (known[0] or (known[1] and kind in PROBE_KINDS)) and in_scan_window(ts)


CHECK_MAX = timedelta(hours=1)  # a job that never ended does not count for longer


def own_requests(db: Any, host: Any) -> Callable[..., bool]:
    """own_probe() for the web log of one server. The trap playbook asks the server's own websites for the fake files:
    its requests (traps.CHECK_UA) count for nothing while such a job ran there - at other times they are like any other."""
    from .models import Job, utcnow
    from .traps import CHECK_UA

    slack = timedelta(seconds=SLACK_S)
    jobs = db.query(Job.started_at, Job.finished_at).filter(Job.host_id == host.id, Job.playbook == "traps_web",
                                                            Job.started_at >= utcnow() - timedelta(days=3)).all()
    spans = [(start - slack, min(end or start + CHECK_MAX, start + CHECK_MAX) + slack) for start, end in jobs]

    def own(ip: str, ts: datetime, ua: str, path: str = "/", method: str = "GET") -> bool:
        return own_probe(ip, ts, ua, path, method, host.id) or (ua == CHECK_UA and any(a <= ts <= b for a, b in spans))
    return own


# --------------------------------------------------------------------------------------- from= advice
# The gate can bind NovaShield's key to the address the servers see NovaShield at (authorized_keys from=). On a
# home connection that address changes - a key bound to it would lock NovaShield out after the next change.

KEEP_SEEN_S = 90 * 86400
_rdns: dict[str, tuple[float, str]] = {}  # address -> (counts until, its name)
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
    """PTR name of an address ("" if none or too slow). A name counts for a day, no name for an hour, no answer for five minutes."""
    hit = _rdns.get(ip)
    if hit and hit[0] > time.time():
        return hit[1]
    _rdns.pop(ip, None)

    def run() -> None:
        try:
            name = socket.gethostbyaddr(ip)[0].lower().rstrip(".")
        except (OSError, UnicodeError):
            name = ""
        _rdns[ip] = (time.time() + (86400 if name else 3600), name)

    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(timeout)
    return _rdns.setdefault(ip, (time.time() + 300, ""))[1]


def looks_dynamic(name: str, ip: str) -> bool:
    """Reverse DNS typical of a consumer line: pool keywords, or the address itself in the name (unless "static")."""
    name = (name or "").lower()
    if not name:
        return False
    labels = [re.sub(r"[^a-z]", "", t) for t in re.split(r"[.\-_]", name)]
    if any(t.startswith("static") for t in labels):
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


def stays(db: Any, addr: str) -> tuple[bool, str]:
    """Is an address NovaShield comes from known to be fixed - and if not, why? Yes: one in a LAN or VPN, and one whose reverse DNS name
    says "static", as long as the servers saw NovaShield nowhere else. What nobody can tell counts as not fixed: a key or a permanent
    rule bound to it would lock NovaShield out after the next change. May ask the DNS."""
    net = view_network(addr)
    if net is None:
        return False, "NovaShield's address is not known yet"
    if _private(net):
        return True, ""
    a, what = ip_obj(addr), "IPv6 network" if net.version == 6 else "public address"
    seen = {n for n in map(view_network, seen_addresses(db)) if n is not None and n.version == net.version and not _private(n)} - {net}
    if seen:
        return False, f"NovaShield's {what} changed recently ({', '.join(map(_plain, [net, *sorted(seen)[:3]]))})"
    name = reverse_name(str(a))
    if looks_dynamic(name, str(a)):
        return False, f"{_plain(net)} looks like a dynamic home connection (reverse DNS {name})"
    if any(t.startswith("static") for t in re.split(r"[.\-_]", name)):
        return True, ""
    return False, f"nothing shows that NovaShield's {what} {_plain(net)} is a fixed one ({f'reverse DNS {name}' if name else 'it has no reverse DNS name'})"


def moving_networks(db: Any, listed: Any, views: Iterable[str] = ()) -> list[IPNet]:
    """NovaShield's own addresses in the networks of a blocklist (shield.NetSet) that are not known to be fixed: this machine's, the one two
    servers or an admin name, its router's - and those that single servers see it at (views). May ask the DNS, but only about these."""
    hosts = host_rows(db)
    own = {n: str(n.network_address) for n, _ in own_networks() + confirmed_networks(hosts, answers(db))}
    own.update((n, a) for h in hosts if h.kind not in ("linux", "windows") for a in system_addresses(h) for n in [view_network(a)] if n is not None)
    own.update((n, a) for a in views for n in [view_network(a)] if n is not None)
    return [n for n, a in own.items() if listed.touches(n) and not stays(db, a)[0]]


def _plain(n: IPNet) -> str:
    return str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)


def from_advice(db: Any, addr: str) -> dict[str, str]:
    """What to bind NovaShield's key to (from=) for an address a server sees NovaShield at, and why not the address.

    {"value": from= value or "", "warning": text or ""}"""
    net = view_network(addr)
    if net is None:
        return {"value": "", "warning": ""}
    fixed, why = stays(db, addr)
    if not fixed:
        return {"value": "", "warning": f"{why[:1].upper()}{why[1:]} - a key bound to it would lock NovaShield out after the next change. "
                                        f"Left empty: enter {_plain(net)} yourself only if it is fixed, or another fixed address (VPN)."}
    if net.version == 6:
        return {"value": str(net), "warning": f"NovaShield reaches the servers over IPv6 ({ip_obj(addr)}). Such addresses change daily "
                                              f"(privacy extensions), so the key is bound to their network {net}."}
    return {"value": _plain(net), "warning": ""}


def rule_address(db: Any, addr: str) -> dict[str, Any]:
    """NovaShield's address for the permanent rules of playbooks: {"net": address or IPv6 /64, "stays": is it known to be fixed? None:
    the DNS was not asked yet (on the event loop, which does not wait for it), "why": why not}."""
    from .db import _on_event_loop

    net = view_network(addr)
    if net is None:
        return {"net": "", "stays": False, "why": ""}
    if _on_event_loop() and not _private(net) and _rdns.get(str(ip_obj(addr)), (0,))[0] <= time.time():
        return {"net": _plain(net), "stays": None, "why": ""}
    fixed, why = stays(db, addr)
    return {"net": _plain(net), "stays": fixed, "why": why}
