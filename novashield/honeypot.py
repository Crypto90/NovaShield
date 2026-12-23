# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Decoy TCP ports on the NovaShield machine and on sensor servers. Nothing legitimate needs them: who connects is a scanner,
a bot or a compromised device probing your network - or a program that opens whatever address it is given.

What the other side does decides how much it counts. Whoever answers the decoy, speaks another protocol or says nothing on a port
that no browser opens gets the full weight, which reaches the default block threshold. A web request, a TLS or WebRTC greeting, or
a connection without a word to any other port says little about its source (browsers, link previews and webhook senders do that too,
on any number of ports): it is recorded and raises the score up to half of the block threshold, never further.

Connections are limited in total, per source and per sensor server; a new one ends the longest open one of whoever holds most of
them, so every one is read. One thread writes to the database, for all touches that came in the meantime at once. Every touch is
scored when it comes; in the list of events a source that comes again and again becomes one line with a number, and only so many
lines are written per hour.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import math
import re
import threading
import time
from collections import Counter, OrderedDict
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from .db import session_scope
from .models import Host, ThreatEvent, ThreatIP, utcnow
from .notify import notify
from .netutil import ip_obj
from .settings_store import all_settings
from . import selfaddr, shield

log = logging.getLogger("novashield.honeypot")

BANNERS = {21: b"220 FTP server ready\r\n", 22: b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n", 23: b"\r\nlogin: ",
           2323: b"\r\nlogin: ", 25: b"220 mail ESMTP\r\n", 3306: b"\x4a\x00\x00\x00\x0a5.7.33\x00"}  # only if the machine is unknown
BANNERS[2222] = BANNERS[22]  # the SSH honeypot's usual port, when it is a plain decoy instead
BANNERS[2121], BANNERS[587], BANNERS[2525] = BANNERS[21], BANNERS[25], BANNERS[25]  # their clients say nothing before they hear it
# protocols whose clients wait for the server's first words and then answer - which tells them from everybody else
GREETINGS = {110: b"+OK POP3 ready\r\n", 143: b"* OK IMAP4rev1 ready\r\n", **{p: b"RFB 003.008\n" for p in range(5900, 5904)}}
READ_S, READ_MAX, HANGUP_S = 4.0, 2048, 1.0
_servers: dict[int, asyncio.base_events.Server] = {}
# tarpit (opt-in): instead of closing, keep the connection open and send a line now and then - a bot waits for minutes
_tarpit = {"on": False, "active": 0}
TARPIT_MAX, TARPIT_PER_SOURCE, TARPIT_S, TARPIT_EVERY_S = 128, 4, 3600, 10.0
MAX_OPEN, MAX_PER_SOURCE, MAX_PER_SENSOR = 200, 8, 100


# --------------------------------------------------------------------------- limits

_known: dict[str, Any] = {"prefix": 128, "own": []}  # how IPv6 addresses add up, NovaShield's own addresses - as of the last touch


def source(ip: str) -> str:
    """What one attacker controls: an IPv4 address, the /64 of an IPv6 address."""
    return shield.threat_key(ip)[0]


def local(ip: str) -> bool:
    """A device of the own network: a private address, or one that NovaShield shares (IPv6: its /64, IPv4: that of the router)."""
    a = ip_obj(ip)
    return a is not None and any(a.version == n.version and a in n for n in [*shield.PRIVATE, *_known["own"]])


def visitor(ip: str) -> str:
    """Who it is: all devices of the own network share one /64, so there every address stands for itself."""
    return ip if local(ip) else source(ip)


class Places:
    """How many connections are open at the same time: in total, per source and per sensor server."""

    def __init__(self, total: int, per_source: int, per_sensor: int) -> None:
        self.limits, self.open = (total, per_source, per_sensor), Counter()

    @staticmethod
    def _keys(ip: str, sensor: int | None) -> tuple:
        return ("all", ("ip", source(ip)), ("sensor", sensor))

    def full(self, ip: str, sensor: int | None = None) -> Any:
        """Which limit leaves no place for this one (None: there is one)."""
        return next((k for k, n in zip(self._keys(ip, sensor), self.limits) if self.open[k] >= n and k != ("sensor", None)), None)

    def take(self, ip: str, sensor: int | None = None) -> bool:
        if self.full(ip, sensor):
            return False
        self.open.update(self._keys(ip, sensor))
        return True

    def give(self, ip: str, sensor: int | None = None) -> None:
        for k in self._keys(ip, sensor):
            self.open[k] -= 1
            if self.open[k] <= 0:
                del self.open[k]


_places = Places(MAX_OPEN, MAX_PER_SOURCE, MAX_PER_SENSOR)
_held = Places(TARPIT_MAX, TARPIT_PER_SOURCE, TARPIT_MAX)
_open: dict[Any, tuple[str, int | None, tuple]] = {}  # the connections that have a place, the oldest first: writer -> address, sensor, what they count for
_ended = {"n": 0, "told": -math.inf}


def _enter(writer: Any, ip: str, sensor: int | None) -> None:
    """A place for a new connection. If there is none, the longest open one of the source that holds most of them ends; what
    it has said so far still counts."""
    while limit := _places.full(ip, sensor):
        oldest = max((w for w, (_, _, keys) in _open.items() if limit in keys), key=lambda w: _places.open[_open[w][2][1]])
        _leave(oldest)
        transport = getattr(oldest, "transport", None)
        transport.abort() if transport is not None else oldest.close()
        _ended["n"] += 1
        if time.monotonic() - _ended["told"] > 3600:
            log.warning("decoy ports: too many connections at the same time (at most %d, %d per source, %d per sensor) - new ones end the longest open "
                        "ones; %d since the last message", MAX_OPEN, MAX_PER_SOURCE, MAX_PER_SENSOR, _ended["n"])
            _ended.update(n=0, told=time.monotonic())
    _places.take(ip, sensor)
    _open[writer] = ip, sensor, Places._keys(ip, sensor)


def _leave(writer: Any) -> None:
    if x := _open.pop(writer, None):
        _places.give(*x[:2])


# --------------------------------------------------------------------------- one connection


def set_tarpit(on: bool) -> None:
    _tarpit["on"] = bool(on)


async def _hold(writer: asyncio.StreamWriter, port: int) -> None:
    """Endless, harmless lines until the other side gives up (or an hour is over). Costs us a sleeping coroutine."""
    import secrets

    end = asyncio.get_running_loop().time() + TARPIT_S
    while asyncio.get_running_loop().time() < end:
        await asyncio.sleep(TARPIT_EVERY_S)
        line = secrets.token_hex(secrets.randbelow(24) + 4)  # SSH clients wait for a line that starts with "SSH-"
        writer.write((("Please wait, " if port not in (22, 2222) else "") + line + "\r\n").encode())
        await asyncio.wait_for(writer.drain(), 30)


def banner(port: int, sensor: int | None = None) -> bytes | None:
    """The first words of a decoy port: from the invented machine of this installation (or sensor), like the SSH honeypot."""
    if port not in BANNERS:
        return None
    try:
        from . import ssh_honeypot

        return ssh_honeypot.identity(sensor).banner(port) or BANNERS[port]
    except Exception:  # noqa: BLE001 - no data directory: the generic words
        return BANNERS[port]


_REQUEST = re.compile(rb"(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) /")  # to this server: another one's address is an open-proxy test
_STARTS = (b"GET /", b"HEAD /", b"POST /", b"PUT /", b"PATCH /", b"DELETE /", b"OPTIONS /", b"\x16\x03")
_STUN = b"\x21\x12\xa4\x42"
# ports no browser opens, whatever a page asks for (the list of the Fetch standard, without the two that are open in Chromium)
_NO_BROWSER = frozenset((1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102, 103, 104, 109, 110, 111, 113, 115, 117, 119, 123,
                         135, 137, 139, 143, 161, 179, 389, 427, 465, 512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993, 995,
                         1719, 1720, 1723, 2049, 3659, 4045, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6697, 10080))


def judge(data: bytes, hung_up: bool, port: int = 0) -> tuple[bool, str]:
    """(does it say little about the source?, what happened) - from the first words of a connection."""
    if not data:
        return port not in _NO_BROWSER, "connected and hung up" if hung_up else "connected and waited"
    if data[:2] == b"\x16\x03" or (data[:1] == b"\x80" and data[2:4] == b"\x01\x03"):  # the second one: in the form of SSL 2, as WebRTC sends it
        return True, "TLS greeting"
    if data[4:8] == _STUN or (data[6:10] == _STUN and int.from_bytes(data[:2], "big") == 20 + int.from_bytes(data[4:6], "big")):  # the second one: with its length in front
        return True, "WebRTC (STUN)"
    text = data.decode(errors="replace").strip()
    if not _REQUEST.match(data):
        return False, text[:200]
    head, end, _ = data.replace(b"\r\n", b"\n").partition(b"\n\n")
    fields = {k.strip().lower(): v.strip() for k, _, v in (x.partition(b":") for x in head.split(b"\n")[1:])}
    # browsers and services always name the host; scanners often do not, or they give their own name
    tool = (end and b"host" not in fields) or shield.SCANNER_UA.search(fields.get(b"user-agent", b"").decode(errors="replace"))
    return not tool, ("" if tool else "web request: ") + text[:200]


async def _first_words(reader: Any) -> tuple[bytes, bool]:
    """(what the other side says first - a web request up to the end of its headers, did it hang up at once?)"""
    loop = asyncio.get_running_loop()
    start, data = loop.time(), b""
    try:
        while len(data) < READ_MAX:
            part = await asyncio.wait_for(reader.read(READ_MAX - len(data)), max(0.01, start + READ_S - loop.time()))
            data += part
            begun = any(x.startswith(data) for x in _STARTS) or (len(data) < 10 and data[:1] in (b"\x00", b"\x80"))  # only its first letters so far
            if not part or not (begun or _REQUEST.match(data)) or b"\n\r\n" in data or b"\n\n" in data:
                break
    except asyncio.TimeoutError:
        return data, False
    except Exception:  # noqa: BLE001 - reset
        part = b""
    return data, not part and loop.time() - start < HANGUP_S


async def _handle(reader: Any, writer: Any, port: int, origin: str = "", sensor: int | None = None) -> None:
    """One connection to a decoy port - NovaShield's own, or one a sensor server passed on (origin = attacker)."""
    peer = (origin, 0) if origin else (writer.get_extra_info("peername") or ("", 0))
    ip = shield.valid_ip(str(peer[0]))
    if ip is None:
        writer.close()
        return
    _enter(writer, ip, sensor)
    hold = _tarpit["on"] and _held.take(ip, sensor)  # the place is taken now, not when the holding starts
    _tarpit["active"] = _held.open["all"]
    try:
        first = banner(port, sensor) or GREETINGS.get(port)
        if first and not (hold and port in (22, 2222)):
            try:
                writer.write(first)
                await asyncio.wait_for(writer.drain(), READ_S)
            except Exception:  # noqa: BLE001 - gone already
                pass
        data, hung_up = await _first_words(reader)
        if not hold:
            writer.close()
        weak, sample = judge(data, hung_up and writer in _open, port)
        stored = note(ip, port, sample, host_id=sensor, weak=weak)
        if stored is not None:
            await asyncio.wrap_future(stored)
        if hold:
            await _hold(writer, port)
    except Exception as exc:  # noqa: BLE001 - usually the other side gave up
        log.debug("decoy port %s: %s", port, exc)
    finally:
        if hold:
            _held.give(ip, sensor)
            _tarpit["active"] = _held.open["all"]
        _leave(writer)
        writer.close()


# --------------------------------------------------------------------------- the writer

MERGE_S, MERGE_MAX_S = 60.0, 3600.0  # a source that comes again: one line after a minute, then after longer and longer times
SCORE_S = 2.0  # further touches of a source that is over the threshold already are added up this often
MOST = 20  # the score of so many touches is not exceeded, however many there are (it decides how long a source stays blocked)
LINES_PER_HOUR = 1000  # of one kind, per sensor server (and for NovaShield's own ports)
NET_LINES, NET_SOURCES = 100, 1000  # per IPv6 /48 and hour: lines, scored touches of further addresses
WAITING_MAX, BATCH = 2000, 100
_writer = ThreadPoolExecutor(1, thread_name_prefix="honeypot")
_lock = threading.Lock()


@dataclass
class Touch:
    ip: str
    port: int
    sample: str
    kind: str = "honeypot"
    host_id: int | None = None
    weak: bool = False
    count: int = 1  # touches for the line in the list of events (0: no line yet)
    new: int = 1  # touches to score
    held: int = 0  # more of them, from a time when the source was over the threshold: they count if it still is
    due: float = 0.0  # when the line is written
    line: bool = True
    at: datetime | None = None  # the last one (UTC); None: now


_waiting: "OrderedDict[tuple, Touch]" = OrderedDict()
_written: "OrderedDict[tuple, tuple[float, float]]" = OrderedDict()  # source, port ... -> (when, how long the next ones are collected)
_over: "OrderedDict[str, float]" = OrderedDict()  # entries that are blocked or over the threshold -> when that was read
_hours: dict[tuple, list[float]] = {}  # kind of line -> [start of the hour, lines]
_nets: "OrderedDict[tuple, list[float]]" = OrderedDict()  # the same per IPv6 /48
_ticking: dict[str, Any] = {"loop": None}


def submit(fn: Any, *args: Any) -> Future:
    """Something else to write, in the same thread (sessions of the SSH honeypot)."""
    done = _writer.submit(fn, *args)
    done.add_done_callback(lambda f: f.cancelled() or f.exception() is None or log.error("honeypot: %s failed", fn.__name__, exc_info=f.exception()))
    return done


async def settle() -> None:
    """Everything noted so far is written when this returns."""
    await asyncio.wrap_future(_writer.submit(_write, True))


def note(ip: str, port: int, sample: str = "", kind: str = "honeypot", host_id: int | None = None, weak: bool = False) -> Future | None:
    """Hand a touch to the writer. It is scored at once (the result is done when it is), and so is its line in the list of
    events for the first one of a source; repeated ones become one line with their number later."""
    now, entry = time.monotonic(), shield.threat_key(ip, {"shield_ipv6_prefix": _known["prefix"]})[0]
    key = (ip if local(ip) else entry, port, kind, host_id, weak)
    with _lock:
        over = not weak and now - _over.get(entry, -math.inf) < SCORE_S
        t = _waiting.get(key)
        if t is None:
            at, pause = _written.get(key, (-math.inf, MERGE_S))
            t = Touch(ip, port, sample, kind, host_id, weak, count=0, new=0, due=max(now, at + pause))
            if not _room(t, now):
                return None
            if len(_waiting) >= WAITING_MAX:  # no place to collect: all lines are written now
                for x in _waiting.values():
                    x.due = now
            _waiting[key] = t
        t.count, t.at = t.count + 1, utcnow()
        if over:
            t.held += 1
        else:
            t.new += 1
    if (t.line and t.due <= now) or not (weak or over):
        return _writer.submit(_write)
    _tick()
    return None


def _room(t: Touch, now: float) -> bool:
    """Lines per hour are limited; above that a touch is scored without one. Harmless touches have limits of their own, so
    they take nothing away from the others, and so do devices of the own network."""
    kind, count = (t.host_id, t.kind, t.weak, local(t.ip)), 0
    a = ip_obj(t.ip)
    if a is not None and a.version == 6 and not kind[3]:
        net = ipaddress.ip_network((a, 48), strict=False)
        count = _count(_nets, (net, *kind), now)
        _nets.move_to_end((net, *kind))
        while len(_nets) > 5000:
            _nets.popitem(last=False)
        if count == NET_LINES:
            t.sample = f"{t.sample[:200]} (many addresses of {net}: more are not listed within the hour, above {NET_SOURCES} not scored either)"
    if count <= NET_LINES:
        lines = _count(_hours, kind, now)
        if lines == LINES_PER_HOUR + 1:
            submit(_too_many, *kind)
        t.line = lines <= LINES_PER_HOUR
    else:
        t.line = False
    return t.line or not (t.weak or count > NET_SOURCES)


def _count(counts: Any, key: tuple, now: float) -> int:
    hour = counts.setdefault(key, [now, 0])
    if now - hour[0] > 3600:
        hour[:] = [now, 0]
    hour[1] += 1
    return hour[1]


def _tick(again: bool = False) -> None:
    """While something waits, the writer looks every few seconds what is due."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return  # the next touch, or the end of NovaShield, writes it
    if again:
        _ticking["loop"] = None
        if not _waiting:
            return
        _writer.submit(_write)
    if _ticking["loop"] is not loop:
        _ticking["loop"] = loop
        loop.call_later(SCORE_S, _tick, True)


def _write(everything: bool = False) -> None:
    while True:
        now, batch = time.monotonic(), []
        with _lock:
            for key, t in list(_waiting.items()):
                if t.line and (everything or t.due <= now):
                    batch.append(_waiting.pop(key))
                    at, pause = _written.pop(key, (-math.inf, MERGE_S))
                    _written[key] = (now, min(pause * 4, MERGE_MAX_S) if now - at < 2 * MERGE_MAX_S else MERGE_S)
                elif not t.line:
                    batch.append(_waiting.pop(key))
                elif not t.weak and t.new + t.held:  # the line comes later
                    batch.append(replace(t, count=0))
                    t.new = t.held = 0
                if len(batch) >= BATCH:
                    break
            while len(_written) > 5000:
                _written.popitem(last=False)
        if not batch:
            return
        try:
            store(batch)
        except Exception:  # noqa: BLE001 - one by one: a line that cannot be written does not take the others with it
            for t in batch:
                try:
                    store([t])
                except Exception:  # noqa: BLE001
                    log.exception("honeypot: a touch could not be stored")


def _too_many(host_id: int | None, kind: str, weak: bool, inside: bool) -> None:
    with session_scope() as db:
        host = db.get(Host, host_id) if host_id else None
        name = host.name if host is not None else "NovaShield"
    where = f"{'the SSH honeypot' if kind == 'ssh_honeypot' else 'the decoy ports'} of {name}" + (" from the own network" if inside else "")
    text = f"More than {LINES_PER_HOUR} lines within an hour. " + (
        "These are web requests, greetings and connections without a word, which never block alone: more of them are not recorded until the hour is over."
        if weak else "More of them are scored and blocked as usual, but not listed until the hour is over.")
    log.warning("%s: %s", where, text)
    notify("honeypot", "low" if weak and not inside else "medium", f"Unusually many addresses on {where}", text,
           dedup_key=f"hp-many:{host_id}:{kind}:{weak}:{inside}", link_path="/#/shield/honeypot")


def store(touches: list[Touch]) -> None:
    """Write touches, score their sources and decide about blocks - in one transaction."""
    now, told, read = utcnow(), [], {}
    with session_scope() as db:
        settings = all_settings(db)
        threshold, half_life = float(settings.get("shield_threshold", 20) or 20), float(settings.get("shield_score_decay_hours", 24) or 24)
        hosts, said, scans = selfaddr.host_rows(db), selfaddr.answers(db), selfaddr.ScanTraffic(db)
        names = {h.id: h.name for h in hosts}
        # behind a router only the servers know NovaShield's address; what a single one says counts for its own decoys (selfaddr)
        views = {h.id: view for h in hosts if (view := selfaddr.view_of(h)) is not None}
        ours = [n for n, _ in selfaddr.own_networks() + selfaddr.confirmed_networks(hosts, said)]
        _known.update(prefix=shield.ipv6_prefix(settings), own=[*ours, *(n for n in views.values() if said.get(str(n)) is not False)])
        # from here on these entries wait for us: who lifts a block in the meantime is not overwritten
        db.query(ThreatIP).filter(ThreatIP.ip.in_({shield.threat_key(x.ip, settings)[0] for x in touches})).update({"score": ThreatIP.score}, synchronize_session=False)
        keys = []
        for x in touches:
            at = x.at or now
            mine = shield.is_protected(x.ip, [*ours, *([views[x.host_id]] if x.host_id in views else [])])
            if scans.own(x.ip, at, x.kind) or (x.host_id is not None and x.host_id not in names):
                continue  # NovaShield's own port scan - or the sensor server was just removed
            if x.line and x.count:
                db.add(ThreatEvent(ip=x.ip, host_id=x.host_id, kind=x.kind, count=x.count, ts=at, sample=f"port {x.port}: {x.sample}"[:500]))
                told.append((x, names.get(x.host_id, "")))
            if not x.new + x.held:
                continue
            key, prefix = shield.threat_key(x.ip, settings)  # IPv6 adds up per /64
            t = db.query(ThreatIP).filter(ThreatIP.ip == key).first()
            if t is None:
                t = ThreatIP(ip=key, prefix_len=prefix, score=0.0, kinds={}, host_ids=[], shares={}, first_seen=now, last_seen=now)
                db.add(t)
            base = shield.decayed(t.score or 0, t.last_seen, now, half_life)
            if x.weak:  # never the reason for a block, however often it comes, and no evidence for what a server reports
                add = 0.0 if mine else max(0.0, min(shield.WEIGHTS["trap_fetch"], threshold / 2 - base))
                t.score, t.last_seen = round(base + add, 2), now
            else:
                n = x.new + (x.held if t.status == "blocked" or base >= threshold else 0)  # if not: somebody lifted the block since then
                points = min(n * shield.WEIGHTS[x.kind], max(MOST * shield.WEIGHTS[x.kind], threshold) - base)
                # its own address: recorded and told, but whoever blocks it blocks NovaShield
                shield.credit(t, x.host_id if n else None, 0.0 if mine else max(0.0, points), now, now, half_life)
            kinds = dict(t.kinds or {})
            kinds[x.kind] = kinds.get(x.kind, 0) + x.new + x.held
            t.kinds, t.events_total = kinds, (t.events_total or 0) + x.new + x.held
            keys.append(key)
            read[key] = t
        db.flush()
        newly = [t.ip for t in shield.evaluate(db, settings, keys, now=now)]
        over = {key: t.status == "blocked" or t.score >= threshold for key, t in read.items()}
    with _lock:
        for key, yes in over.items():
            _over.pop(key, None)
            if yes:
                _over[key] = time.monotonic()
        while len(_over) > 5000:
            _over.popitem(last=False)
    for x, server in told:
        _tell(x, server)
    if newly:
        from . import realtime

        realtime.broadcast_block(newly)


def _tell(x: Touch, server: str) -> None:
    what = ("the SSH honeypot" if x.kind == "ssh_honeypot" else f"decoy port {x.port}") + (f" of {server}" if server else "")
    kw = {"dedup_key": f"hp{'-weak' if x.weak else ''}:{x.ip}", "link_path": "/#/shield"}  # a harmless one does not hold back the next alert
    if local(x.ip):  # nobody blocks it: this message is all that happens
        if x.weak:
            notify("honeypot", "medium", f"Device {x.ip} connected to {what}", "A browser or another program on it may have been given this address. Look at the "
                   f"device if it happens again. {x.sample[:120]}", **kw)
        else:
            notify("honeypot", "high", f"Device {x.ip} is probing your network",
                   f"It connected to {what}. Nothing legitimate does this - the device may be compromised. Payload: {x.sample[:120]}", **kw)
    elif x.weak:
        notify("honeypot", "low", f"{x.ip} connected to {what} - not enough for a block", x.sample[:150], **kw)
    else:
        notify("honeypot", "medium", f"Internet scanner {x.ip} hit {what}", x.sample[:150], **kw)


# --------------------------------------------------------------------------- the ports


async def reconfigure(ports: list[int]) -> dict[int, str]:
    wanted = {int(p) for p in ports if 0 < int(p) < 65536}
    status = {}
    for p in list(_servers):
        if p not in wanted:
            _servers.pop(p).close()
    for p in wanted:
        if p in _servers:
            status[p] = "listening"
            continue
        try:
            _servers[p] = await asyncio.start_server(lambda r, w, port=p: _handle(r, w, port), host=None, port=p)
            status[p] = "listening"
        except OSError as exc:
            status[p] = f"error: {exc.strerror or exc}"
            log.warning("honeypot port %s: %s", p, exc)
    if not wanted:
        await settle()
    return status


def status() -> list[int]:
    return sorted(_servers)
