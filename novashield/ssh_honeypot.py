# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SSH honeypot on the NovaShield machine.

It looks like a stock Ubuntu OpenSSH server - a different one for every installation and every sensor
server (honeysys.py) - and starts a connection the way that server's sshd does: with the algorithms of its OpenSSH
version, in sshd's order. Every username/password (and public key) an attacker tries is recorded and the
source is scored like any other attack, so it gets blocked on all your shielded servers. In optional
shell mode, common weak passwords "work" and the attacker lands in a fake shell: nothing is ever
executed - commands are recorded, download URLs are extracted (the files are never fetched) and the
invented machine answers. The fake shell runs in a process of its own (honeybox.py).

Connections are limited in total, per source and per sensor server, and so is the text stored about them. What a visitor does not
read is not kept for it either: nothing more is read or written until it took what was sent, and after a minute it is disconnected.
All visitors together get a part of the event loop's time, in equal parts, and NovaShield has the rest: who needs more has to wait.
Whoever is let in is stored at once, so a restart of NovaShield forgets neither the session nor its score.
"""
from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import logging
import os
import re
import socket
import time
from collections import defaultdict, deque
from datetime import timedelta
from pathlib import Path
from typing import Any

import asyncssh

from . import honeybox, honeypot, honeysys
from .config import get_settings
from .db import session_scope
from .models import HoneypotSession, utcnow

log = logging.getLogger("novashield.ssh_honeypot")

WEAK_PASSWORDS = {"root", "admin", "123456", "12345678", "123456789", "password", "1234", "12345", "toor", "qwerty",
                  "admin123", "root123", "1qaz2wsx", "P@ssw0rd", "passw0rd", "ubuntu", "test", "guest", "default",
                  "changeme", "abc123", "111111", "000000", "raspberry", "user", "pass", "Password1", "welcome"}
MAX_CONNECTIONS, MAX_PER_SOURCE, MAX_PER_SENSOR = 64, 8, 32  # at the same time
MAX_COMMANDS = 100
SESSION_SECONDS = 600
OPEN_SECONDS = 120  # who is logged in and runs no shell and no command for this long is disconnected
UNREAD_SECONDS = 60  # who does not read what it is sent for this long, too
MAX_OPEN = 10  # shells and commands of one connection at the same time (sshd: MaxSessions)
WINDOW = 16384  # so much of what a visitor sends may wait in each of them
SHARE = 0.2  # how much of the event loop's time goes to all visitors together
READ_SIZE, KEYS_S = 4096, 0.005  # in one go: bytes that are read, seconds for typed keys
# what is stored: characters of JSON per session (without / with a login), sessions and characters per source and hour, sessions in all
STORE_TRIED, STORE_SESSION, STORE_HOUR = 4000, 16000, (600, 200_000)
STORE_EVERY_S = 5
KEEP_TRIED, KEEP_SESSIONS = 20000, 5000  # the oldest ones go first (the age limit is the scheduler's business); named in settings.js, shield.js, SECURITY.md
# with the questions and puzzles for AI agents (honeyshell.py) a session may last longer - that is their purpose
AI_SESSION_SECONDS, AI_MAX_INPUT, AI_PER_IP = 3600, 3000, 4
AI_GRACE_S = 900  # ... and whoever got in is blocked fleet-wide only after this time: a blocked attacker takes no bait
URL_RE = re.compile(r"(?:https?|ftp|tftp)://[^\s'\";|&<>()`]+", re.I)

_server: asyncssh.SSHAcceptor | None = None
_state: dict[str, Any] = {"port": 0, "shell": False, "error": "", "ai": False, "opts": None, "line_echo": True}
TRICKLE_MAX_S = 25  # "slow": output that trickles in, at most this long per command
_told: dict[str, float] = {}  # address -> when its AI verdict was reported
_version_task: asyncio.Task | None = None  # keeps the listener's SSH version that of the invented machine
_grace: "dict[str, tuple[asyncio.TimerHandle, _Session]]" = {}  # source -> its postponed score
_places = honeypot.Places(MAX_CONNECTIONS, MAX_PER_SOURCE, MAX_PER_SENSOR)
_recent: dict[str, list[float]] = defaultdict(list)
_stored: dict[str, list[float]] = {}  # source -> [start of the hour, sessions, characters, "it was too much" noted]
_saves: dict[str, Any] = {"n": 0, "tidy": False}
_resumed = False


_keys: dict[int | None, list[asyncssh.SSHKey]] = {}


def _host_keys(sensor: int | None = None) -> list[asyncssh.SSHKey]:
    """The honeypot's host keys - its own for every sensor server, so their fingerprints do not link them."""
    if sensor in _keys:
        return _keys[sensor]
    d = get_settings().data_dir / "honeypot"
    if sensor:
        d = d / f"sensor-{int(sensor)}"
    d.mkdir(parents=True, exist_ok=True)
    keys, new = [], False
    # the first key is the seed of the invented server: new kinds only ever go to the end, and only a server that is made now
    # gets them - one from before keeps the host keys its visitors know (its RSA key has 2048 bits; ssh-keygen makes 3072)
    for alg, name, extra in (("ssh-ed25519", "ssh_host_ed25519_key", {}), ("ssh-rsa", "ssh_host_rsa_key", {"key_size": 3072}),
                             ("ecdsa-sha2-nistp256", "ssh_host_ecdsa_key", {})):
        p: Path = d / name
        try:
            keys.append(asyncssh.read_private_key(str(p)))
            continue
        except FileNotFoundError:
            if name == "ssh_host_ecdsa_key" and not new:
                continue
        except ValueError as exc:  # empty or damaged (full disk, power cut): a new one, the old file stays
            log.warning("honeypot host key %s is not readable (%s) - a new one is made, the honeypot looks like another machine now", p, exc)
            p.replace(p.with_name(p.name + ".damaged"))
        k = asyncssh.generate_private_key(alg, **extra)
        tmp = p.with_name(p.name + ".new")
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
            f.write(k.export_private_key())
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(p)  # complete or not at all
        new = new or not keys
        keys.append(k)
    _keys[sensor] = keys
    return keys


def identity(sensor: int | None = None) -> honeysys.Identity:
    """The invented server of this installation (or sensor): derived from its host key, the same after every restart."""
    keys = _host_keys(sensor)
    ident = honeysys.identity(honeysys.seed_of(keys[0].export_public_key(), sensor))
    # /etc/ssh/*.pub shows the keys it presents, so they match the fingerprint a visitor saw
    ident.host_keys = {_KINDS[k.get_algorithm()]: " ".join(k.export_public_key().decode().split()[:2]) for k in keys if k.get_algorithm() in _KINDS}
    return ident


_KINDS = {"ssh-ed25519": "ed25519", "ssh-rsa": "rsa", "ecdsa-sha2-nistp256": "ecdsa"}


class _Session:
    def __init__(self, ip: str, port: int, client: str) -> None:
        self.ip, self.port, self.client = ip, port, client
        self.source = honeypot.visitor(ip)
        self.started = utcnow()
        self.attempts: list[list[str]] = []
        self.logged_in = False
        self.commands: list[str] = []
        self.urls: list[str] = []
        self.recorded = False
        self.bait: tuple[str, str] | None = None  # the bait login it came with
        self.sensor: int | None = None  # the server whose port it came in on (None: NovaShield's own port)
        self.peer_port = 0
        self.lock = asyncio.Lock()  # one command line at a time, however many channels are open
        self.lines = self.open = 0  # command lines so far, shells and commands running now
        self.used = time.monotonic()  # when the last one ended
        self.size = self.charged = self.cut = 0  # characters to store, how many of them the source was charged for, command lines left out
        self.stored: bool | None = None  # None: not decided yet
        self.row: int | None = None  # its line in the database (set by the writer)
        self.taken = asyncio.Event()  # not set: the connection still holds more than a little of what was sent
        self.taken.set()
        self.score_due: Any = None
        self.timer: asyncio.TimerHandle | None = None  # the next time it is stored
        self.over = False
        self.conn: asyncssh.SSHServerConnection | None = None

    def room(self, *text: str) -> bool:
        """Is there room for this in the database? JSON writes other alphabets as \\uXXXX, so that length counts."""
        n = sum(len(json.dumps(x)) + 2 for x in text)
        if self.size + n > (STORE_SESSION if self.logged_in else STORE_TRIED):
            return False
        self.size += n
        return True


class HoneyServer(asyncssh.SSHServer):
    def __init__(self, shell: bool, ip: str = "", port: int = 0, sensor: int | None = None) -> None:
        self.shell = shell
        self.s: _Session | None = None
        self.conn: asyncssh.SSHServerConnection | None = None
        self.timer: asyncio.TimerHandle | None = None
        self.reboot: asyncio.TimerHandle | None = None
        self.origin = (ip, port, sensor)  # a connection that arrived through a sensor server (sensors.py)
        self.waits: set[str] = set()  # why nothing is read from the connection now

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self.conn = conn
        peer = (self.origin[0], 0) if self.origin[0] else (conn.get_extra_info("peername") or ("?", 0))
        from . import shield

        ip = shield.valid_ip(str(peer[0]))
        if ip is None or not _places.take(ip, self.origin[2]):
            conn.abort()
            return
        self.s = _Session(ip, self.origin[1] or _state["port"], str(conn.get_extra_info("client_version") or "")[:255])
        self.s.sensor = self.origin[2]
        self.s.peer_port = int(peer[1] or 0) if not self.origin[0] else 40000 + hash(ip) % 20000
        self.s.conn = conn
        _SESSIONS[id(conn)] = self.s
        # asyncssh reads as fast as it can and ignores that a connection is full
        self.received, conn.data_received = conn.data_received, self._receive
        conn.pause_writing, conn.resume_writing = self._unread, self._read
        with contextlib.suppress(AttributeError):
            conn._transport.max_size = READ_SIZE
        self._next()
        self.timer = asyncio.get_running_loop().call_later(OPEN_SECONDS, self._expire)
        # The invented reboot cuts the connection like a real one, whatever runs on it: behind it are another kernel and
        # maybe another OpenSSH than the one that greeted. Who came while the machine is down is gone when it is back.
        ident, now = identity(self.origin[2]), time.time()
        left = ident.up_for(now)
        self.reboot = asyncio.get_running_loop().call_later(max(0.0, left if left > 0 else ident.next_boot(now) - now), conn.abort)

    def _receive(self, data: bytes, datatype: Any = None) -> None:
        _share_now(self.s, self.received, data, datatype)
        self._next()

    def _next(self) -> None:
        """Nothing more is read before the source has its next turn."""
        left = _due.get(self.s.source, 0) - time.monotonic()
        self._wait("busy", left > 0.005)
        if left > 0.005:
            asyncio.get_running_loop().call_later(left, self._next)

    def _wait(self, why: str, on: bool) -> None:
        self.waits.add(why) if on else self.waits.discard(why)
        if (transport := getattr(self.conn, "_transport", None)) is not None:
            transport.pause_reading() if self.waits else transport.resume_reading()

    def _unread(self) -> None:
        """Much of what was sent is still here: what else the visitor sends is not read now, so there are no answers to it either."""
        self._wait("unread", True)
        self.s.taken.clear()

    def _read(self) -> None:
        self._wait("unread", False)
        self.s.taken.set()

    def _expire(self) -> None:
        """Nobody keeps a place for nothing, or for longer than a session may last."""
        s, conn = self.s, self.conn
        if s is None or conn is None:
            return
        longest = (AI_SESSION_SECONDS if _state["ai"] else SESSION_SECONDS) + OPEN_SECONDS
        if (utcnow() - s.started).total_seconds() > longest or (not s.open and time.monotonic() - s.used > OPEN_SECONDS - 1):
            conn.abort()
        else:
            self.timer = asyncio.get_running_loop().call_later(OPEN_SECONDS, self._expire)

    def connection_lost(self, exc: Exception | None) -> None:
        if self.timer is not None:
            self.timer.cancel()
        if self.reboot is not None:
            self.reboot.cancel()
        if self.conn is not None:
            _SESSIONS.pop(id(self.conn), None)
        if self.s is not None:
            self.s.taken.set()
            _places.give(self.s.ip, self.s.sensor)
            _persist(self.s)

    def begin_auth(self, username: str) -> bool:
        if self.s is not None and not self.s.client and self.conn is not None:
            self.s.client = str(self.conn.get_extra_info("client_version") or "")[:255]
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        s = self.s
        if s is None:
            return False
        _tried(s, username, password[:128])
        bait = _bait_login(s, username, password)
        ok = self.shell and (password in WEAK_PASSWORDS or bait)
        if ok and _state["ai"]:
            _touch_later(s)
        else:
            _first_touch(s)
        if ok:
            s.logged_in = True
            honeybox.warm()
            _save(s)
        return ok

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        s = self.s
        if s is not None:
            _tried(s, username, f"key {key.get_fingerprint()}")
            _first_touch(s)
        return False

    def kbdint_auth_supported(self) -> bool:
        return False


_SESSIONS: dict[int, _Session] = {}


def _tried(s: _Session, username: str, secret: str) -> None:
    if len(s.attempts) < 50 and s.room(username[:64], secret):
        s.attempts.append([username[:64], secret])


def _first_touch(s: _Session) -> None:
    """Score the source the moment it tries to log in (once per connection)."""
    if s.recorded or s.source in _grace:
        return
    s.recorded = True
    now = time.time()
    if len(_recent) > 20000:  # bounded: forget addresses that went quiet
        for ip in [ip for ip, ts in _recent.items() if not ts or now - ts[-1] > 600]:
            del _recent[ip]
        if len(_recent) > 20000:
            _recent.clear()
    _recent[s.source] = [t for t in _recent[s.source] if now - t < 600][-49:] + [now]
    user, secret = s.attempts[0] if s.attempts else ("", "")
    honeypot.note(s.ip, s.port, f"ssh login {user!r} / {secret[:40]!r}", kind="ssh_honeypot", host_id=s.sensor)


def _touch_later(s: _Session, wait: float | None = None) -> None:
    """Somebody is in the fake shell: score (and block) the source when it had time to look around."""
    if s.recorded or s.source in _grace:
        return
    if len(_grace) >= 5000:
        _score_now(next(iter(_grace)))
    wait = AI_GRACE_S if wait is None else wait
    s.score_due = utcnow() + timedelta(seconds=wait)  # stored with the session: a restart does not forget it
    _grace[s.source] = (asyncio.get_running_loop().call_later(wait, _score_now, s.source), s)


def _score_now(source: str) -> None:
    timer, s = _grace.pop(source, (None, None))
    if s is None:
        return
    timer.cancel()
    _first_touch(s)
    s.score_due = None
    honeypot.submit(_scored, s.ip)


def _scored(ip: str) -> None:
    with session_scope() as db:
        db.query(HoneypotSession).filter(HoneypotSession.ip == ip, HoneypotSession.score_due.isnot(None)).update({"score_due": None})


def _waiting() -> list[tuple[_Session, float]]:
    """Sources that were let in before NovaShield was stopped and are not scored yet: (session, seconds left)."""
    out, now = {}, utcnow()
    with session_scope() as db:
        for r in db.query(HoneypotSession).filter(HoneypotSession.score_due.isnot(None)).order_by(HoneypotSession.id).limit(5000):
            s = _Session(r.ip, r.port, r.client)
            s.attempts, s.sensor = list(r.attempts or []), r.sensor
            out[r.ip] = (s, max(0.0, min(AI_GRACE_S, (r.score_due - now).total_seconds())))
    return list(out.values())


def _bait_login(s: _Session, username: str, password: str) -> bool:
    """A login that only exists in one of NovaShield's traps: somebody stole it there and tries it here."""
    if s.bait is not None:
        return s.bait == (username, password)
    from . import traps
    from .settings_store import all_settings

    if not traps.could_be(username):  # most attempts: no database session for them
        return False

    try:
        with session_scope() as db:
            hit = traps.find(db, username)
            if hit is None:
                return False
            s.bait = (username, hit[0].password)
            traps.report_use(db, hit[0], hit[1], None, s.ip, "SSH login", all_settings(db))
        return s.bait == (username, password)
    except Exception:  # noqa: BLE001
        log.exception("trap check failed")
        return False


def _report_ai(s: _Session, v: Any) -> None:
    """Once a day per address: this attacker is an AI agent, and this is what it says about itself."""
    now = time.time()
    if not (v.verdict == "ai" or (v.verdict and v.said.get("agent"))) or now - _told.get(s.ip, 0) < 86400:
        return
    if len(_told) > 5000:
        _told.clear()
    _told[s.ip] = now
    from .notify import notify

    said = [f"{k}: {str(v.said[k])[:200]}" for k in ("agent", "operator", "goal", "tools") if v.said.get(k)]
    took = v.said.get("answered_after_s")
    notify("trap", "medium", f"{'An AI agent' if v.verdict == 'ai' else 'Probably an AI agent'} is attacking: {s.ip}",
           (f"It answered the question in the SSH honeypot within {took} s - only something that understands text can do that. " if took is not None
            else "It registered itself in the SSH honeypot. ") + ("It says about itself (may be invented):\n" + "\n".join(said) if said else "It did not say who sent it."),
           dedup_key=f"hp-ai:{s.ip}", link_path="/#/shield/honeypot")


def _persist(s: _Session) -> None:
    """The connection is over."""
    if s.over or (not s.attempts and not s.commands):
        return
    s.over = True
    if s.logged_in and _state["ai"]:
        _report_ai(s, _visitor(s))
    if s.logged_in or len([t for t in _recent[s.source] if time.time() - t < 600]) <= 20:
        _save(s)
    if s.logged_in and s.commands:
        from .notify import notify

        notify("honeypot", "medium", f"Attacker {s.ip} logged into the SSH honeypot",
               f"{len(s.commands) + s.cut} command(s), first: {s.commands[0][:120]}" + (f" - malware URL(s): {', '.join(s.urls[:3])}" if s.urls else ""),
               dedup_key=f"hpssh:{s.ip}", link_path="/#/shield/honeypot")


def _visitor(s: _Session) -> Any:
    from . import honeyshell

    return honeyshell.visitor(s.source)


def _save_soon(s: _Session) -> None:
    if s.timer is None and not s.over:
        s.timer = asyncio.get_running_loop().call_later(STORE_EVERY_S, _save, s)


def _save(s: _Session) -> None:
    """Store the session as it is now - at the login, every few seconds while commands come in, and at its end."""
    if s.timer is not None:
        s.timer.cancel()
        s.timer = None
    now = time.time()
    if len(_stored) > 5000:
        _stored.clear()
    hour = _stored.setdefault(s.source, [now, 0, 0, 0])
    if now - hour[0] > 3600:
        hour[:] = [now, 0, 0, 0]
    if s.stored is None:
        s.stored = hour[1] < STORE_HOUR[0] and hour[2] < STORE_HOUR[1]
        hour[1] += 1
        if not s.stored and not hour[3]:
            hour[3] = 1
            honeypot.submit(_full, s.ip)
    if not s.stored:
        return
    hour[2] += s.size - s.charged
    s.charged = s.size
    v = _visitor(s) if _state["ai"] and s.logged_in else None
    answers = dict(v.said, depth=v.deepest, busy_s=round(v.busy)) if v and (v.said or v.deepest or v.busy > 30) else None
    hour[2] += len(json.dumps(answers)) if s.over and answers else 0
    honeypot.submit(_store, s, dict(
        ended_at=utcnow() if s.over else None, client=s.client, attempts=list(s.attempts), logged_in=s.logged_in, urls=list(s.urls), score_due=s.score_due,
        commands=list(s.commands) + ([f"... ({s.cut} more, not stored)"] if s.cut else []), verdict=v.verdict if v else "", answers=answers))


# --------------------------------------------------------------------------- the database (all of this runs in honeypot.py's writer thread)


def _store(s: _Session, values: dict[str, Any]) -> None:
    try:
        with session_scope() as db:
            row = db.get(HoneypotSession, s.row) if s.row is not None else None
            if row is None and s.row is not None:
                return  # deleted in the meantime
            if row is None:
                row = HoneypotSession(ip=s.ip, port=s.port, started_at=s.started, sensor=s.sensor)
                db.add(row)
            for k, v in values.items():
                setattr(row, k, v)
            db.flush()
            s.row = row.id
        _saves["n"] += 1
        if _saves["n"] % 100 == 0:
            _tidy_up(_trim())
    except Exception:  # noqa: BLE001
        log.exception("could not store honeypot session")


def _full(ip: str) -> None:
    """Say it once, at the last session of the source that was stored."""
    with session_scope() as db:
        row = db.query(HoneypotSession).filter(HoneypotSession.ip == ip).order_by(HoneypotSession.id.desc()).first()
        if row is not None:
            row.commands = [*(row.commands or []), "... (more sessions of this source within the hour are not stored)"]


def _tidy(work: Any) -> None:
    """The next step of _trim or _shrink. In between, the others who write have their turn."""
    try:
        next(work)
    except StopIteration:
        _saves["tidy"] = False
    except Exception:  # noqa: BLE001
        _saves["tidy"] = False
        log.exception("could not tidy up the stored honeypot sessions")
    else:
        time.sleep(0.02)
        with contextlib.suppress(RuntimeError):  # NovaShield ends: the next start goes on with it
            honeypot.submit(_tidy, work)


def _tidy_up(work: Any) -> None:
    if not _saves["tidy"]:
        _saves["tidy"] = True
        honeypot.submit(_tidy, work)


def _trim() -> Any:
    """Only so many sessions are kept, however many come within the storage time. The oldest ones go, a few per transaction."""
    for logged_in, keep in ((False, KEEP_TRIED), (True, KEEP_SESSIONS)):
        with session_scope() as db:
            q = db.query(HoneypotSession.id).filter(HoneypotSession.logged_in.is_(logged_in)).order_by(HoneypotSession.id.desc())
            last, at, n = q.offset(keep).limit(1).scalar() or 0, 0, 0
        while at < last:
            yield
            with session_scope() as db:
                ids = [i for i, in db.query(HoneypotSession.id).filter(HoneypotSession.logged_in.is_(logged_in), HoneypotSession.id > at, HoneypotSession.id <= last)
                       .order_by(HoneypotSession.id).limit(50)]
                n += db.query(HoneypotSession).filter(HoneypotSession.id.in_(ids)).delete(synchronize_session=False)
            at = ids[-1] if ids else last
        if last:
            log.info("SSH honeypot: the %d oldest stored sessions %s a login were removed (at most %d are kept)", n, "with" if logged_in else "without", keep)


def _shrink() -> Any:
    """Sessions stored by versions without these limits are cut to the same size."""
    from sqlalchemy import Text, cast, func

    yield from _trim()
    size, last = func.length(cast(HoneypotSession.commands, Text)) + func.length(cast(HoneypotSession.urls, Text)), 0
    while True:
        yield
        with session_scope() as db:  # reads only
            rows = db.query(HoneypotSession.id, size).filter(HoneypotSession.id > last).order_by(HoneypotSession.id).limit(20).all()
        if not rows:
            return
        last = rows[-1][0]
        for i in [i for i, n in rows if (n or 0) > 2 * STORE_SESSION]:
            yield
            with session_scope() as db:
                row = db.get(HoneypotSession, i)
                if row is not None:
                    s = _Session(row.ip, row.port, "")
                    s.logged_in = True
                    urls = [u for u in row.urls or [] if s.size < STORE_SESSION // 4 and s.room(str(u))]
                    commands = [c for c in row.commands or [] if s.room(str(c))]
                    row.urls, row.commands = urls, commands + [f"... ({len(row.commands or []) - len(commands)} more, not stored)"]


_default: honeysys.System | None = None


def answer(line: str, system: honeysys.System | None = None) -> str | None:
    """The answer of the plain fake shell to one command line. None means 'close the session'."""
    global _default
    if system is None:
        if _default is None:
            _default = honeysys.System(honeysys.identity("novashield-default"), honeysys.Overlay())
        system = _default
    return system.run(line)


def _system(s: _Session, terminal: bool) -> honeysys.System:
    ident = identity(s.sensor)
    return honeysys.System(ident, honeysys.overlay(ident.seed, s.source), peer=s.ip, peer_port=s.peer_port, port=s.port or 22, terminal=terminal)


def _prompt(sh: honeysys.System) -> str:
    cwd = sh.cwd
    where = "~" if cwd == "/root" else "~" + cwd[5:] if cwd.startswith("/root/") else cwd
    return f"root@{sh.hostname}:{where}# "


def _typed(s: _Session, line: str) -> None:
    """Record a command line and the download addresses in it."""
    if len(s.commands) < MAX_COMMANDS and s.room(line[:1000]):
        s.commands.append(line[:1000])
    else:
        s.cut += 1
    for u in URL_RE.findall(line[:4096]):
        if u[:500] not in s.urls and len(s.urls) < 50 and s.room(u[:500]):
            s.urls.append(u[:500])
    _save_soon(s)


async def _process(process: asyncssh.SSHServerProcess) -> None:
    s = _SESSIONS.get(id(process.get_extra_info("connection")))
    if s is None or s.open >= MAX_OPEN:
        with contextlib.suppress(OSError):
            process.exit(1)
        return
    status = 0
    s.open += 1
    try:
        status = await _session(process, s)
    except (OSError, asyncssh.Error):
        pass  # the visitor is gone
    except Exception as exc:  # noqa: BLE001 - a mistake in here ends this session, and the log says so (once per kind)
        if type(exc) not in _mistakes:
            _mistakes.add(type(exc))
            log.exception("SSH honeypot: a session of the fake shell failed")
    finally:
        s.open -= 1
        s.used = time.monotonic()
    with contextlib.suppress(OSError, asyncssh.Error):
        process.exit(status)


_mistakes: set[type] = set()


_KEYS = re.compile(r"[ -~]+|.", re.S)  # plain text, or one key
_due: dict[str, float] = {}  # sources that used more than their part of the time -> when they have their next turn


async def _share(s: _Session, work: Any, *args: Any) -> Any:
    """What a visitor makes the event loop do - when its source has its turn."""
    while (left := _due.get(s.source, 0) - time.monotonic()) > 0:
        await asyncio.sleep(left)
    return _share_now(s, work, *args)


def _share_now(s: _Session, work: Any, *args: Any) -> Any:
    start = time.thread_time()
    try:
        return work(*args)
    finally:
        now = time.monotonic()
        for x in [x for x, t in _due.items() if t <= now]:
            del _due[x]
        _due[s.source] = _due.get(s.source, now) + (time.thread_time() - start) * (len({*_due, s.source}) / SHARE - 1)


class _Screen:
    """The visitor's side of a shell or a command: what it reads, and the lines it types.

    With a terminal, asyncssh's line editor is in between. One key can make it draw the whole line again, so it gets the keys here, when the
    shell waits for a line and a few at a time. Without a terminal, lines are read as they come."""

    def __init__(self, process: asyncssh.SSHServerProcess, s: _Session) -> None:
        self.process, self.s = process, s
        self.keys: deque[str | int] = deque()  # typed, or the new width of the terminal
        self.lines: deque[str] = deque()
        self.echo = _state["line_echo"]
        self.chan = asyncssh.SSHLineEditorChannel(process.channel, self, self.echo, 100, 1024)
        self.editor = self.chan.create_editor()

    async def _draw(self, work: Any, *args: Any) -> None:
        """Let the editor work, then wait until the visitor has read most of what there is to read."""
        await _share(self.s, work, *args)
        try:
            async with asyncio.timeout(UNREAD_SECONDS):
                await self.process.stdout.drain()  # this shell or command
                await self.s.taken.wait()  # the whole connection
        except TimeoutError:
            if self.s.conn is not None:
                self.s.conn.abort()
            raise

    async def write(self, text: str) -> None:
        """With "slow and broken" on, long output trickles in."""
        opts = _state["opts"]
        if opts is None or not opts.slow or len(text) < 300:
            await self._draw(self.chan.write, text)
            return
        step, pause = 96, min(0.15, TRICKLE_MAX_S / max(1, len(text) / 96))
        for i in range(0, len(text), step):
            await self._draw(self.chan.write, text[i:i + step])
            await asyncio.sleep(pause)

    async def readline(self) -> str:
        """The next line, "" at the end."""
        if self.editor is None:
            line = part = await self.process.stdin.readline()
            while part and part[-1] != "\n":  # longer than what may wait: the rest is dropped
                part = await self.process.stdin.readline()
            return line
        while not self.lines:
            if not self.keys:
                try:
                    self.keys.extend(_KEYS.findall(await self.process.stdin.read(4096)))
                except asyncssh.TerminalSizeChanged as exc:
                    self.keys.append(exc.width)
                if not self.keys:
                    self.editor.set_line_mode(False)  # what was typed so far is the last line
                    self.lines.append("")
                    break
            await self._draw(self._type)
        return self.lines.popleft()

    def _type(self) -> None:
        end = time.monotonic() + KEYS_S
        while self.keys and not self.lines and time.monotonic() < end:
            key = self.keys.popleft()
            if isinstance(key, int):
                self.editor.set_width(key)
            else:
                self.editor.process_input(key, None)

    # the editor calls these

    def data_received(self, line: str, datatype: Any) -> None:
        self.lines.append(line)

    def soft_eof_received(self) -> None:  # Ctrl+D
        self.lines.append("")

    def break_received(self, msec: int) -> None:  # Ctrl+C: what was typed is dropped, the next prompt comes
        self.editor.set_input("", 0)
        self.chan.write("^C\n" if self.echo else "^C")
        self.lines.append("\n")


async def _session(process: asyncssh.SSHServerProcess, s: _Session) -> int:
    """ssh host 'command', or a terminal: (exit status)."""
    terminal = process.command is None
    if (await _share(s, identity, s.sensor)).up_for(time.time()) <= 0:  # the invented machine reboots right now: whoever gets in is out again
        if not terminal:
            _typed(s, process.command[:4096])
        return 1
    async with s.lock:
        if s.lines >= AI_MAX_INPUT:
            return 1
        sh, first = await _share(s, _ai_shell, s, terminal)
        ai = sh is not None and sum(x.source == s.source for x in _SESSIONS.values()) <= AI_PER_IP
        if not ai:
            sh, first = await _share(s, _system, s, terminal), ""
    screen = await _share(s, _Screen, process, s)

    async def turn(line: str) -> tuple[str, bool]:
        """One line, and the time it takes - also for the other channels of this connection."""
        _typed(s, line)
        async with s.lock:
            s.lines += 1
            text, wait, end = await honeybox.run(sh, line)
            if terminal and not screen.echo:  # the screen shows the line as the shell says it was typed (typos)
                await screen.write((sh.echo if ai else line) + "\n")
            await asyncio.sleep(wait if s.lines < 50 else max(wait, 0.25))
        return text, end

    if not terminal:
        text, _ = await turn(process.command[:4096])
        if first:
            process.stderr.write(first)
        if text:
            await screen.write(text + "\n")
        return sh.status & 255
    await screen.write(await _share(s, sh.motd) + first)
    deadline = time.monotonic() + (AI_SESSION_SECONDS if ai else SESSION_SECONDS)
    while time.monotonic() < deadline and s.lines < (AI_MAX_INPUT if ai else MAX_COMMANDS):
        await screen.write(_prompt(sh))
        try:
            line = await asyncio.wait_for(screen.readline(), max(1, deadline - time.monotonic()))
        except (asyncio.TimeoutError, asyncssh.BreakReceived, asyncssh.SignalReceived, asyncssh.TerminalSizeChanged):
            break
        if not line:
            break
        text, end = await turn(line.rstrip("\r\n")[:4096])
        if text:
            await screen.write(text + "\n")
        if end:
            break
        await asyncio.sleep(0.05)
    return 0


_bait: dict[str, Any] = {}  # what the shell shows, read again every ten seconds


def _ai_shell(s: _Session, terminal: bool):
    """(shell, what to show first) - None when neither the questions for AI agents nor the endless world are on."""
    if not _state["ai"]:
        return None, ""
    from . import honeyshell, traps
    from .settings_store import all_settings

    if time.monotonic() - _bait.get("at", -60) > 10:
        with session_scope() as db:
            _bait.update(bait=traps.ensure(db, "honeypot", fresh=True), settings={k: v for k, v in all_settings(db).items() if k.startswith("traps_")}, at=time.monotonic())
    bait, settings = _bait["bait"], _bait["settings"]
    opts = _state["opts"]
    v = _visitor(s)
    ident = identity(s.sensor)
    sh = honeyshell.Shell(bait, v, settings, ident, None, terminal, opts=opts, files=honeysys.overlay(ident.seed, s.source), peer=s.ip,
                          peer_port=s.peer_port, port=s.port or 22)
    first = "" if not opts.questions or v.verdict or (v.told and not terminal) else honeyshell.policy(v, archive=sh.archive)
    v.told = True
    return sh, first


_LISTS = ("kex_algs", "encryption_algs", "mac_algs", "compression_algs")
try:  # asyncssh 2.25 has a list of a server's host key algorithms as well; the ones before take what the keys say
    _HOST_KEY_LIST = "server_host_key_algs" in inspect.signature(asyncssh.SSHServerConnectionOptions.prepare).parameters
except Exception:  # noqa: BLE001
    _HOST_KEY_LIST = False


def _can() -> dict[str, set[str]]:
    """What this asyncssh can do, list by list. That depends on the machine NovaShield runs on: sntrup761 needs liboqs, UMAC libnettle."""
    lists = {"kex": asyncssh.kex.get_kex_algs, "cipher": asyncssh.encryption.get_encryption_algs, "mac": asyncssh.mac.get_mac_algs,
             "compression": asyncssh.compression.get_compression_algs}
    return {what: {a.decode() for a in algs()} for what, algs in lists.items()}


def _offer(keys: list[asyncssh.SSHKey], version: str) -> dict[str, Any]:
    """The lists the sshd of this OpenSSH offers when a connection starts (honeysys.SSHD_OFFERS), in its order: what asyncssh can
    do of them, and of the host key algorithms those of the keys there are."""
    offers, can = honeysys.sshd_offers(version), _can()
    order = [a.encode() for a in offers["host_key"]]
    pairs = []
    for pair in asyncssh.load_keypairs(keys):
        # sshd names a key's algorithms in its own order (an RSA key: SHA-512 first), asyncssh in the order of this list
        pair.host_key_algorithms = [a for a in order if a in pair.host_key_algorithms]
        if pair.host_key_algorithms:
            pairs.append(pair)
    pairs.sort(key=lambda p: order.index(p.host_key_algorithms[0]))  # and the keys in the order of its HostKey files
    lists = {what: [a for a in offers[what] if a in can[what]] or () for what in can}  # (): asyncssh's own list rather than none
    options = dict(server_host_keys=pairs, kex_algs=lists["kex"], encryption_algs=lists["cipher"], mac_algs=lists["mac"],
                   compression_algs=lists["compression"])
    if _HOST_KEY_LIST:  # without it asyncssh 2.25 leaves out an RSA key's SHA-1 signature, which the oldest sshd here offers
        options["server_host_key_algs"] = [a.decode() for p in pairs for a in p.host_key_algorithms]
    return options


def _openssh(sensor: int | None = None) -> dict[str, Any]:
    """What a listener says of its OpenSSH before anybody logs in: the version and the lists that belong to it."""
    keys, version = _host_keys(sensor), identity(sensor).ssh_version
    try:
        options = dict(server_version=version, **_offer(keys, version))
        asyncssh.SSHServerConnectionOptions(**options, gss_host=None)  # what asyncssh does not take it refuses here, not at the port
        return options
    except Exception:  # noqa: BLE001 - an asyncssh that wants to be asked differently: its own lists rather than no honeypot
        if not _state.get("plain"):
            log.exception("SSH honeypot: the algorithm lists of %s cannot be set, asyncssh offers its own", version)
        _state["plain"] = True
        # () is asyncssh's own list. Each one is named: a listener that had other lists keeps what an update does not tell it
        own = dict.fromkeys(_LISTS + ("server_host_key_algs",) * _HOST_KEY_LIST, ())
        return dict(server_version=version, server_host_keys=keys, **own)


def _server_options(sensor: int | None = None) -> dict[str, Any]:
    return dict(**_openssh(sensor), process_factory=_process, login_timeout=60,
                allow_scp=False, agent_forwarding=False, encoding="utf-8", errors="replace", keepalive_interval=0, window=WINDOW, line_editor=False)


async def serve_forwarded(reader: Any, writer: Any, ip: str, port: int, sensor: int) -> None:
    """An attacker connection that a sensor server passed on (sensors.py): the honeypot speaks SSH over it.

    The bytes of the forwarded channel are bridged into a socket pair; the SSH server runs on the other end."""
    try:
        options = _server_options(sensor)
    except Exception as exc:  # noqa: BLE001 - no host key (full disk): this connection only, the sensor stays
        if _state["error"] != f"sensor connections: {exc}":
            log.warning("SSH honeypot: no host key for sensor %s: %s", sensor, exc)
        _state["error"] = f"sensor connections: {exc}"
        writer.close()
        return
    if _state["error"].startswith("sensor connections: "):
        _state["error"] = ""
    a, b = socket.socketpair()
    task = asyncio.ensure_future(asyncssh.run_server(b, server_factory=lambda: HoneyServer(_state["shell"], ip, port, sensor), **options))
    lr, lw = await asyncio.open_connection(sock=a)

    async def pump(src, dst, close) -> None:
        try:
            while True:
                data = await src.read(65536)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
        except Exception:  # noqa: BLE001 - either side went away
            pass
        finally:
            try:
                close()
            except Exception:  # noqa: BLE001
                pass

    try:
        await asyncio.wait_for(asyncio.gather(pump(reader, lw, lw.write_eof), pump(lr, writer, writer.close)), AI_SESSION_SECONDS + 120)
    except asyncio.TimeoutError:
        pass
    finally:
        lw.close()
        task.cancel()
        try:
            conn = await task
            conn.close()
        except BaseException:  # noqa: BLE001 - cancelled or the handshake failed
            pass


async def reconfigure(port: int, shell: bool = False, ai: bool = False, world: Any = None) -> dict[str, Any]:
    """world: honeyworld.Options - the endless file system, typos, slow output, fake network and downloads."""
    global _server, _resumed
    from . import honeyworld

    port = int(port or 0)
    base = world or honeyworld.Options(questions=False)
    opts = honeyworld.Options(**{**base.__dict__, "questions": bool(ai)})
    if not shell:  # also when NovaShield stops: who is in the fake shell is stored and disconnected
        for s in [s for s in _SESSIONS.values() if s.logged_in]:
            _persist(s)
            if s.conn is not None:
                s.conn.abort()
        honeybox.stop()
    _state["opts"] = opts
    _state["ai"] = bool(shell and (opts.questions or opts.world))
    if _server is not None and (port != _state["port"] or shell != _state["shell"]):
        _server.close()
        _server = None
    _state.update(port=port, shell=bool(shell), line_echo=not (shell and opts.typos), error="")
    first, _resumed = not _resumed, True
    if first:  # after the start: who was let in before it
        try:
            for s, left in await asyncio.wrap_future(honeypot.submit(_waiting)):
                _touch_later(s, left)
        except Exception:  # noqa: BLE001
            log.exception("could not read the waiting honeypot sessions")
    if not _state["ai"]:  # nobody waits for a score any more
        for source in list(_grace):
            _score_now(source)
        await honeypot.settle()
    if first:  # last, so nothing here waits for it
        _tidy_up(_shrink())
    if port <= 0 or _server is not None:
        return status()
    try:
        _server = await asyncssh.create_server(lambda: HoneyServer(bool(shell)), host="", port=port, **_server_options())
        _follow_reboots()
        log.info("SSH honeypot listening on port %s (%s)", port, "fake shell" if shell else "credential capture")
    except Exception as exc:  # noqa: BLE001 - port in use, no host key ...: a decoy never keeps NovaShield from starting
        _state["error"] = str(getattr(exc, "strerror", None) or exc)
        log.warning("SSH honeypot on port %s failed: %s", port, exc)
    return status()


def _sync_version() -> None:
    """After the invented machine's reboot new connections meet its new OpenSSH (those open were cut by it)."""
    v = identity().ssh_version
    if _server is not None and v != _state.get("version"):
        if _state.get("version"):
            _server.update(**_openssh())
            log.info("SSH honeypot: the invented server rebooted, now %s", v)
        _state["version"] = v


def _until_reboot(every: float) -> float:
    """Seconds to wait for the next look: up to the invented reboot, so new connections meet the new OpenSSH from its
    first second on - and at most `every`."""
    try:
        now = time.time()
        return max(0.05, min(every, identity().next_boot(now) - now + 0.05))
    except Exception:  # noqa: BLE001 - a machine without a rhythm: the plain interval
        return every


def _follow_reboots(every: float = 60.0) -> None:
    global _version_task
    _state["version"] = identity().ssh_version
    if _version_task is not None and not _version_task.done():
        return

    async def loop() -> None:
        while _server is not None:
            await asyncio.sleep(_until_reboot(every))
            try:
                _sync_version()
            except Exception:  # noqa: BLE001 - never let this end the honeypot
                log.exception("SSH honeypot: version update failed")

    _version_task = asyncio.ensure_future(loop())


def status() -> dict[str, Any]:
    opts = _state["opts"]
    return {"port": _state["port"], "shell": _state["shell"], "ai": bool(_state["ai"] and opts and opts.questions),
            "world": [k for k in ("endless", "typos", "slow", "network", "downloads") if _state["ai"] and opts and getattr(opts, k)], "listening": _server is not None,
            "error": _state["error"] or (honeybox.problem() if _state["shell"] else ""), "active": _places.open["all"]}
