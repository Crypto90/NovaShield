# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Realtime protection: follow server logs over a persistent SSH session.

NovaShield keeps one SSH session per server running the stream script (through the gate on restricted
servers), or receives the same lines from a push agent. Attacks are scored and blocked within seconds
and the block is pushed to every protected server at once.
"""
from __future__ import annotations

import asyncio
import logging
import random
import re
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from itertools import count
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

from sqlalchemy import or_

from .db import session_scope
from .models import Host, utcnow
from .notify import notify
from .settings_store import all_settings
from .values import number
from . import alarms, botnet, gate, selfaddr, shield, traps

log = logging.getLogger("novashield.realtime")

WATCH_SCRIPT = (Path(__file__).parent / "scanner" / "watch.sh").read_text()
LIVE_SAMPLES = 360  # one hour of 10-second metrics

PRIVILEGED = "sudo|wheel|admin|root|docker|adm|lxd|incus-admin|disk|shadow"  # groups with the rights of root, or the way to them
# (program, what it says, severity, title). Each rule is about one program: sudo also logs the command that somebody typed.
ACCOUNT_RULES = [
    ("useradd", re.compile(r"new user: name=([^,\s]+), UID=0,"), "critical", "User {0} was given the rights of root (UID 0)"),
    ("useradd", re.compile(r"new user: name=([^,\s]+)"), "high", "New user account created: {0}"),
    ("useradd usermod", re.compile(rf"add '([^']+)' to (?:shadow )?group '({PRIVILEGED})'"), "high", "User {0} added to privileged group {1}"),
    ("gpasswd", re.compile(rf"user (\S+) added by \S+ to group ({PRIVILEGED})$"), "high", "User {0} added to privileged group {1}"),
    ("gpasswd", re.compile(rf"members of group ({PRIVILEGED}) set by \S+ to (\S+)"), "high", "Members of privileged group {0} are now {1}"),
    ("usermod", re.compile(r"change user '([^']+)' UID from '\d+' to '0'"), "critical", "User {0} was given the rights of root (UID 0)"),
    ("usermod", re.compile(r"change user '([^']+)' shell from '[^']*(?:nologin|false)' to '([^']+)(?<!nologin)(?<!false)'"), "medium", "Account {0} can sign in now (shell {1})"),
    ("useradd groupadd", re.compile(r"new group: name=([^,\s]+)"), "low", "New group created: {0}"),
    ("passwd chpasswd", re.compile(r"password changed for (\S+)"), "medium", "Password changed for {0}"),
    ("usermod", re.compile(r"change user '([^']+)' password"), "medium", "Password changed for {0}"),
    ("sudo", re.compile(r"^\s*(\S+) : (?:\d+ )?incorrect password attempts?"), "medium", "Failed sudo password for {0}"),
    ("sudo", re.compile(r"^\s*(\S+) : user NOT (?:in sudoers|authorized on host)"), "medium", "{0} tried sudo without the right to use it"),
    ("su", re.compile(r"^FAILED SU \(to (\S+)\) (\S+)"), "medium", "Failed su to {0} by {1}"),
]
# all that sudo-rs says about a wrong password (watch.sh)
SUDO_RS_RULE = ("sudo", re.compile(r"^pam_unix\(sudo[^)]*:auth\): authentication failure;.* ruser=(\S+)"), "medium", "Failed sudo password for {0}")
ACCOUNT_TAG = re.compile(r"(?:^|\s)(useradd|usermod|groupadd|gpasswd|passwd|chpasswd|sudo|su)(?:\[\d+\])?$")
CONNTRACK_FULL = "Connection tracking table full (possible DDoS)"
KERNEL_RULES = [
    (re.compile(r"Out of memory: Killed process \d+ \(([^)]+)\)"), "health", "high", "OOM killer terminated {0}"),
    (re.compile(r"(I/O error|EXT4-fs error|XFS .*error|Buffer I/O error|blk_update_request: .*error|nvme.*(timeout|reset))", re.I), "health", "critical", "Disk / filesystem errors"),
    (re.compile(r"(Hardware Error|Machine check events logged|mce: \[Hardware Error\])", re.I), "health", "critical", "Hardware error reported by the CPU"),
    (re.compile(r"(soft lockup|blocked for more than \d+ seconds)"), "health", "high", "Kernel lockup / hung task"),
    (re.compile(r"Possible SYN flooding on port (\d+)"), "attack_detected", "high", "SYN flood against port {0} (kernel is sending SYN cookies)"),
    (re.compile(r"nf_conntrack: table full"), "attack_detected", "high", CONNTRACK_FULL),
]
DISK = re.compile(r"\b(?:[shv]d[a-z]+|xvd[a-z]+|sata\d+|nvme\d+|mmcblk\d+|md\d+|dm-\d+)")  # the disk in a kernel message, without the partition


# Lines of one server waiting to be read. More than this arrives only when a web server is flooded (or the server floods
# NovaShield): then web lines are skipped - and counted - until NovaShield has caught up.
MAX_WAITING = 20000  # web lines, and separately all others
MAX_WAITING_CHARS = 16_000_000  # the same for their length
BATCH = 2000  # lines read at a time
# Characters kept of a line that has not ended yet. A web server that logs in JSON writes all headers of a request into one line:
# Caddy takes 1 MB of them and may need six characters for a byte. (shield.clip_line then shortens its fields)
MAX_PARTIAL = 8_000_000
MAX_CHARS_S, MAX_LINES_S = 8_000_000, 50_000  # per second; watch.sh itself manages about 20,000 lines
MAX_ALERTS = 10  # different alerts of one rule per batch; the others are reported as one
# Caddy's request, as it begins: what the server writes itself, before any text of the client
JSON_SOURCE = re.compile(r'"request": ?\{"remote_ip": ?"([^"]{1,60})"(?:, ?"remote_port": ?"\d*")?(?:, ?"client_ip": ?"([^"]{1,60})")?')


def request_source(line: str) -> str:
    """The address of a request in a web log, the same one shield.parse_web_line finds. "" for a WAF entry: the access log
    has a line about the same request."""
    if not line.startswith("{"):
        m = shield.WEB_DATE.search(line, 0, shield.LINE_MAX["web"])
        return (m and shield._clf_client(line[: m.start()])[0]) or ""
    m = None if line.startswith('{"transaction"') else JSON_SOURCE.search(line, 0, 1000)
    return (m and shield.valid_ip(m.group(2) or m.group(1))) or ""


class Backlog:
    """What a server has sent and nobody has read yet: web requests apart from everything else, both limited. Logins, account
    changes and opened traps do not wait behind a flood of requests. Skipped requests still count for floods."""

    def __init__(self) -> None:
        self.web: deque[str] = deque()
        self.other: deque[str] = deque()
        self.metrics: deque[str] = deque(maxlen=6)
        self.chars = {"web": 0, "other": 0}
        self.floods: Counter = Counter()  # source -> requests skipped
        self.skipped = 0

    def __len__(self) -> int:
        return len(self.web) + len(self.other)

    def add(self, line: str) -> None:
        if line.startswith("M "):
            self.metrics.append(shield.clip_line("metrics", line))
        elif line.startswith("W "):
            if not self._put("web", self.web, line):
                self.skipped += 1
                ip = request_source(line[2:])
                if ip and (ip in self.floods or len(self.floods) < MAX_WAITING):
                    self.floods[ip] += 1
        elif line and line not in ("H", "READY"):
            self.skipped += not self._put("other", self.other, line)

    def _put(self, name: str, queue: deque, line: str) -> bool:
        if len(queue) >= MAX_WAITING or self.chars[name] >= MAX_WAITING_CHARS:
            return False
        if name == "other" and line[2:3] != "{":  # web log and JSON lines get shorter fields, which takes longer: in the worker thread (_read)
            line = line[:2 + shield.LINE_MAX["app"]]
        self.chars[name] += len(line)
        queue.append(line)
        return True

    def _get(self, name: str, queue: deque) -> list[str]:
        lines = [queue.popleft() for _ in range(min(BATCH, len(queue)))]
        self.chars[name] -= sum(map(len, lines))
        return lines

    def take(self) -> tuple[list[str], Counter, int]:
        """(the next lines, requests skipped per source, number of lines skipped) since the last call."""
        lines = self._get("other", self.other) + self._get("web", self.web)
        floods, skipped = self.floods, self.skipped
        self.floods, self.skipped = Counter(), 0
        return lines, floods, skipped


class Window:
    """Events per source within five minutes, counted in steps of ten seconds (little memory whatever is sent). The time is that of
    the log line: lines may arrive late, many at once, and those of several logs not quite in order."""

    STEP, STEPS, MAX_KEYS = 10, 30, 50000

    def __init__(self) -> None:
        self.seen: dict[str, dict[int, float]] = {}

    def add(self, key: str, at: float, n: float = 1) -> float:
        """How many there were in the five minutes up to this one."""
        step = int(at // self.STEP)
        steps = self.seen.get(key)
        if steps is None and len(self.seen) >= self.MAX_KEYS:
            self.seen = {k: v for k, v in self.seen.items() if max(v) > step - self.STEPS}
            if len(self.seen) >= self.MAX_KEYS:
                self.seen.clear()
        if steps is None:
            steps = self.seen[key] = {}
        elif step not in steps and len(steps) >= 2 * self.STEPS:
            del steps[next(iter(steps))]  # the one that came first
        steps[step] = steps.get(step, 0) + n
        return sum(c for s, c in steps.items() if step - self.STEPS < s <= step)

    def clear(self, key: str) -> None:
        self.seen.pop(key, None)


class Overlap:
    """The live stream delivers what is logged from its beginning on, a report has a log since the position it was read to. The lines
    both of them have are recognised by what they say (line_key): every line counts once, whoever brings it first.

    What was logged before a stream began is only in the log. Until a report that was asked for later has read that (``open``), the
    lines of the stream do not move the stored positions: the report would leave out everything older."""

    MAX_LINES = 50_000
    KEEP_S = 120  # the stream is behind a report by seconds

    def __init__(self) -> None:
        self.open, self.began = False, 0.0
        self.streamed: Counter = Counter()  # while it is open: the lines of the stream ...
        self.newest: dict[str, float] = {}  # ... and how far they went
        self.reported: Counter = Counter()  # new lines of the last report: the stream may still bring them
        self.reported_at = 0.0

    def begin(self) -> None:
        """A stream begins now (or lines of it were lost)."""
        self.open, self.began = True, time.monotonic()

    def _close(self) -> None:
        self.open, self.streamed, self.newest = False, Counter(), {}

    def stream(self, keys: list[tuple[str, int]], read: dict[str, float]) -> None:
        """These lines of the stream, which reach up to ``read``, are counted now."""
        if self.open:
            self.streamed.update(keys)
            self.newest.update({k: max(v, self.newest.get(k, 0)) for k, v in read.items()})
            if len(self.streamed) > self.MAX_LINES:  # a flood: too much to compare
                self._close()

    def had(self, key: tuple[str, int]) -> bool:
        """Did the last report have this line of the stream?"""
        n = self.reported.get(key, 0)
        if n and time.monotonic() - self.reported_at < self.KEEP_S:
            self.reported[key] = n - 1
            return True
        return False

    def compare(self) -> tuple[Callable[..., bool], dict[str, deque]]:
        """For the lines of one report: (whether the stream has brought a line, the last ones it has not brought - by log)."""
        have, new = self.streamed.copy(), defaultdict(lambda: deque(maxlen=300))

        def brought(*line: Any) -> bool:
            key = line_key(*line)
            if have.get(key, 0):
                have[key] -= 1
                return True
            new[key[0]].append(key)
            return False
        return brought, new

    def report(self, new: dict[str, deque], read: dict[str, float], asked: float | None) -> dict[str, float]:
        """A report has these new lines and reaches up to ``read``. ``asked``: when it was asked for (an agent sends its own).
        Returns the positions to store."""
        if not self.began:
            return read  # there is no stream
        self.reported, self.reported_at = Counter(k for keys in new.values() for k in keys), time.monotonic()
        if self.open and (asked is None or asked >= self.began):
            read = {k: max(v, self.newest.get(k, 0)) for k, v in read.items()}
            self._close()
        return read


def line_key(kind: str, ev: Any, info: dict[str, Any] | None) -> tuple[str, int]:
    """(the log, what the line says about time, address and request or login). Not its text: a report shortens long lines, the
    stream only very long ones."""
    if info is not None:
        return "waf" if info.get("waf") else "web", hash((info["ts"], info["ip"], info["method"][:20], info["url"][:300]))
    return kind, hash((ev.ts, ev.ip, ev.kind, ev.user, ev.sample[:100]))


def _guarded(fn: Callable[..., Any], *args: Any, default: Any = None) -> Any:
    """One line that cannot be read is skipped - it never ends the stream or the request it came with."""
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001
        log.debug("log line skipped (%s): %s", getattr(fn, "__name__", ""), exc)
        return default


class Watcher:
    def __init__(self, host_id: int):
        self.host_id = host_id
        self.conn = None
        self.task: asyncio.Task | None = None
        self.connected_since: float | None = None
        self.last_error = ""
        self.lines = 0
        self.skipped = 0  # lines skipped since skipped_since, the last ones at skipped_at
        self.skipped_since = self.skipped_at = 0.0
        self.crowd = ("", 0.0)  # more new sources or events than NovaShield records one by one, or a first report that was too long: the note, and when
        self.requests = Window()
        self.rates = {kind: Window() for kind in shield.RATES}
        self.flood_flagged: dict[str, float] = {}
        self.access: dict = {"mode": "legacy"}
        self.metrics: deque = deque(maxlen=LIVE_SAMPLES)
        self.disks: list[dict] = []
        self.docker_parts = shield.DockerParts()
        self.push = False  # fed by a push agent instead of an SSH session
        self.last_push = 0.0
        self.lost_at = 0.0  # when an established live stream dropped
        self.probed = float("-inf")  # when a stream last began with a report
        self.reading = 0.0  # since when the lines of the current stream are judged (0: not yet)
        self.overlap = Overlap()
        self.ipv6_prefix = 64
        self.lost_reported = False
        self.scan_requested = False
        self.scan_ordered = 0.0  # when the agent was told to start the scan somebody asked for
        self.sent: dict[str, deque] = defaultdict(lambda: deque(maxlen=20))  # when the agent sent what counts for agent_routes.LIMITS
        self.scanned = float("-inf")  # its last scan at the usual interval (agent_routes.report)
        self.refused = ("", 0.0)  # the agent sends more reports than NovaShield evaluates: the note about it, and when

    @property
    def connected(self) -> bool:
        return self.conn is not None or (self.push and time.time() - self.last_push < 30)

    def start(self) -> None:
        self.task = asyncio.get_running_loop().create_task(self._run())

    def stop(self) -> None:
        if self.task:
            self.task.cancel()

    async def _run(self) -> None:
        from . import engine

        backoff, followed = 5, 0.0  # followed: for how many seconds the last stream was read
        while True:
            self.reading = 0.0
            try:
                self.conn = await engine.open_host(self.host_id, "realtime")
                self.connected_since = time.time()
                self.last_error = ""
                backoff = 5
                if self.lost_reported:
                    name, self.lost_reported = self._name(), False
                    notify("host_up", "low", f"Live monitoring of {name} is back", "The realtime stream reconnected.", host=name,
                           dedup_key=f"stream-back:{self.host_id}:{int(time.time() // 600)}", link_path=f"/#/hosts/{self.host_id}")
                self.lost_at = 0.0
                await self._stream(followed > 30 or time.monotonic() - self.probed > 60)  # no report every time while it breaks right away
            except asyncio.CancelledError:
                break
            except Exception as exc:  # noqa: BLE001
                self.last_error = str(exc)[:300]
                log.debug("watcher %s: %s", self.host_id, exc)
            finally:
                followed = time.monotonic() - self.reading if self.reading else followed
                was = self.connected_since
                conn, self.conn, self.connected_since = self.conn, None, None
                if was:
                    self.lost_at = time.time()
                if conn:
                    try:
                        await conn.close()
                    except Exception:  # noqa: BLE001
                        pass
            if self.lost_at and time.time() - self.lost_at > 180 and not self.lost_reported:
                self._report_lost()
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 300)

    def _name(self) -> str:
        with session_scope() as db:
            host = db.get(Host, self.host_id)
            return host.name if host else f"#{self.host_id}"

    def _report_lost(self) -> None:
        """The live stream has been down for minutes: realtime detection and 10-second health are blind there."""
        self.lost_reported, name = True, self._name()
        notify("host_down", "medium", f"Live monitoring of {name} lost",
               f"The realtime log and health stream from {name} has been down for more than 3 minutes "
               f"({self.last_error or 'connection closed'}). Attacks and health problems there are only seen at the next "
               "probe. NovaShield keeps reconnecting.", host=name, dedup_key=f"stream-lost:{self.host_id}",
               link_path=f"/#/hosts/{self.host_id}")

    async def _stream(self, probe: bool = False) -> None:
        """Follow the logs. ``probe``: what arrives waits until a report about what was logged before is read (engine.probe_first)."""
        from . import engine

        self.access, positions = self._stored()
        if self.access.get("mode") == "gate":
            cmd, payload = gate.cmd("watch"), ""
        else:
            cmd, payload = self.conn.wrap(WATCH_SCRIPT, privileged=True)
        proc = await self.conn.conn.create_process(cmd, encoding="utf-8", errors="replace")
        if payload:
            proc.stdin.write(payload)
        proc.stdin.write_eof()
        self.overlap.begin()
        backlog = Backlog()
        heard = time.monotonic()
        # asyncssh keeps what a paused channel receives without a limit: only a pause of the connection makes a server wait
        transport = getattr(self.conn.conn, "_transport", None)

        async def reader() -> None:
            """Always reads on, so what a flooded server sends is up to date - up to a rate no web log of its own reaches."""
            nonlocal heard
            rest, debt = "", 0.0
            while chunk := await proc.stdout.read(1 << 20):
                now = time.monotonic()
                debt, heard = max(0.0, debt - (now - heard)), now
                first, *lines = chunk.split("\n")
                rest += first[:max(0, MAX_PARTIAL - len(rest))]  # a very long line arrives in many pieces
                for line in lines:
                    backlog.add(rest.strip("\r"))
                    rest = line[:MAX_PARTIAL]
                debt += max(len(chunk) / MAX_CHARS_S, len(lines) / MAX_LINES_S)
                if debt > 0.1 and transport is not None:
                    transport.pause_reading()
                    try:
                        await asyncio.sleep(debt)
                    finally:
                        transport.resume_reading()

        async def evaluate(lines: list[str], floods: Counter, skipped: int, counted: dict | None = None) -> None:
            try:
                await asyncio.to_thread(self._process, lines, floods, skipped, counted)  # parsing and scoring never block the event loop
            except Exception as exc:  # noqa: BLE001 - e.g. the database was busy: the stream goes on, and the next report has these lines
                self.overlap.begin()
                self.last_error = f"log lines not evaluated: {exc}"[:300]
                log.warning("log lines of host %s not evaluated: %s", self.host_id, exc)

        rtask = asyncio.get_running_loop().create_task(reader())
        try:
            waited: list[tuple] = []
            if probe:
                note = await engine.probe_first(self.host_id, self.conn)
                self.probed = time.monotonic()
                if note:
                    self.crowd = (note, time.time())
                while len(backlog) or backlog.skipped:
                    waited.append(backlog.take())
            self.reading = time.monotonic()
            counted = {k: (positions.get(k, 0.0), now) for k, now in self._stored()[1].items()} if waited else {}  # the report had these lines
            for part in waited:
                await evaluate(*part, counted)
            last = 0.0
            while True:
                ended = rtask.done()
                for _ in range(len(backlog.metrics)):
                    await asyncio.to_thread(self._metrics, backlog.metrics.popleft())
                if len(backlog) and (ended or time.monotonic() - last >= 2 or len(backlog) >= BATCH):
                    await evaluate(*backlog.take())
                    last = time.monotonic()
                elif ended:
                    rtask.result()
                    raise ConnectionError("log stream ended")
                elif time.monotonic() - heard > 90:
                    raise ConnectionError("no heartbeat for 90s")
                else:
                    await asyncio.sleep(0.5)
        finally:
            rtask.cancel()
            proc.close()

    def _stored(self) -> tuple[dict, dict[str, float]]:
        """(how NovaShield may act on the server, how far each of its logs has been read)"""
        from . import engine

        with session_scope() as db:
            host = db.get(Host, self.host_id)
            if host is None:
                return {"mode": "legacy"}, {}
            return engine.access_of(host), {k: float((host.log_cursors or {}).get(k, 0) or 0) for k in ("ssh", "web", "waf", "app")}

    def _process(self, lines: list[str], floods: Counter | None = None, skipped: int = 0, counted: dict | None = None, each: float = 1) -> None:
        """Read, score and decide (in a worker thread). An error is raised only while nothing of these lines has been stored.
        ``counted``: the part of each log that a report has already counted; its lines are skipped. ``each``: the web requests are
        a selection, one stands for so many."""
        self.lines += len(lines) + skipped
        if skipped:
            self._skipped(skipped)
        with shield.host_turn(self.host_id):
            self._read(lines, floods or Counter(), counted or {}, each)

    def _skipped(self, n: int) -> None:
        now = time.time()
        if now - self.skipped_at > 3600:
            self.skipped, self.skipped_since = 0, now
            with session_scope() as db:
                host = db.get(Host, self.host_id)
                name = host.name if host else f"#{self.host_id}"
            notify("attack_detected", "medium", f"{name} reports more than NovaShield can read",
                   "Part of its log lines is skipped in the live stream - web requests first, and they still count as floods. The "
                   "server's page shows how much was skipped.", host=name,
                   dedup_key=f"skipped:{self.host_id}", link_path=f"/#/hosts/{self.host_id}")
        self.skipped += n
        self.skipped_at = now

    def _read(self, lines: list[str], floods: Counter, counted: dict[str, tuple[float, float]], each: float) -> None:
        now = last = utcnow()
        read, keys = {}, []  # how far the lines counted here reach in each log, and which ones they are

        def seen(dated: bool, ts: datetime, *line: Any) -> bool:
            """Has a report counted this line already? One without a time is always new, and moves no position."""
            if not dated:
                return False
            key, stamp = line_key(*line), shield._epoch(ts)
            source, (before, upto) = key[0], counted.get(key[0], (0.0, 0.0))
            if before < stamp <= upto or self.overlap.had(key):
                return True
            keys.append(key)
            read[source] = max(read.get(source, 0.0), stamp)
            return False
        ssh_lines, web_lines, app_lines, other, people, trap_lines = [], [], [], [], [], []
        for l in lines:
            body = shield.clip_line(l[:1], l[2:])
            if l.startswith("S "):
                (ssh_lines if re.search(r"\bsshd(-session|-auth)?\[", body) else other).append(body)
            elif l.startswith("W "):
                web_lines.append(body)
            elif l.startswith("A "):  # logins of self-hosted services (mail, Proxmox, Nextcloud ...)
                if not self.docker_parts.continues(body):
                    app_lines.append(body)
            elif l.startswith("P "):  # su, sudo and passwd of an account of the server
                people.append(body)
            elif l.startswith("T "):  # a fake secret file was opened on the server
                trap_lines.append(body)
        with session_scope() as db:
            host = db.get(Host, self.host_id)
            if host is None:
                return
            settings = all_settings(db)
            self.ipv6_prefix = shield.ipv6_prefix(settings)
            tz = (host.facts or {}).get("tz", "+0000")
            trap = traps.Lookup(db, host)
            events = []
            for l in ssh_lines:
                ev = _guarded(shield.parse_ssh_line, l, tz, now)
                if ev and seen(ev.dated, ev.ts, "ssh", ev, None):
                    continue
                events += [e for e in (ev, _guarded(trap.line, ev, l, "SSH login")) if e]
            flood = int(settings.get("shield_web_flood_requests", 1500) or 1500)
            own_request = selfaddr.own_requests(db, host)
            for l in web_lines:
                ev, info = _guarded(shield.parse_web_line, l, now, tz, default=(None, None))
                if not info or seen(info["dated"], info["ts"], "web", ev, info):
                    continue
                if info.get("ua") and own_request(info["ip"], info["ts"], info["ua"], info["url"], info["method"]):  # NovaShield's own scan and tests
                    continue
                if ev:
                    events.append(ev)
                if not info.get("waf"):  # the access log line of the same request already counts for rate limits
                    hit = _guarded(trap.web, info)
                    if hit:
                        events.append(hit)
                    last = info["ts"]
                    events += self._rate(info, flood, each)
                    botnet.observe(self.host_id, info)  # cross-address statistics (distributed scrapers)
            for ip, n in floods.items():
                events += self._flood(ip, n, last, flood)
            for l in app_lines:
                ev = _guarded(shield.parse_app_line, l, tz, now)
                if ev and not seen(ev.dated, ev.ts, "app", ev, None):
                    events += [e for e in (ev, _guarded(trap.line, ev, l, "login to a service")) if e]
            cur = host.log_cursors or {}
            marks = {} if self.overlap.open else {k: max(float(cur.get(k, 0) or 0), v) for k, v in read.items()}
            for l in trap_lines[:100]:
                traps.read_line(db, host, l, now)
            res = shield.ingest(db, host, events, settings, now, marks)
            db.commit()  # the lines are counted now: nothing below may make an agent send them again
            self.overlap.stream(keys, read)
            name = host.name
            newly: list = []
            try:
                if web_lines:
                    botnet.check(db, host, settings, now)  # at most every 30 s per server
                db.commit()
                newly = shield.evaluate(db, settings, res.touched)
                db.commit()
            except Exception:  # noqa: BLE001 - what is missing here is decided at the scheduler's next run
                db.rollback()
                log.exception("evaluation of %s failed", name)
        if res.skipped:
            _guarded(self._skipped, res.skipped)
        if res.crowd():
            self.crowd = (res.crowd(), time.time())
        if newly:
            _guarded(broadcast_block, [t.ip for t in newly])
        said: dict[str, set[str]] = defaultdict(set)
        for body in other:
            _guarded(self._alert, name, body, said)
        for body in people:
            _guarded(self._alert, name, body, said, True)
        _guarded(self._more_alerts, name, said)

    def _metrics(self, line: str) -> None:
        """A 10-second health sample from the server: keep it and evaluate the alarms right away."""
        sample = parse_metrics(line)
        if sample is None:
            return
        self.metrics.append(sample)
        self.disks = sample.disks
        try:
            with session_scope() as db:
                host = db.get(Host, self.host_id)
                if host is None:
                    return
                sample.disk_pct = alarms.fullest(host, alarms.all_disks(host, sample.disks))  # drives without alarm stay out of "fullest disk"
                if alarms.awaiting_first_scan(db, host):
                    return
                alarms.evaluate(db, host, {"disks": sample.disks, "conntrack": sample.conntrack}, all_settings(db), samples=list(self.metrics),
                                parts=alarms.LIVE_PARTS)
        except Exception as exc:  # noqa: BLE001 - a bad sample must not end the stream
            log.debug("live alarms for %s: %s", self.host_id, exc)

    def live(self) -> dict:
        pts = [{"t": s.ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "cpu": s.cpu_pct, "mem": s.mem_pct, "swap": s.swap_pct,
                "load": s.load1, "disk": s.disk_pct, "conntrack": s.conntrack and s.conntrack["pct"]} for s in list(self.metrics)]
        return {"connected": self.connected, "points": pts, "disks": self.disks, "agent": self.push,
                "cpus": self.metrics[-1].cpu_count if self.metrics else None}

    def _key(self, ip: str) -> str:
        return shield.threat_key(ip, {"shield_ipv6_prefix": self.ipv6_prefix})[0]  # IPv6 requests count per /64

    def _flood(self, ip: str, n: float, at: datetime, limit: int) -> list[shield.LogEvent]:
        key, ts = self._key(ip), shield._epoch(at)
        total = self.requests.add(key, ts, n)
        if total < limit or abs(ts - self.flood_flagged.get(key, 0)) <= 300:
            return []
        if len(self.flood_flagged) > 10000:
            self.flood_flagged = {k: v for k, v in self.flood_flagged.items() if ts - v < 300}
        self.flood_flagged[key] = ts
        return [shield.LogEvent(at, key, "web_flood", f"{total:.0f} requests in 300s")]

    def _rate(self, info: dict, flood: int, each: float) -> list[shield.LogEvent]:
        """Floods, bursts of refused requests and rejected logins of one source - the same limits as shield.aggregate_web. The time is
        that of the log line (of arrival, if it has none): after an outage the lines of hours arrive at once."""
        out = self._flood(info["ip"], each, info["ts"], flood)
        kind = shield.rate_kind(info)
        if kind:
            key, (limit, what) = self._key(info["ip"]), shield.RATES[kind]
            n = self.rates[kind].add(key, shield._epoch(info["ts"]))
            if n >= limit:
                self.rates[kind].clear(key)
                out.append(shield.LogEvent(info["ts"], key, kind, f"{n} {what}", extra={"count": n}))
        return out

    def _alert(self, host_name: str, body: str, said: dict[str, set[str]], anyone: bool = False) -> None:
        """Report what a line of the system log says about accounts or the kernel. said: the alerts of these lines so far, per rule -
        a repeated line adds nothing, and no rule takes the place of another one. anyone: every account of the server can write
        such a line, so only what it may be about counts: su, sudo and passwd."""
        # rules only apply to lines of the program they describe (the tag before ": "), never to text anywhere
        tag, _, text = body.partition(": ")
        program = m[1] if (m := ACCOUNT_TAG.search(tag)) else ""
        if program in ("su", "sudo", "passwd") or program and not anyone:
            rules = [(rx, "account", sev, tmpl) for progs, rx, sev, tmpl in [*ACCOUNT_RULES, *([SUDO_RS_RULE] if anyone else [])] if program in progs.split()]
            body = re.sub(r"( ; COMMAND=\S+).*", r"\1", body)  # what follows it may be a secret
        elif not anyone and (tag.endswith(" kernel") or tag == "kernel"):
            rules = KERNEL_RULES
        else:
            return
        for rx, event, sev, tmpl in rules:
            m = rx.search(text)
            if m:
                what = tmpl.format(*m.groups())
                if tmpl.startswith("Disk") and (disk := DISK.search(body)):
                    what += f" ({disk[0]})"
                key = f"{'acct' if event == 'account' else 'kern'}:{self.host_id}:{what}"  # another account, program or disk is news
                if key not in said[tmpl]:
                    said[tmpl].add(key)
                    if len(said[tmpl]) <= MAX_ALERTS:
                        advice = f"{alarms.CONNTRACK_HELP}\n" if tmpl == CONNTRACK_FULL else ""
                        notify(event, sev, f"{what} on {host_name}", advice + body[:300], host=host_name, dedup_key=key,
                               link_path=f"/#/hosts/{self.host_id}")
                return

    def _more_alerts(self, host_name: str, said: dict[str, set[str]]) -> None:
        for event, sev, tmpl in dict.fromkeys([("account", *r[2:]) for r in ACCOUNT_RULES] + [r[1:] for r in KERNEL_RULES]):
            n = len(said[tmpl])
            if n > MAX_ALERTS:
                notify(event, sev, f"{n - MAX_ALERTS} more on {host_name}: {tmpl.format('...', '...')}",
                       f"The log of {host_name} names {n} of them at once; the first {MAX_ALERTS} were reported one by one.", host=host_name,
                       dedup_key=f"more:{self.host_id}:{tmpl}", link_path=f"/#/hosts/{self.host_id}")


_watchers: dict[int, Watcher] = {}
_sync_requested = False


def reconcile() -> None:
    """Start/stop watchers to match enabled Linux hosts and the global setting."""
    with session_scope() as db:
        enabled = bool(all_settings(db).get("realtime_enabled", True))
        hosts = db.query(Host).filter(Host.enabled.is_(True), Host.kind == "linux").all()
        wanted = {h.id for h in hosts if h.status != "hostkey_mismatch" and h.host_key
                  and ((h.options or {}).get("access") or {}).get("mode") != "agent"} if enabled else set()
        agents = {h.id for h in hosts if ((h.options or {}).get("access") or {}).get("mode") == "agent"}
    for hid in list(_watchers):
        if hid not in wanted and not (_watchers[hid].push and hid in agents):
            _watchers.pop(hid).stop()
    for hid in wanted:
        if hid not in _watchers or _watchers[hid].push:
            w = Watcher(hid)
            _watchers[hid] = w
            w.start()


def forget(host_id: int) -> None:
    botnet.forget(host_id)
    from . import engine, sensors

    engine.agent_shields.pop(host_id, None)
    _shield_cache.pop(host_id, None)  # (the next new server can get the same number)
    sensors.restart(host_id)  # a deleted or changed server stops being a sensor
    w = _watchers.pop(host_id, None)
    if w:
        w.stop()


def stop_all() -> None:
    for w in _watchers.values():
        w.stop()
    _watchers.clear()


def status() -> dict[int, dict]:
    return {hid: {"connected": w.connected, "since": w.connected_since or (w.last_push if w.push else None), "lines": w.lines,
                  "error": w.last_error, "live_metrics": live_fresh(hid), "agent": w.push} for hid, w in _watchers.items()}


def skipped_note(host_id: int) -> str:
    """What the live stream had to leave out within the last hour, for the server's page."""
    w, out = _watchers.get(host_id), []
    if w is not None and time.time() - w.skipped_at <= 3600:
        since = datetime.fromtimestamp(w.skipped_since, timezone.utc)
        out.append(f"The server logs more than NovaShield can read live: {w.skipped:,} log entries skipped since {since:%H:%M} UTC "
                   "(skipped requests still count as floods).")
    out += [note for note, at in (w.crowd, w.refused) if note and time.time() - at <= 3600] if w is not None else []
    return " ".join(out)


def parse_metrics(line: str):
    """`M <epoch> <load1> <cpus> <cpu%> <mem%> <swap%>|conntrack <connections>/<limit>|<fs> <use%> <mount>|...` -> sample (None if malformed)."""
    from .scanner.parse import conntrack, parse_df

    head, _, rest = line[2:].partition("|")
    parts = head.split()
    if len(parts) != 6:
        return None
    load, cpus = number(parts[1], 0, 1e6, None), number(parts[2], 0, 65536, None)
    if load is None or cpus is None:
        return None
    df, table = [], None
    if rest.startswith("conntrack "):  # only as the first one: what follows are names of the server's mounts
        first, _, rest = rest.partition("|")
        table = conntrack(first[10:])
    for item in (rest.split("|", 200)[:200] if rest else []):
        bits = item.split(" ", 2)
        if len(bits) == 3:
            df.append(f"{bits[0]} 0 0 0 {bits[1]} {bits[2]}")
    disks = [{"mount": d["mount"], "pct": d["pct"], "fs": d["fs"]} for d in parse_df(df) if number(d["pct"], 0, 100, None) is not None]
    cpu, mem, swap = (None if v is None else round(min(100.0, v), 1)  # below 0: not measured
                      for v in (number(x, 0, 1e6, None) for x in parts[3:]))
    return SimpleNamespace(ts=utcnow(), load1=load, cpu_count=max(1, int(cpus)), cpu_pct=cpu, mem_pct=mem,
                           swap_pct=swap, disk_pct=max([d["pct"] for d in disks] or [0]), disks=disks, conntrack=table)


def overlap(host_id: int) -> Overlap:
    w = _watchers.get(host_id)
    return w.overlap if w else Overlap()


def live(host_id: int) -> dict:
    w = _watchers.get(host_id)
    return w.live() if w else {"connected": False, "points": [], "disks": [], "cpus": None}


def live_fresh(host_id: int, seconds: float = 60) -> bool:
    """True while the server streams health metrics (the probe then leaves CPU/memory/swap/load alarms to the stream)."""
    w = _watchers.get(host_id)
    return bool(w and w.connected and w.metrics and (utcnow() - w.metrics[-1].ts).total_seconds() < seconds)


# --------------------------------------------------------------------------- push agents

_shield_gen = 0  # bumped on every block/unblock so agents fetch the new list within seconds
_shield_cache: dict[int, tuple[float, int, str]] = {}  # host -> (time, generation, hash)


def agent_watcher(host_id: int) -> Watcher:
    w = _watchers.get(host_id)
    if w is None or not w.push:
        if w is not None:
            w.stop()
        w = Watcher(host_id)
        w.push = True
        w.access = {"mode": "agent"}
        _watchers[host_id] = w
    return w


def agent_push(host_id: int, text: str) -> dict:
    """Lines a push agent sent (log lines, 10-second metrics). Returns what the agent should do next.

    The agent sends the same lines again when the request fails - so it only fails while none of them has been counted."""
    w = agent_watcher(host_id)
    first = time.time() - w.last_push > 120
    w.last_push = time.time()
    if first:  # the agent or its server may have been started again, or it had to leave lines out: its next report has them
        w.overlap.begin()
    backlog, lines = Backlog(), shield.split_lines(text)
    web = sum(l.startswith("W ") for l in lines)
    each = max(1.0, web / MAX_WAITING)
    # Too many requests for one turn: a selection from the whole time they cover. Exactly as many as fit - the backlog turns away
    # what is too much, and that is always the end.
    chosen, nth = set(random.sample(range(web), min(web, MAX_WAITING))), count()
    for line in lines:
        if line.startswith("W ") and next(nth) not in chosen:
            backlog.skipped += 1
        else:
            backlog.add(line)
    for line in backlog.metrics:
        w._metrics(line)
    counted = False
    while len(backlog) or backlog.skipped:
        try:
            w._process(*backlog.take(), each=each)
            counted = True
        except Exception as exc:  # noqa: BLE001
            if not counted:
                raise
            log.warning("log lines of host %s not evaluated: %s", host_id, exc)
    out = {"scan": 1 if w.scan_requested else 0, "hello": 1 if first else 0}
    if w.scan_requested:
        w.scan_requested, w.scan_ordered = False, time.time()
    try:
        out.update(_agent_orders(host_id))
    except Exception:  # noqa: BLE001 - the agent keeps what it has and asks again in a few seconds
        log.exception("answer to the agent of host %s is incomplete", host_id)
    return out


def _agent_orders(host_id: int) -> dict:
    """What a push agent needs to know: which blocklist to load, a newer gate, how often to report."""
    from . import engine

    with session_scope() as db:
        host = db.get(Host, host_id)
        settings = all_settings(db)
        if host is not None and host.status in ("offline", "unknown", "error"):
            if host.status == "offline":
                notify("host_up", "low", f"{host.name} is reporting again", "The NovaShield agent is back.", host=host.name,
                       dedup_key=f"up:{host_id}", link_path=f"/#/hosts/{host_id}")
            host.status, host.status_detail, host.last_seen = "online", "", utcnow()
        elif host is not None:
            host.last_seen = utcnow()
    cached = _shield_cache.get(host_id)
    if cached and cached[1] == _shield_gen and time.time() - cached[0] < 30:
        shield_hash = cached[2]
    else:
        shield_hash = engine.agent_shield(host_id)[0]
        _shield_cache[host_id] = (time.time(), _shield_gen, shield_hash)
    acc = engine.access_of_id(host_id)
    # a newer signed gate release for this agent: its own gate checks the signature before installing anything
    update = 1 if acc.get("version") and acc.get("version") != gate.version() and engine.signed_update_possible(acc) else 0
    return {"shield": shield_hash, "update": update, "probe_s": int(settings.get("probe_interval_minutes", 5)) * 60,
            "scan_s": scan_minutes(settings) * 60}


def scan_minutes(settings: dict) -> int:
    """How often an agent makes a scan by itself."""
    return max(15, int(settings.get("scan_interval_minutes", 360)))


def request_scan(host_id: int) -> None:
    from . import engine

    engine.external_asked.add(host_id)
    agent_watcher(host_id).scan_requested = True


def scan_asked(host_id: int) -> bool:
    """Is the scan somebody asked for still to come? (The agent has an hour for it.)"""
    w = _watchers.get(host_id)
    return w is not None and time.time() - w.scan_ordered < 3600


def report_refused(host_id: int, what: str, limit: str) -> None:
    agent_watcher(host_id).refused = (f"The agent of this server sends more {what} than NovaShield evaluates ({limit}): the last ones "
                                      "were refused.", time.time())


def agent_alive(host_id: int, seconds: float = 120) -> bool:
    w = _watchers.get(host_id)
    return bool(w and w.push and time.time() - w.last_push < seconds)


def broadcast_block(ips: list[str], seconds: int = 3600) -> None:
    """Push new blocks to every protected server immediately (full sync follows)."""
    global _sync_requested, _shield_gen
    _sync_requested = True
    _shield_gen += 1
    if not ips:
        return
    # a server whose last sync failed or was refused still has the rules it confirmed before (shield_hash) - without any its gate refuses
    loaded = or_(Host.shield_status == "active", Host.shield_hash != "")
    with session_scope() as db:
        shielded = {i for i, in db.query(Host.id).filter(Host.shield_enabled.is_(True), loaded).all()}
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:  # a worker thread (push agent lines): hand the pushes to the event loop
        from . import notify as notify_mod

        main = notify_mod._loop
        if main is not None and not main.is_closed():
            main.call_soon_threadsafe(_start_pushes, shielded, list(ips), seconds)
        return
    _start_pushes(shielded, list(ips), seconds, loop)


def _start_pushes(shielded: set[int], ips: list[str], seconds: int, loop: asyncio.AbstractEventLoop | None = None) -> None:
    loop = loop or asyncio.get_running_loop()
    for hid, w in list(_watchers.items()):
        if hid in shielded and w.conn is not None and gate.allows(w.access, "block"):
            loop.create_task(_push(w, ips, seconds))


async def _push(w: Watcher, ips: list[str], seconds: int) -> None:
    from .netutil import clean_ip

    ips = [c for c in (clean_ip(i) for i in ips) if c]  # canonical addresses only
    try:
        for i in range(0, len(ips), 200):
            chunk = ips[i:i + 200]
            if w.access.get("mode") == "gate":
                r = await w.conn.run(gate.cmd("block", int(seconds), *chunk), timeout=20)
            else:  # legacy: the same validated gate command from a temporary copy - data, never a shell line
                r = await w.conn.run_script(gate.local_script(["block", str(int(seconds)), *chunk]), privileged=True, timeout=20)
            if r.exit_status != 0:  # the next sync of the blocklist brings them
                log.debug("realtime push to %s refused (%s): %s", w.host_id, r.exit_status, (r.stdout + r.stderr).strip()[-200:])
    except Exception as exc:  # noqa: BLE001
        log.debug("realtime push to %s failed: %s", w.host_id, exc)


def take_sync_request() -> bool:
    global _sync_requested
    r, _sync_requested = _sync_requested, False
    return r
