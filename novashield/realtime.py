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
import re
import time
from collections import defaultdict, deque
from datetime import timezone
from pathlib import Path
from types import SimpleNamespace

from .db import session_scope
from .models import Host, utcnow
from .notify import notify
from .settings_store import all_settings
from . import alarms, botnet, gate, selfaddr, shield, traps

log = logging.getLogger("novashield.realtime")

WATCH_SCRIPT = (Path(__file__).parent / "scanner" / "watch.sh").read_text()
LIVE_SAMPLES = 360  # one hour of 10-second metrics

ACCOUNT_RULES = [
    (re.compile(r"new user: name=([^,\s]+)"), "high", "New user account created: {0}"),
    (re.compile(r"add '([^']+)' to (?:shadow )?group '(sudo|wheel|admin|root|docker|adm|lxd)'"), "high", "User {0} added to privileged group {1}"),
    (re.compile(r"new group: name=([^,\s]+)"), "low", "New group created: {0}"),
    (re.compile(r"password changed for (\S+)"), "medium", "Password changed for {0}"),
    (re.compile(r"sudo:\s+(\S+) : (?:\d+ )?incorrect password attempts?"), "medium", "Failed sudo password for {0}"),
    (re.compile(r"FAILED SU \(to (\S+)\) (\S+)"), "medium", "Failed su to {0} by {1}"),
]
ACCOUNT_TAG = re.compile(r"(?:^|\s)(?:useradd|usermod|groupadd|gpasswd|passwd|chpasswd|sudo|su)(?:\[\d+\])?$")
KERNEL_RULES = [
    (re.compile(r"Out of memory: Killed process \d+ \(([^)]+)\)"), "health", "high", "OOM killer terminated {0}"),
    (re.compile(r"(I/O error|EXT4-fs error|XFS .*error|Buffer I/O error|blk_update_request: .*error|nvme.*(timeout|reset))", re.I), "health", "critical", "Disk / filesystem errors"),
    (re.compile(r"(Hardware Error|Machine check events logged|mce: \[Hardware Error\])", re.I), "health", "critical", "Hardware error reported by the CPU"),
    (re.compile(r"(soft lockup|blocked for more than \d+ seconds)"), "health", "high", "Kernel lockup / hung task"),
    (re.compile(r"Possible SYN flooding on port (\d+)"), "attack_detected", "high", "SYN flood against port {0} (kernel is sending SYN cookies)"),
    (re.compile(r"nf_conntrack: table full"), "attack_detected", "high", "Connection tracking table full (possible DDoS)"),
]


class Watcher:
    def __init__(self, host_id: int):
        self.host_id = host_id
        self.conn = None
        self.task: asyncio.Task | None = None
        self.connected_since: float | None = None
        self.last_error = ""
        self.lines = 0
        self.req: dict[str, deque] = defaultdict(deque)
        self.r404: dict[str, deque] = defaultdict(deque)
        self.flood_flagged: dict[str, float] = {}
        self.access: dict = {"mode": "legacy"}
        self.metrics: deque = deque(maxlen=LIVE_SAMPLES)
        self.disks: list[dict] = []
        self.push = False  # fed by a push agent instead of an SSH session
        self.last_push = 0.0
        self.lost_at = 0.0  # when an established live stream dropped
        self.ipv6_prefix = 64
        self.lost_reported = False
        self.scan_requested = False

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

        backoff = 5
        while True:
            try:
                self.conn = await engine.open_host(self.host_id, "realtime")
                self.connected_since = time.time()
                self.last_error = ""
                backoff = 5
                if self.lost_reported:
                    self.lost_reported = False
                    notify("host_up", "low", f"Live monitoring of host #{self.host_id} is back", "The realtime stream reconnected.",
                           dedup_key=f"stream-back:{self.host_id}:{int(time.time() // 600)}", link_path=f"/#/hosts/{self.host_id}")
                self.lost_at = 0.0
                await self._stream()
            except asyncio.CancelledError:
                break
            except Exception as exc:  # noqa: BLE001
                self.last_error = str(exc)[:300]
                log.debug("watcher %s: %s", self.host_id, exc)
            finally:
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

    def _report_lost(self) -> None:
        """The live stream has been down for minutes: realtime detection and 10-second health are blind there."""
        self.lost_reported = True
        with session_scope() as db:
            host = db.get(Host, self.host_id)
            name = host.name if host else f"#{self.host_id}"
        notify("host_down", "medium", f"Live monitoring of {name} lost",
               f"The realtime log and health stream from {name} has been down for more than 3 minutes "
               f"({self.last_error or 'connection closed'}). Attacks and health problems there are only seen at the next "
               "probe. NovaShield keeps reconnecting.", host=name, dedup_key=f"stream-lost:{self.host_id}",
               link_path=f"/#/hosts/{self.host_id}")

    async def _stream(self) -> None:
        from . import engine

        with session_scope() as db:
            host = db.get(Host, self.host_id)
            self.access = engine.access_of(host) if host else {"mode": "legacy"}
        if self.access.get("mode") == "gate":
            cmd, payload = gate.cmd("watch"), ""
        else:
            cmd, payload = self.conn.wrap(WATCH_SCRIPT, privileged=True)
        proc = await self.conn.conn.create_process(cmd, encoding="utf-8", errors="replace")
        if payload:
            proc.stdin.write(payload)
        proc.stdin.write_eof()
        queue: asyncio.Queue = asyncio.Queue()

        async def reader() -> None:
            async for line in proc.stdout:
                await queue.put(line.rstrip("\n"))
            await queue.put(None)

        rtask = asyncio.get_running_loop().create_task(reader())
        try:
            batch: list[str] = []
            last = last_seen = time.monotonic()
            while True:
                try:
                    line = await asyncio.wait_for(queue.get(), timeout=2)
                except asyncio.TimeoutError:
                    line = ""
                if line is None:
                    raise ConnectionError("log stream ended")
                if line:
                    last_seen = time.monotonic()
                    if line.startswith("M "):
                        self._metrics(line)
                    elif line not in ("H", "READY"):
                        batch.append(line)
                elif time.monotonic() - last_seen > 90:
                    raise ConnectionError("no heartbeat for 90s")
                if batch and (time.monotonic() - last >= 2 or len(batch) >= 2000):
                    self.lines += len(batch)
                    await asyncio.to_thread(self._process, batch)  # parsing and scoring never block the event loop
                    batch, last = [], time.monotonic()
        finally:
            rtask.cancel()
            proc.close()

    def _process(self, lines: list[str]) -> None:
        now = utcnow()
        ssh_lines, web_lines, app_lines, other, trap_lines = [], [], [], [], []
        for l in lines:
            if l.startswith("S "):
                body = l[2:]
                (ssh_lines if re.search(r"\bsshd(-session|-auth)?\[", body) else other).append(body)
            elif l.startswith("W "):
                web_lines.append(l[2:])
            elif l.startswith("A "):  # logins of self-hosted services (mail, Proxmox, Nextcloud ...)
                app_lines.append(l[2:])
            elif l.startswith("T "):  # a fake secret file was opened on the server
                trap_lines.append(l[2:])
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
                ev = shield.parse_ssh_line(l, tz, now)
                events += [e for e in (ev, trap.line(ev, l, "SSH login")) if e]
            for l in trap_lines[:100]:
                traps.read_line(db, host, l, now)
            flood = int(settings.get("shield_web_flood_requests", 1500) or 1500)
            max_web = max_waf = 0.0
            for l in web_lines:
                ev, info = shield.parse_web_line(l, now, tz)
                if not info:
                    continue
                stamp = info["ts"].replace(tzinfo=timezone.utc).timestamp()
                if info.get("ua") and selfaddr.own_probe(info["ip"], info["ts"], info["ua"]):  # NovaShield's own scan
                    if info.get("waf"):
                        max_waf = max(max_waf, stamp)
                    else:
                        max_web = max(max_web, stamp)
                    continue
                if info.get("waf"):
                    max_waf = max(max_waf, stamp)
                else:
                    max_web = max(max_web, stamp)
                if ev:
                    events.append(ev)
                if not info.get("waf"):  # the access log line of the same request already counts for rate limits
                    hit = trap.web(info)
                    if hit:
                        events.append(hit)
                    events += self._rate(info, flood)
                    botnet.observe(self.host_id, info)  # cross-address statistics (distributed scrapers)
            max_app = 0.0
            for l in app_lines:
                ev = shield.parse_app_line(l, tz, now)
                if ev:
                    events += [e for e in (ev, trap.line(ev, l, "login to a service")) if e]
                    max_app = max(max_app, ev.ts.replace(tzinfo=timezone.utc).timestamp())
            res = shield.ingest(db, host, events, settings, now)
            cur = dict(host.log_cursors or {})
            if max_app:
                cur["app"] = max(float(cur.get("app", 0) or 0), max_app)
            ssh_ts = [e.ts for e in events if e.kind.startswith("ssh")]
            if ssh_ts:
                cur["ssh"] = max(float(cur.get("ssh", 0) or 0), max(ssh_ts).replace(tzinfo=timezone.utc).timestamp())
            if max_web:
                cur["web"] = max(float(cur.get("web", 0) or 0), max_web)
            if max_waf:
                cur["waf"] = max(float(cur.get("waf", 0) or 0), max_waf)
            host.log_cursors = cur
            if web_lines:
                try:
                    botnet.check(db, host, settings, now)  # at most every 30 s per server
                except Exception:  # noqa: BLE001 - the statistics must never break the stream
                    log.exception("distributed-scraper check of %s failed", host.name)
            newly = shield.evaluate(db, settings, res.touched)
            name = host.name
        if newly:
            broadcast_block([t.ip for t in newly])
        for body in other:
            self._alert(name, body)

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
                sample.disk_pct = alarms.fullest(host, sample.disks)  # drives without alarm stay out of "fullest disk"
                alarms.evaluate(db, host, {"disks": sample.disks}, all_settings(db), samples=list(self.metrics),
                                parts=alarms.LIVE_PARTS)
        except Exception as exc:  # noqa: BLE001 - a bad sample must not end the stream
            log.debug("live alarms for %s: %s", self.host_id, exc)

    def live(self) -> dict:
        pts = [{"t": s.ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "cpu": s.cpu_pct, "mem": s.mem_pct, "swap": s.swap_pct,
                "load": s.load1, "disk": s.disk_pct} for s in self.metrics]
        return {"connected": self.connected, "points": pts, "disks": self.disks, "agent": self.push,
                "cpus": self.metrics[-1].cpu_count if self.metrics else None}

    def _rate(self, info: dict, flood: int) -> list[shield.LogEvent]:
        ip, ts = info["ip"], time.time()
        ip = shield.threat_key(ip, {"shield_ipv6_prefix": self.ipv6_prefix})[0]  # IPv6 floods count per /64
        if len(self.req) > 50000 or len(self.r404) > 50000:  # bounded memory, whatever a server sends
            for d in (self.req, self.r404):
                for k in [k for k, q in d.items() if not q or ts - q[-1] > 300]:
                    del d[k]
                if len(d) > 50000:
                    d.clear()
            self.flood_flagged = {k: v for k, v in self.flood_flagged.items() if ts - v < 300}
        out = []
        dq = self.req[ip]
        dq.append(ts)
        while dq and ts - dq[0] > 300:
            dq.popleft()
        if len(dq) >= flood and ts - self.flood_flagged.get(ip, 0) > 300:
            self.flood_flagged[ip] = ts
            out.append(shield.LogEvent(info["ts"], ip, "web_flood", f"{len(dq)} requests in 300s"))
        if info["status"] == 404:
            d4 = self.r404[ip]
            d4.append(ts)
            while d4 and ts - d4[0] > 300:
                d4.popleft()
            if len(d4) >= 20:
                out.append(shield.LogEvent(info["ts"], ip, "web_404", f"{len(d4)} x 404", extra={"count": len(d4)}))
                d4.clear()
        if len(self.req) > 50000:  # bound memory
            for k in list(self.req)[:10000]:
                self.req.pop(k, None)
        return out

    def _alert(self, host_name: str, body: str) -> None:
        link = f"/#/hosts/{self.host_id}"
        # rules only apply to lines of the program they describe (the tag before ": "), never to text anywhere
        tag = body.split(": ", 1)[0] if ": " in body else ""
        account_line = bool(ACCOUNT_TAG.search(tag))
        kernel_line = tag.endswith(" kernel") or tag == "kernel"
        for rx, sev, tmpl in ACCOUNT_RULES if account_line else ():
            m = rx.search(body)
            if m:
                notify("account", sev, f"{tmpl.format(*m.groups())} on {host_name}", body[:300], host=host_name,
                       dedup_key=f"acct:{self.host_id}:{m.group(0)}", link_path=link)
                return
        for rx, event, sev, tmpl in KERNEL_RULES if kernel_line else ():
            m = rx.search(body)
            if m:
                notify(event, sev, f"{tmpl.format(*m.groups())} on {host_name}", body[:300], host=host_name,
                       dedup_key=f"kern:{self.host_id}:{tmpl}", link_path=link)
                return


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
    from . import sensors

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


def parse_metrics(line: str):
    """`M <epoch> <load1> <cpus> <cpu%> <mem%> <swap%>|<fs> <use%> <mount>|...` -> sample (None if malformed)."""
    from .scanner.parse import parse_df

    head, _, rest = line[2:].partition("|")
    parts = head.split()
    if len(parts) != 6:
        return None
    try:
        load, cpus = float(parts[1]), int(parts[2])
        cpu, mem, swap = (float(x) for x in parts[3:6])
    except ValueError:
        return None
    df = []
    for item in (rest.split("|", 200)[:200] if rest else []):
        bits = item.split(" ", 2)
        if len(bits) == 3:
            df.append(f"{bits[0]} 0 0 0 {bits[1]} {bits[2]}")
    disks = [{"mount": d["mount"], "pct": d["pct"], "fs": d["fs"]} for d in parse_df(df)]
    clamp = lambda v: None if v < 0 else round(min(100.0, v), 1)  # noqa: E731
    return SimpleNamespace(ts=utcnow(), load1=load, cpu_count=max(1, cpus), cpu_pct=clamp(cpu), mem_pct=clamp(mem),
                           swap_pct=clamp(swap), disk_pct=max([d["pct"] for d in disks] or [0]), disks=disks)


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
    """Lines a push agent sent (log lines, 10-second metrics). Returns what the agent should do next."""
    from . import engine

    w = agent_watcher(host_id)
    first = time.time() - w.last_push > 120
    w.last_push = time.time()
    batch = []
    for line in text.splitlines()[:20000]:
        if line.startswith("M "):
            w._metrics(line)
        elif line and line not in ("H", "READY"):
            batch.append(line)
    if batch:
        w.lines += len(batch)
        w._process(batch)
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
    out = {"shield": shield_hash, "update": update, "probe_s": int(settings.get("probe_interval_minutes", 5)) * 60,
           "scan_s": max(15, int(settings.get("scan_interval_minutes", 360))) * 60,
           "scan": 1 if w.scan_requested else 0, "hello": 1 if first else 0}
    w.scan_requested = False
    return out


def request_scan(host_id: int) -> None:
    agent_watcher(host_id).scan_requested = True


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
    with session_scope() as db:
        shielded = {h.id for h in db.query(Host).filter(Host.shield_enabled.is_(True), Host.shield_status == "active").all()}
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
                await w.conn.run(gate.cmd("block", int(seconds), *chunk), timeout=20)
            else:  # legacy: the same validated gate command from a temporary copy - data, never a shell line
                await w.conn.run_script(gate.local_script(["block", str(int(seconds)), *chunk]), privileged=True, timeout=20)
    except Exception as exc:  # noqa: BLE001
        log.debug("realtime push to %s failed: %s", w.host_id, exc)


def take_sync_request() -> bool:
    global _sync_requested
    r, _sync_requested = _sync_requested, False
    return r
