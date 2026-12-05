# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Realtime protection: follow server logs over a persistent SSH session.

No agent is installed: NovaShield keeps one SSH session per server running
``journalctl -f`` / ``tail -F``. Attacks are scored and blocked within seconds
and the block is pushed to every protected server at once.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from collections import defaultdict, deque
from datetime import timezone

from .db import session_scope
from .models import Host, utcnow
from .notify import notify
from .settings_store import all_settings
from . import shield

log = logging.getLogger("novashield.realtime")

WATCH_SCRIPT = r"""export LC_ALL=C
has() { command -v "$1" >/dev/null 2>&1; }
# Line-by-line prefixing in plain sh: awk/mawk would block-buffer piped input.
pfx() { while IFS= read -r l; do printf '%s %s\n' "$1" "$l" || exit 0; done; }
WEB=$(ls /var/log/nginx/*access*.log /var/log/apache2/*access*.log /var/log/httpd/*access*log /var/log/caddy/*.log /var/log/novashield-waf/audit.log 2>/dev/null | sort -u | head -13)
[ -n "$WEB" ] && tail -n0 -q -F $WEB 2>/dev/null | pfx W &
if has journalctl && [ ! -f /var/log/auth.log ] && [ ! -f /var/log/secure ]; then
  journalctl -f -n0 -q -o short-iso SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session SYSLOG_IDENTIFIER=sshd-auth \
    SYSLOG_IDENTIFIER=sudo SYSLOG_IDENTIFIER=su SYSLOG_IDENTIFIER=useradd SYSLOG_IDENTIFIER=usermod \
    SYSLOG_IDENTIFIER=groupadd SYSLOG_IDENTIFIER=gpasswd SYSLOG_IDENTIFIER=passwd SYSLOG_IDENTIFIER=chpasswd \
    + _TRANSPORT=kernel 2>/dev/null | pfx S &
else
  F=$(ls /var/log/auth.log /var/log/secure /var/log/kern.log 2>/dev/null | head -3)
  [ -n "$F" ] && tail -n0 -q -F $F 2>/dev/null | pfx S &
fi
# Heartbeat: when NovaShield disconnects the write fails and every follower of this group is stopped.
( trap '' PIPE; while printf 'H\n' 2>/dev/null; do sleep 20; done; kill 0 ) &
echo "READY"
wait
"""

ACCOUNT_RULES = [
    (re.compile(r"new user: name=([^,\s]+)"), "high", "New user account created: {0}"),
    (re.compile(r"add '([^']+)' to (?:shadow )?group '(sudo|wheel|admin|root|docker|adm|lxd)'"), "high", "User {0} added to privileged group {1}"),
    (re.compile(r"new group: name=([^,\s]+)"), "low", "New group created: {0}"),
    (re.compile(r"password changed for (\S+)"), "medium", "Password changed for {0}"),
    (re.compile(r"sudo:\s+(\S+) : (?:\d+ )?incorrect password attempts?"), "medium", "Failed sudo password for {0}"),
    (re.compile(r"FAILED SU \(to (\S+)\) (\S+)"), "medium", "Failed su to {0} by {1}"),
]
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
                await self._stream()
            except asyncio.CancelledError:
                break
            except Exception as exc:  # noqa: BLE001
                self.last_error = str(exc)[:300]
                log.debug("watcher %s: %s", self.host_id, exc)
            finally:
                conn, self.conn, self.connected_since = self.conn, None, None
                if conn:
                    try:
                        await conn.close()
                    except Exception:  # noqa: BLE001
                        pass
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 300)

    async def _stream(self) -> None:
        cmd, payload = self.conn.wrap(WATCH_SCRIPT, privileged=True)
        proc = await self.conn.conn.create_process(cmd, encoding="utf-8", errors="replace")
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
                    if line not in ("H", "READY"):
                        batch.append(line)
                elif time.monotonic() - last_seen > 90:
                    raise ConnectionError("no heartbeat for 90s")
                if batch and (time.monotonic() - last >= 2 or len(batch) >= 2000):
                    self.lines += len(batch)
                    self._process(batch)
                    batch, last = [], time.monotonic()
        finally:
            rtask.cancel()
            proc.close()

    def _process(self, lines: list[str]) -> None:
        now = utcnow()
        ssh_lines, web_lines, other = [], [], []
        for l in lines:
            if l.startswith("S "):
                body = l[2:]
                (ssh_lines if re.search(r"\bsshd(-session|-auth)?\[", body) else other).append(body)
            elif l.startswith("W "):
                web_lines.append(l[2:])
        with session_scope() as db:
            host = db.get(Host, self.host_id)
            if host is None:
                return
            settings = all_settings(db)
            tz = (host.facts or {}).get("tz", "+0000")
            events = [e for e in (shield.parse_ssh_line(l, tz, now) for l in ssh_lines) if e]
            flood = int(settings.get("shield_web_flood_requests", 1500) or 1500)
            max_web = max_waf = 0.0
            for l in web_lines:
                ev, info = shield.parse_web_line(l, now, tz)
                if not info:
                    continue
                stamp = info["ts"].replace(tzinfo=timezone.utc).timestamp()
                if info.get("waf"):
                    max_waf = max(max_waf, stamp)
                else:
                    max_web = max(max_web, stamp)
                if ev:
                    events.append(ev)
                if not info.get("waf"):  # the access log line of the same request already counts for rate limits
                    events += self._rate(info, flood)
            res = shield.ingest(db, host, events, settings, now)
            cur = dict(host.log_cursors or {})
            ssh_ts = [e.ts for e in events if e.kind.startswith("ssh")]
            if ssh_ts:
                cur["ssh"] = max(float(cur.get("ssh", 0) or 0), max(ssh_ts).replace(tzinfo=timezone.utc).timestamp())
            if max_web:
                cur["web"] = max(float(cur.get("web", 0) or 0), max_web)
            if max_waf:
                cur["waf"] = max(float(cur.get("waf", 0) or 0), max_waf)
            host.log_cursors = cur
            newly = shield.evaluate(db, settings, res.touched)
            name = host.name
        if newly:
            broadcast_block([t.ip for t in newly])
        for body in other:
            self._alert(name, body)

    def _rate(self, info: dict, flood: int) -> list[shield.LogEvent]:
        ip, ts = info["ip"], time.time()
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
        for rx, sev, tmpl in ACCOUNT_RULES:
            m = rx.search(body)
            if m:
                notify("account", sev, f"{tmpl.format(*m.groups())} on {host_name}", body[:300], host=host_name,
                       dedup_key=f"acct:{self.host_id}:{m.group(0)}", link_path=link)
                return
        for rx, event, sev, tmpl in KERNEL_RULES:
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
        wanted = {h.id for h in db.query(Host).filter(Host.enabled.is_(True), Host.kind == "linux").all()
                  if h.status != "hostkey_mismatch" and h.host_key} if enabled else set()
    for hid in list(_watchers):
        if hid not in wanted:
            _watchers.pop(hid).stop()
    for hid in wanted:
        if hid not in _watchers:
            w = Watcher(hid)
            _watchers[hid] = w
            w.start()


def forget(host_id: int) -> None:
    w = _watchers.pop(host_id, None)
    if w:
        w.stop()


def stop_all() -> None:
    for w in _watchers.values():
        w.stop()
    _watchers.clear()


def status() -> dict[int, dict]:
    return {hid: {"connected": w.conn is not None, "since": w.connected_since, "lines": w.lines, "error": w.last_error}
            for hid, w in _watchers.items()}


def broadcast_block(ips: list[str], seconds: int = 3600) -> None:
    """Push new blocks to every protected server immediately (full sync follows)."""
    global _sync_requested
    _sync_requested = True
    if not ips:
        return
    with session_scope() as db:
        shielded = {h.id for h in db.query(Host).filter(Host.shield_enabled.is_(True), Host.shield_status == "active").all()}
    cmd = shield.realtime_block_cmd(ips, seconds)
    loop = asyncio.get_running_loop()
    for hid, w in _watchers.items():
        if hid in shielded and w.conn is not None:
            loop.create_task(_push(w, cmd))


async def _push(w: Watcher, cmd: str) -> None:
    try:
        await w.conn.run_script(cmd, privileged=True, timeout=20)
    except Exception as exc:  # noqa: BLE001
        log.debug("realtime push to %s failed: %s", w.host_id, exc)


def take_sync_request() -> bool:
    global _sync_requested
    r, _sync_requested = _sync_requested, False
    return r
