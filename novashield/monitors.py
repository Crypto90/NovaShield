# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Uptime monitors: HTTP(S) and TCP checks from the NovaShield machine, with alerts and history.

A monitor goes "down" after two failed checks in a row (one blip is not an outage) and "up" again
on the first success. HTTPS monitors also track how many days the certificate has left.

The timeout of a monitor counts for every single step (connect, wait for the answer); the whole check - with
redirects and up to MAX_BODY of the page - has GRACE_S more. A page that is still not there then counts as failed.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import httpx

from .db import session_scope
from .models import Monitor, MonitorDaily, MonitorResult, utcnow
from .netutil import ip_obj
from .notify import notify
from . import vitals

log = logging.getLogger("novashield.monitors")

DOWN_AFTER = 2
CERT_EVERY = timedelta(hours=12)
GRACE_S = 10
MAX_BODY = 200_000  # bytes of a page that are read (for the keyword)
STREAMS = ("text/event-stream", "multipart/x-mixed-replace")  # live streams never end: their headers are the answer
TRANSPORT: httpx.AsyncBaseTransport | None = None  # tests inject a mock
_running: set[int] = set()
_sem: dict[int, asyncio.Semaphore] = {}


def _semaphore() -> asyncio.Semaphore:
    loop_id = id(asyncio.get_running_loop())
    if loop_id not in _sem:
        _sem.clear()
        _sem[loop_id] = asyncio.Semaphore(20)
    return _sem[loop_id]


def status_ok(code: int, expect: str) -> bool:
    for part in (expect or "200-399").split(","):
        part = part.strip()
        if not part:
            continue
        lo, _, hi = part.partition("-")
        try:
            if int(lo) <= code <= int(hi or lo):
                return True
        except ValueError:
            continue
    return False


async def _pass_visitor_check(c: Any, r: Any) -> bool:
    """NovaShield's own visitor check answered instead of the site: solve its task like a browser. True: ask the site again."""
    from .scanner import visitor_gate

    task = re.search(r'c="(\d{10}\.[0-9a-f]{16}\.(\d\d)\.[0-9a-f]{32})"', r.text) if r.headers.get(visitor_gate.MARK) == "visitor-check" else None
    if task is None or int(task[2]) > 18:  # (somebody else's page could name a task that takes hours)
        return False
    n = await asyncio.to_thread(visitor_gate.solve, task[1])
    return (await c.get(r.url.join(f"{visitor_gate.CHECK_PATH}?c={task[1]}&n={n}"))).status_code == 204


async def check_http(target: str, timeout: float, verify: bool, expect: str, text: str) -> tuple[bool, int | None, int | None, str]:
    t0 = time.monotonic()
    try:
        from .netutil import Client, guard_request

        async with Client(limit=MAX_BODY, cut=True, total=timeout + GRACE_S, timeout=timeout, verify=verify, follow_redirects=True,
                          transport=TRANSPORT, headers={"User-Agent": "NovaShield-Monitor/1.0"},
                          event_hooks={"request": [guard_request]}) as c:  # every redirect is checked too
            for again in (True, False):
                async with c.stream("GET", target) as r:
                    if text or not r.headers.get("content-type", "").lower().startswith(STREAMS):
                        await r.aread()
                if not (again and await _pass_visitor_check(c, r)):
                    break
            body = r.text if text else ""
    except httpx.TimeoutException:
        return False, None, None, "timeout"
    except httpx.HTTPError as exc:
        msg = str(exc) or type(exc).__name__
        if "CERTIFICATE_VERIFY_FAILED" in msg:
            msg = "TLS certificate invalid"
        return False, None, None, msg[:200]
    except Exception as exc:  # noqa: BLE001 - e.g. a redirect to something that is no address: a failed check as well
        return False, None, None, f"{type(exc).__name__}: {exc}"[:200]
    ms = int((time.monotonic() - t0) * 1000)
    if not status_ok(r.status_code, expect):
        return False, ms, r.status_code, f"HTTP {r.status_code}"
    if text and text not in body:
        return False, ms, r.status_code, f"keyword '{text[:40]}' not found" + (
            f" in the first {MAX_BODY // 1000} KB" if len(r.content) >= MAX_BODY else "")
    return True, ms, r.status_code, ""


async def check_tcp(target: str, timeout: float) -> tuple[bool, int | None, int | None, str]:
    host, _, port = target.rpartition(":")
    host = host.strip("[]")
    t0 = time.monotonic()
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, int(port)), timeout)
        w.close()
        return True, int((time.monotonic() - t0) * 1000), None, ""
    except asyncio.TimeoutError:
        return False, None, None, "timeout"
    except (OSError, ValueError) as exc:
        return False, None, None, (getattr(exc, "strerror", None) or str(exc) or type(exc).__name__)[:200]


async def _cert_days(target: str) -> int | None:
    u = urlsplit(target)
    if u.scheme != "https" or not u.hostname:
        return None
    from .scanner.external import TLS_POOL, tls_info

    sni = u.hostname if ":" not in u.hostname and ip_obj(u.hostname) is None else None
    info = await asyncio.get_running_loop().run_in_executor(TLS_POOL, tls_info, u.hostname, u.port or 443, sni, 10)
    return info.get("days_left")


async def run_check(mid: int) -> dict[str, Any] | None:
    """Run one check now and record it. Returns the result (or None if the monitor is gone)."""
    with session_scope() as db:
        m = db.get(Monitor, mid)
        if m is None:
            return None
        spec = (m.kind, m.target, m.timeout_s, m.verify_tls, m.expect_status, m.expect_text, m.cert_checked, m.host_id)
        m.last_check = utcnow()  # already now: if NovaShield stops during a check, it does not start with the same one again
    kind, target, timeout, verify, expect, text, cert_checked, mon_host = spec
    async with _semaphore():
        if kind == "tcp":
            ok, ms, code, err = await check_tcp(target, timeout)
        else:
            ok, ms, code, err = await check_http(target, timeout, verify, expect, text)
            if ok and verify and (cert_checked is None or utcnow() - cert_checked > CERT_EVERY):
                try:
                    days = await _cert_days(target)
                except Exception:  # noqa: BLE001
                    days = None
                name = target
                before = None
                with session_scope() as db:
                    m = db.get(Monitor, mid)
                    if m is not None:
                        before = m.cert_days_left
                        m.cert_checked, m.cert_days_left = utcnow(), days
                        name = m.name
                if days is not None and any(days < left and (before is None or before >= left) for left in (14, 7, 3, 1, 0)):
                    notify("monitor", "high" if days < 5 else "medium", f"Certificate of {name} expires in {days} days",
                           target, dedup_key=f"cert:{mid}", link_path="/#/monitors")
    now = utcnow()
    event = None
    with session_scope() as db:
        m = db.get(Monitor, mid)
        if m is None:
            return None
        db.add(MonitorResult(monitor_id=mid, ts=now, ok=ok, latency_ms=ms, code=code, error=err[:255]))
        day = now.strftime("%Y-%m-%d")
        d = db.query(MonitorDaily).filter(MonitorDaily.monitor_id == mid, MonitorDaily.day == day).first()
        if d is None:
            d = MonitorDaily(monitor_id=mid, day=day, checks=0, ok=0, latency_sum=0, latency_n=0)
            db.add(d)
        d.checks += 1
        d.ok += 1 if ok else 0
        if ms is not None:
            d.latency_sum += ms
            d.latency_n += 1
        m.last_check, m.last_latency_ms, m.last_error = now, ms, err
        if ok:
            if m.status == "down":
                down_for = now - (m.last_change or now)
                event = ("up", m.name, m.target, down_for)
            if m.status != "up":
                m.status, m.last_change = "up", now
            m.fails = 0
        else:
            m.fails = (m.fails or 0) + 1
            if m.fails >= DOWN_AFTER and m.status != "down":
                m.status, m.last_change = "down", now
                event = ("down", m.name, m.target, None)
            elif m.status == "unknown" and m.fails >= DOWN_AFTER:
                m.status = "down"
    if event and event[0] == "down":
        from . import botnet

        why = botnet.explain_monitor(event[2], mon_host)  # e.g. a distributed scraper exhausting the site's sessions (503)
        notify("monitor", "high", f"{event[1]} is DOWN", f"{event[2]}: {err}" + (f"\n{why}" if why else ""),
               dedup_key=f"mon:{mid}:down", link_path="/#/monitors")
    elif event:
        mins = int(event[3].total_seconds() // 60)
        notify("monitor", "low", f"{event[1]} is back up", f"Down for {mins} min. Responded in {ms} ms.",
               dedup_key=f"mon:{mid}:up", link_path="/#/monitors")
    return {"ok": ok, "latency_ms": ms, "code": code, "error": err}


async def _guarded(mid: int) -> None:
    try:
        await run_check(mid)
    except Exception:  # noqa: BLE001
        log.exception("monitor %s check failed", mid)
    finally:
        _running.discard(mid)


async def loop() -> None:
    await asyncio.sleep(5)
    while True:
        try:
            now = utcnow()
            with session_scope() as db:
                due = [m.id for m in db.query(Monitor).filter(Monitor.enabled.is_(True)).all()
                       if m.id not in _running and (m.last_check is None or
                                                    now - m.last_check >= timedelta(seconds=max(30, m.interval_s or 60)))]
            for mid in due:
                _running.add(mid)
                asyncio.get_running_loop().create_task(_guarded(mid))
            vitals.ok("monitors")
        except Exception as exc:  # noqa: BLE001
            log.exception("monitor loop failed")
            vitals.failed("monitors", exc)
        await asyncio.sleep(5)


# ------------------------------------------------------------------ statistics

def uptime(db, mid: int, since: datetime) -> float | None:
    """Uptime % since a point in time: raw results for the last week, daily totals beyond that."""
    from sqlalchemy import Integer, cast, func

    if utcnow() - since <= timedelta(days=7, minutes=10):
        # cast: SUM over a Boolean column would come back as a Boolean (2 -> True)
        total, good = db.query(func.count(MonitorResult.id), func.sum(cast(MonitorResult.ok, Integer))).filter(
            MonitorResult.monitor_id == mid, MonitorResult.ts >= since).one()
    else:
        total, good = db.query(func.sum(MonitorDaily.checks), func.sum(MonitorDaily.ok)).filter(
            MonitorDaily.monitor_id == mid, MonitorDaily.day >= since.strftime("%Y-%m-%d")).one()
    if not total:
        return None
    return round(100.0 * float(good or 0) / float(total), 3)


def daily_bars(db, mid: int, days: int = 90) -> list[float | None]:
    """Uptime per day (oldest first), None for days without data."""
    start = (utcnow() - timedelta(days=days - 1)).date()
    rows = db.query(MonitorDaily).filter(MonitorDaily.monitor_id == mid, MonitorDaily.day >= str(start)).all()
    by = {r.day: 100.0 * r.ok / r.checks for r in rows if r.checks}
    return [round(by[k], 2) if (k := str(start + timedelta(days=i))) in by else None for i in range(days)]


def latency_series(db, mid: int, hours: int = 24, points: int = 96) -> list[list[Any]]:
    since = utcnow() - timedelta(hours=hours)
    rows = db.query(MonitorResult.ts, MonitorResult.latency_ms, MonitorResult.ok).filter(
        MonitorResult.monitor_id == mid, MonitorResult.ts >= since).order_by(MonitorResult.ts).all()
    step = max(1, len(rows) // points)
    return [[ts.strftime("%Y-%m-%dT%H:%M:%SZ"), ms, ok] for ts, ms, ok in rows[::step]]


def incidents(db, mid: int, days: int = 7, limit: int = 20) -> list[dict[str, Any]]:
    """Outages reconstructed from consecutive failed checks."""
    since = utcnow() - timedelta(days=days)
    rows = db.query(MonitorResult.ts, MonitorResult.ok, MonitorResult.error).filter(
        MonitorResult.monitor_id == mid, MonitorResult.ts >= since).order_by(MonitorResult.ts).all()
    out: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    fails = 0
    for ts, ok, err in rows:
        if not ok:
            fails += 1
            if cur is None and fails >= DOWN_AFTER:
                cur = {"start": ts, "end": None, "error": err}
        else:
            fails = 0
            if cur is not None:
                cur["end"] = ts
                out.append(cur)
                cur = None
    if cur is not None:
        out.append(cur)
    for o in out:
        o["minutes"] = int(((o["end"] or utcnow()) - o["start"]).total_seconds() // 60)
        o["start"] = o["start"].strftime("%Y-%m-%dT%H:%M:%SZ")
        o["end"] = o["end"].strftime("%Y-%m-%dT%H:%M:%SZ") if o["end"] else None
    return list(reversed(out))[:limit]


def retention(db) -> None:
    db.query(MonitorResult).filter(MonitorResult.ts < utcnow() - timedelta(days=8)).delete()
    db.query(MonitorDaily).filter(MonitorDaily.day < str((utcnow() - timedelta(days=120)).date())).delete()
