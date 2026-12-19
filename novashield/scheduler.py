# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Background loop: scans, health probes, shield sync, automation, discovery, retention."""
from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timedelta
from typing import Any

import httpx

from .db import session_scope
from .models import (AuditLog, BlockFeed, Finding, HealthSample, Host, Job, Scan, ThreatEvent, ThreatIP, utcnow)
from .settings_store import all_settings
from . import discovery, engine, gate, realtime, shield

log = logging.getLogger("novashield.scheduler")

_tasks: set[asyncio.Task] = set()
_state: dict[str, float] = {"feeds": 0.0, "retention": 0.0, "discovery": 0.0, "realtime": 0.0, "updates": 0.0, "backup": 0.0,
                           "geo": 0.0, "intel": 0.0, "releases": 0.0, "tokens": 0.0}
_briefing_day = ""
TICK = 20


def spawn(coro) -> None:
    t = asyncio.get_running_loop().create_task(coro)
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)


def in_window(window: str, now: datetime | None = None) -> bool:
    try:
        start, end = window.split("-")
        sh, sm = map(int, start.split(":"))
        eh, em = map(int, end.split(":"))
    except (ValueError, AttributeError):
        return False
    now = now or datetime.now()
    cur = now.hour * 60 + now.minute
    a, b = sh * 60 + sm, eh * 60 + em
    return a <= cur < b if a <= b else (cur >= a or cur < b)


async def loop() -> None:
    await asyncio.sleep(3)
    while True:
        try:
            await tick()
        except Exception:  # noqa: BLE001
            log.exception("scheduler tick failed")
        await asyncio.sleep(TICK)


async def _offsite_tick() -> None:
    """Encrypted off-site backup when it is due (its own interval, not bound to the maintenance window)."""
    from . import offsite

    if _state.get("offsite_running"):
        return
    with session_scope() as db:
        cfg = offsite.get_config(db)
    if not offsite.due(cfg) or time.time() - _state.get("offsite_try", 0) < 1800:
        return
    _state["offsite_running"], _state["offsite_try"] = True, time.time()

    async def run() -> None:
        try:
            r = await offsite.upload(cfg)
            log.info("off-site backup: %s", r)
        except Exception as exc:  # noqa: BLE001
            log.warning("off-site backup failed: %s", exc)
        finally:
            _state["offsite_running"] = False

    spawn(run())


async def tick() -> None:
    now = utcnow()
    with session_scope() as db:
        settings = all_settings(db)
        hosts = [(h.id, h.kind, h.last_scan_at, h.last_probe_at, h.status, h.shield_enabled,
                  ((h.options or {}).get("access") or {}).get("mode") == "agent", h.created_at)
                 for h in db.query(Host).filter(Host.enabled.is_(True)).all()]
        shield.evaluate(db, settings)  # expire bans
    scan_every = timedelta(minutes=max(15, int(settings["scan_interval_minutes"])))
    probe_every = timedelta(minutes=max(1, int(settings["probe_interval_minutes"])))
    sync_now = realtime.take_sync_request()
    for hid, kind, last_scan, last_probe, status, shield_on, agent, created in hosts:
        if status == "hostkey_mismatch":
            continue
        if agent:  # push agents report by themselves - only notice when one goes quiet
            if status == "online" and not realtime.agent_alive(hid, 180) and (created is None or now - created > timedelta(minutes=5)):
                engine._mark_offline(hid, "the NovaShield agent stopped reporting (systemctl status novashield-agent on the server)")
            continue
        if not engine.is_scanning(hid) and (last_scan is None or now - last_scan >= scan_every):
            spawn(engine.scan_host(hid, trigger="schedule"))
            continue
        if kind == "linux" and (last_probe is None or now - last_probe >= probe_every or (sync_now and shield_on)):
            spawn(engine.probe_host(hid))
    await intel_tick()
    from . import notify as notify_mod

    notify_mod.flush_summaries()  # blocked attackers etc.: one message per window
    await _offsite_tick()
    if time.time() - _state["tokens"] > 3600:  # no API token lives forever; reminders before one expires
        _state["tokens"] = time.time()
        from .auth import token_housekeeping

        with session_scope() as db:
            token_housekeeping(db)
    if time.time() - _state["realtime"] > 60:
        _state["realtime"] = time.time()
        realtime.reconcile()
    if time.time() - _state["feeds"] > 12 * 3600:
        _state["feeds"] = time.time()
        spawn(refresh_feeds())
    if in_window(settings.get("maintenance_window", "")):
        await automation(settings)
        if settings.get("backup_auto", True) and time.time() - _state["backup"] > 20 * 3600:
            _state["backup"] = time.time()
            try:
                from . import backup

                path = await asyncio.to_thread(backup.auto_backup, int(settings.get("backup_keep", 7) or 7))
                log.info("automatic backup written: %s", path.name)
            except Exception as exc:  # noqa: BLE001
                log.warning("automatic backup failed: %s", exc)
    if time.time() - _state["releases"] > 12 * 3600:
        _state["releases"] = time.time()
        from . import releases

        spawn(releases.refresh())
    if time.time() - _state["updates"] > 12 * 3600:
        _state["updates"] = time.time()
        from . import updates

        spawn(updates.check())
    interval = int(settings.get("discovery_interval_minutes") or 0)
    if interval > 0 and time.time() - _state["discovery"] > interval * 60 and not discovery.is_running():
        _state["discovery"] = time.time()
        spawn(discovery.run_discovery(settings.get("discovery_networks") or None, settings.get("discovery_notify_new", True)))
    global _briefing_day
    local = datetime.now()
    if local.hour >= 7 and _briefing_day != local.strftime("%Y-%m-%d"):
        _briefing_day = local.strftime("%Y-%m-%d")
        from . import ai

        spawn(ai.daily_briefing())
    with session_scope() as db:
        from . import report

        if report.due(db, settings, datetime.now()):
            try:
                r = report.send(db)
                log.info("weekly report sent: %s", report.summary_line(r))
            except Exception:  # noqa: BLE001
                log.exception("weekly report failed")
    if time.time() - _state["retention"] > 6 * 3600:
        _state["retention"] = time.time()
        retention(settings)


async def automation(settings: dict[str, Any]) -> None:
    """Unattended patching / hardening / reboots, at most once per day per action and host."""
    from .remediation import playbooks as pbs
    from .remediation.runner import start_job

    day = 20 * 3600
    jobs: list[tuple[int, str]] = []
    from .remediation import runner as job_runner

    job_runner.abort_stale_jobs(older_than_hours=6)  # a hung job must not stop the automation on its server for good
    with session_scope() as db:
        for h in db.query(Host).filter(Host.enabled.is_(True), Host.kind == "linux", Host.status == "online").all():
            if not (h.auto_security_updates or h.auto_harden or h.auto_reboot):
                continue
            if not gate.allows(engine.access_of(h), "run"):
                continue  # the server does not let NovaShield run scripts
            if db.query(Job).filter(Job.host_id == h.id, Job.status.in_(["queued", "running"])).count():
                continue
            scan = db.query(Scan).filter(Scan.host_id == h.id, Scan.status == "done").order_by(Scan.id.desc()).first()
            if scan is None:
                continue
            failing = {f.check_id: f for f in db.query(Finding).filter(Finding.scan_id == scan.id).all()
                       if f.status == "fail" and not f.accepted}
            cur = dict(h.log_cursors or {})
            done = dict(cur.get("auto", {}))

            def due(action: str) -> bool:
                return time.time() - float(done.get(action, 0)) > day

            if h.auto_security_updates and ({"UPD-001", "VUL-001"} & failing.keys()) and due("security_updates"):
                jobs.append((h.id, "security_updates"))
                done["security_updates"] = time.time()
            elif h.auto_harden:
                for cid, f in failing.items():
                    pb = pbs.PLAYBOOKS.get(f.playbook or "")
                    if pb and pb.auto_safe and due(pb.id) and (h.id, pb.id) not in jobs:
                        jobs.append((h.id, pb.id))
                        done[pb.id] = time.time()
                        break  # one change per tick and host
            elif h.auto_reboot and "UPD-004" in failing and due("reboot"):
                jobs.append((h.id, "reboot"))
                done["reboot"] = time.time()
            cur["auto"] = done
            h.log_cursors = cur
    for hid, pb in jobs:
        try:
            start_job(hid, pb, {}, "automation")
        except Exception as exc:  # noqa: BLE001
            log.warning("automation job %s on host %s refused: %s", pb, hid, exc)


async def intel_tick() -> None:
    """GeoIP dataset upkeep, threat enrichment, reputation lookups and community reports."""
    from . import geo, intel

    with session_scope() as db:
        cfg = intel.get_config(db)
    if cfg.get("geoip_enabled", True) and time.time() - _state["geo"] > 6 * 3600:
        _state["geo"] = time.time()
        try:
            before = geo.status()["updated"]
            st = await geo.refresh()
            if st["updated"] != before:
                spawn(refresh_feeds(network_only=True))
        except Exception as exc:  # noqa: BLE001
            log.warning("GeoIP/ASN dataset update failed: %s", exc)
    if geo.get():
        with session_scope() as db:
            geo.enrich(db)
    if time.time() - _state["intel"] > 300:
        _state["intel"] = time.time()
        spawn(intel.auto_lookups())
    spawn(intel.flush_reports())


def network_feed_entries(url: str) -> list[str]:
    """Prefixes for the built-in network blocks: asn:<number> and country:<ISO code>."""
    from . import geo

    db = geo.get()
    if db is None:
        raise RuntimeError("GeoIP/ASN dataset not loaded yet")
    kind, _, val = url.partition(":")
    if kind == "asn":
        return db.prefixes(asn=int(val))
    if kind == "country":
        return db.prefixes(country=val)
    raise ValueError(f"unknown network block {url}")


async def refresh_feeds(network_only: bool = False) -> None:
    with session_scope() as db:
        feeds = [(f.id, f.url) for f in db.query(BlockFeed).filter(BlockFeed.enabled.is_(True)).all()]
    if network_only:
        feeds = [(i, u) for i, u in feeds if not u.startswith("https://")]
    if not feeds:
        return
    async def https_only(request: httpx.Request) -> None:  # a redirect must not downgrade a feed to plain http
        if request.url.scheme != "https":
            raise httpx.RequestError(f"feed redirect to {request.url.scheme}:// refused", request=request)

    from .netutil import guard_request

    async with httpx.AsyncClient(timeout=60, follow_redirects=True, headers={"User-Agent": "NovaShield"},
                                 event_hooks={"request": [https_only, guard_request]}) as c:
        for fid, url in feeds:
            try:
                if url.startswith("https://"):
                    r = await c.get(url)
                    r.raise_for_status()
                    entries, err = shield.parse_feed(r.text), ""
                else:
                    entries, err = await asyncio.to_thread(network_feed_entries, url), ""
            except Exception as exc:  # noqa: BLE001
                entries, err = None, str(exc)[:500]
            with session_scope() as db:
                f = db.get(BlockFeed, fid)
                if f is None:
                    continue
                if entries is not None and url.startswith("https://"):
                    err = shield.check_feed(entries, list(f.entries or []))
                    if err:
                        entries = None
                        log.warning("block feed %s not applied: %s", url, err)
                f.last_fetch, f.last_error = utcnow(), err
                if entries is not None:
                    f.entries = entries
    realtime.broadcast_block([])  # request a sync of all shielded hosts


def retention(settings: dict[str, Any]) -> None:
    days = max(7, int(settings.get("retention_days", 90)))
    cutoff = utcnow() - timedelta(days=days)
    with session_scope() as db:
        for hid, in db.query(Host.id).all():
            keep = [s.id for s in db.query(Scan.id).filter(Scan.host_id == hid).order_by(Scan.id.desc()).limit(5).all()]
            q = db.query(Scan).filter(Scan.host_id == hid, Scan.started_at < cutoff)
            if keep:
                q = q.filter(~Scan.id.in_(keep))
            for s in q.all():
                db.delete(s)
        db.query(HealthSample).filter(HealthSample.ts < utcnow() - timedelta(days=min(days, 30))).delete()
        db.query(ThreatEvent).filter(ThreatEvent.ts < utcnow() - timedelta(days=min(days, 30))).delete()
        from . import monitors, traps

        monitors.retention(db)
        traps.cleanup(db, max(days, 90))
        db.query(ThreatIP).filter(ThreatIP.status == "observed", ThreatIP.last_seen < utcnow() - timedelta(days=30)).delete()
        db.query(AuditLog).filter(AuditLog.ts < utcnow() - timedelta(days=max(days, 365))).delete()
    from . import actions

    actions.cleanup()
    log.info("retention cleanup done (keep %s days)", days)
