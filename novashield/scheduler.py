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
from sqlalchemy import func, inspect, select

from .config import get_settings
from .db import session_scope
from .models import (AIIncident, AIPendingAction, AuditLog, BlockFeed, Finding, HealthSample, HoneypotSession, Host, Job, Scan,
                     ThreatEvent, ThreatIP, UserSession, VulnCache, utcnow)
from .settings_store import all_settings, limited
from . import crawlers, discovery, engine, gate, realtime, shield, vitals

log = logging.getLogger("novashield.scheduler")

_tasks: set[asyncio.Task] = set()
_state: dict[str, float] = {"feeds": 0.0, "crawlers": 0.0, "retention": 0.0, "discovery": 0.0, "realtime": 0.0, "updates": 0.0, "backup": 0.0,
                           "geo": 0.0, "intel": 0.0, "releases": 0.0, "tokens": 0.0, "tidy": 0.0, "autoupdate": 0.0,
                           "webrules": time.time()}  # (not among the many connections of the start)
_briefing_day = ""
_started = 0.0  # since when the loop runs without a break
_since: dict[int, float] = {}  # host -> since when it is online and not paused, if that changed while NovaShield was running
_every: tuple[timedelta, ...] = ()  # the intervals of scans and probes at the last tick ...
_shorter = 0.0  # ... and when one of them was last made shorter, or a report could not be stored
TICK = 20
PAUSED_S = 120  # ticks further apart: the process or its machine stood still, or the clock was set. Agents count as gone after 180 s
AGENT_GRACE_S = 360  # push agents get this long to report again: one may be waiting 5 minutes for the answer to its last request
GEO_LIMIT_S = 1800  # one GeoIP/ASN update (about 7 MB), also over a slow line


def spawn(coro) -> None:
    t = asyncio.get_running_loop().create_task(coro)
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)


async def _logged(what: str, coro) -> None:
    """Anything that takes long runs beside the ticks, never in them; its errors go to the log."""
    try:
        await coro
        vitals.ok(what)
    except Exception as exc:  # noqa: BLE001
        log.exception("%s failed", what)
        vitals.failed(what, exc)


def _step(fn, *args) -> None:
    """One part of a tick. An error in it is logged and does not keep the other parts from running."""
    try:
        fn(*args)
        vitals.ok(fn.__name__)
    except Exception as exc:  # noqa: BLE001
        log.exception("scheduler: %s failed", fn.__name__)
        vitals.failed(fn.__name__, exc)


def _due(what: str, every_s: float) -> bool:
    if time.time() - _state[what] <= every_s:
        return False
    _state[what] = time.time()
    return True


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


def window_opens(window: str) -> bool:
    """Is there a minute of the day inside this window?"""
    return any(in_window(window, datetime(2000, 1, 1, m // 60, m % 60)) for m in range(24 * 60))


async def loop() -> None:
    global _started
    _started = last = time.time()
    await asyncio.sleep(3)
    while True:
        if not 0 <= time.time() - last <= PAUSED_S:  # nothing could arrive meanwhile
            _started = time.time()
        last = time.time()
        try:
            await tick()
        except Exception:  # noqa: BLE001
            log.exception("scheduler tick failed")
        await asyncio.sleep(TICK)


def _offsite_tick() -> None:
    """Encrypted off-site backup when it is due (its own interval, not bound to the maintenance window)."""
    from . import backup, offsite

    if _state.get("offsite_running"):
        return
    with session_scope() as db:
        cfg = offsite.get_config(db)
    if not offsite.due(cfg):
        return
    _state["offsite_running"] = True
    backup.remember("offsite", {"last_try": time.time()})  # stored: when it ends NovaShield, the next start does not begin with it

    async def run() -> None:
        try:
            r = await offsite.upload()  # reads the settings when it is its turn
            log.info("off-site backup: %s", r)
        except Exception as exc:  # noqa: BLE001
            log.warning("off-site backup failed: %s", exc)
        finally:
            _state["offsite_running"] = False

    spawn(run())


def _decide_blocks() -> None:
    """Expire bans, decide about the sources nobody has decided about yet and look up where they are from (worker thread: with
    many of them it takes a while)."""
    from . import geo

    with session_scope() as db:
        newly = shield.evaluate(db, all_settings(db))
        db.commit()
        if _due("tidy", 3600):
            shield.tidy(db)
        geo.enrich(db)
    engine._after_block(newly)


async def _decide() -> None:
    if vitals.fails("database"):  # nothing it decides could be stored: every run would block, count and tell the same again
        return
    if began := _state.get("deciding"):  # the last run is not finished yet
        if time.time() - began > 1800:
            vitals.failed("blocks", "the last run does not end")
        return
    _state["deciding"] = time.time()
    try:
        await asyncio.to_thread(_decide_blocks)
        vitals.ok("blocks")
    except Exception as exc:  # noqa: BLE001
        log.exception("block decisions failed")
        vitals.failed("blocks", exc)
    finally:
        _state["deciding"] = 0.0


def _due_again(last: datetime | None, now: datetime, every: timedelta) -> bool:
    """(A time in the future is from a clock that was wrong then.)"""
    return last is None or not timedelta(0) <= now - last < every


def _watch_hosts(settings: dict[str, Any]) -> None:
    """Start the scans and probes that are due, and notice what no longer reports."""
    global _every, _shorter
    now = utcnow()
    every = scan_every, probe_every = timedelta(minutes=settings["scan_interval_minutes"]), timedelta(minutes=settings["probe_interval_minutes"])
    unstored = vitals.fails("database")
    if unstored or any(new < old for new, old in zip(every, _every)):
        _shorter = time.time()  # the systems have kept to the longer one until now - or their reports arrive, but NovaShield cannot store them
    _every = every
    with session_scope() as db:
        hosts = []
        for h in db.query(Host).all():
            if not h.enabled or h.status != "online":
                _since[h.id] = time.time()
            waited = time.time() - max(_started, _since.get(h.id, 0))
            engine.tell_silent(db, h, now, timedelta(seconds=min(waited, time.time() - _shorter)), scan_every, probe_every)
            if not h.enabled:
                continue
            agent, scan = engine.access_of(h).get("mode") == "agent", engine.scan_due(h, now, scan_every)
            if agent:  # the agent scans at its own interval - NovaShield only asks again for a scan that failed
                scan = bool(scan and h.scan_fails and not unstored and realtime.agent_alive(h.id))
                if scan:
                    engine.tell_unscanned(h, "The agent was asked for a scan several times and has sent no complete report.")
                    h.last_scan_try, h.scan_fails = now, h.scan_fails + 1
            hosts.append((h.id, h.kind, scan, h.last_probe_at, h.status, bool(h.shield_enabled or h.shield_status), agent, waited))
    sync_now = realtime.take_sync_request()
    for hid, kind, scan, last_probe, status, shield_on, agent, waited in hosts:
        if status == "hostkey_mismatch":
            continue
        if scan and not engine.is_scanning(hid):
            _step(engine.start_scan, hid, "schedule")
        elif agent:  # push agents report by themselves - only notice when one goes quiet
            if status == "online" and not realtime.agent_alive(hid, 180) and waited > AGENT_GRACE_S:
                _step(engine._mark_offline, hid, f"the NovaShield agent stopped reporting (on the server: systemctl status novashield-agent; {gate.NO_SYSTEMD})")
        elif _due_again(last_probe, now, probe_every) or (kind == "linux" and sync_now and shield_on and status == "online"):
            spawn(engine.probe_host(hid) if kind == "linux" else engine.reach_host(hid))


async def tick() -> None:
    """Every part starts what is due and returns; downloads, backups and clean-ups run as tasks of their own."""
    global _briefing_day
    with session_scope() as db:
        settings = all_settings(db)
    from . import ai, autoupdate, backup, notify, releases, updates, webrules

    _step(_watch_hosts, settings)
    spawn(_decide())
    _step(intel_tick)
    _step(notify.flush_summaries)  # blocked attackers etc.: one message per window
    _step(_offsite_tick)
    if _due("tokens", 3600):  # no API token lives forever; reminders before one expires
        _step(_tokens)
    if _due("webrules", 300):  # one job per server each time
        _step(webrules.renew)
    if _due("realtime", 60):
        _step(realtime.reconcile)
    if _due("feeds", 12 * 3600):
        spawn(refresh_feeds())
    if settings.get("shield_protect_search_engines", True) and _due("crawlers", 12 * 3600):
        spawn(_logged("crawler lists", crawlers.refresh()))
    window = in_window(settings.get("maintenance_window", ""))
    if window:
        _step(automation, settings)
    if not _state["backup"]:
        _state["backup"] = backup.last_try()
    if settings.get("backup_auto", True) and time.time() - _state["backup"] > 20 * 3600 and (window or backup.snapshot_overdue()):
        _state["backup"] = time.time()
        spawn(_backup(settings))
    if _due("releases", 12 * 3600):
        spawn(releases.refresh())
    if _due("updates", 12 * 3600):
        spawn(updates.check())
    if _due("autoupdate", 3600):  # what the updater on the host did before this start, or why it did not update
        _step(autoupdate.report, get_settings().data_dir)
    interval = int(settings.get("discovery_interval_minutes") or 0)
    if interval > 0 and not discovery.is_running() and _due("discovery", interval * 60):
        spawn(discovery.run_discovery(settings.get("discovery_networks") or None, settings.get("discovery_notify_new", True)))
    local = datetime.now()
    if local.hour >= 7 and _briefing_day != local.strftime("%Y-%m-%d"):
        _briefing_day = local.strftime("%Y-%m-%d")
        spawn(ai.daily_briefing())
    _step(_weekly_report, settings)
    if _due("retention", 6 * 3600):
        spawn(_logged("retention", asyncio.to_thread(retention, settings)))


def _tokens() -> None:
    from .auth import token_housekeeping

    with session_scope() as db:
        token_housekeeping(db)


def _weekly_report(settings: dict[str, Any]) -> None:
    from . import report

    with session_scope() as db:
        if report.due(db, settings, datetime.now()):
            try:
                r = report.send(db)
                log.info("weekly report sent: %s", report.summary_line(r))
            except Exception:  # noqa: BLE001
                log.exception("weekly report failed")


async def _backup(settings: dict[str, Any]) -> None:
    from . import backup

    again = time.time() - 19 * 3600  # in an hour
    backup.remember("backup_state", {"last_try": again})  # stored: when it ends NovaShield, the next start does not begin with it
    try:
        path = await asyncio.to_thread(backup.auto_backup, int(settings.get("backup_keep", 7) or 7))
        log.info("automatic backup written: %s", path.name)
        error = ""
    except Exception as exc:  # noqa: BLE001
        error = f"{type(exc).__name__}: {exc}"[:300]
        log.warning("automatic backup failed: %s", error)
        _state["backup"] = again
    with session_scope() as db:
        before = backup.state(db, "backup_state")
    backup.remember("backup_state", {"error": error, "last_try": _state["backup"], **backup.outcome(before, "Daily database snapshot", "snapshot", error)})


def _helps(db, scan: Scan, last: float) -> bool | None:
    """Would another reboot change what this scan says? False: the server has started again since its last automatic one, and no scan
    since then found that none is pending any more - it would come again every night. None: there was no scan since then."""
    then = datetime(1970, 1, 1) + timedelta(seconds=last)
    if scan.started_at < then:
        return None
    if (scan.finished_at or scan.started_at) - timedelta(seconds=engine._uptime(scan.facts or {})) < then:
        return True  # it did not take place
    return db.query(Finding.id).join(Scan, Finding.scan_id == Scan.id).filter(
        Scan.host_id == scan.host_id, Scan.started_at > then, Finding.check_id == "UPD-004", Finding.status == "pass").first() is not None


def automation(settings: dict[str, Any]) -> None:
    """Unattended patching / hardening / reboots, at most once per day per action and host."""
    from .notify import notify
    from .remediation import playbooks as pbs
    from .remediation.runner import start_job

    day = 20 * 3600
    jobs: list[tuple[int, str]] = []
    vain: list[tuple[int, str]] = []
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
            done = dict((h.log_cursors or {}).get("auto", {}))

            def due(action: str) -> bool:
                return time.time() - float(done.get(action, 0)) > day

            # one change per tick and server: updates first, a reboot when nothing else is left to do
            job = None
            if h.auto_security_updates and ({"UPD-001", "VUL-001"} & failing.keys()) and due("security_updates"):
                job = "security_updates"
            elif h.auto_harden:
                fixes = (pbs.PLAYBOOKS.get(f.playbook or "") for f in failing.values())
                job = next((pb.id for pb in fixes if pb and pb.auto_safe and due(pb.id)), None)
            if job is None and h.auto_reboot and "UPD-004" in failing and due("reboot"):
                last = float(done.get("reboot", 0))
                helps = not last or _helps(db, scan, last)
                if helps:
                    job = "reboot"
                elif helps is False and done.get("in_vain") != last:
                    shield.set_marks(db, h, {"auto": {**done, "in_vain": last}})
                    vain.append((h.id, h.name))
            if job:
                jobs.append((h.id, job))
                shield.set_marks(db, h, {"auto": {**done, job: time.time()}})
    for hid, name in vain:
        notify("job", "medium", f"{name}: the automatic reboot did not help", "The server has started again and still says that a reboot is required "
               "(finding UPD-004). NovaShield does not restart it once more for that. The automatic reboot is back when a scan has found none pending.",
               host=name, dedup_key=f"reboot-in-vain:{hid}", link_path=f"/#/hosts/{hid}")
    for hid, pb in jobs:
        try:
            start_job(hid, pb, {}, "automation")
        except Exception as exc:  # noqa: BLE001
            log.warning("automation job %s on host %s refused: %s", pb, hid, exc)


def intel_tick() -> None:
    """GeoIP dataset upkeep, threat enrichment, reputation lookups and community reports."""
    from . import intel

    with session_scope() as db:
        cfg = intel.get_config(db)
    if cfg.get("geoip_enabled", True) and _due("geo", 6 * 3600):
        spawn(refresh_geo())
    if _due("intel", 300):
        spawn(intel.auto_lookups())
    spawn(intel.flush_reports())


async def refresh_geo() -> None:
    from . import geo

    try:
        before, loaded = geo.status()["updated"], geo.get() is not None
        st = await asyncio.wait_for(geo.refresh(), GEO_LIMIT_S)
    except Exception as exc:  # noqa: BLE001
        log.warning("GeoIP/ASN dataset update failed: %s", str(exc) or type(exc).__name__)
        return
    if st["updated"] != before or not loaded:  # the network blocks are read from this data
        await refresh_feeds(network_only=True)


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
        feeds = [(f.id, f.url, list(f.entries or [])) for f in db.query(BlockFeed).filter(BlockFeed.enabled.is_(True)).all()]
    if network_only:
        feeds = [f for f in feeds if not f[1].startswith("https://")]
    if not feeds:
        return
    async def https_only(request: httpx.Request) -> None:  # a redirect must not downgrade a feed to plain http
        if request.url.scheme != "https":
            raise httpx.RequestError(f"feed redirect to {request.url.scheme}:// refused", request=request)

    from .netutil import Client, guard_request

    async with Client(total=300, timeout=60, follow_redirects=True, headers={"User-Agent": "NovaShield", "Accept-Encoding": "gzip"},
                      event_hooks={"request": [https_only, guard_request]}) as c:
        for fid, url, old in feeds:
            try:
                if url.startswith("https://"):
                    r = await c.get(url)
                    r.raise_for_status()
                    entries, err = await asyncio.to_thread(lambda: shield.read_feed(r.text, old))
                    if entries is None:
                        log.warning("block feed %s not applied: %s", url, err)
                else:
                    entries, err = await asyncio.to_thread(network_feed_entries, url), ""
            except Exception as exc:  # noqa: BLE001
                entries, err = None, str(exc)[:500]
            with session_scope() as db:
                f = db.get(BlockFeed, fid)
                if f is None:
                    continue
                f.last_fetch, f.last_error = utcnow(), err
                if entries is not None:
                    f.entries = entries
    realtime.broadcast_block([])  # request a sync of all shielded hosts


def _prune(model, *conditions, batch: int = 1000) -> int:
    """Delete the matching rows in small transactions with pauses: a big clean-up never locks the database for long.
    The conditions are part of the DELETE as well - a row that changed since it was selected stays."""
    key, total = inspect(model).primary_key[0], 0
    while True:
        began = time.monotonic()
        with session_scope() as db:
            ids = [i for i, in db.query(key).filter(*conditions).limit(batch).all()]
            if ids:
                total += db.query(model).filter(key.in_(ids), *conditions).delete(synchronize_session=False)
        if len(ids) < batch:
            return total
        time.sleep(min(1.0, max(0.02, time.monotonic() - began)))


def retention(settings: dict[str, Any]) -> None:
    """Delete what is older than "Keep history (days)". Runs in a worker thread, in portions (large rows in small ones)."""
    days = limited("retention_days", settings.get("retention_days", 90))

    def before(n: float) -> datetime:
        return utcnow() - timedelta(days=n)

    n: dict[str, int] = {"scans": 0}
    with session_scope() as db:
        hids = [i for i, in db.query(Host.id).all()]
    for hid in hids:
        with session_scope() as db:
            mine = db.query(Scan.id).filter(Scan.host_id == hid).order_by(Scan.id.desc())
            keep = [i for i, in mine.limit(5).all()] + [i for i, in mine.filter(Scan.status == "done").limit(1).all()]
        n["scans"] += _prune(Scan, Scan.host_id == hid, Scan.started_at < before(days), Scan.status != "running", ~Scan.id.in_(keep), batch=20)
    # the last run of every playbook on a server, and the last successful one, tell what is installed there
    last = [select(func.max(Job.id)).where(*cond).group_by(Job.host_id, Job.playbook) for cond in ((), (Job.status == "success",))]
    n["jobs"] = _prune(Job, Job.started_at < before(days), Job.status.notin_(["queued", "running"]), *(~Job.id.in_(q) for q in last), batch=50)
    undecided = AIPendingAction.status.in_(["pending", "approving"])
    n["AI actions"] = _prune(AIPendingAction, AIPendingAction.created_at < before(days), ~undecided)
    n["AI incidents"] = _prune(AIIncident, AIIncident.created_at < before(days), AIIncident.status != "investigating",
                               ~AIIncident.id.in_(select(AIPendingAction.incident_id).where(undecided, AIPendingAction.incident_id.isnot(None))), batch=50)
    n["honeypot sessions"] = _prune(HoneypotSession, HoneypotSession.started_at < before(days), batch=50)  # their number: ssh_honeypot._trim
    n["health samples"] = _prune(HealthSample, HealthSample.ts < before(min(days, 30)))
    n["attack events"] = _prune(ThreatEvent, ThreatEvent.ts < before(min(days, 30)))
    n["observed addresses"] = _prune(ThreatIP, ThreatIP.status == "observed", ThreatIP.last_seen < before(30))
    n["audit entries"] = _prune(AuditLog, AuditLog.ts < before(max(days, 365)))
    n["cached advisories"] = _prune(VulnCache, VulnCache.fetched_at < before(max(days, 30)), batch=50)
    n["expired sign-ins"] = _prune(UserSession, UserSession.expires_at < before(1))
    from . import actions, monitors, traps

    with session_scope() as db:
        monitors.retention(db)
        traps.cleanup(db, max(days, 90))
    actions.cleanup()
    log.info("retention cleanup done (keep %s days): %s", days, ", ".join(f"{v} {k}" for k, v in n.items() if v) or "nothing to delete")
