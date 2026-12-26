# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A server that counts as online while its reports or scans no longer arrive is told once, and again when they do."""
import asyncio
import time
from datetime import timedelta
from types import SimpleNamespace

import pytest

from novashield import engine, gate, migrations, realtime, scheduler, vitals
from novashield.api.host_routes import fleet_row, host_out
from novashield.api.system_routes import build_dashboard
from novashield.db import session_scope
from novashield.models import Host, Setting, utcnow
from novashield.settings_store import set_settings
from scan_helpers import Server, add_host, change, connect, host, notes, quiet_scheduler, report

AGENT = {"access": {"mode": "agent", "tier": "monitor", "version": gate.version(), "state": "current"}}
SSH = {"access": {"mode": "gate", "tier": "monitor", "version": gate.version(), "state": "current", "from": "192.0.2.1"}}


@pytest.fixture
def world(monkeypatch):
    """Ticks see the given system only; NovaShield has been running for a week."""
    quiet_scheduler(monkeypatch)
    monkeypatch.setattr(scheduler, "_started", time.time() - 7 * 86400)
    monkeypatch.setattr(scheduler, "_since", {})
    monkeypatch.setattr(scheduler, "_every", ())
    monkeypatch.setattr(scheduler, "_shorter", 0.0)
    monkeypatch.setattr(engine, "scan_due", lambda *a: False)
    sent = notes(monkeypatch)

    def tick(hid: int, times: int = 1) -> list:
        with session_scope() as db:
            for h in db.query(Host).filter(Host.id != hid).all():
                h.enabled = False

        async def run():
            await scheduler.tick()
            await asyncio.sleep(0)
            while busy := [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]:
                await asyncio.wait(busy, timeout=10)
        for _ in range(times):
            asyncio.run(run())
        out = [(e, s) for e, s, _ in sent]
        sent.clear()
        return out
    yield tick
    with session_scope() as db:
        db.query(Host).update({"enabled": True})
        for hid, in db.query(Host.id).all():
            realtime._watchers.pop(hid, None)


def ago(**kw):
    return utcnow() - timedelta(**kw)


def issues(hid: int) -> list[str]:
    with session_scope() as db:
        return [i["text"] for i in fleet_row(db.get(Host, hid), None, {}, utcnow(), False)["issues"]]


def dashboard(hid: int) -> list[str]:
    with session_scope() as db:
        return [a["title"] for a in build_dashboard(db)["alarms"] if a["host_id"] == hid]


def shown_health(hid: int) -> set:
    with session_scope() as db:
        return {host_out(db, db.get(Host, hid))["health_status"], *(r["health_status"] for r in build_dashboard(db)["ranking"] if r["id"] == hid)}


def alive(hid: int) -> None:
    realtime.agent_watcher(hid).last_push = time.time()


def test_an_agent_whose_collector_hangs(world, monkeypatch):
    hid = add_host("hangs", status="online", health_status="healthy", last_scan_at=ago(days=12), last_report_at=ago(days=12), last_probe_at=ago(days=12), options=AGENT)
    alive(hid)
    assert world(hid, 5) == [("host_down", "medium")]  # one message for its probes and its scans
    assert host(hid).status == "online" and "restart novashield-agent" in host(hid).status_detail
    assert any("no health report since" in t for t in issues(hid)) and dashboard(hid) == ["No health reports"]
    assert shown_health(hid) == {None}
    connect(monkeypatch, Server())
    asyncio.run(engine.probe_host(hid, pushed=report()))
    alive(hid)
    change(hid, last_scan_at=ago(hours=1))
    assert world(hid, 3) == [("host_up", "low")]
    assert host(hid).status_detail == "" and issues(hid) == [] and dashboard(hid) == [] and shown_health(hid) == {"healthy"}


def test_the_first_start_after_an_update(world):
    """The time of the last report is new: it is taken from the scans and probes of before."""
    known = {"hung": (ago(hours=20), ago(hours=9), AGENT), "scanned": (ago(hours=9), ago(minutes=1), SSH), "new": (None, None, AGENT)}
    ids = {n: add_host(n, status="online", created_at=ago(days=700), last_scan_at=scan, last_probe_at=probe, options=o) for n, (scan, probe, o) in known.items()}
    with session_scope() as db:
        db.get(Setting, migrations.KEY).value = 3
        db.flush()
        assert migrations.run(db) == migrations.MIGRATIONS[-1][0]
    assert [host(i).last_report_at for i in ids.values()] == [known["hung"][1], known["scanned"][0], None]
    alive(ids["hung"])
    assert world(ids["hung"], 2) == [("host_down", "medium")]
    day = f"{known['hung'][1]:%Y-%m-%d at %H:%M} UTC"
    assert day in host(ids["hung"]).status_detail and issues(ids["hung"]) == [f"no health report since {day.replace('at ', '')}"]


def test_a_server_whose_probes_never_get_through(world, monkeypatch):
    connect(monkeypatch, Server())
    monkeypatch.setattr(engine.checks_mod, "health_results", lambda *a: 1 / 0)
    hid = add_host("broken-probe", status="online", last_scan_at=ago(hours=1), last_report_at=ago(minutes=70), last_probe_at=ago(minutes=6), options=SSH)
    assert world(hid, 3) == [("host_down", "medium")] and "could not be completed" in host(hid).status_detail


def test_scans_that_never_arrive(world):
    """The probes work: only the scans are missing."""
    hid = add_host("no-scans", status="online", last_scan_at=ago(hours=17), last_report_at=utcnow(), last_probe_at=utcnow(), options=AGENT)
    alive(hid)
    assert world(hid, 3) == []
    change(hid, last_scan_at=ago(hours=19))
    assert world(hid, 3) == [("host_down", "medium")] and host(hid).scan_told and "no complete scan for a long time" in issues(hid)


@pytest.mark.parametrize("reports,scan", [(50, 60), (5, 17 * 60)])
def test_nothing_is_said_in_time(world, reports, scan):
    hid = add_host("in-time", status="online", last_scan_at=ago(minutes=scan), last_report_at=ago(minutes=reports), last_probe_at=utcnow(), options=AGENT)
    alive(hid)
    assert world(hid, 3) == [] and dashboard(hid) == []


@pytest.mark.parametrize("access", [AGENT, SSH])
def test_reports_novashield_cannot_store_are_not_missing(world, monkeypatch, access):
    """Its own database fails: no server is blamed for that, and afterwards each one gets the time to report again."""
    hid = add_host("stored", status="online", last_scan_at=ago(hours=1), last_report_at=ago(hours=3), last_probe_at=utcnow(), scan_fails=5, options=access)
    alive(hid)
    monkeypatch.setattr(engine, "scan_due", lambda *a: access is AGENT)
    monkeypatch.setattr(vitals, "_failing", {})
    vitals.failed("database", "database or disk is full")
    assert world(hid, 3) == [] and not host(hid).scan_told and dashboard(hid) == []
    vitals.ok("database")
    monkeypatch.setattr(engine, "scan_due", lambda *a: False)
    assert world(hid, 3) == []
    scheduler._shorter -= 3700
    assert world(hid, 3) == [("host_down", "medium")]  # it still sends nothing


def test_the_time_novashield_was_away_does_not_count(world, monkeypatch):
    hid = add_host("restart", status="online", last_scan_at=ago(days=3), last_report_at=ago(days=3), last_probe_at=utcnow(), options=AGENT)
    alive(hid)
    monkeypatch.setattr(scheduler, "_started", time.time() - 1800)
    assert world(hid, 2) == []
    # and what was told before stays as it is
    change(hid, alarm_state={"reports": {"level": "warn", "since": "2026-01-01T00:00:00Z", "title": "No health reports"}})
    assert world(hid, 2) == [] and dashboard(hid) == ["No health reports"]


@pytest.fixture
def intervals():
    def save(scan: int, probe: int) -> None:
        with session_scope() as db:
            set_settings(db, {"scan_interval_minutes": scan, "probe_interval_minutes": probe})
    yield save
    with session_scope() as db:
        db.query(Setting).filter(Setting.key.in_(["scan_interval_minutes", "probe_interval_minutes"])).delete()


@pytest.mark.parametrize("options", [SSH, AGENT], ids=["ssh", "agent"])
def test_shorter_intervals_apply_from_now_on(world, monkeypatch, intervals, options):
    """A system that kept to the longer ones is not late, and has as much time as with any other interval."""
    connect(monkeypatch, Server())
    hid = add_host("shorter", status="online", last_scan_at=ago(hours=5), last_report_at=ago(minutes=100), last_probe_at=ago(minutes=100), options=options)
    alive(hid)
    intervals(360, 120)
    assert world(hid, 2) == []
    intervals(60, 5)
    assert world(hid, 3) == []
    intervals(60, 10)  # a longer one changes nothing
    monkeypatch.setattr(scheduler, "_shorter", time.time() - 3 * 3600 - 60)
    alive(hid)
    change(hid, last_report_at=utcnow(), last_probe_at=utcnow())
    assert world(hid, 3) == [("host_down", "medium")] and host(hid).scan_told


def test_a_longer_interval_does_not_end_the_alarm(world, intervals):
    hid = add_host("longer", status="online", last_scan_at=ago(hours=2), last_report_at=ago(hours=2), last_probe_at=utcnow(), options=AGENT)
    alive(hid)
    assert world(hid) == [("host_down", "medium")]
    intervals(360, 60)
    assert world(hid, 2) == [] and dashboard(hid) == ["No health reports"]
    change(hid, last_report_at=utcnow())
    assert world(hid, 2) == [("host_up", "low")] and dashboard(hid) == []


def test_a_break_counts_like_a_start(world, monkeypatch):
    """The container was paused for a while, or the clock was set: what did not arrive meanwhile gets its time again."""
    now, waited, steps = [time.time()], [], [3, 20, 45, 660, 20, -86400, 20]

    async def sleep(seconds):
        if not steps:
            raise asyncio.CancelledError
        now[0] += steps.pop(0)

    async def tick():
        waited.append(round(now[0] - scheduler._started))
    monkeypatch.setattr(scheduler, "time", SimpleNamespace(time=lambda: now[0]))
    monkeypatch.setattr(scheduler, "asyncio", SimpleNamespace(sleep=sleep))
    monkeypatch.setattr(scheduler, "tick", tick)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(scheduler.loop())
    assert waited == [3, 23, 68, 0, 20, 0, 20]


def test_a_paused_system_gets_time_to_report(world):
    hid = add_host("paused", status="online", enabled=False, last_scan_at=ago(days=30), last_report_at=ago(days=30), last_probe_at=ago(days=30), options=AGENT)
    assert world(hid) == []
    change(hid, enabled=True)
    assert world(hid, 2) == [] and host(hid).status == "online"  # its agent has not come back yet either
    scheduler._since[hid] = time.time() - 400
    assert world(hid) == [("host_down", "high")]


def test_an_outage_replaces_the_alarm(world):
    hid = add_host("gone", status="online", last_scan_at=ago(hours=1), last_report_at=ago(hours=3), last_probe_at=utcnow(), options=AGENT)
    alive(hid)
    assert world(hid) == [("host_down", "medium")]
    realtime.agent_watcher(hid).last_push = time.time() - 300
    assert world(hid, 3) == [("host_down", "high")] and dashboard(hid) == [] and host(hid).status == "offline"


def test_agents_get_time_after_a_start(world, monkeypatch):
    """One may still wait for the answer to a request of before."""
    hid = add_host("slow-agent", status="online", last_scan_at=utcnow(), last_report_at=utcnow(), last_probe_at=utcnow(), options=AGENT)
    for seconds, expected in ((10, []), (300, []), (400, [("host_down", "high")])):
        monkeypatch.setattr(scheduler, "_started", time.time() - seconds)
        assert world(hid) == expected
