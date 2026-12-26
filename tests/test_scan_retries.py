# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A scan that fails ends as failed with its reason, waits before the next attempt, and the probes go on meanwhile."""
import asyncio
import json
import threading
import time
from datetime import timedelta

import pytest

from novashield import engine, realtime, releases, scheduler
from novashield.api import host_routes
from novashield.auth import Principal
from novashield.connectors.ssh import SSHError
from novashield.crypto import Vault
from novashield.db import session_scope
from novashield.models import Credential, HealthSample, Host, Scan, utcnow
from scan_helpers import Server, add_host, change, connect, host, notes, quiet_scheduler, report, scans

EVERY = timedelta(hours=6)


@pytest.fixture
def only(monkeypatch):
    """Ticks that see one system only, without any of the other scheduled work."""
    quiet_scheduler(monkeypatch)
    monkeypatch.setattr(scheduler, "_started", 0.0)

    def pick(hid: int) -> None:
        with session_scope() as db:
            for h in db.query(Host).filter(Host.id != hid).all():
                h.enabled = False
    yield pick
    with session_scope() as db:
        db.query(Host).update({"enabled": True})


def tick() -> None:
    async def run():
        await scheduler.tick()
        while True:
            busy = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
            if not busy:
                return
            await asyncio.wait(busy, timeout=10)
    asyncio.run(run())


def later(hid: int, minutes: float) -> None:
    """The same as waiting: everything stored about attempts is that much older."""
    h = host(hid)
    back = timedelta(minutes=minutes)
    change(hid, **{k: getattr(h, k) - back for k in ("last_scan_try", "last_scan_at", "last_probe_at") if getattr(h, k, None)})


def test_an_unreachable_server_is_not_scanned_at_every_tick(monkeypatch, only):
    notes(monkeypatch)
    hid = add_host("down", status="online", last_scan_at=utcnow() - timedelta(hours=7), last_seen=utcnow())
    only(hid)
    opened = connect(monkeypatch, SSHError("connection refused"))
    for _ in range(10):
        tick()
    assert [p for _, p in opened] == ["scan", "probe", "probe"]  # the probe is the next look at it, and decides at its second attempt
    assert scans(hid) == [("failed", "connection refused")] and host(hid).status == "offline"
    for _ in range(3):
        later(hid, 6)
        tick()
    assert [p for _, p in opened][3:] == ["probe"] * 3  # while it is down the probes look whether it is back
    later(hid, 6 * 60)
    for _ in range(3):
        tick()
    assert [p for _, p in opened][6:] == ["scan", "probe"] and host(hid).scan_fails == 1  # what fails while it is down does not count
    with session_scope() as db:
        assert db.query(HealthSample).filter(HealthSample.host_id == hid).count() == 6


def test_a_server_that_is_back_is_scanned_without_waiting(monkeypatch, only):
    notes(monkeypatch)
    hid = add_host("back", status="online", last_scan_at=utcnow() - timedelta(hours=7), last_seen=utcnow())
    only(hid)
    connect(monkeypatch, SSHError("connection refused"))
    for minutes in (0, 1, 6, 361, 361, 1):
        later(hid, minutes) if minutes else None
        tick()
    assert host(hid).scan_fails == 1 and host(hid).status == "offline" and len(scans(hid)) == 3
    connect(monkeypatch, Server())
    later(hid, 6)
    tick()  # the probe finds it
    assert host(hid).status == "online" and len(scans(hid)) == 3
    tick()
    assert scans(hid)[-1] == ("done", "") and host(hid).scan_fails == 0
    assert utcnow() - host(hid).last_scan_at < timedelta(minutes=1)


def test_a_changed_or_tested_system_is_tried_at_once():
    hid = add_host("edited", status="offline", scan_fails=4, last_scan_try=utcnow())
    assert not engine.scan_due(host(hid), utcnow(), EVERY)
    with session_scope() as db:
        host_routes.update_host(hid, host_routes.HostPatch(notes="new key installed"), Principal(1, "unit", "admin", "session", "192.0.2.3"), db)
    assert engine.scan_due(host(hid), utcnow(), EVERY) and host(hid).scan_fails == 4


def test_waiting_times_grow_and_stay_below_the_interval():
    now = utcnow()
    h = Host(kind="linux", status="online", scan_fails=0)
    assert engine.scan_due(h, now, EVERY)  # never scanned
    h.last_scan_at = now - timedelta(hours=1)
    assert not engine.scan_due(h, now, EVERY)
    h.last_scan_at = now - timedelta(hours=8)
    assert engine.scan_due(h, now, EVERY)

    def wait() -> int:
        return next(m for m in range(0, 1000) if engine.scan_due(h, h.last_scan_try + timedelta(minutes=m), EVERY))

    h.last_scan_try, waits = now, []
    for h.scan_fails in range(1, 7):
        waits.append(wait())
    assert waits == [5, 15, 60, 180, 180, 180]
    assert engine.scan_due(h, now + timedelta(minutes=30), timedelta(minutes=30))
    h.status = "offline"  # the probes look after it
    assert wait() == 360
    h.scan_fails = 0
    assert wait() == 360
    h.kind, h.scan_fails = "windows", 6  # no probes there: looked at often enough to notice that it is back
    assert wait() == 15
    h.last_scan_at = now - timedelta(minutes=30)  # also when only a scan somebody asked for has failed
    assert wait() == 15
    h.scan_fails = 0
    assert not engine.scan_due(h, now + timedelta(hours=5), EVERY)
    h.last_scan_at, h.scan_fails = now - timedelta(hours=8), 6
    h.status = "error"
    assert wait() == 180


class Clock:
    """Minutes that pass only when a test says so. Follows one server and what NovaShield does with it."""

    def __init__(self, monkeypatch, hid: int):
        self.now, self.start, self.hid, self.log, self.down_until = utcnow(), utcnow(), hid, [], None
        self.takes = {"scan": 0.1, "probe": 0.1}
        self.fails = lambda purpose: False
        for module in (engine, scheduler):
            monkeypatch.setattr(module, "utcnow", lambda: self.now)
        monkeypatch.setattr(engine, "notify", lambda event, severity, title, *a, **k: self.log.append((self.minute(), title)))
        connect(monkeypatch, Server())
        monkeypatch.setattr(engine, "open_host", self.open)
        change(hid, last_seen=self.now, last_scan_at=self.now - timedelta(hours=7), last_probe_at=self.now - timedelta(minutes=1))

    def minute(self) -> float:
        return round((self.now - self.start).total_seconds() / 60, 1)

    async def open(self, host_id, purpose="scan"):
        self.log.append((self.minute(), purpose))
        if self.down_until and self.now < self.down_until:
            raise SSHError("connection timed out")
        clock, server = self, Server()
        answer = server._collect

        def collect(out):
            clock.now += timedelta(minutes=clock.takes[purpose])
            if clock.fails(purpose):
                raise SSHError("command timed out")
            return answer(out)

        server._collect = collect
        return server

    def run(self, minutes: float, step: float = 1 / 3) -> None:
        while self.minute() < minutes:
            tick()
            self.now += timedelta(minutes=step)

    def times(self, purpose: str) -> list[float]:
        return [t for t, w in self.log if w == purpose]

    def told(self, words: str) -> list[float]:
        return [t for t, w in self.log if words in w and " " in w]


def test_the_wait_begins_when_the_attempt_ends(monkeypatch, only):
    """A scan that runs into its time limit leaves room for the probes before the next one."""
    hid = add_host("slow", status="online")
    only(hid)
    c = Clock(monkeypatch, hid)
    c.takes["scan"], c.fails = 15, lambda purpose: purpose == "scan"
    c.run(130)
    started = c.times("scan")[:4]
    waits = [b - a - 15 for a, b in zip(started, started[1:])]
    assert [w <= wait <= w + 1 for w, wait in zip((5, 15, 60), waits)] == [True] * 3
    assert all(any(t + 15 <= p <= t + 16 for p in c.times("probe")) for t in started[:3])
    assert c.told("unreachable") == [] and len(c.told("could not be scanned")) == 1 and host(hid).status == "online"


def test_a_server_whose_commands_hang_is_reported_soon(monkeypatch, only):
    hid = add_host("hanging", status="online")
    only(hid)
    c = Clock(monkeypatch, hid)
    c.takes, c.fails = {"scan": 15, "probe": 2}, lambda purpose: True
    c.run(120)
    assert len(c.told("is unreachable")) == 1 and c.told("is unreachable")[0] <= 20
    assert host(hid).status == "offline" and len(c.times("scan")) == 1 and len(c.times("probe")) > 10


@pytest.mark.parametrize("takes", [0, 3, 15])
def test_a_scan_that_takes_the_server_down_is_not_repeated_all_day(monkeypatch, only, takes):
    """It is back after five minutes every time - only a completed scan ends the growing waits."""
    hid = add_host("overloaded", status="online")
    only(hid)
    c = Clock(monkeypatch, hid)
    c.takes["scan"] = takes

    def fails(purpose):
        if purpose == "scan":
            c.down_until = c.now + timedelta(minutes=5)
        return purpose == "scan"

    c.fails = fails
    c.run(24 * 60, step=4)
    n = len(c.times("scan"))
    assert 6 <= n <= 12 and len(c.told("could not be scanned")) == 1 and 1 <= len(c.told("is unreachable")) <= n
    c.fails, c.start = lambda purpose: False, c.now
    c.run(200, step=4)
    assert host(hid).scan_fails == 0 and scans(hid)[-1] == ("done", "") and host(hid).status == "online"


def test_a_connection_refused_for_scans_only(monkeypatch, only):
    hid = add_host("picky", status="online")
    only(hid)
    c = Clock(monkeypatch, hid)
    real = c.open

    async def refuse(host_id, purpose="scan"):
        conn = await real(host_id, purpose)
        if purpose == "scan":
            raise SSHError("connection refused")
        return conn

    monkeypatch.setattr(engine, "open_host", refuse)
    c.run(10 * 60, step=4)
    assert 4 <= len(c.times("scan")) <= 7 and host(hid).status == "online"


@pytest.mark.parametrize("nth", [1, 2, 3, 4])
def test_scans_that_never_work_are_told_once(monkeypatch, only, nth):
    """Also when one of the attempts finds the server away for three minutes."""
    hid = add_host("never", status="online")
    only(hid)
    c = Clock(monkeypatch, hid)
    c.fails, real = lambda purpose: purpose == "scan", c.open

    async def opener(host_id, purpose="scan"):
        if purpose == "scan" and len(c.times("scan")) == nth - 1:
            c.down_until = c.now + timedelta(minutes=3)
        return await real(host_id, purpose)

    monkeypatch.setattr(engine, "open_host", opener)
    c.run(24 * 60, step=2)
    assert len(c.times("scan")) > 5 and len(c.told("could not be scanned")) == 1 and host(hid).status == "online"


def test_scans_that_never_work_are_told_after_a_restart(monkeypatch, only):
    sent = notes(monkeypatch)
    hid = add_host("restarted", status="online", last_seen=utcnow())
    only(hid)
    connect(monkeypatch, Server(SSHError("command timed out")))
    for _ in range(2):
        asyncio.run(engine.scan_host(hid))
    with session_scope() as db:  # the third attempt was under way when NovaShield stopped
        db.add(Scan(host_id=hid, status="running", trigger="schedule"))
        db.get(Host, hid).scan_fails += 1
    assert engine.abort_stale_scans() == 1 and sent == []
    for _ in range(3):
        asyncio.run(engine.scan_host(hid))
    assert [t.split(" ", 1)[1] for _, _, t in sent] == ["could not be scanned"]


def test_a_login_that_cannot_be_decrypted_says_so(monkeypatch):
    sent = notes(monkeypatch)
    with session_scope() as db:
        cred = Credential(name=f"other-key-{time.time_ns()}", kind="password", secret_enc=Vault("another-secret-key-of-unit-tests-0123456789").encrypt("x", "credential"))
        db.add(cred)
        db.flush()
        cid = cred.id
    for kind in ("linux", "windows", "portainer"):
        hid = add_host(f"locked-{kind}", kind=kind, status="online", last_seen=utcnow(), credential_id=cid)
        for _ in range(3):
            asyncio.run(engine.scan_host(hid))
        asyncio.run(engine.probe_host(hid))
        assert [s for s, _ in scans(hid)] == ["failed"] * 3 and "cannot be decrypted" in scans(hid)[0][1]
        assert host(hid).status == "offline" and "cannot be decrypted" in host(hid).status_detail
    assert [(e, s) for e, s, _ in sent] == [("host_down", "high")] * 3 and not any("answers" in t for _, _, t in sent)


def test_a_failed_scan_of_a_reachable_server_does_not_call_it_unreachable(monkeypatch, only):
    sent = notes(monkeypatch)
    hid = add_host("halfway", status="online", last_seen=utcnow())
    only(hid)
    connect(monkeypatch, Server(SSHError("command timed out after 900s")))
    asyncio.run(engine.scan_host(hid))
    assert scans(hid) == [("failed", "command timed out after 900s")]
    assert host(hid).status == "online" and sent == [] and host(hid).last_scan_try and host(hid).last_scan_at is None
    for _ in range(4):
        asyncio.run(engine.scan_host(hid))
    assert [(e, s) for e, s, _ in sent] == [("host_down", "medium")] and "could not be scanned" in sent[0][2]  # once, after three in a row


@pytest.mark.parametrize("text", [report(version="x.04"), report(uptime="abc"), report(uptime="nan"), report(nproc="9" * 400, uptime="1e999"),
                                  report(loadavg="nan inf 0.1"), report(extra="@@NS:sshd\nport \u00b2\n")])
def test_unusual_values_do_not_stop_the_scan(monkeypatch, text):
    notes(monkeypatch)
    hid = add_host("odd", status="online")
    connect(monkeypatch, Server(text))
    asyncio.run(engine.scan_host(hid))
    assert scans(hid) == [("done", "")]
    asyncio.run(engine.probe_host(hid))
    h = host(hid)
    assert h.last_probe_at and h.last_scan_at and h.facts["uptime_s"] >= 0
    json.dumps([h.facts, h.alarm_state], allow_nan=False)
    with session_scope() as db:
        assert db.query(HealthSample).filter(HealthSample.host_id == hid, HealthSample.online.is_(True)).count() == 2


def test_reports_are_read_beside_the_event_loop(monkeypatch):
    notes(monkeypatch)
    threads = []

    def seen(fn):
        return lambda *a: threads.append(threading.current_thread() is threading.main_thread()) or fn(*a)

    monkeypatch.setattr(engine, "parse_all", seen(engine.parse_all))
    monkeypatch.setattr(engine, "clean", seen(engine.clean))
    monkeypatch.setattr(engine.win, "to_facts", seen(engine.win.to_facts))
    hid, other = add_host("beside"), add_host("beside-win", kind="windows")
    connect(monkeypatch, Server())
    asyncio.run(engine.probe_host(hid))
    asyncio.run(engine.scan_host(hid))
    asyncio.run(engine.scan_host(hid, pushed=report()))
    asyncio.run(engine.probe_host(hid, pushed=report()))
    connect(monkeypatch, Server(windows()))
    asyncio.run(engine.scan_host(other))
    assert [s for s, _ in scans(hid) + scans(other)] == ["done"] * 3
    assert len(threads) >= 9 and threads.count(True) <= 2  # what is small may stay: the access record of a server


def test_any_error_ends_the_scan_and_the_probe(monkeypatch, only):
    notes(monkeypatch)
    hid = add_host("surprise", status="online")
    only(hid)
    connect(monkeypatch, Server())
    monkeypatch.setattr(engine.checks_mod, "run_checks", lambda ctx: 1 / 0)
    for _ in range(3):
        tick()
    assert [s for s, _ in scans(hid)] == ["failed"] and "ZeroDivisionError" in scans(hid)[0][1]
    assert host(hid).status == "online" and not engine.is_scanning(hid)
    seen = host(hid).last_probe_at
    assert seen is not None  # the probes ran
    monkeypatch.setattr(engine.checks_mod, "health_results", lambda *a: 1 / 0)
    asyncio.run(engine.probe_host(hid))
    assert host(hid).last_probe_at > seen and "health check could not be completed" in host(hid).status_detail


def test_a_failed_agent_scan_is_asked_for_again(monkeypatch, only):
    sent = notes(monkeypatch)
    hid = add_host("agent-again", status="online", options={"access": {"mode": "agent", "tier": "monitor"}})
    only(hid)
    connect(monkeypatch, Server())
    monkeypatch.setattr(engine.checks_mod, "run_checks", lambda ctx: 1 / 0)
    asyncio.run(engine.scan_host(hid, trigger="agent", pushed=report()))
    assert [s for s, _ in scans(hid)] == ["failed"]
    assert host(hid).status == "online" and sent == []
    w = realtime.agent_watcher(hid)
    w.last_push = time.time()
    tick()
    assert not w.scan_requested
    later(hid, 6)
    tick()
    assert w.scan_requested
    w.scan_requested = False
    tick()
    assert not w.scan_requested  # asked once per waiting time
    later(hid, 6)
    tick()
    assert not w.scan_requested  # nothing came: the next request waits longer
    asyncio.run(engine.scan_host(hid, trigger="agent", pushed=report()))
    assert host(hid).scan_fails == 2  # the attempt it was asked for
    later(hid, 16)
    tick()
    assert w.scan_requested and sent == []
    asyncio.run(engine.scan_host(hid, trigger="agent", pushed=report()))
    assert host(hid).scan_fails == 3 and [(e, s) for e, s, _ in sent] == [("host_down", "medium")]
    realtime.forget(hid)


def test_an_agent_that_never_sends_the_scan_it_is_asked_for(monkeypatch, only):
    sent = notes(monkeypatch)
    hid = add_host("agent-lost", status="online", scan_fails=1, last_scan_try=utcnow(), last_probe_at=utcnow(),
                   options={"access": {"mode": "agent", "tier": "monitor"}})
    only(hid)
    w, asked = realtime.agent_watcher(hid), 0
    for _ in range(6):
        later(hid, 200)
        w.last_push, w.scan_requested = time.time(), False
        tick()
        asked += w.scan_requested
    assert asked == 6 and [t.split(" ", 1)[1] for _, _, t in sent] == ["could not be scanned"]
    realtime.forget(hid)


def test_silence_of_an_agent_counts_only_after_a_moment(monkeypatch, only):
    notes(monkeypatch)
    hid = add_host("agent-quiet", status="online", created_at=utcnow() - timedelta(days=1), options={"access": {"mode": "agent", "tier": "monitor"}})
    only(hid)
    monkeypatch.setattr(scheduler, "_started", time.time() - 10)
    tick()
    assert host(hid).status == "online"  # NovaShield itself has just started
    monkeypatch.setattr(scheduler, "_started", time.time() - 400)
    tick()
    assert host(hid).status == "offline" and "stopped reporting" in host(hid).status_detail
    assert all("/usr/local/lib/novashield/gate agent" in t for t in (host(hid).status_detail, asyncio.run(engine.test_connection(hid))["error"]))


def test_an_agent_that_streams_without_reports(monkeypatch, only):
    sent = notes(monkeypatch)
    hid = add_host("agent-stream", status="online", last_report_at=utcnow() - timedelta(minutes=50), last_scan_at=utcnow() - timedelta(hours=2),
                   options={"access": {"mode": "agent", "tier": "monitor"}})
    only(hid)
    connect(monkeypatch, Server())
    monkeypatch.setattr(scheduler, "_started", time.time() - 7200)
    realtime.agent_watcher(hid).last_push = time.time()
    tick()
    assert not host(hid).status_detail  # a long scan may be running
    change(hid, last_report_at=utcnow() - timedelta(minutes=70))
    monkeypatch.setattr(scheduler, "_started", time.time() - 60)
    tick()
    assert not host(hid).status_detail  # NovaShield itself was away
    monkeypatch.setattr(scheduler, "_started", time.time() - 7200)
    tick()
    assert host(hid).status == "online" and "its last report came on" in host(hid).status_detail
    tick()
    assert [(e, s) for e, s, _ in sent] == [("host_down", "medium")] and "no health reports" in sent[0][2]
    asyncio.run(engine.probe_host(hid, pushed=report()))
    tick()
    assert not host(hid).status_detail and [(e, s) for e, s, _ in sent[1:]] == [("host_up", "low")]
    realtime.forget(hid)


# --------------------------------------------------------------------------- Windows


def windows(**changes) -> str:
    data = {"os": {"caption": "Windows Server 2022", "version": "10.0", "build": "20348", "displayVersion": "21H2"}, "hostname": "win", "isAdmin": True,
            "defender": {"enabled": True, "realtime": True, "sigAgeDays": 0}, "av": ["Defender"], "firewall": [{"name": "Domain", "enabled": True}],
            "health": {"cpu": 5, "memTotalMB": 8000, "memFreeMB": 4000, "nproc": 4, "disks": [{"name": "C:", "size": 1000000, "free": 500000}]},
            "listening": [{"proto": "tcp", "addr": "0.0.0.0", "port": 3389, "process": "svchost"}], "failedLogons": [], "now": int(time.time())}
    return json.dumps({**data, **changes})


@pytest.mark.parametrize("changes", [
    {"av": [None]}, {"av": "Other AV"}, {"admins": [None, 5]}, {"os": "Windows"}, {"failedLogons": {"ip": "192.0.2.77", "count": "3"}},
    {"failedLogons": [{"ip": "192.0.2.77", "count": 1e30}, {"ip": "192.0.2.77", "count": "1,5"}, None, 7]}, {"now": "abc"}, {"now": float("inf")},
    {"now": float("nan")}, {"health": {"cpu": "x", "memTotalMB": "8,000", "memFreeMB": 10, "disks": {"name": "C:", "size": "1", "free": None}}},
    {"listening": [{"proto": "tcp", "addr": "0.0.0.0", "port": "http"}]}, {"defender": {"enabled": True, "realtime": True, "sigAgeDays": "old"}},
    {"ssh": [None, 5, "x sshd: Failed password for \ud83d from 192.0.2.77 port 1 ssh2"], "sshFailures": "many", "sshOther": [], "failedNoAddress": -1, "users": {}},
    {"ssh": {"a": 1}, "avNotOn": [None], "firewallService": 4, "uac": {"enabled": []}, "rdp": "on"}])
def test_windows_reports_with_unusual_types(monkeypatch, changes):
    notes(monkeypatch)
    hid = add_host("win", kind="windows")
    srv = Server(windows(**changes))
    connect(monkeypatch, srv)
    for n in (1, 2):  # the stored position of one scan never keeps the next one from running
        asyncio.run(engine.scan_host(hid))
        assert scans(hid)[-1] == ("done", "") and srv.runs == n
    cursor = host(hid).log_cursors["win"]
    assert 0 < cursor <= time.time() + 86400
    json.dumps(host(hid).facts, allow_nan=False)


def test_windows_facts_keep_their_types():
    f = engine.win.to_facts(json.loads(windows()))
    assert f["health"]["mem_total_mb"] == 8000 and type(f["health"]["mem_total_mb"]) is int and f["health"]["mem_pct"] == 50.0
    assert f["disks"][0]["pct"] == 50 and f["listening"][0]["port"] == 3389 and f["windows"]["av"] == ["Defender"]


@pytest.mark.parametrize("cursor", [float("inf"), float("nan"), "abc", None, -5, 1e12])
def test_a_stored_position_that_is_no_time_starts_over(monkeypatch, cursor):
    notes(monkeypatch)
    hid = add_host("win-cursor", kind="windows", log_cursors={"win": cursor, "ssh": cursor, "web": cursor})
    srv = Server(windows())
    connect(monkeypatch, srv)
    asyncio.run(engine.scan_host(hid))
    assert scans(hid) == [("done", "")] and srv.runs == 1
    assert engine._since(cursor) == 0 and engine._since(1700000000.5) == 1700000000 and engine._since(time.time() + 1e8) > time.time()


@pytest.mark.parametrize("days", [-400, -2, 0, 2, 400])
def test_a_windows_event_log_is_read_from_the_servers_own_time(monkeypatch, days):
    """Every scan continues where the last one ended, whatever the clock of the server says."""
    notes(monkeypatch)
    asked = []
    monkeypatch.setattr(engine.win, "command", lambda since=0: asked.append(since) or "powershell")
    hid, clock = add_host("win-clock", kind="windows"), int(time.time()) + days * 86400
    connect(monkeypatch, Server(windows(now=clock)))
    for _ in range(3):
        asyncio.run(engine.scan_host(hid))
    assert asked == [0, clock, clock]


def test_a_windows_server_that_answers_nonsense_shows_an_error_once(monkeypatch):
    sent = notes(monkeypatch)
    hid = add_host("win-broken", kind="windows", status="online", last_seen=utcnow())
    connect(monkeypatch, Server("{not json"))
    for _ in range(3):
        asyncio.run(engine.scan_host(hid))
    assert host(hid).status == "error" and [s for s, _ in scans(hid)] == ["failed"] * 3
    assert [(e, s) for e, s, _ in sent] == [("host_down", "medium")] and "could not be scanned" in sent[0][2]
    connect(monkeypatch, Server(windows(uac={"enabled": False})))
    asyncio.run(engine.scan_host(hid))
    assert host(hid).status == "online" and host(hid).scan_fails == 0 and [t.split(" of ")[0] for _, _, t in sent[1:]] == ["First scan"]


# --------------------------------------------------------------------------- releases


def test_a_version_that_is_none_has_no_newer_release():
    assert releases.newer_release("ubuntu", "x.04") is None and releases.newer_release("ubuntu", ".04") is None
    assert releases.newer_release("ubuntu", "24.04") == "26.04" and releases.newer_release("ubuntu", "26.04") is None
    assert releases.latest("ubuntu", "25.04") is None
