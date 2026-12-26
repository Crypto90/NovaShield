# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""NovaShield notices when its own background work stands still: on the dashboard, in one message, and in the health check."""
import asyncio
import shutil
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event

from novashield import db as db_mod
from novashield import geo, notify, posture, scheduler, vitals
from novashield.api.system_routes import build_dashboard
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import NotificationChannel
from scan_helpers import quiet_scheduler


@pytest.fixture
def clock(monkeypatch):
    class Clock:
        now = 1000.0
    c = Clock()
    monkeypatch.setattr(vitals, "time", SimpleNamespace(monotonic=lambda: c.now, time=lambda: c.now))
    vitals.stop()
    yield c
    vitals.stop()


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(vitals, "notify", lambda event, sev, title, text="", *a, **k: out.append((event, sev, title, text)))
    return out


@pytest.fixture
def read_only():
    """Every connection of the database refuses to write, as on a volume that is mounted read-only."""
    engine, on = db_mod.get_engine(), [True]

    def refuse(conn, cursor, statement, parameters, context, executemany):
        cursor.connection.execute(f"PRAGMA query_only={'ON' if on[0] else 'OFF'}")
    event.listen(engine, "before_cursor_execute", refuse)
    yield on
    on[0] = False
    for _ in range(3):
        with session_scope() as s:
            s.query(NotificationChannel).count()
    event.remove(engine, "before_cursor_execute", refuse)
    engine.dispose()


def minutes(clock, n: int, scheduler_works: bool = True) -> None:
    """The loop of vitals, once a minute."""
    async def one():
        await vitals._try_write()
        vitals._tell()
    for _ in range(n):
        clock.now += 60
        if scheduler_works:
            vitals.ok("_watch_hosts")
        asyncio.run(one())


def test_a_database_that_cannot_be_written(clock, sent, read_only):
    vitals.start()
    minutes(clock, 9)
    assert sent == [] and vitals.healthy()  # a long clean-up or backup is no failure
    minutes(clock, 5)
    assert len(sent) == 1 and sent[0][:2] == ("host_down", "critical") and "readonly" in sent[0][3] and vitals.healthy()
    minutes(clock, 300)
    assert len(sent) == 1 and not vitals.healthy()
    with session_scope() as s:
        assert [p["part"] for p in build_dashboard(s)["self"]] == ["database"]
        assert next(i for i in posture.evaluate(s) if i["id"] == "NS-SELF")["status"] == "fail"
    read_only[0] = False
    minutes(clock, 2)
    assert vitals.healthy() and vitals.problems() == [] and [s[0] for s in sent] == ["host_down", "host_up"]


def test_a_scheduler_that_does_not_go_on(clock, sent):
    vitals.start()
    minutes(clock, 9, scheduler_works=False)
    assert sent == [] and vitals.healthy()
    minutes(clock, 2, scheduler_works=False)
    assert len(sent) == 1 and sent[0][1] == "critical" and "No scan or probe" in sent[0][3] and vitals.healthy()
    minutes(clock, 5, scheduler_works=False)
    assert len(sent) == 1 and not vitals.healthy()


def follow_loop(monkeypatch, clock, gaps: list[float]) -> None:
    """vitals.loop() with so many seconds between its rounds."""
    async def sleep(seconds):
        await vitals._writing
        if not gaps:
            raise asyncio.CancelledError
        clock.now += gaps.pop(0)
        if gaps:
            vitals.ok("_watch_hosts")
    monkeypatch.setattr(vitals, "asyncio", SimpleNamespace(sleep=sleep, to_thread=asyncio.to_thread, get_running_loop=asyncio.get_running_loop))
    vitals.start()
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(vitals.loop())


@pytest.mark.parametrize("pause", [660, 2 * 86400])
def test_a_paused_container_is_no_failure(clock, sent, monkeypatch, pause):
    follow_loop(monkeypatch, clock, [60, 60, pause, 60, 60])
    assert sent == [] and vitals.healthy() and vitals.problems() == []


def test_what_does_not_work_after_a_pause_is_told(clock, sent, monkeypatch):
    monkeypatch.setattr(vitals, "_write", lambda: 1 / 0)
    follow_loop(monkeypatch, clock, [660] + [60] * 9)
    assert sent == []
    follow_loop(monkeypatch, clock, [660] + [60] * 11 + [660] + [60] * 3)
    assert len(sent) == 1 and "database" in sent[0][3]  # and a second pause does not make it work again


def test_a_part_that_only_fails(clock, sent, monkeypatch):
    """... is told after an hour, once, together with others, and does not make the container unhealthy."""
    vitals.start()
    quiet_scheduler(monkeypatch)
    monkeypatch.setattr(scheduler.engine, "scan_due", lambda *a: False)

    def broken(*a, **k):
        raise RuntimeError("unit")
    broken.__name__ = "flush_summaries"
    monkeypatch.setattr(notify, "flush_summaries", broken)
    monkeypatch.setattr(scheduler, "_decide_blocks", broken)

    async def nothing(*a):
        return None
    for looked_at in ("probe_host", "reach_host"):  # (systems other tests have left)
        monkeypatch.setattr(scheduler.engine, looked_at, nothing)

    async def tick():
        await scheduler.tick()
        await asyncio.gather(*scheduler._tasks, return_exceptions=True)
    for n in range(70):
        clock.now += 60
        if n % 10 == 0:
            asyncio.run(tick())
        vitals.ok("database")
        vitals._tell()
        if n == 50:
            assert sent == []
    assert len(sent) == 1 and sent[0][1] == "medium" and "Attackers are not blocked automatically" in sent[0][3] and "Summaries and messages that wait" in sent[0][3]
    assert vitals.healthy() and {p["part"] for p in vitals.problems()} == {"blocks", "flush_summaries"}
    vitals.ok("blocks")
    vitals.ok("flush_summaries")
    vitals._tell()
    assert len(sent) == 2 and sent[1][0] == "host_up"


def test_one_failure_of_a_rare_task_is_not_told(clock, sent):
    vitals.failed("retention", "database is locked")
    clock.now += 5 * 3600
    vitals._tell()
    assert sent == [] and vitals.problems() == []
    vitals.failed("retention", "database is locked")
    vitals._tell()
    assert len(sent) == 1 and "Old data is not deleted" in sent[0][3]


def test_what_follows_from_the_database_is_not_told_apart(clock, sent):
    vitals.start()
    for _ in range(2):
        vitals.failed("blocks", "unit")
    clock.now += 3700
    vitals.ok("_watch_hosts")
    vitals.ok("database")
    vitals._tell()
    assert len(sent) == 1 and "blocked" in sent[0][3]
    for _ in range(2):
        vitals.failed("monitors", "readonly")
        vitals.failed("database", "readonly")
    clock.now += 3700
    vitals.ok("_watch_hosts")
    vitals._tell()
    vitals._tell()
    assert len(sent) == 2 and "database" in sent[1][3] and "monitors" not in sent[1][3]  # and nothing is said to be over
    for part in ("database", "monitors", "blocks"):
        vitals.ok(part)
    vitals._tell()
    assert len(sent) == 3 and sent[2][0] == "host_up" and "blocked" in sent[2][3] and "monitors" not in sent[2][3]


def test_a_tick_that_cannot_look_at_the_systems_is_no_success(clock, monkeypatch):
    vitals.start()
    quiet_scheduler(monkeypatch)
    monkeypatch.setattr(scheduler.engine, "tell_silent", lambda *a: 1 / 0)
    from scan_helpers import add_host

    add_host("any", status="online")
    clock.now += 700
    asyncio.run(scheduler.tick())
    assert "_watch_hosts" in [p["part"] for p in vitals.problems()]


def test_a_disk_that_is_almost_full(clock, sent, monkeypatch):
    vitals.start()
    free = [100]
    monkeypatch.setattr(shutil, "disk_usage", lambda path: SimpleNamespace(free=free[0] * 2**20))
    for free[0] in (100, 90, 250, 150):
        vitals._check_disk()
        vitals._tell()
    assert len(sent) == 1 and sent[0][1] == "medium" and "100 MB left" in sent[0][3] and vitals.healthy()
    free[0] = 5000
    vitals._check_disk()
    vitals._tell()
    assert [s[0] for s in sent] == ["host_down", "host_up"]


def test_health_check(clock, monkeypatch):
    """It says nothing but whether the core works, and only while the background work runs."""
    c = TestClient(create_app(), base_url="https://testserver")
    assert c.get("/healthz").status_code == 200  # nothing has been started
    vitals.start()
    clock.now += 800
    assert c.get("/healthz").json() == {"ok": True}
    clock.now += 200
    r = c.get("/healthz")
    assert r.status_code == 503 and r.json() == {"ok": False}
    vitals.ok("database")
    vitals.ok("_watch_hosts")
    assert c.get("/healthz").status_code == 200


def test_the_application_looks_after_itself(monkeypatch):
    async def nothing():
        await asyncio.sleep(60)
    monkeypatch.setattr(scheduler, "loop", nothing)
    monkeypatch.setattr(geo, "load_local", lambda: None)
    monkeypatch.setattr(vitals, "EVERY_S", 0.05)
    vitals.stop()
    with TestClient(create_app(), base_url="https://testserver") as c:
        began = vitals._worked["database"]
        end = time.monotonic() + 20
        while vitals._worked["database"] == began and time.monotonic() < end:
            c.get("/healthz")
        assert vitals._worked["database"] > began and c.get("/healthz").status_code == 200
    assert vitals._worked == {}  # stopped with it


def test_a_check_that_ends_after_the_stop_reports_nothing(monkeypatch):
    monkeypatch.setattr(vitals, "_write", lambda: time.sleep(0.2))
    vitals.stop()

    async def go():
        loop = asyncio.create_task(vitals.loop())
        await asyncio.sleep(0.05)
        loop.cancel()
        vitals.stop()
        await asyncio.sleep(0.4)  # the rest of the application takes longer to stop
    asyncio.run(go())
    assert vitals._worked == {} and vitals._failing == {}


def test_alarms_that_reach_nobody(clock):
    def item(s):
        return next((i for i in posture.evaluate(s) if i["id"] == "NS-ALERTS"), None)
    with session_scope() as s:
        s.query(NotificationChannel).update({"enabled": False})
        s.flush()
        assert item(s)["status"] == "warn"
        ch = NotificationChannel(name="phone", kind="ntfy", config_enc="x", events=["*"], enabled=True, last_status="error: HTTP 401")
        s.add(ch)
        s.flush()
        assert item(s)["status"] == "fail" and "phone" in item(s)["detail"]
        ch.last_status = "ok"
        s.flush()
        assert item(s) is None
        s.rollback()
