# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Durations in the settings are cut to a sensible size, when they are saved and when they are read."""
import asyncio
from datetime import timedelta

import pytest

from novashield import engine, scheduler, shield
from novashield.db import session_scope
from novashield.models import Setting, ThreatIP, utcnow
from novashield.settings_store import DEFAULTS, LIMITS, MAX_BAN_HOURS, all_settings, get_setting, set_settings
from scan_helpers import add_host, quiet_scheduler

HUGE = 99999999


@pytest.fixture
def store():
    """Rows as an earlier version may have written them."""
    def put(**values):
        with session_scope() as db:
            for k, v in values.items():
                db.merge(Setting(key=k, value=v))
    yield put
    with session_scope() as db:
        db.query(Setting).filter(Setting.key.in_(DEFAULTS)).delete()


@pytest.mark.parametrize("value,result", [([HUGE], [MAX_BAN_HOURS]), ([24, 168, HUGE], [24, 168, MAX_BAN_HOURS]), ([1.5, float("inf")], [1.5, MAX_BAN_HOURS]),
                                          ([], [24, 168, 720]), (["x", None, -3, 0], [24, 168, 720]), (48, [48]), (None, [24, 168, 720])])
def test_ban_hours(store, value, result):
    store(shield_ban_hours=value)
    with session_scope() as db:
        assert all_settings(db)["shield_ban_hours"] == get_setting(db, "shield_ban_hours") == result


@pytest.mark.parametrize("key", sorted(LIMITS))
def test_every_duration_has_limits(store, key):
    low, high = LIMITS[key]
    with session_scope() as db:
        assert set_settings(db, {key: 10 ** 15})[key] == high and set_settings(db, {key: -5})[key] == low
        assert set_settings(db, {key: DEFAULTS[key]})[key] == DEFAULTS[key]  # what is usual stays
        with pytest.raises(ValueError):
            set_settings(db, {key: "soon"})
    for stored, read in ((10 ** 15, high), (float("inf"), high), (-5, low), ("soon", DEFAULTS[key]), (None, DEFAULTS[key]), (str(DEFAULTS[key]), DEFAULTS[key])):
        store(**{key: stored})
        with session_scope() as db:
            assert all_settings(db)[key] == get_setting(db, key) == read


def test_a_block_with_a_very_long_duration(store, monkeypatch):
    monkeypatch.setattr(shield, "notify", lambda *a, **k: None)
    ip = "203.0.113.171"
    with session_scope() as db:
        db.add(ThreatIP(ip=ip, score=500, status="observed", last_seen=utcnow(), first_seen=utcnow(), kinds={"ssh_failed": 90}, events_total=90))
        db.flush()
        newly = shield.evaluate(db, {**DEFAULTS, "shield_mode": "protect", "shield_ban_hours": [HUGE]}, [ip])
        assert [t.ip for t in newly] == [ip] and timedelta(hours=MAX_BAN_HOURS - 1) < newly[0].blocked_until - utcnow() < timedelta(hours=MAX_BAN_HOURS + 1)
        db.delete(newly[0])


def test_ticks_and_clean_up_with_huge_values(store, monkeypatch):
    store(shield_ban_hours=[HUGE], retention_days=999999, scan_interval_minutes=1e18, probe_interval_minutes=HUGE, notify_cooldown_minutes=1e300)
    quiet_scheduler(monkeypatch)
    probed = []

    async def probe(host_id, pushed=None):
        probed.append(host_id)
    monkeypatch.setattr(engine, "probe_host", probe)
    monkeypatch.setattr(engine, "start_scan", lambda *a: "started")
    hid = add_host("far", status="online", last_scan_at=utcnow())

    async def go():
        await scheduler.tick()
        await asyncio.sleep(0.2)
    asyncio.run(go())
    assert hid in probed
    with session_scope() as db:
        scheduler.retention(all_settings(db))
    scheduler.retention({"retention_days": 999999})


def test_a_time_in_the_future_does_not_stop_the_probes():
    now, every = utcnow(), timedelta(minutes=5)
    assert not scheduler._due_again(now - timedelta(minutes=4), now, every) and scheduler._due_again(now - timedelta(minutes=6), now, every)
    assert scheduler._due_again(now + timedelta(hours=3), now, every) and scheduler._due_again(None, now, every)
