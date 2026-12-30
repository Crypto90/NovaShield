# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Durations in the settings are cut to a sensible size, when they are saved and when they are read."""
import asyncio
import json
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


USUAL = [24, 168, 720, 2160]  # 1, 7, 30 and 90 days


@pytest.mark.parametrize("value,result", [([HUGE], [MAX_BAN_HOURS]), ([24, 168, HUGE], [24, 168, MAX_BAN_HOURS]), ([1.5, float("inf")], [1.5, MAX_BAN_HOURS]),
                                          ([], USUAL), (["x", None, -3, 0], USUAL), (48, [48]), (None, USUAL)])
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


@pytest.mark.parametrize("hours,said", [(24, "24h"), (24.0, "24h"), (0.5, "0.5h"), (HUGE, "87600h")])
def test_the_message_about_a_block_says_for_how_long(store, monkeypatch, hours, said):
    titles, ip = [], "203.0.113.172"
    monkeypatch.setattr(shield, "notify", lambda *a, **k: titles.append(a[2]))
    store(shield_ban_hours=[hours])
    with session_scope() as db:
        db.add(ThreatIP(ip=ip, score=500, status="observed", last_seen=utcnow(), first_seen=utcnow(), kinds={"ssh_failed": 90}, events_total=90))
        db.flush()
        shield.evaluate(db, {**all_settings(db), "shield_mode": "protect"}, [ip])
        assert titles == [f"Blocked {ip} for {said}"]
        db.query(ThreatIP).filter(ThreatIP.ip == ip).delete()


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


@pytest.fixture
def boss(store):
    from novashield.main import create_app
    from web_helpers import add_user, browser, drop_user

    yield browser(create_app(), add_user("boss"))
    drop_user("boss")


NUMBERS = sorted(k for k, v in DEFAULTS.items() if type(v) in (int, float))


def test_an_emptied_field_is_named(boss):
    """A form sends null for a number field that was emptied."""
    for key in NUMBERS:
        if key in ("honeypot_ssh_port", "backup_keep"):  # 0 is off; has a check of its own
            continue
        for value in (None, "", "soon", [], float("inf")):
            r = boss.put("/api/settings", content=json.dumps({"osv_enabled": False, key: value}), headers={"Content-Type": "application/json"})
            assert r.status_code == 400 and r.json()["detail"] == f"{key.replace('_', ' ')} must be a number", (key, value)
    with session_scope() as db:
        assert get_setting(db, "osv_enabled") is True  # the other fields of the form are not saved either


@pytest.mark.parametrize("what", ["disk", "cpu", "mem", "swap", "load"])
def test_critical_is_not_below_warning(boss, store, what):
    warn, crit = f"health_{what}_warn", f"health_{what}_crit"
    for form in ({warn: 60, crit: 10}, {warn: 99999}, {crit: 0}):
        r = boss.put("/api/settings", json=form)
        assert r.status_code == 400 and "critical level" in r.json()["detail"], form
    assert boss.put("/api/settings", json={warn: 60, crit: 60}).status_code == 200
    store(**{warn: 60, crit: 10})  # from an earlier version: the page sends it with its other fields
    assert boss.put("/api/settings", json={warn: 60, crit: 10, "health_alarms": True}).status_code == 200


def test_the_public_url_can_be_opened(boss, store):
    for url in ("novashield.lan", "novashield.lan:8443", "javascript:alert(1)"):
        r = boss.put("/api/settings", json={"public_url": url})
        assert r.status_code == 400 and "https://" in r.json()["detail"]
    for url in ("https://novashield.lan:8443", "http://192.0.2.5:8443", ""):
        assert boss.put("/api/settings", json={"public_url": url}).status_code == 200
    store(public_url="novashield.lan")
    assert boss.put("/api/settings", json={"public_url": "novashield.lan", "osv_enabled": True}).status_code == 200


def test_the_page_knows_a_window_that_never_opens(boss, store):
    for window, opens in (("02:00-05:00", True), ("23:00-01:00", True), ("2-5", False), ("", False), ("25:00-26:00", False)):
        store(maintenance_window=window)
        assert boss.get("/api/settings").json()["window_opens"] is opens
