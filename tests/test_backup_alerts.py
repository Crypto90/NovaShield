# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A backup that fails is told once, whatever went wrong, and again when it works."""
import asyncio
import io

import httpx
import pytest

from novashield import backup, offsite, scheduler
from novashield.db import session_scope
from novashield.models import Setting
from phone_helpers import Phone
from scan_helpers import quiet_scheduler
from test_backup_history import boss, bucket  # noqa: F401

FULL = OSError(28, "No space left on device")


@pytest.fixture()
def low(monkeypatch, boss):  # noqa: F811
    import novashield.notify as notify

    monkeypatch.undo()  # messages take their real way here
    phone = Phone(monkeypatch)
    phone.wants("low")
    monkeypatch.setattr(backup, "time", notify.time)
    with session_scope() as db:
        offsite.save_config(db, {"endpoint": "https://s3.example.com", "bucket": "b", "access_key_id": "k", "secret_access_key": "s",
                                 "passphrase": "offsite-pass-123", "enabled": True})
    yield phone
    phone.close()
    with session_scope() as db:
        db.query(Setting).filter(Setting.key == "backup_state").delete()


def _fail(monkeypatch, name, error):
    def run(*args):
        if error:
            raise error
        return type("P", (), {"name": "x"})()
    monkeypatch.setattr(backup, name, run)


def test_a_daily_snapshot_that_fails(low, monkeypatch):
    _fail(monkeypatch, "auto_backup", FULL)
    for _ in range(6):  # nights
        low.do(scheduler._backup, {})
        low.now += 86400
    (_, n), = low.got
    assert n.severity == "high" and n.title == "Daily database snapshot failed" and "No space left on device" in n.message
    low.titles()
    for _ in range(3):
        low.do(scheduler._backup, {})
        low.now += 86400
    assert low.titles() == ["Daily database snapshot failed for 7 days"]
    _fail(monkeypatch, "auto_backup", None)
    for _ in range(3):
        low.do(scheduler._backup, {})
    assert low.titles() == ["Daily database snapshot works again"]
    with session_scope() as db:
        assert db.get(Setting, "backup_state").value["error"] == ""


@pytest.mark.parametrize("severity,told", [("medium", ["Daily database snapshot failed", "Daily database snapshot works again"]),
                                           ("high", ["Daily database snapshot failed", "Daily database snapshot works again"]), ("critical", [])])
def test_who_hears_that_it_fails_hears_that_it_works_again(low, monkeypatch, severity, told):
    low.wants(severity)
    for error in (FULL, FULL, None, None):
        _fail(monkeypatch, "auto_backup", error)
        low.do(scheduler._backup, {})
        low.now += 3600
    assert low.titles() == told


def test_the_page_shows_the_error_and_it_is_tried_again_soon(low, boss, monkeypatch):  # noqa: F811
    quiet_scheduler(monkeypatch, "backup")
    monkeypatch.setattr(scheduler, "_watch_hosts", lambda settings: None)
    monkeypatch.setattr(backup, "snapshot_overdue", lambda: True)
    monkeypatch.setattr(scheduler, "_tasks", set())
    _fail(monkeypatch, "auto_backup", FULL)

    async def tick():
        await scheduler.tick()
        await asyncio.wait(scheduler._tasks, timeout=60)  # what it has started runs in threads

    low.do(tick)
    assert "No space left on device" in boss.get("/api/backup").json()["error"]
    wait = 20 * 3600 - (scheduler.time.time() - scheduler._state["backup"])
    assert 3000 < wait <= 3600


@pytest.mark.parametrize("what", ["space", "key", "storage"])
def test_an_off_site_backup_that_fails(low, monkeypatch, what):
    async def refused(cfg, method, url, body=b""):
        raise offsite.OffsiteError("PUT /b/x -> HTTP 403 AccessDenied")

    async def fine(cfg, method, url, body=b""):
        return httpx.Response(200, text="<R></R>")

    monkeypatch.setattr(offsite, "_turn", asyncio.Lock())
    monkeypatch.setattr(offsite, "_request", refused if what == "storage" else fine)
    monkeypatch.setattr(backup, "create_backup", lambda *a: io.BytesIO(b"x"))
    if what == "space":
        _raise(monkeypatch, FULL)
    if what == "key":
        with session_scope() as db:
            row = db.get(Setting, "offsite")
            row.value = {**row.value, "passphrase_enc": row.value["secret_access_key_enc"]}
    for _ in range(20):  # every half an hour
        r = low.do(offsite.upload)
        low.now += 1800
        assert not r["ok"]
    (_, n), = low.got
    assert n.title == "Off-site backup failed" and {"space": "No space left", "key": "NOVASHIELD_SECRET_KEY", "storage": "HTTP 403"}[what] in n.message
    low.titles()
    with session_scope() as db:
        assert offsite.get_config(db)["last_error"] in n.message
        offsite.save_config(db, {"passphrase": "offsite-pass-123"})
    monkeypatch.setattr(offsite, "_request", fine)
    monkeypatch.setattr(backup, "create_backup", lambda *a: io.BytesIO(b"x"))
    assert low.do(offsite.upload)["ok"] and low.do(offsite.upload)["ok"]
    assert low.titles() == ["Off-site backup works again"]


def _raise(monkeypatch, error):
    def create(*args):
        raise error
    monkeypatch.setattr(backup, "create_backup", create)


def test_an_upload_by_hand_shows_its_error(low, monkeypatch):
    monkeypatch.setattr(offsite, "_turn", asyncio.Lock())

    async def empty(cfg):
        return []

    monkeypatch.setattr(offsite, "_list", empty)
    _raise(monkeypatch, FULL)
    r = low.do(offsite.upload, by_hand=True)
    assert not r["ok"] and "No space left" in r["error"] and low.titles() == []


@pytest.fixture()
def no_room(monkeypatch):
    """The volume is full: the database can be read, and nothing can be written to it."""
    from sqlalchemy import event
    from sqlalchemy.exc import OperationalError
    from sqlalchemy.orm import Session

    def refuse(session, *args):
        if session.new or session.dirty:
            raise OperationalError("UPDATE", {}, Exception("database or disk is full"))

    event.listen(Session, "before_flush", refuse)
    yield lambda: event.remove(Session, "before_flush", refuse)
    if event.contains(Session, "before_flush", refuse):
        event.remove(Session, "before_flush", refuse)
    backup._unsaved.clear()


@pytest.mark.parametrize("which", ["snapshot", "off-site"])
def test_a_full_volume_is_told_once_too(low, boss, no_room, monkeypatch, which):  # noqa: F811
    monkeypatch.setattr(offsite, "_turn", asyncio.Lock())
    _fail(monkeypatch, "auto_backup", FULL)
    _raise(monkeypatch, FULL)
    path, name = ("/api/backup", "Daily database snapshot") if which == "snapshot" else ("/api/backup/offsite", "Off-site backup")

    def run():
        low.do(*((scheduler._backup, {}) if which == "snapshot" else (offsite.upload,)))

    def error():
        r = boss.get(path)
        assert r.status_code == 200, r.text
        return r.json().get("error") or r.json().get("last_error")

    for _ in range(30):  # hour by hour
        run()
        low.now += 3600
    assert low.titles() == [f"{name} failed"] and "No space left on device" in error()
    no_room()  # there is room again, for the database at first
    run()
    assert low.titles() == [] and backup._unsaved == {}
    _fail(monkeypatch, "auto_backup", None)
    monkeypatch.setattr(backup, "create_backup", lambda *a: io.BytesIO(b"x"))

    async def fine(cfg, method, url, body=b""):
        return httpx.Response(200, text="<R></R>")

    monkeypatch.setattr(offsite, "_request", fine)
    run()
    assert low.titles() == [f"{name} works again"] and not error()
