# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Which backups are deleted, and what it takes to keep fewer of them."""
import asyncio
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from novashield import backup, notify, offsite, scheduler
from novashield.auth import throttle
from novashield.config import get_settings
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import Setting
from novashield.settings_store import get_setting, set_settings
from scan_helpers import quiet_scheduler
from web_helpers import PASSWORD, add_user, audit_rows, browser, drop_user, token_of

NOW = 1_770_000_000
DAY = 86400
STARTED = time.time()


def _key(age_days: float, now: float = NOW, strftime=time.strftime) -> str:
    return "novashield/novashield-" + strftime("%Y%m%d-%H%M%S", time.gmtime(now - age_days * DAY)) + ".nsbackup"


@pytest.fixture()
def boss(monkeypatch):
    throttle.clear()
    app = create_app()
    app.sent = []
    monkeypatch.setattr(notify, "notify", lambda *a, **k: app.sent.append(a))
    c = browser(app, add_user("boss"))
    with session_scope() as db:
        before = offsite.get_config(db)
        offsite.save_config(db, {"endpoint": "https://s3.example.com", "bucket": "b", "access_key_id": "k", "secret_access_key": "s",
                                 "passphrase": "offsite-pass-123", "keep": 14, "interval_hours": 24, "enabled": True})
    yield c
    with session_scope() as db:
        db.get(Setting, "offsite").value = before
        set_settings(db, {"backup_keep": 7, "backup_auto": True})
    drop_user("boss")


def test_daily_copies_rotate():
    cfg = {"keep": 14, "interval_hours": 24}
    daily = [_key(d) for d in range(15)]
    assert offsite.outdated(cfg, daily, NOW) == [_key(14)]
    assert offsite.outdated(cfg, [_key(d + 0.02 * (d % 3)) for d in range(14)], NOW) == []
    assert offsite.outdated({"keep": 3, "interval_hours": 24}, daily, NOW) == sorted(_key(d) for d in range(3, 15))
    # rare uploads: the newest ones stay whatever their age
    assert offsite.outdated({"keep": 3, "interval_hours": 24}, [_key(d) for d in (100, 200, 300)], NOW) == []


def test_extra_uploads_do_not_push_out_the_history():
    cfg = {"keep": 14, "interval_hours": 24}
    history = [_key(d) for d in range(1, 14)]
    extra = [_key(i / 1000) for i in range(50)]
    assert offsite.outdated(cfg, history + extra, NOW) == []
    # the last regular uploads were a while ago: the extra ones count as one copy, not as 50
    for history in ([_key(d) for d in range(20, 34)], [_key(7 * d + 1) for d in range(14)], [_key(30 * d + 1) for d in range(12)]):
        old = offsite.outdated(cfg, history + extra, NOW)
        assert old == (sorted(history)[:1] if len(history) == 14 else [])
    assert offsite.outdated(cfg, ["novashield/novashield-latest.nsbackup", "x/novashield-20269999-000000.nsbackup"] + extra, NOW) == []


@pytest.fixture()
def bucket(monkeypatch):
    """The names of the copies in the storage; every upload is a second later than the one before."""
    now = time.time()
    store: set[str] = set()

    def handler(req: httpx.Request) -> httpx.Response:
        key = req.url.path.removeprefix("/b/")
        if req.method == "PUT":
            store.add(key)
        elif req.method == "DELETE":
            store.discard(key)
        return httpx.Response(200, text="<R>" + "".join(f"<Key>{k}</Key>" for k in store) + "</R>")

    async def ok(_req):
        return None

    monkeypatch.setattr(offsite, "TRANSPORT", httpx.MockTransport(handler))
    monkeypatch.setattr("novashield.netutil.guard_request", ok)
    names = iter(range(100))
    real = time.strftime
    monkeypatch.setattr(offsite.time, "strftime", lambda f, *a: real(f, time.gmtime(now + next(names))))
    return store


def _copies(ages) -> set[str]:
    return {_key(d, STARTED) for d in ages}


def test_uploads_by_hand_keep_older_copies(boss, bucket):
    store = bucket
    store |= (history := _copies(range(1, 14)))
    for _ in range(15):
        r = boss.post("/api/backup/offsite/run").json()
        assert r["ok"] and r["removed"] == 0
    assert history <= store and len(store) == 28
    # as many extra copies as regular ones: then there is no other one, and no message about it
    r = boss.post("/api/backup/offsite/run").json()
    assert not r["ok"] and "28 copies in the bucket" in r["error"] and "14 days old" in r["error"] and r["outdated"] == 0
    assert len(store) == 28 and boss.app.sent == [] and boss.get("/api/backup/offsite").json()["last_error"] == ""
    # the regular upload goes on
    assert asyncio.run(offsite.upload())["ok"] and len(store) == 29


def test_only_the_automatic_upload_deletes(boss, bucket):
    """Without automatic uploads nothing is deleted unless the admin confirms it."""
    with session_scope() as db:
        offsite.save_config(db, {"enabled": False})
    bucket |= (history := _copies(7 * d + 1 for d in range(27)))
    token = TestClient(boss.app, base_url="https://testserver", headers=token_of(add_user("helper")))
    try:
        assert token.post("/api/backup/offsite/run").json()["ok"]
        for c in (token, boss):
            r = c.post("/api/backup/offsite/run", json={}).json()
            assert not r["ok"] and r["outdated"] == 14
        assert history <= bucket and len(bucket) == 28
        assert boss.get("/api/backup/offsite").json()["last_error"] == r["error"]  # shown until the next upload
        assert token.post("/api/backup/offsite/run", json={"clean_up": True, "confirm_password": PASSWORD}).status_code == 403
        assert boss.post("/api/backup/offsite/run", json={"clean_up": True}).status_code == 400
        assert boss.post("/api/backup/offsite/run", json={"clean_up": True, "confirm_password": "x"}).status_code == 400
        assert history <= bucket
        r = boss.post("/api/backup/offsite/run", json={"clean_up": True, "confirm_password": PASSWORD}).json()
        assert r["ok"] and r["removed"] == 14 and len(bucket) == 15 and _copies(7 * d + 1 for d in range(13)) <= bucket
        assert boss.get("/api/backup/offsite").json()["last_error"] == "" and boss.app.sent == []
        assert audit_rows("backup.offsite_run")[-1].detail == "with deleting outdated copies"
    finally:
        drop_user("helper")


def test_the_automatic_upload_after_a_pause(boss, bucket):
    bucket |= (history := _copies(range(20, 34)))
    assert [boss.post("/api/backup/offsite/run").json()["ok"] for _ in range(20)] == [True] * 14 + [False] * 6
    assert history <= bucket
    assert asyncio.run(offsite.upload())["removed"] == 1 and len(history & bucket) == 13


def test_room_for_uploads_by_hand():
    for keep, most in ((1, 11), (14, 28), (50, 100)):
        cfg = {"keep": keep, "interval_hours": 6}
        assert not offsite.too_many(cfg, most - 1) and offsite.too_many(cfg, most)


def test_the_automatic_upload_waits_for_its_turn(boss, monkeypatch):
    done = []

    async def slow(cfg, by_hand, clean_up):
        await asyncio.sleep(0.1)
        done.append((by_hand, cfg["keep"]))
        return {"ok": True}

    async def run():
        hand = asyncio.create_task(offsite.upload(by_hand=True))
        await asyncio.sleep(0)
        scheduler._offsite_tick()
        with session_scope() as db:
            offsite.save_config(db, {"keep": 20})
        await asyncio.sleep(0.05)
        with pytest.raises(offsite.OffsiteError):
            await offsite.upload(by_hand=True)
        await hand
        while scheduler._state.get("offsite_running"):
            await asyncio.sleep(0.01)

    monkeypatch.setattr(offsite, "_upload", slow)
    monkeypatch.setattr(offsite, "_turn", asyncio.Lock())
    monkeypatch.setitem(scheduler._state, "offsite_try", 0)
    monkeypatch.setattr(offsite, "due", lambda cfg: True)
    asyncio.run(asyncio.wait_for(run(), 10))
    assert done == [(True, 14), (False, 20)]


def test_one_upload_at_a_time(boss, monkeypatch):
    async def slow(cfg, by_hand, clean_up):
        await asyncio.sleep(0.2)
        return {"ok": True}

    async def both():
        return await asyncio.gather(*(offsite.upload(by_hand=True) for _ in range(3)), return_exceptions=True)

    monkeypatch.setattr(offsite, "_upload", slow)
    first, *others = asyncio.run(both())
    assert first == {"ok": True} and all(isinstance(x, offsite.OffsiteError) and "right now" in str(x) for x in others)
    assert asyncio.run(both())[0] == {"ok": True}


def test_the_off_site_schedule_needs_the_password(boss):
    for change in ({"keep": 1}, {"keep": 30}, {"enabled": False}, {"interval_hours": 1}, {"interval_hours": 168},
                   {"keep": 30, "interval_hours": 48}):
        assert boss.put("/api/backup/offsite", json=change).status_code == 400
    assert boss.app.sent == []
    assert boss.put("/api/backup/offsite", json={"keep": 14, "interval_hours": 24, "enabled": True}).status_code == 200  # as it was
    r = boss.put("/api/backup/offsite", json={"keep": 5, "interval_hours": 48, "confirm_password": PASSWORD})
    assert r.status_code == 200 and r.json()["keep"] == 5
    assert [a[:3] for a in boss.app.sent] == [("backup", "medium", "Off-site backup schedule changed")]
    assert "14 -> 5" in boss.app.sent[0][3] and "24 -> 48" in boss.app.sent[0][3]
    assert boss.put("/api/backup/offsite", json={"keep": 56, "interval_hours": 6, "confirm_password": PASSWORD}).status_code == 200
    assert boss.app.sent[1][3].startswith("boss: copies to keep: 5 -> 56, hours between two uploads: 48 -> 6.")
    assert boss.put("/api/backup/offsite", json={"keep": 5, "confirm_password": PASSWORD}).status_code == 200
    assert "keep=5" in audit_rows("backup.offsite_config")[-1].detail
    assert boss.put("/api/backup/offsite", json={"keep": "many"}).status_code == 400
    c = TestClient(boss.app, base_url="https://testserver", headers=token_of(add_user("helper")))
    try:
        assert c.put("/api/backup/offsite", json={"keep": 1, "confirm_password": PASSWORD}).status_code == 403
        assert c.put("/api/settings", json={"backup_keep": 1}).status_code == 403
        assert c.put("/api/settings", json={"retention_days": 90}).status_code == 200  # other settings as before
    finally:
        drop_user("helper")


def test_local_snapshots(boss):
    for value in (0, -1, -100, 1000, "x"):
        assert boss.put("/api/settings", json={"backup_keep": value, "confirm_password": PASSWORD}).status_code == 400
    assert boss.put("/api/settings", json={"backup_keep": 3}).status_code == 400
    assert boss.put("/api/settings", json={"backup_auto": False}).status_code == 400
    assert boss.put("/api/settings", json={"backup_keep": 9, "backup_auto": True}).status_code == 200
    r = boss.put("/api/settings", json={"backup_keep": 3, "confirm_password": PASSWORD})
    assert r.status_code == 200 and "confirm_password" not in r.text
    with session_scope() as db:
        assert get_setting(db, "backup_keep") == 3


def test_the_maintenance_window_has_to_be_open_sometimes(boss):
    for window in ("", "x", "00:00-00:00", "05:00-05:00", "25:00-26:00", None, 5):
        r = boss.put("/api/settings", json={"maintenance_window": window})
        assert r.status_code == 400 and "02:00-05:00" in r.json()["detail"]
    for window in ("23:30-04:00", "00:00-24:00", "02:00-05:00"):
        assert boss.put("/api/settings", json={"maintenance_window": window}).status_code == 200


def test_a_stored_maintenance_window_stays_valid(boss):
    """The page sends the window with all its other fields."""
    for window in ("", "05:00-05:00"):
        with session_scope() as db:
            set_settings(db, {"maintenance_window": window})
        form = {"maintenance_window": window, "public_url": "https://ns.example.com", "retention_days": 90}
        assert boss.put("/api/settings", json=form).status_code == 200
        assert boss.put("/api/settings", json={**form, "maintenance_window": "x"}).status_code == 400
        assert boss.put("/api/settings", json={**form, "maintenance_window": "02:00-05:00", "public_url": ""}).status_code == 200


def test_a_snapshot_does_not_wait_for_the_window_forever(monkeypatch):
    import os

    async def tick():
        await scheduler.tick()
        await asyncio.gather(*scheduler._tasks)

    folder = get_settings().data_dir / "backups"
    folder.mkdir(exist_ok=True)
    before = set(folder.glob("*"))
    quiet_scheduler(monkeypatch, "backup")
    monkeypatch.setattr(backup, "auto_backup", lambda keep: made.append(keep) or folder / "new")
    made, last = [], folder / f"novashield-20200101-000000{backup.SNAP_EXT}"
    try:
        last.write_bytes(b"x")
        asyncio.run(tick())
        assert made == []  # there is one from just now
        os.utime(last, (time.time() - 3 * DAY,) * 2)
        for p in before:
            os.utime(p, (time.time() - 3 * DAY,) * 2)
        asyncio.run(tick())
        asyncio.run(tick())
        assert len(made) == 1
    finally:
        last.unlink()


def test_a_stored_odd_number_does_not_delete_snapshots():
    folder = get_settings().data_dir / "backups"
    folder.mkdir(exist_ok=True)
    old = [folder / f"novashield-2020010{i}-000000{backup.SNAP_EXT}" for i in range(1, 5)]
    try:
        for p in old:
            p.write_bytes(b"x")
        backup.auto_backup(-100)
        assert all(p.exists() for p in old)
        backup.auto_backup(2)
        assert not old[0].exists()
    finally:
        for p in folder.glob(f"novashield-*{backup.SNAP_EXT}"):
            p.unlink()
