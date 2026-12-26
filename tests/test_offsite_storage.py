# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Off-site backups against a storage that checks every signature, and what is told about them."""
import asyncio
import dataclasses
import hashlib
import hmac
import io
import time
from urllib.parse import parse_qsl, quote, unquote

import httpx
import pytest

from novashield import backup, config, notify, offsite, posture, scheduler
from novashield.db import session_scope
from novashield.models import Setting

SECRET, OLD = "s3cr3t", [f"novashield-2026010{i}-000000.nsbackup" for i in range(1, 6)]


def signature(req: httpx.Request) -> str:
    """What the storage computes from the request as it arrived: every part decoded and encoded once."""
    def mac(key, text):
        return hmac.new(key, text.encode(), hashlib.sha256).digest()

    enc = lambda x, safe="": quote(x, safe=safe + "-_.~")  # noqa: E731
    path, _, query = req.url.raw_path.decode().partition("?")
    signed = req.headers["authorization"].split("SignedHeaders=")[1].split(",")[0]
    canonical = "\n".join([req.method, enc(unquote(path), "/"), "&".join(f"{enc(k)}={enc(v)}" for k, v in sorted(parse_qsl(query, keep_blank_values=True))),
                           "".join(f"{h}:{req.headers[h]}\n" for h in signed.split(";")), signed, req.headers["x-amz-content-sha256"]])
    date = req.headers["x-amz-date"]
    scope = f"{date[:8]}/eu-central-1/s3/aws4_request"
    key = ("AWS4" + SECRET).encode()
    for part in scope.split("/"):
        key = mac(key, part)
    return mac(key, f"AWS4-HMAC-SHA256\n{date}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}").hex()


class Storage:
    def __init__(self):
        self.objects, self.refuse, self.seen = {}, (), []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.seen.append(req)
        if not req.headers["authorization"].endswith(f"Signature={signature(req)}"):
            return httpx.Response(403, text="<Error><Code>SignatureDoesNotMatch</Code></Error>")
        if "transfer-encoding" in req.headers or int(req.headers.get("content-length", 0)) != len(req.content) \
                or hashlib.sha256(req.content).hexdigest() != req.headers["x-amz-content-sha256"]:
            return httpx.Response(400, text="<Error><Code>BadDigest</Code></Error>")
        if req.method in self.refuse:
            return httpx.Response(403, text="<Error><Code>AccessDenied</Code></Error>")
        key = req.url.path.lstrip("/").removeprefix("" if req.url.host.startswith("b.") else "b").lstrip("/")
        if req.method == "PUT":
            self.objects[key] = req.content
        elif req.method == "DELETE":
            del self.objects[key]
        else:
            prefix = dict(req.url.params)["prefix"]
            return httpx.Response(200, text="<R>" + "".join(f"<Key>{k}</Key>" for k in self.objects if k.startswith(prefix)) + "</R>")
        return httpx.Response(200)


@pytest.fixture()
def storage(monkeypatch):
    st = Storage()
    st.sent = []

    async def ok(_req):
        return None

    monkeypatch.setattr(offsite, "TRANSPORT", httpx.MockTransport(st))
    monkeypatch.setattr(offsite, "_turn", asyncio.Lock())
    monkeypatch.setattr("novashield.netutil.guard_request", ok)
    monkeypatch.setattr(notify, "notify", lambda *a, **k: st.sent.append(a))
    yield st
    with session_scope() as db:
        db.query(Setting).filter(Setting.key.in_(["offsite", "backup_state"])).delete()


def setup(**values) -> dict:
    with session_scope() as db:
        return offsite.save_config(db, {"endpoint": "https://s3.example.com", "region": "eu-central-1", "bucket": "b", "access_key_id": "k", "secret_access_key": SECRET,
                                        "passphrase": "offsite-pass-123", "enabled": True, "keep": 2, **values})


def stored() -> dict:
    with session_scope() as db:
        return offsite.get_config(db)


@pytest.mark.parametrize("folder", ["novashield/", "", "bücher/2026/"])
@pytest.mark.parametrize("addressing", ["path", "virtual"])
def test_every_folder_works(storage, folder, addressing, tmp_path):
    cfg = setup(prefix=folder, addressing=addressing)
    assert asyncio.run(offsite.test(cfg)) == {"ok": True} and storage.objects == {}
    storage.objects.update({folder + k: b"old" for k in OLD})
    r = asyncio.run(offsite.upload())
    assert r["ok"] and r["key"].startswith(folder + "novashield-") and r["removed"] == 4, r
    assert set(storage.objects) == {r["key"], folder + OLD[-1]} and len(storage.objects[r["key"]]) == r["size"]
    manifest, _, _ = backup.open_backup(io.BytesIO(storage.objects[r["key"]]), "offsite-pass-123", tmp_path / "x.db")
    assert manifest["format"] == 1 and stored()["last_error"] == "" and not offsite.due(stored())


@pytest.mark.parametrize("refuse", ["GET", "DELETE"])
def test_a_backup_counts_when_old_copies_cannot_be_deleted(storage, refuse):
    setup()
    storage.objects.update({"novashield/" + k: b"old" for k in OLD})
    storage.refuse = (refuse,)
    r = asyncio.run(offsite.upload())
    cfg = stored()
    assert r["ok"] and r["key"] in storage.objects and cfg["last_key"] == r["key"] and cfg["last_upload"] and not offsite.due(cfg)
    assert "was uploaded, but outdated copies could not be deleted" in cfg["last_error"] and "AccessDenied" in cfg["last_error"]
    assert storage.sent == []  # no failed backup
    storage.refuse = ()
    assert asyncio.run(offsite.upload())["removed"] >= 4 and stored()["last_error"] == ""


def test_the_test_leaves_nothing_in_the_storage(storage):
    storage.refuse = ("GET",)
    assert not asyncio.run(offsite.test(setup()))["ok"] and storage.objects == {}


def test_what_ends_novashield_is_not_tried_again_at_once(storage, monkeypatch):
    """The time of an attempt is stored before it begins: a start finds it, whatever became of it."""
    setup()
    now = time.time()
    monkeypatch.setattr(scheduler, "spawn", lambda coro: coro.close())  # NovaShield ended while it ran
    for state in ({}, {}):  # ... and started again
        monkeypatch.setattr(scheduler, "_state", dict(state))
        scheduler._offsite_tick()
    assert scheduler._state == {} and now <= stored()["last_try"] <= time.time() and not offsite.due(stored())
    later = type("Clock", (), {"__getattr__": lambda self, name: (lambda: now + 1900) if name == "time" else getattr(time, name)})()
    monkeypatch.setattr(offsite, "time", later)
    assert offsite.due(stored())

    def ended(keep):
        raise SystemExit

    monkeypatch.setattr(scheduler, "_state", {"backup": now})
    monkeypatch.setattr(backup, "auto_backup", ended)
    with pytest.raises(SystemExit):
        asyncio.run(scheduler._backup({}))
    assert 3500 < 20 * 3600 - (now - backup.last_try()) < 3700  # in an hour
    monkeypatch.setattr(backup, "auto_backup", lambda keep: type("P", (), {"name": "x"})())
    asyncio.run(scheduler._backup({}))
    assert backup.last_try() == now
    backup.remember("backup_state", {"last_try": now + 86400})  # the clock was wrong
    assert backup.last_try() == 1.0


@pytest.mark.parametrize("include_key,in_volume", [(False, True), (True, True), (False, False)])
def test_a_missing_vault_key_is_told_once(storage, monkeypatch, include_key, in_volume):
    monkeypatch.setattr(config, "_settings", dataclasses.replace(config.get_settings(), key_in_volume=in_volume))
    setup(include_key=include_key)
    for _ in range(3):
        assert asyncio.run(offsite.upload())["ok"]
    with session_scope() as db:
        item = next((i for i in posture.evaluate(db) if i["id"] == "NS-OFFSITE"), None)
    if include_key:
        assert storage.sent == [] and item is None
    elif in_volume:
        (msg,) = storage.sent
        assert msg[1:3] == ("high", "Off-site backups cannot be restored without the vault key") and "secret.key" in msg[3] and "Include the vault key" in msg[3]
        assert item["status"] == "warn" and "nobody can restore them" in item["detail"]
    else:
        assert storage.sent == [] and item["status"] == "info" and "NOVASHIELD_SECRET_KEY somewhere else" in item["fix"]
    assert offsite.public_config(stored())["key_in_volume"] is in_volume
