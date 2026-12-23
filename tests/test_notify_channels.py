# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Editing a notification channel: what is kept, what is removed, and when secrets have to be entered again."""
import pytest

from novashield.api.system_routes import MASK
from novashield.auth import throttle
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import NotificationChannel
from novashield.notify import _decrypt_config
from web_helpers import add_user, audit_rows, browser, drop_user


@pytest.fixture()
def boss():
    throttle.clear()
    yield browser(create_app(), add_user("boss"))
    drop_user("boss")
    with session_scope() as db:
        db.query(NotificationChannel).filter(NotificationChannel.name.like("edit-%")).delete()


def _new(c, kind, **config) -> int:
    r = c.post("/api/notifications", json={"name": f"edit-{kind}", "kind": kind, "config": config})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _stored(cid: int) -> dict:
    with session_scope() as db:
        return _decrypt_config(db.get(NotificationChannel, cid))


def test_masked_and_missing_fields_stay_empty_ones_go(boss):
    cid = _new(boss, "ntfy", server="https://ntfy.example.com", topic="alerts", token="tk_1")
    url = f"/api/notifications/{cid}"
    assert boss.patch(url, json={"config": {"server": MASK, "topic": MASK, "token": MASK}, "name": "edit-ntfy2"}).status_code == 200
    assert _stored(cid) == {"server": "https://ntfy.example.com", "topic": "alerts", "token": "tk_1"}
    assert boss.patch(url, json={"config": {"topic": "other"}}).status_code == 200
    assert _stored(cid)["token"] == "tk_1" and _stored(cid)["topic"] == "other"
    r = boss.patch(url, json={"config": {"server": MASK, "topic": MASK, "token": ""}})
    assert r.status_code == 200 and "token" not in r.json()["config"] and "token" not in _stored(cid)
    assert boss.patch(url, json={"config": {"server": MASK, "topic": ""}}).status_code == 400  # needed
    assert "changed: token" in [a.detail for a in audit_rows("notify.channel_updated")]


def test_a_new_address_needs_the_secrets_again(boss):
    cid = _new(boss, "gotify", server="https://gotify.example.com", token="secret-1")
    url = f"/api/notifications/{cid}"
    for config in ({"server": "https://other.example.com"}, {"server": "https://other.example.com", "token": MASK}):
        r = boss.patch(url, json={"config": config})
        assert r.status_code == 400 and "enter token again" in r.json()["detail"]
    assert _stored(cid) == {"server": "https://gotify.example.com", "token": "secret-1"}
    assert boss.patch(url, json={"config": {"server": "https://other.example.com", "token": "secret-2"}}).status_code == 200
    assert _stored(cid) == {"server": "https://other.example.com", "token": "secret-2"}

    cid = _new(boss, "ntfy", server="https://ntfy.example.com", topic="alerts", token="tk_1")
    # an emptied server means the default one: another address as well
    assert boss.patch(f"/api/notifications/{cid}", json={"config": {"server": "", "topic": "alerts", "token": MASK}}).status_code == 400
    assert boss.patch(f"/api/notifications/{cid}", json={"config": {"server": "", "topic": "alerts", "token": ""}}).status_code == 200
    assert _stored(cid) == {"server": "https://ntfy.sh", "topic": "alerts"}


def test_mail_server(boss):
    cid = _new(boss, "email", smtp_host="mail.example.com", username="me", password="pw", from_addr="a@example.com", to_addrs="b@example.com")
    url = f"/api/notifications/{cid}"
    form = {**{k: v for k, v in _stored(cid).items() if k != "password"}, "password": MASK}
    assert boss.patch(url, json={"config": {**form, "to_addrs": "c@example.com"}}).status_code == 200
    assert _stored(cid)["password"] == "pw"
    for k, v in (("smtp_host", "mail.example.net"), ("smtp_port", "25"), ("security", "none")):
        assert boss.patch(url, json={"config": {**form, k: v}}).status_code == 400
    assert boss.patch(url, json={"config": {**form, "username": "", "password": ""}}).status_code == 200
    assert not {"username", "password"} & _stored(cid).keys()


def test_channels_from_before_the_port_field_can_be_edited(boss):
    from novashield.notify import encrypt_config

    cid = _new(boss, "email", smtp_host="mail.example.com", password="pw", from_addr="a@example.com", to_addrs="b@example.com")
    with session_scope() as db:
        c = db.get(NotificationChannel, cid)
        c.config_enc = encrypt_config("email", {k: v for k, v in _decrypt_config(c).items() if k not in ("smtp_port", "security")})
    assert boss.patch(f"/api/notifications/{cid}", json={"config": {"password": MASK, "from_addr": "x@example.com"}}).status_code == 200
    assert _stored(cid)["password"] == "pw" and _stored(cid)["smtp_port"] == "587"
