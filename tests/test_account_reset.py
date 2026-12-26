# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""An account is reset while a request with its old password is being checked: nothing of that request stays."""
import pytest
from fastapi.testclient import TestClient

from novashield import auth
from novashield.api import auth_routes
from novashield.auth import revoke_access, throttle
from novashield.crypto import hash_password, new_totp_secret, totp_now, verify_password
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import ApiToken, Passkey, User, UserSession
from web_helpers import H, PASSWORD, add_user, browser, drop_user

NEW = "Another-Horse-43"


@pytest.fixture
def boss():
    throttle.clear()
    drop_user("extra")
    yield add_user("boss")
    throttle.clear()
    drop_user("boss")
    drop_user("extra")


@pytest.fixture
def reset(boss, monkeypatch):
    """While the password is checked an admin sets a new one, which ends the sessions and API tokens."""
    done = []

    def check(password, encoded):
        ok = verify_password(password, encoded)
        if not done:
            done.append(ok)
            with session_scope() as db:
                db.get(User, boss).password_hash = hash_password(NEW)
                revoke_access(db, boss)
        return ok

    monkeypatch.setattr(auth, "verify_password", check)
    yield done
    assert done == [True]


def left(uid: int) -> tuple:
    """What still opens the account, or was made with it."""
    with session_scope() as db:
        return (*(db.query(m).filter(m.user_id == uid).count() for m in (UserSession, ApiToken, Passkey)),
                verify_password(NEW, db.get(User, uid).password_hash), db.get(User, uid).totp_enabled,
                db.query(User).filter(User.username == "extra").count())


def test_sign_in(boss, reset):
    c = TestClient(create_app(), base_url="https://testserver", headers=H)
    r = c.post("/api/auth/login", json={"username": "boss", "password": PASSWORD})
    assert r.status_code == 401 and "set-cookie" not in r.headers
    assert left(boss) == (0, 0, 0, True, False, 0)
    assert c.post("/api/auth/login", json={"username": "boss", "password": NEW}).status_code == 200


@pytest.mark.parametrize("path,body", [
    ("/api/tokens", {"name": "script", "days": 730, "password": PASSWORD}),
    ("/api/auth/password", {"current": PASSWORD, "new": "Yet-Another-Horse-44"}),
    ("/api/users", {"username": "extra", "password": "Extra-Horse-45-Extra", "role": "admin", "confirm_password": PASSWORD}),
    ("/api/auth/totp/enable", {"code": "", "password": PASSWORD}),
])
def test_what_gives_access(boss, reset, path, body):
    c = browser(create_app(), boss)
    if "code" in body:
        body = {**body, "code": totp_now(c.post("/api/auth/totp/setup").json()["secret"])}
    assert c.post(path, json=body).status_code == 401
    assert left(boss) == (0, 0, 0, True, False, 0)


def test_another_account(boss, reset):
    uid = add_user("extra", role="viewer")
    r = browser(create_app(), boss).patch(f"/api/users/{uid}", json={"role": "admin", "password": "Extra-Horse-45-Extra", "confirm_password": PASSWORD})
    assert r.status_code == 401
    with session_scope() as db:
        assert db.get(User, uid).role == "viewer" and verify_password(PASSWORD, db.get(User, uid).password_hash)


def test_single_sign_on_settings(boss, reset):
    from novashield import oidc

    r = browser(create_app(), boss).put("/api/sso", json={"label": "elsewhere", "confirm_password": PASSWORD})
    assert r.status_code == 401
    with session_scope() as db:
        assert oidc.get_config(db)["label"] != "elsewhere"


def test_a_passkey_that_is_being_added(boss, monkeypatch):
    from novashield.api import sso_routes

    c = browser(create_app(), boss)

    def verified(credential, challenge, origin, rp_id):
        with session_scope() as db:
            revoke_access(db, boss, factors=True)
        return {"credential_id": "cred-late", "public_key": "x", "sign_count": 0, "backed_up": False}

    monkeypatch.setattr(sso_routes.webauthn, "verify_registration", verified)
    o = {"Origin": "https://ns.example.test"}
    begin = c.post("/api/auth/passkeys/register/begin", headers=o, json={"password": PASSWORD}).json()
    r = c.post("/api/auth/passkeys/register/finish", headers=o, json={"challenge_id": begin["challenge_id"], "credential": {}})
    assert r.status_code == 401 and left(boss)[2] == 0


def test_without_a_reset_everything_works(boss):
    c = TestClient(create_app(), base_url="https://testserver", headers=H)
    secret = new_totp_secret()
    with session_scope() as db:
        u = db.get(User, boss)
        u.totp_enabled, u.totp_secret_enc = True, auth_routes.get_vault().encrypt(secret, "totp")
    code = totp_now(secret)
    r = c.post("/api/auth/login", json={"username": "boss", "password": PASSWORD, "totp": code})
    assert r.status_code == 200 and r.json()["last_login"] and r.json()["last_login_ip"] is not None
    again = TestClient(c.app, base_url="https://testserver", headers=H).post("/api/auth/login", json={"username": "boss", "password": PASSWORD, "totp": code})
    assert again.status_code == 401  # every code once
    assert c.post("/api/tokens", json={"name": "script", "password": PASSWORD}).status_code == 200
    assert c.post("/api/auth/password", json={"current": PASSWORD, "new": NEW}).status_code == 200
    assert c.get("/api/auth/me").status_code == 200 and left(boss)[:2] == (1, 0)
