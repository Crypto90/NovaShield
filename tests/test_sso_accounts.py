# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Single sign-on accounts after the first sign-in: the provider changes or takes back the role, passkeys and API tokens go on for a while."""
from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from novashield import audit, oidc, posture
from novashield.auth import SSO_DAYS, throttle
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import Passkey, Setting, User, utcnow
from test_sso import ISSUER, ORIGIN, MockIdP, SoftAuthenticator, _sso_login
from web_helpers import H, PASSWORD, add_user, audit_rows, browser, drop_user

O = {"Origin": ORIGIN, **H}


class Sso:
    """A provider, and people who sign in through it."""

    def __init__(self, app):
        self.app, self.idp = app, MockIdP()

    def settings(self, **values):
        with session_scope() as db:
            oidc.set_config(db, {"enabled": True, "issuer": ISSUER, "client_id": "novashield", "admin_values": "ns-admins",
                                 "operator_values": "ns-ops", "default_role": "none", "role_claim": "groups", "auto_create": True, **values})

    def browser(self) -> TestClient:
        return TestClient(self.app, base_url="https://testserver", headers=H)

    def sign_in(self, name: str, **claims):
        """(browser, what the provider's answer led to)"""
        c = self.browser()
        self.idp.claims = {"sub": f"sub-{name}", "preferred_username": name, **claims}
        page = _sso_login(c, self.idp)[0].text
        return c, page.split("sso_error=")[1].split('"')[0] if "sso_error=" in page else "in"

    def add_passkey(self, c) -> SoftAuthenticator:
        device = SoftAuthenticator()
        begin = c.post("/api/auth/passkeys/register/begin", headers=O).json()
        assert c.post("/api/auth/passkeys/register/finish", headers=O, json={"challenge_id": begin["challenge_id"],
                                                                             "credential": device.create(begin["publicKey"])}).status_code == 200
        return device

    def passkey(self, device):
        c = self.browser()
        begin = c.post("/api/auth/passkey/login/begin", headers=O).json()
        return c, c.post("/api/auth/passkey/login/finish", headers=O, json={"challenge_id": begin["challenge_id"],
                                                                            "credential": device.get(begin["publicKey"])})


@pytest.fixture
def sso(monkeypatch):
    """No accounts besides those of the test."""
    s = Sso(create_app())
    monkeypatch.setattr(oidc, "TRANSPORT", httpx.MockTransport(s.idp.handler))
    oidc._discovery.clear()
    oidc._jwks.clear()
    throttle.clear()
    audit._refused.clear()  # the first ones of an hour get entries of their own
    with session_scope() as db:
        db.query(User).filter(User.oidc_sub.isnot(None)).delete()
        others = [(u.id, u.role) for u in db.query(User).all()]
        db.query(User).update({"role": "viewer"})
    s.settings()
    yield s
    throttle.clear()
    with session_scope() as db:
        db.query(User).filter(User.oidc_sub.like(f"{ISSUER}|sub-%")).delete()
        db.query(Setting).filter(Setting.key == "oidc").delete()
        for uid, role in others:
            db.query(User).filter(User.id == uid).update({"role": role})
    drop_user("boss")


def account(name: str) -> User:
    with session_scope() as db:
        return db.query(User).filter(User.username == name).one()


def last_sso(name: str, days: float | None) -> None:
    with session_scope() as db:
        db.query(User).filter(User.username == name).update({"last_sso": None if days is None else utcnow() - timedelta(days=days)})


def test_an_account_is_closed_while_the_provider_names_no_role(sso):
    boss = browser(sso.app, add_user("boss"))
    eve, _ = sso.sign_in("eve", groups=["ns-admins"])
    key = sso.add_passkey(eve)
    script = {"Authorization": f"Bearer {eve.post('/api/tokens', json={'name': 'script'}).json()['token']}"}
    anon = sso.browser()
    assert eve.get("/api/users").status_code == anon.get("/api/users", headers=script).status_code == 200

    assert sso.sign_in("eve", groups=["staff"])[1] == "no_role"
    assert eve.get("/api/auth/me").status_code == anon.get("/api/hosts", headers=script).status_code == 401
    r = sso.passkey(key)[1]
    assert r.status_code == 403 and "no NovaShield role" in r.json()["detail"] and "ns_session" not in r.headers.get("set-cookie", "")
    assert {u["username"]: u["role"] for u in boss.get("/api/users").json()}["eve"] == "none"
    assert audit_rows("user.role_synced")[-1].detail == "admin -> none"
    n = len(audit_rows("user.role_synced"))
    assert sso.sign_in("eve", groups=["staff"])[1] == "no_role" and len(audit_rows("user.role_synced")) == n

    # it was a mistake at the provider: everything is as before, with the role it names now
    assert sso.sign_in("eve", groups=["ns-ops"])[1] == "in"
    assert eve.get("/api/auth/me").json()["role"] == "operator" and anon.get("/api/hosts", headers=script).status_code == 200
    assert sso.passkey(key)[1].status_code == 200


def test_a_password_does_not_open_a_closed_account(sso):
    add_user("boss", role="none", oidc_sub=f"{ISSUER}|sub-boss")
    r = sso.browser().post("/api/auth/login", json={"username": "boss", "password": PASSWORD})
    assert r.status_code == 403 and "set-cookie" not in r.headers


@pytest.mark.parametrize("groups,page,role", [([], "no_role", "admin"), (["ns-ops"], "in", "admin")])
def test_the_only_admin_stays_admin(sso, groups, page, role):
    """A mistake at the provider or in the settings must not close NovaShield for everybody."""
    owner, _ = sso.sign_in("owner", groups=["ns-admins"])
    sso.sign_in("helper", groups=["ns-ops"])
    key = sso.add_passkey(owner)
    assert sso.sign_in("owner", groups=groups)[1] == page
    assert account("owner").role == role and owner.get("/api/users").status_code == 200 and sso.passkey(key)[1].status_code == 200
    # with another admin the provider's word counts
    other, _ = sso.sign_in("other", groups=["ns-admins"])
    assert sso.sign_in("owner", groups=groups)[1] == page and account("owner").role == ("operator" if groups else "none")
    assert sso.sign_in("other", groups=[])[1] == "no_role" and account("other").role == "admin" and other.get("/api/users").status_code == 200


def test_admins_from_before_count_by_their_last_sign_in(sso):
    """After the update nobody has a date of the last single sign-on yet."""
    sso.sign_in("alice", groups=["ns-admins"])
    eve, _ = sso.sign_in("eve", groups=["ns-admins"])
    last_sso("alice", None)
    last_sso("eve", None)
    assert sso.sign_in("eve", groups=["ns-ops"])[1] == "in" and account("eve").role == "operator"
    assert sso.sign_in("eve", groups=[])[1] == "no_role" and account("eve").role == "none"
    assert eve.get("/api/auth/me").status_code == 401
    # an admin who has not signed in for that long does not count
    with session_scope() as db:
        db.query(User).filter(User.username == "eve").update({"role": "admin", "last_login": utcnow() - timedelta(days=SSO_DAYS + 1), "last_sso": None})
    assert sso.sign_in("alice", groups=["ns-ops"])[1] == "in" and account("alice").role == "admin"
    assert audit_rows("user.role_kept")[-1].detail == "the provider says operator, but no other admin could sign in"


def test_a_passkey_needs_the_provider_from_time_to_time(sso):
    add_user("boss")
    eve, _ = sso.sign_in("eve", groups=["ns-admins"])
    key = sso.add_passkey(eve)
    last_sso("eve", SSO_DAYS - 0.5)
    c, r = sso.passkey(key)
    assert r.status_code == 200
    # an API token made after such a sign-in does not work longer than the passkey
    assert "Valid for 1 days" in c.post("/api/tokens", json={"name": "late", "days": 90}).json()["note"]
    last_sso("eve", SSO_DAYS + 0.5)
    r = sso.passkey(key)[1]
    assert r.status_code == 403 and "single sign-on" in r.json()["detail"] and "ask an admin" in r.json()["detail"]
    assert audit_rows("login.passkey_failed")[-1].actor == "eve"
    assert sso.sign_in("eve", groups=["ns-admins"])[1] == "in" and sso.passkey(key)[1].status_code == 200


def test_the_passkey_of_the_only_admin_works_without_the_provider(sso):
    owner, _ = sso.sign_in("owner", groups=["ns-admins"])
    key = sso.add_passkey(owner)
    sso.sign_in("other", groups=["ns-admins"])
    for name in ("owner", "other"):
        last_sso(name, 200)  # the provider is gone, for all of them
    c, r = sso.passkey(key)
    assert r.status_code == 200 and c.post("/api/tokens", json={"name": "script"}).status_code == 200
    last_sso("other", 2)
    assert sso.passkey(key)[1].status_code == 403


def test_passkeys_go_on_working_while_single_sign_on_is_switched_off(sso):
    """Nobody can be asked for a sign-in that is not offered. An account without a role stays closed."""
    add_user("boss")
    eve, _ = sso.sign_in("eve", groups=["ns-admins"])
    key = sso.add_passkey(eve)
    last_sso("eve", 200)
    assert sso.passkey(key)[1].status_code == 403
    sso.settings(enabled=False)
    c, r = sso.passkey(key)
    assert r.status_code == 200 and "Valid for 30 days" in c.post("/api/tokens", json={"name": "script", "days": 90}).json()["note"]
    sso.settings(enabled=True)
    assert sso.passkey(key)[1].status_code == 403
    assert sso.sign_in("eve", groups=[])[1] == "no_role"
    sso.settings(enabled=False)
    assert sso.passkey(key)[1].status_code == 403


def test_accounts_from_before_keep_their_passkey_for_a_while(sso):
    add_user("boss")
    eve, _ = sso.sign_in("eve", groups=["ns-ops"])
    key = sso.add_passkey(eve)
    last_sso("eve", None)
    assert sso.passkey(key)[1].status_code == 200 and utcnow() - account("eve").last_sso < timedelta(minutes=1)


def test_passkeys_of_other_accounts_do_not_depend_on_a_provider(sso):
    uid = add_user("boss")
    add_user("helper")
    try:
        c = browser(sso.app, uid)
        device = SoftAuthenticator()
        begin = c.post("/api/auth/passkeys/register/begin", headers=O, json={"password": PASSWORD}).json()
        assert c.post("/api/auth/passkeys/register/finish", headers=O, json={"challenge_id": begin["challenge_id"],
                                                                             "credential": device.create(begin["publicKey"])}).status_code == 200
        assert sso.passkey(device)[1].status_code == 200 and account("boss").last_sso is None
        assert "Valid for 90 days" in c.post("/api/tokens", json={"name": "x", "password": PASSWORD}).json()["note"]
    finally:
        drop_user("helper")


# ------------------------------------------------------------------ roles by e-mail address

BY_MAIL = {"role_claim": "email", "admin_values": "boss@example.com", "operator_values": "ops@example.com"}


def test_an_address_the_provider_does_not_confirm_gives_no_role(sso):
    add_user("boss")
    sso.settings(**BY_MAIL)
    for claims in ({"email_verified": False}, {}, {"email_verified": "no"}):
        c, page = sso.sign_in("sam", email="boss@example.com", **claims)
        assert page == "no_role" and c.get("/api/auth/me").status_code == 401
    assert "email_verified" in audit_rows("login.sso_denied")[-1].target
    assert sso.sign_in("chief", email="boss@example.com", email_verified=True)[1] == "in" and account("chief").role == "admin"
    # an operator with such an address does not become admin, and loses nothing
    assert sso.sign_in("sam", email="ops@example.com", email_verified=True)[1] == "in"
    assert sso.sign_in("sam", email="boss@example.com", email_verified=False)[1] == "in" and account("sam").role == "operator"


def test_who_has_the_role_keeps_it(sso):
    """Some providers never say whether an address is confirmed."""
    add_user("boss")
    sso.settings(**BY_MAIL)
    with session_scope() as db:
        db.add(User(username="chief", role="admin", oidc_sub=f"{ISSUER}|sub-chief", password_hash="x"))
    for claims in ({}, {"email_verified": False}):
        assert sso.sign_in("chief", email="boss@example.com", **claims)[1] == "in" and account("chief").role == "admin"
    # it keeps the role as long as every sign-in names it; one without it ends that, and then only a confirmed address counts
    assert sso.sign_in("chief")[1] == "no_role" and account("chief").role == "none"
    assert sso.sign_in("chief", email="boss@example.com")[1] == "no_role" and account("chief").role == "none"
    assert sso.sign_in("chief", email="boss@example.com", email_verified=True)[1] == "in" and account("chief").role == "admin"


def test_an_unconfirmed_address_can_take_a_role_away(sso):
    add_user("boss")
    sso.settings(**BY_MAIL)
    c, _ = sso.sign_in("chief", email="boss@example.com", email_verified=True)
    assert c.get("/api/users").status_code == 200
    sso.settings(**{**BY_MAIL, "admin_values": "other@example.com", "operator_values": "boss@example.com"})
    assert sso.sign_in("chief", email="boss@example.com")[1] == "in" and account("chief").role == "operator"
    assert c.get("/api/users").status_code == 403 and audit_rows("user.role_synced")[-1].detail == "admin -> operator"
    sso.settings(**BY_MAIL)  # back in the admin list: more than it has now needs a confirmed address
    assert sso.sign_in("chief", email="boss@example.com")[1] == "in" and account("chief").role == "operator"


def test_other_claims_say_nothing_about_addresses():
    cfg = {**oidc.DEFAULT_CONFIG, "admin_values": ["a"]}
    assert oidc.map_role(cfg, {"groups": ["a"], "email_verified": False}) == "admin" and oidc.map_role(cfg, {"groups": ["b"]}, "admin") is None
    assert oidc.map_role({**cfg, "default_role": "viewer", "role_claim": "email"}, {"email": "a"}) == "viewer"


# ------------------------------------------------------------------ what NovaShield says about it


def test_a_passkey_is_no_second_factor_for_the_password(sso):
    def item():
        with session_scope() as db:
            return next(i for i in posture.evaluate(db) if i["id"] == "NS-02")

    with session_scope() as db:
        others = [u.id for u in db.query(User).filter(User.totp_enabled.is_(False)).all()]
        db.query(User).filter(User.id.in_(others)).update({"totp_enabled": True})
    try:
        uid = add_user("boss")
        with session_scope() as db:
            db.add(Passkey(user_id=uid, credential_id="cred-boss", public_key="x", rp_id="localhost"))
        assert sso.browser().post("/api/auth/login", json={"username": "boss", "password": PASSWORD}).status_code == 200
        assert item()["status"] == "fail" and "boss (also with a passkey)" in item()["detail"]
        with session_scope() as db:
            db.get(User, uid).role = "viewer"
        assert item()["status"] == "warn"
        with session_scope() as db:
            db.get(User, uid).totp_enabled = True
        assert item()["status"] == "pass" and "provider" not in item()["detail"]
        # NovaShield does not see the second factor of a provider and says so
        sso.sign_in("eve", groups=["ns-admins"])
        assert item()["status"] == "pass" and "single sign-on accounts (1) is up to the provider" in item()["detail"]
    finally:
        with session_scope() as db:
            db.query(User).filter(User.id.in_(others)).update({"totp_enabled": False})
