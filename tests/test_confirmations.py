# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What needs the user's own password, what API tokens may do, and what ends up in the audit log."""
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from novashield import audit
from novashield.api import auth_routes, sso_routes
from novashield.auth import throttle
from novashield.crypto import get_vault, new_totp_secret, totp_now
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import AIConversation, Host, Passkey, Setting, User
from web_helpers import PASSWORD, add_user, audit_rows, browser, drop_user, token_of

NEW = "Another-Horse-43"


@pytest.fixture()
def app(monkeypatch):
    throttle.clear()
    audit._refused.clear()
    app = create_app()
    app.sent = []
    monkeypatch.setattr(auth_routes, "notify", lambda *a, **k: app.sent.append(a))
    yield app
    throttle.clear()
    for n in ("boss", "helper", "newcomer", "sso-user"):
        drop_user(n)


def user(name: str) -> User | None:
    with session_scope() as db:
        return db.query(User).filter(User.username == name).first()


def test_users_and_roles_need_the_admins_password(app):
    boss = browser(app, add_user("boss"))
    helper = add_user("helper", "viewer")
    body = {"username": "newcomer", "password": NEW, "role": "admin"}
    assert boss.post("/api/users", json=body).status_code == 400
    assert boss.post("/api/users", json={**body, "confirm_password": "wrong"}).status_code == 400
    assert user("newcomer") is None
    for change in ({"role": "admin"}, {"password": NEW}, {"reset_factors": True}):
        assert boss.patch(f"/api/users/{helper}", json=change).status_code == 400
    assert boss.request("DELETE", f"/api/users/{helper}").status_code == 400
    assert user("helper").role == "viewer" and app.sent == []

    ok = {"confirm_password": PASSWORD}
    assert boss.post("/api/users", json={**body, **ok}).status_code == 200
    assert boss.patch(f"/api/users/{helper}", json={"role": "admin", **ok}).json()["role"] == "admin"
    assert boss.patch(f"/api/users/{helper}", json={"password": NEW, "reset_factors": True, **ok}).status_code == 200
    assert boss.request("DELETE", f"/api/users/{user('newcomer').id}", json=ok).status_code == 200
    # one quiet message each for: new admin, role admin, new password, factors removed
    assert [(e, s) for e, s, *_ in app.sent] == [("account", "medium")] * 4
    assert all("newcomer" in a[2] or "helper" in a[2] for a in app.sent)
    # an ordinary new user is no news
    assert boss.post("/api/users", json={**body, "role": "viewer", **ok}).status_code == 200 and len(app.sent) == 4


def test_tokens_cannot_manage_users_or_sign_in_settings(app):
    uid = add_user("boss", totp_enabled=True)
    with session_scope() as db:
        db.add(Passkey(user_id=uid, credential_id="cred-1", public_key="x", rp_id="localhost"))
    c = TestClient(app, base_url="https://testserver", headers=token_of(uid))
    ok = {"confirm_password": PASSWORD}
    assert c.get("/api/users").status_code == 200  # reading stays possible
    for method, path, body in (("POST", "/api/users", {"username": "newcomer", "password": NEW, "role": "admin", **ok}),
                               ("PATCH", f"/api/users/{uid}", {"password": NEW, "reset_factors": True, **ok}),
                               ("DELETE", f"/api/users/{uid}", ok), ("PUT", "/api/sso", {"label": "x", **ok}),
                               ("POST", "/api/auth/password", {"current": PASSWORD, "new": NEW}),
                               ("POST", "/api/auth/totp/setup", {}), ("POST", "/api/auth/totp/disable", {"password": PASSWORD}),
                               ("DELETE", "/api/auth/passkeys/1", {"password": PASSWORD}), ("GET", "/api/auth/passkeys", None),
                               ("GET", "/api/tokens", None), ("DELETE", "/api/tokens/1", None),
                               ("PUT", "/api/backup/offsite", {"keep": 1, **ok})):
        r = c.request(method, path, json=body)
        assert r.status_code == 403, (method, path, r.text)
    with session_scope() as db:
        assert db.get(User, uid).totp_enabled and db.query(Passkey).filter(Passkey.user_id == uid).count() == 1


def test_own_password_and_factors_only_through_the_account_page(app):
    uid = add_user("boss", totp_enabled=True)
    boss = browser(app, uid)
    for change in ({"password": NEW}, {"reset_factors": True}):
        r = boss.patch(f"/api/users/{uid}", json={**change, "confirm_password": PASSWORD})
        assert r.status_code == 400 and "My account" in r.json()["detail"]
    assert user("boss").totp_enabled
    assert boss.post("/api/auth/password", json={"current": PASSWORD, "new": NEW}).status_code == 200
    assert boss.post("/api/auth/totp/disable", json={"password": PASSWORD}).status_code == 400  # the old one
    assert boss.post("/api/auth/totp/disable", json={"password": NEW}).status_code == 200 and not user("boss").totp_enabled


def test_an_ai_chat_is_not_shown_to_others(app):
    from novashield.audit import audit as entry

    uid = add_user("boss")
    script = TestClient(app, base_url="https://testserver", headers=token_of(uid))
    with session_scope() as db:
        entry(db, "helper", "ai.chat", "conversation #1", "a private question")  # as earlier versions stored it
        entry(db, "helper", "shield.block", "203.0.113.5", "24h")
    for c in (browser(app, uid), script):
        assert "a private question" not in c.get("/api/dashboard").text
        rows = {a["action"]: (a["target"], a["detail"]) for a in c.get("/api/audit?limit=2").json()}
        assert rows == {"ai.chat": ("conversation #1", ""), "shield.block": ("203.0.113.5", "24h")}


def test_single_sign_on_settings_need_the_password(app, monkeypatch):
    monkeypatch.setattr(sso_routes, "account_notice", lambda *a: app.sent.append(a))
    boss = browser(app, add_user("boss"))
    assert boss.put("/api/sso", json={"label": "Login"}).status_code == 400 and app.sent == []
    r = boss.put("/api/sso", json={"label": "Login", "confirm_password": PASSWORD})
    assert r.status_code == 200 and r.json()["config"]["label"] == "Login" and len(app.sent) == 1
    with session_scope() as db:
        db.delete(db.get(Setting, "oidc"))


def test_every_account_change_is_a_message(app, monkeypatch):
    """Also the second one within the pause between equal messages, and for an id SQLite gives out again."""
    from novashield import notify

    keys = []
    monkeypatch.setattr(auth_routes, "notify", lambda *a, dedup_key, **k: keys.append(dedup_key))
    monkeypatch.setattr(notify, "_recent", {})
    boss = browser(app, add_user("boss"))
    ok = {"confirm_password": PASSWORD}
    for name in ("newcomer", "helper"):
        uid = boss.post("/api/users", json={"username": name, "password": NEW, "role": "admin", **ok}).json()["id"]
        assert boss.request("DELETE", f"/api/users/{uid}", json=ok).status_code == 200
    for label in ("a", "b"):
        assert boss.put("/api/sso", json={"label": label, **ok}).status_code == 200
    assert len(keys) == 4 and all(notify._cooldown_ok(f"account:{k}", 3600) for k in keys)
    with session_scope() as db:
        db.delete(db.get(Setting, "oidc"))


def test_single_sign_on_accounts_confirm_with_a_recent_sign_in(app):
    uid = add_user("sso-user", oidc_sub="https://id.example.com|1")
    old, fresh = browser(app, uid, age_minutes=30), browser(app, uid)
    body = {"username": "newcomer", "password": NEW, "role": "viewer"}
    r = old.post("/api/users", json=body)
    assert r.status_code == 403 and "sign in again" in r.json()["detail"]
    assert fresh.post("/api/users", json=body).status_code == 200
    # a recent sign-in does not turn into a password of its own
    assert fresh.post("/api/auth/password", json={"current": "", "new": NEW}).status_code == 400


def test_wrong_confirmations_are_slowed_down_and_logged(app):
    boss = browser(app, add_user("boss"))
    before = len(audit_rows("confirm.failed"))
    codes = [boss.post("/api/auth/password", json={"current": f"wrong-{i}", "new": NEW}).status_code for i in range(8)]
    assert codes == [400] * 5 + [429] * 3
    # the counter is one for all confirmations of the session, other sessions have their own
    assert boss.post("/api/auth/totp/disable", json={"password": PASSWORD}).status_code == 429
    assert browser(app, user("boss").id).post("/api/auth/totp/disable", json={"password": PASSWORD}).status_code == 200
    rows = audit_rows("confirm.failed")[before:]
    assert len(rows) == 5 and rows[0].actor == "boss" and rows[0].target == "POST /api/auth/password"


def test_read_only_tokens_only_read(app):
    uid = add_user("boss")
    with session_scope() as db:
        conv = AIConversation(user_id=uid, title="private", provider="x", messages=[], transcript=[{"text": "private"}])
        db.add(conv)
        db.flush()
        cid = conv.id
    c = TestClient(app, base_url="https://testserver", headers=token_of(uid, read_only=True))
    note = browser(app, uid).post("/api/tokens", json={"name": "script", "password": PASSWORD}).json()["note"]
    assert "your role's permissions. It cannot change accounts" in note
    changing = 0
    for path, methods in app.openapi()["paths"].items():
        if not path.startswith("/api/") or path.startswith(("/api/public/", "/api/act/", "/api/auth/login", "/api/auth/logout",
                                                             "/api/auth/passkey/login", "/api/setup")):
            continue
        for method in methods:
            if method in ("get", "head", "options"):
                continue
            url = path
            while "{" in url:
                url = url[: url.index("{")] + "1" + url[url.index("}") + 1:]
            r = c.request(method.upper(), url, json={})
            assert r.status_code == 403 and "read-only" in r.text, (method, url, r.status_code, r.text[:200])
            changing += 1
    assert changing > 60
    # what it is for: metrics and reading as a viewer - but not the owner's own things
    assert c.get("/api/metrics").text.startswith("# HELP") and c.get("/api/hosts").status_code == 200
    assert c.get("/api/users").status_code == 403
    for url in (f"/api/ai/conversations/{cid}", "/api/ai/conversations", "/api/auth/passkeys", "/api/tokens"):
        assert c.get(url).status_code == 403
    assert browser(app, uid).get(f"/api/ai/conversations/{cid}").json()["transcript"] == [{"text": "private"}]


def test_ai_chats_need_a_sign_in(app, monkeypatch):
    from novashield import ai

    uid, asked = add_user("boss", "operator"), []
    with session_scope() as db:
        conv = AIConversation(user_id=uid, title="private", provider="x", messages=[{"role": "user", "content": "a private question"}])
        host = Host(name="chat-host", address="192.0.2.90", kind="linux")
        db.add_all([conv, host])
        db.flush()
        cid, hid = conv.id, host.id

    async def answer(cfg, system, messages, *a, **k):
        asked.append(len(messages))
        return f"you asked before: {messages[0]['content']}"
    config = ai.get_config
    monkeypatch.setattr(ai, "get_config", lambda db: {**config(db), "enabled": True, "provider": "x"})
    monkeypatch.setattr(ai, "run_model", answer)
    calls = (("/api/ai/chat", {"message": "and?", "conversation_id": cid}), ("/api/ai/chat", {"message": "hello"}), (f"/api/ai/analyze/host/{hid}", None))
    script = TestClient(app, base_url="https://testserver", headers=token_of(uid))
    for url, body in calls:
        r = script.post(url, json=body)
        assert r.status_code == 403 and "sign in to the web interface" in r.json()["detail"]
    assert asked == [] and script.get("/api/ai/incidents").status_code == 200
    for url, body in calls:
        assert browser(app, uid).post(url, json=body).status_code == 200
    assert asked == [2, 1, 1] and {a.detail for a in audit_rows("ai.chat")[-3:]} == {""}
    assert browser(app, add_user("helper", "viewer")).post("/api/ai/chat", json={"message": "hello"}).status_code == 403
    with session_scope() as db:
        db.delete(db.get(Host, hid))


def test_failed_sign_ins_are_in_the_audit_log(app):
    secret = new_totp_secret()
    add_user("boss", totp_enabled=True, totp_secret_enc=get_vault().encrypt(secret, "totp"))
    c = TestClient(app, base_url="https://testserver")
    failed, second = len(audit_rows("login.failed")), len(audit_rows("login.totp_failed"))
    for name in ("boss", "nobody"):
        assert c.post("/api/auth/login", json={"username": name, "password": "wrong"}).status_code == 401
    wrong = "000000" if totp_now(secret) != "000000" else "111111"
    assert c.post("/api/auth/login", json={"username": "boss", "password": PASSWORD, "totp": wrong}).status_code == 401
    rows = audit_rows("login.failed")[failed:]
    assert [(r.actor, r.target) for r in rows] == [("boss", "boss"), ("?", "unknown account")]
    assert len(audit_rows("login.totp_failed")) == second + 1
    admin = browser(app, user("boss").id)
    assert "login.failed" in {r["action"] for r in admin.get("/api/audit?limit=20").json()}


def test_refused_sign_ins_are_not_on_the_dashboard(app):
    c = TestClient(app, base_url="https://testserver")
    boss = browser(app, add_user("boss"))
    with session_scope() as db:
        audit.audit(db, "boss", "settings.updated", "osv_enabled")
    for name in ("My-Typed-Secret-1", "boss"):
        assert c.post("/api/auth/login", json={"username": name, "password": "wrong"}).status_code == 401
    recent = boss.get("/api/dashboard").json()["recent"]
    assert recent[0]["action"] == "settings.updated" and not {r["action"] for r in recent} & set(audit.REFUSED)
    assert "Typed-Secret" not in boss.get("/api/audit").text and boss.get("/api/audit").json()[0]["action"] == "login.failed"


def test_many_refused_attempts_need_few_audit_entries():
    audit._refused.clear()
    start = len(audit_rows("login.failed"))
    for i in range(40):
        audit.audit_refused("?", "login.failed", "unknown account", ip=f"2001:db8:1:1::{i:x}")
    rows = audit_rows("login.failed")[start:]
    assert len(rows) == 6 and rows[5].detail.startswith("35 more refused in this hour") and rows[5].ip == "2001:db8:1:1::27"
    for i in range(300):  # every one from another address
        audit.audit_refused("?", "login.failed", "unknown account", ip=f"203.0.{i // 250}.{i % 250}")
    rows = audit_rows("login.failed")[start:]
    assert len(rows) == audit.PER_KIND + 1 and rows[5].detail.startswith("290 more refused in this hour")
    # what the others did does not hide an account, and nothing hides what is rare
    for i in range(3):
        audit.audit_refused("boss", "login.failed", "boss", ip="203.0.113.200")
        audit.audit_refused("boss", "login.totp_failed", "boss", ip="203.0.113.200")
        audit.audit_refused("?", "login.passkey_failed", "x", ip="203.0.113.200")
    for i in range(20):
        audit.audit_refused("boss", "login.totp_failed", "boss", "right password, wrong 2FA code", ip="203.0.113.200")
    assert [r.actor for r in audit_rows("login.failed")[start:]][-3:] == ["boss"] * 3
    assert len([r for r in audit_rows("login.totp_failed") if r.ip == "203.0.113.200"]) == 23
    assert len([r for r in audit_rows("login.passkey_failed") if r.ip == "203.0.113.200"]) == 3
    # many at the same moment: one entry, and its number is right
    start = len(audit_rows("login.sso_failed"))
    with ThreadPoolExecutor(16) as pool:
        list(pool.map(lambda i: audit.audit_refused("?", "login.sso_failed", "x", ip="203.0.113.200"), range(205)))
    rows = audit_rows("login.sso_failed")[start:]
    more = [r.detail for r in rows if "more refused" in r.detail]
    assert len(rows) == 6 and len(more) == 1 and more[0].startswith("200 more refused in this hour")
    audit._refused.clear()


def test_refused_single_sign_on_does_not_affect_other_sign_ins(app, monkeypatch):
    from novashield import oidc

    monkeypatch.setattr(oidc, "get_config", lambda db: {**oidc.DEFAULT_CONFIG, "enabled": True})
    start = len(audit_rows("login.sso_failed"))
    add_user("boss")
    c = TestClient(app, base_url="https://testserver")

    def answer(what: str) -> str:
        return c.get(f"/api/auth/oidc/callback?{what}").text.split("sso_error=")[1].split('"')[0]

    assert [answer("error=x") for _ in range(20)] == ["provider"] * 20
    assert [answer("code=a&state=b") for _ in range(20)] == ["verify"] * 20
    assert not throttle._fails
    assert c.post("/api/auth/passkey/login/finish", json={"challenge_id": "x", "credential": {"id": "x"}}).status_code == 401
    assert c.post("/api/auth/login", json={"username": "boss", "password": PASSWORD}).status_code == 200
    rows = audit_rows("login.sso_failed")[start:]
    assert len(rows) == 6 and rows[5].detail.startswith("35 more refused in this hour")


def test_audit_lines_in_the_log_are_one_line(caplog):
    audit._refused.clear()
    caplog.set_level("INFO", logger="novashield.audit")
    audit.audit_refused("name\naudit actor=system", "login.failed", ip="192.0.2.7")
    line = next(r.getMessage() for r in caplog.records if "login.failed" in r.getMessage())
    assert "\n" not in line and line.endswith("ip=192.0.2.7")
