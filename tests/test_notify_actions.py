# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Action buttons in notifications: single-use tokens, confirmation page, ntfy and Telegram."""
import asyncio
import json
from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from novashield import actions, notify, telegram_bot
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import ActionToken, AIPendingAction, ThreatIP, utcnow

H = {"X-NovaShield": "1"}


@pytest.fixture(scope="module")
def client():
    from novashield.api import auth_routes

    with TestClient(create_app(), base_url="https://testserver") as c:
        # runs after test_api.py, which creates the admin through the first-start setup
        if c.get("/api/status").json()["setup_required"]:
            c.post("/api/setup", json={"token": auth_routes.SETUP_STATE["token"], "username": "admin", "password": "Adm1n-Password!"})
        yield c


def _token(action, params, label="Do it"):
    with session_scope() as db:
        return actions.create(db, action, params, label, "test alert")


def test_links_describe_but_only_post_executes(client, monkeypatch):
    monkeypatch.setattr("novashield.realtime.broadcast_block", lambda *a, **k: None)
    anon = TestClient(client.app, base_url="https://testserver")
    tok = _token("block_ip", {"ip": "45.155.205.99", "hours": 24}, "Block 24h")
    assert anon.get("/act/" + tok).status_code == 200  # the confirmation page
    info = anon.get(f"/api/act/{tok}").json()
    assert info["label"] == "Block 24h" and info["state"] == "open" and info["risk"] == "low" and info["params"]["ip"] == "45.155.205.99"
    with session_scope() as db:  # opening the link did not block anything
        assert db.query(ThreatIP).filter(ThreatIP.ip == "45.155.205.99").first() is None
    r = anon.post(f"/api/act/{tok}", headers=H).json()
    assert r["ok"] and "blocked" in r["result"]
    with session_scope() as db:
        assert db.query(ThreatIP).filter(ThreatIP.ip == "45.155.205.99").one().status == "blocked"
    again = anon.post(f"/api/act/{tok}", headers=H)
    assert again.status_code == 409 and "already done" in again.json()["detail"]
    assert anon.get(f"/api/act/{tok}").json()["state"] == "used"
    assert anon.get("/api/act/not-a-real-token").status_code == 404
    # protected addresses are refused even through a link
    r = anon.post(f"/api/act/{_token('block_ip', {'ip': '10.0.0.5'})}", headers=H).json()
    assert r["ok"] is False and "refused" in r["result"]
    # lifting a block weakens the protection: whoever only reads the channel cannot do it
    unblock = _token("unblock_ip", {"ip": "45.155.205.99"})
    r = anon.post(f"/api/act/{unblock}", headers=H)
    assert r.status_code == 409 and "sign in" in r.json()["detail"]
    assert client.post("/api/auth/login", json={"username": "admin", "password": "Adm1n-Password!"}).status_code == 200
    r = client.post(f"/api/act/{unblock}", headers=H).json()
    assert r["ok"] and "unblocked" in r["result"]


def test_expiry_and_login_for_high_risk(client):
    anon = TestClient(client.app, base_url="https://testserver")
    tok = _token("block_ip", {"ip": "45.155.205.98"})
    with session_scope() as db:
        a = actions.find(db, tok)
        a.expires_at = utcnow() - timedelta(minutes=1)
    r = anon.post(f"/api/act/{tok}", headers=H)
    assert r.status_code == 409 and "expired" in r.json()["detail"]
    iso = _token("isolate_host", {"host_id": 999999, "host": "web-01"}, "Isolate server")
    info = anon.get(f"/api/act/{iso}").json()
    assert info["requires_login"] and info["risk"] == "high" and info["signed_in_as"] is None
    r = anon.post(f"/api/act/{iso}", headers=H)
    assert r.status_code == 409 and "sign in" in r.json()["detail"]
    with session_scope() as db:
        assert actions.find(db, iso).used_at is None  # refused attempts do not burn the link
    assert client.post("/api/auth/login", json={"username": "admin", "password": "Adm1n-Password!"}).status_code == 200
    assert client.get(f"/api/act/{iso}").json()["signed_in_as"] == "admin"
    r = client.post(f"/api/act/{iso}", headers=H).json()
    assert r["ok"] is False and "failed" in r["result"]  # host does not exist - but it was attempted by a signed-in admin
    with session_scope() as db:
        assert actions.find(db, iso).used_by.startswith("admin")


def test_ai_proposal_approve_and_reject(client):
    with session_scope() as db:
        p1 = AIPendingAction(source="autopilot", action="block_ip", params={"ip": "45.155.205.97", "hours": 1}, reason="test")
        p2 = AIPendingAction(source="autopilot", action="block_ip", params={"ip": "45.155.205.96", "hours": 1}, reason="test")
        db.add_all([p1, p2])
        db.flush()
        i1, i2 = p1.id, p2.id
    anon = TestClient(client.app, base_url="https://testserver")
    approve = _token("ai_approve", {"proposal": i1})
    info = anon.get(f"/api/act/{approve}").json()  # the approver sees the whole proposal
    assert info["proposal"]["params"]["ip"] == "45.155.205.97" and info["proposal"]["reason"] == "test"
    assert anon.post(f"/api/act/{approve}", headers=H).status_code == 409  # approving needs a signed-in operator
    assert "rejected" in anon.post(f"/api/act/{_token('ai_reject', {'proposal': i2})}", headers=H).json()["result"]
    assert client.post("/api/auth/login", json={"username": "admin", "password": "Adm1n-Password!"}).status_code == 200
    assert "blocked" in client.post(f"/api/act/{approve}", headers=H).json()["result"]
    assert "already decided" in client.post(f"/api/act/{_token('ai_approve', {'proposal': i2})}", headers=H).json()["result"]
    # a link is bound to the proposal it was sent for
    with session_scope() as db:
        p3 = AIPendingAction(source="autopilot", action="block_ip", params={"ip": "45.155.205.94", "hours": 1}, reason="t")
        db.add(p3)
        db.flush()
        i3 = p3.id
    bound = _token("ai_approve", {"proposal": i3})
    with session_scope() as db:
        db.get(AIPendingAction, i3).params = {"ip": "8.8.8.8", "hours": 720}
    r = client.post(f"/api/act/{bound}", headers=H)
    assert r.status_code == 409 and "changed" in r.json()["detail"]
    with session_scope() as db:
        assert db.get(AIPendingAction, i1).status == "executed" and db.get(AIPendingAction, i2).status == "rejected"
    high = _token("ai_approve", {"proposal": i1, "risk": "high"})
    assert anon.get(f"/api/act/{high}").json()["requires_login"] is True


def test_ntfy_and_telegram_buttons(monkeypatch):
    sent: list[httpx.Request] = []
    real = httpx.AsyncClient

    def handler(req):
        sent.append(req)
        return httpx.Response(200, json={"ok": True})
    monkeypatch.setattr(notify.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    with session_scope() as db:
        acts = actions.attach(db, [{"action": "block_ip", "params": {"ip": "45.155.205.95", "hours": 24}, "label": "Block 24h"},
                                   {"action": "isolate_host", "params": {"host_id": 1}, "label": "Isolate server"}],
                              "Attacker", "https://ns.example", 24)
    n = notify.Notification("attack_detected", "medium", "Attacker 45.155.205.95", "score 30")
    n.extra["actions"] = acts
    asyncio.run(notify.send("ntfy", {"topic": "t", "server": "https://ntfy.example"}, n))
    body = json.loads(sent[-1].content)
    assert body["actions"][0]["action"] == "http" and body["actions"][0]["method"] == "POST"
    assert body["actions"][0]["url"].startswith("https://ns.example/api/act/") and body["actions"][0]["headers"] == {"X-NovaShield": "1"}
    assert body["actions"][1]["action"] == "view" and body["actions"][1]["url"].startswith("https://ns.example/act/")  # high risk: confirm page
    assert "Actions" not in body["message"]
    asyncio.run(notify.send("telegram", {"bot_token": "123:abc", "chat_id": "42"}, n))
    tg = json.loads(sent[-1].content)
    row = tg["reply_markup"]["inline_keyboard"][0]
    assert row[0]["callback_data"] == f"ns:{acts[0]['token']}" and row[1]["url"].endswith(acts[1]["token"])
    assert "Isolate server: https://ns.example/act/" in n.text()  # other channels get links


def test_telegram_callback_only_from_configured_chat(monkeypatch):
    monkeypatch.setattr("novashield.realtime.broadcast_block", lambda *a, **k: None)
    calls: list[httpx.Request] = []

    async def run(upd, chats):
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: calls.append(r) or httpx.Response(200, json={"ok": True}))) as c:
            return await telegram_bot.handle_update(c, "123:abc", chats, upd)
    tok = _token("block_ip", {"ip": "45.155.205.94", "hours": 1})
    upd = {"update_id": 5, "callback_query": {"id": "cb1", "data": f"ns:{tok}", "from": {"id": 7, "username": "mallory"},
                                              "message": {"message_id": 9, "chat": {"id": -100999}, "text": "alert"}}}
    assert asyncio.run(run(upd, {"42"})) == "Not allowed from this chat."
    with session_scope() as db:
        assert actions.find(db, tok).used_at is None
    upd["callback_query"]["from"]["username"] = "owner"
    upd["callback_query"]["message"]["chat"]["id"] = 42
    res = asyncio.run(run(upd, {"42"}))
    assert "blocked" in res
    edit = json.loads(calls[-1].content)
    assert calls[-1].url.path.endswith("/editMessageText") and "telegram:owner" in edit["text"]
    assert asyncio.run(run({"update_id": 6, "message": {"text": "hi"}}, {"42"})) is None


def test_cleanup_removes_old_tokens():
    with session_scope() as db:
        db.add(ActionToken(token_hash="x" * 64, action="block_ip", params={}, expires_at=utcnow() - timedelta(days=40)))
    actions.cleanup()
    with session_scope() as db:
        assert db.query(ActionToken).filter(ActionToken.token_hash == "x" * 64).first() is None
