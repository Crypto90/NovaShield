import pytest
from fastapi.testclient import TestClient

from novashield.api import auth_routes
from novashield.main import create_app

H = {"X-NovaShield": "1"}


@pytest.fixture(scope="module")
def client():
    with TestClient(create_app(), base_url="https://testserver") as c:
        yield c


def test_setup_login_csrf_and_roles(client):
    assert client.get("/api/status").json()["setup_required"] is True
    assert client.post("/api/setup", json={"token": "wrong", "username": "admin", "password": "Adm1n-Password!"}).status_code == 403
    token = auth_routes.SETUP_STATE["token"]
    assert client.post("/api/setup", json={"token": token, "username": "admin", "password": "weak"}).status_code == 400
    r = client.post("/api/setup", json={"token": token, "username": "admin", "password": "Adm1n-Password!"})
    assert r.status_code == 200 and r.json()["role"] == "admin"
    assert client.post("/api/setup", json={"token": token, "username": "second", "password": "Adm1n-Password!"}).status_code == 409
    # cookie auth without the CSRF header is refused for state-changing requests
    assert client.post("/api/scan-all").status_code == 403
    assert client.post("/api/scan-all", headers=H).status_code == 200
    # viewer cannot change anything
    assert client.post("/api/users", headers=H, json={"username": "viewer1", "password": "Viewer-Pass-123", "role": "viewer"}).status_code == 200
    v = TestClient(client.app, base_url="https://testserver")
    assert v.post("/api/auth/login", json={"username": "viewer1", "password": "wrong-password"}).status_code == 401
    assert v.post("/api/auth/login", json={"username": "viewer1", "password": "Viewer-Pass-123"}).status_code == 200
    assert v.get("/api/hosts").status_code == 200
    assert v.post("/api/hosts", headers=H, json={"name": "x", "address": "192.0.2.1"}).status_code == 403
    assert v.put("/api/settings", headers=H, json={"shield_mode": "protect"}).status_code == 403


def test_security_headers_and_host_validation(client):
    r = client.get("/")
    assert "script-src 'self'" in r.headers["content-security-policy"] and r.headers["x-frame-options"] == "DENY"
    assert client.post("/api/hosts", headers=H, json={"name": "bad", "address": "1.2.3.4; rm -rf /"}).status_code == 400
    r = client.post("/api/hosts", headers=H, json={"name": "edge-router", "kind": "endpoint", "address": "192.0.2.1", "expected_ports": [80, 443]})
    assert r.status_code == 200 and r.json()["kind"] == "endpoint"
    assert client.patch(f"/api/hosts/{r.json()['id']}", headers=H, json={"port_guard": [{"proto": "tcp", "ports": "80;x"}]}).status_code == 400


def test_api_token_auth(client):
    tok = client.post("/api/tokens", headers=H, json={"name": "ci"}).json()["token"]
    anon = TestClient(client.app, base_url="https://testserver")
    assert anon.get("/api/hosts").status_code == 401
    assert anon.get("/api/hosts", headers={"Authorization": f"Bearer {tok}"}).status_code == 200
    assert anon.get("/api/hosts", headers={"Authorization": "Bearer ns_invalid"}).status_code == 401


def test_shield_manual_block_refuses_protected(client):
    assert client.post("/api/shield/block", headers=H, json={"ip": "10.1.2.3"}).status_code == 400
    assert client.post("/api/shield/block", headers=H, json={"ip": "203.0.113.99", "hours": 2}).status_code == 200


def test_ai_guardrails():
    from novashield import ai
    from novashield.db import session_scope
    from novashield.settings_store import all_settings

    with session_scope() as db:
        s = all_settings(db)
        assert ai._guard_block(db, "192.168.1.5", s)  # private range refused
        assert ai._guard_block(db, "not-an-ip", s)
        assert ai._guard_block(db, "203.0.113.77", s) is None
        cfg = {**ai.DEFAULT_CONFIG, "allowed_actions": ["block_ip", "run_safe_playbook"]}
        assert "not available" in ai._guard_playbook(db, 1, "custom_command", cfg, autopilot=True)
