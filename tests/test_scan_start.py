# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""How a scan is started: a push agent is asked for it, all other systems are scanned by NovaShield itself."""
import asyncio

from fastapi.testclient import TestClient

from novashield import engine, realtime
from novashield.api import agent_routes
from novashield.crypto import hash_password
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import HealthSample, Scan, User
from scan_helpers import add_host, connect, host, notes, scans

H = {"X-NovaShield": "1"}


def _operator(c: TestClient) -> None:
    with session_scope() as db:
        if not db.query(User).filter(User.username == "scan-operator").count():
            db.add(User(username="scan-operator", password_hash=hash_password("correct horse battery"), role="operator"))
    assert c.post("/api/auth/login", headers=H, json={"username": "scan-operator", "password": "correct horse battery"}).status_code == 200


def test_every_scan_button_asks_a_push_agent(monkeypatch):
    sent, opened = notes(monkeypatch), connect(monkeypatch, engine.SSHError("no route"))
    tok, th = agent_routes.new_token()
    hid = add_host("agent-scan", options={"agent_token_hash": th, "access": {"mode": "agent", "tier": "monitor"}})
    realtime._watchers.pop(hid, None)
    auth = {"Authorization": f"Bearer {tok}"}
    with TestClient(create_app(), base_url="https://testserver") as c:
        _operator(c)

        def push() -> dict:
            r = c.post("/api/agent/v1/stream", headers=auth, content="")
            assert r.status_code == 200
            return dict(line.split("=", 1) for line in r.text.split())

        assert push()["scan"] == "0" and host(hid).status == "online"
        for path, body in ((f"/api/hosts/{hid}/scan", None), ("/api/scan-all", None), ("/api/hosts/bulk", {"ids": [hid], "action": "scan"})):
            r = c.post(path, headers=H, json=body)
            assert r.status_code == 200, r.text
            assert push()["scan"] == "1", path
            assert push()["scan"] == "0"
    assert host(hid).status == "online" and scans(hid) == [] and (hid, "scan") not in opened
    assert not [t for t in sent if "agent-scan" in t[2]]
    with session_scope() as db:
        assert db.query(HealthSample).filter(HealthSample.host_id == hid, HealthSample.online.is_(False)).count() == 0


def test_a_scan_of_an_agent_server_never_connects(monkeypatch):
    opened = connect(monkeypatch, engine.SSHError("no route"))
    hid = add_host("agent-after-job", status="online", options={"access": {"mode": "agent", "tier": "protect"}})
    assert asyncio.run(engine.scan_host(hid, trigger="after:job")) is None
    assert realtime._watchers[hid].scan_requested and opened == [] and host(hid).status == "online" and scans(hid) == []
    realtime.forget(hid)


def test_other_systems_are_scanned_at_once(monkeypatch):
    seen = []

    async def scan(host_id, trigger="manual", pushed=None):
        seen.append((host_id, trigger))

    monkeypatch.setattr(engine, "scan_host", scan)
    hid = add_host("ssh-scan")

    async def run():
        first = engine.start_scan(hid, "manual:unit")
        await asyncio.sleep(0)
        monkeypatch.setitem(engine._running_scans, hid, None)
        return first, engine.start_scan(hid, "manual:unit")

    assert asyncio.run(run()) == ("started", "running") and seen == [(hid, "manual:unit")]


def test_a_scan_left_over_from_the_last_run_is_closed():
    hid = add_host("stopped")
    with session_scope() as db:
        db.add_all([Scan(host_id=hid, status="running"), Scan(host_id=hid, status="done")])
    assert engine.abort_stale_scans() >= 1
    assert [s for s, _ in scans(hid)] == ["failed", "done"] and "stopped during this scan" in scans(hid)[0][1]
