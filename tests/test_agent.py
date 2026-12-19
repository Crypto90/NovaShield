# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Push agents: the server reports to NovaShield, NovaShield never logs in."""
from fastapi.testclient import TestClient

from novashield import gate, realtime
from novashield.api import agent_routes
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import Host


def _kv(text: str) -> dict:
    return dict(line.split("=", 1) for line in text.split())


def test_push_agent_endpoints(monkeypatch):
    tok, th = agent_routes.new_token()
    with session_scope() as db:
        h = Host(name="agent-unit", address="192.0.2.70", kind="linux", shield_enabled=True, username="", sudo_mode="none",
                 options={"agent_token_hash": th, "access": {"mode": "agent", "tier": "protect", "state": "waiting"}})
        db.add(h)
        db.flush()
        hid = h.id
    with TestClient(create_app(), base_url="https://testserver") as c:
        auth = {"Authorization": f"Bearer {tok}"}
        assert c.post("/api/agent/v1/stream", content="").status_code == 401
        assert c.post("/api/agent/v1/stream", headers={"Authorization": "Bearer " + "x" * 43}, content="").status_code == 401
        hello = f"NOVASHIELD-GATE version={gate.version()} tier=protect forced=0 user=root from=- files={gate.files_hash()}\nroot=ok\n"
        assert c.post("/api/agent/v1/hello", headers=auth, content=hello).status_code == 200
        with session_scope() as db:
            acc = db.get(Host, hid).options["access"]
        assert acc["mode"] == "agent" and acc["tier"] == "protect" and acc["state"] == "current"
        # a failed signed update is reported once per reason, and cleared by the next normal hello
        sent = []
        monkeypatch.setattr(agent_routes, "notify", lambda *a, **k: sent.append(a[2]))
        failed = hello + "NOVASHIELD-UPDATE-FAILED NOVASHIELD-GATE: cannot check the signature here\n"
        for _ in range(2):
            assert c.post("/api/agent/v1/hello", headers=auth, content=failed).status_code == 200
        with session_scope() as db:
            acc = db.get(Host, hid).options["access"]
        assert acc["update_error"] == "NOVASHIELD-GATE: cannot check the signature here" and acc["update_error_at"]
        assert len(sent) == 1 and "Gate update failed" in sent[0]
        assert c.post("/api/agent/v1/hello", headers=auth, content=hello).status_code == 200
        with session_scope() as db:
            assert "update_error" not in db.get(Host, hid).options["access"]

        r = c.post("/api/agent/v1/stream", headers=auth, content="M 1796472170 0.50 2 10.0 40.0 0.0|/dev/sda1 50% /\n")
        kv = _kv(r.text)
        assert r.status_code == 200 and kv["shield"] != "off" and kv["scan"] == "0" and int(kv["probe_s"]) >= 60
        assert realtime.live(hid)["points"][-1]["mem"] == 40.0 and realtime.agent_alive(hid)
        with session_scope() as db:
            assert db.get(Host, hid).status == "online"

        data = c.get("/api/agent/v1/shield", headers=auth)
        assert data.headers["X-Shield-Hash"] == kv["shield"] and data.text.startswith("mode drop\n")
        assert c.post("/api/agent/v1/report?mode=probe", headers=auth, content="not collector output").status_code == 400
        assert c.post("/api/agent/v1/report?mode=reboot", headers=auth, content="@@NS:meta\n").status_code == 400
        assert c.post(f"/api/agent/v1/shield?hash={kv['shield']}&status=loaded", headers=auth, content="ok").status_code == 200
        with session_scope() as db:
            assert db.get(Host, hid).shield_status == "active"

        realtime.request_scan(hid)
        assert _kv(c.post("/api/agent/v1/stream", headers=auth, content="").text)["scan"] == "1"
        realtime.reconcile()  # agent servers never get an SSH watcher
        assert realtime._watchers[hid].push and realtime._watchers[hid].task is None
