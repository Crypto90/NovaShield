# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a push agent says about itself: a few introductions a minute, a few audit entries an hour, always the latest state."""
import time

from fastapi.testclient import TestClient

from novashield import engine, gate
from novashield.api import agent_routes
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import AuditLog
from scan_helpers import add_host, host, notes


def _hello(tier: str = "protect", failed: str = "") -> str:
    return (f"NOVASHIELD-GATE version={gate.version()} tier={tier} forced=0 user=root from=- files={gate.files_hash()}\nroot=ok\n"
            + (f"NOVASHIELD-UPDATE-FAILED {failed}\n" if failed else ""))


def _audit(hid: int) -> list[tuple[str, str]]:
    name = host(hid).name
    with session_scope() as db:
        return [(a.action, a.detail) for a in db.query(AuditLog).filter(AuditLog.target == name).order_by(AuditLog.id).all()]


def test_introductions_are_limited_per_server(monkeypatch):
    sent = notes(monkeypatch, agent_routes)
    agents = []
    for n in range(2):
        tok, th = agent_routes.new_token()
        agents.append((add_host(f"hello-{n}", options={"agent_token_hash": th, "access": {"mode": "agent", "tier": "protect"}}),
                       {"Authorization": f"Bearer {tok}"}))
    (hid, auth), (_, other) = agents
    with TestClient(create_app(), base_url="https://testserver") as c:
        codes = [c.post("/api/agent/v1/hello", headers=auth, content=_hello(failed=f"reason {i}")).status_code for i in range(10)]
        assert codes == [200] * 6 + [429] * 4
        assert c.post("/api/agent/v1/hello", headers=other, content=_hello()).status_code == 200
        entries = _audit(hid)
        assert [a for a, _ in entries] == ["gate.update_failed"] * 3 and len(sent) == 3
        assert "not listed" in entries[-1][1] and "not listed" not in entries[0][1]
        assert host(hid).options["access"]["update_error"] == "reason 5"  # the server's page shows the latest state
        real = time.monotonic
        monkeypatch.setattr(agent_routes.time, "monotonic", lambda: real() + 61)
        assert c.post("/api/agent/v1/hello", headers=auth, content=_hello("monitor")).status_code == 200
        assert host(hid).options["access"]["tier"] == "monitor" and len(_audit(hid)) == 3


def test_a_changed_tier_is_audited():
    hid = add_host("tier", options={"access": {"mode": "agent", "tier": "protect"}})
    engine._store_access(hid, {"mode": "agent", "tier": "manage"})
    engine._store_access(hid, {"mode": "agent", "tier": "manage"})
    assert _audit(hid) == [("access.changed", "agent/protect -> agent/manage")]
    engine._agent_notes[hid] = [time.time() - 3700] * 3  # an hour later there is room again
    engine._store_access(hid, {"mode": "agent", "tier": "protect"})
    assert _audit(hid)[-1] == ("access.changed", "agent/manage -> agent/protect")
