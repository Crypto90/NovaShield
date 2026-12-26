# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A firewall rule that cannot be loaded is shown as the shield status - scans, probes and agent streams go on."""
import asyncio

import pytest
from fastapi.testclient import TestClient

from novashield import engine, gate, realtime
from novashield.api import agent_routes
from novashield.connectors.ssh import RunResult, SSHError
from novashield.crypto import get_vault
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import Credential, Host
from scan_helpers import Server, add_host, change, connect, host, notes, scans

LOADED = "NOVASHIELD: shield loaded - confirm token=abc123 within 90s"


def _no_rules(*args, **kwargs):
    raise ValueError("these ports cannot be used")


@pytest.mark.parametrize("problem", ["rules", "connection"])
def test_monitoring_goes_on_without_the_firewall_rules(monkeypatch, problem):
    notes(monkeypatch)
    hid = add_host("shielded", status="online", shield_enabled=True, shield_status="active", shield_hash="x")
    srv = Server(shield=SSHError("command timed out after 180s") if problem == "connection" else LOADED)
    connect(monkeypatch, srv)
    with monkeypatch.context() as m:
        if problem == "rules":
            m.setattr(gate, "shield_data", _no_rules)
        asyncio.run(engine.scan_host(hid))
        asyncio.run(engine.probe_host(hid))
    h = host(hid)
    assert scans(hid) == [("done", "")] and h.last_probe_at and h.status == "online"
    assert h.shield_status.startswith("error: the firewall rules could not be updated (")
    assert ("cannot be used" if problem == "rules" else "timed out") in h.shield_status
    srv.shield = LOADED
    asyncio.run(engine.probe_host(hid))
    assert host(hid).shield_status == "active"


class _Live:
    """The live stream's connection of a server: keeps the commands it gets."""

    def __init__(self, status=0):
        self.sent, self.status = [], status

    async def run(self, command, input=None, timeout=20):
        self.sent.append(command)
        return RunResult(self.status, "", "NOVASHIELD-GATE: shield table not loaded" if self.status else "", 0.0)


def test_new_blocks_reach_every_server_that_has_rules_loaded(monkeypatch):
    options = {"access": {"mode": "gate", "tier": "protect"}}
    cases = {"active": ("active", "x"), "failed": (f"{engine.SHIELD_ERROR} (command timed out)", "x"),
             "never-loaded": (engine.SHIELD_ERROR, ""), "pending": ("", "")}
    live = {}
    for name, (status, loaded) in cases.items():
        hid = add_host(f"push-{name}", status="online", shield_enabled=True, shield_status=status, shield_hash=loaded, options=options)
        w = realtime.Watcher(hid)
        w.conn, w.access = live.setdefault(name, _Live()), options["access"]
        monkeypatch.setitem(realtime._watchers, hid, w)

    async def run():
        realtime.broadcast_block(["203.0.113.77"])
        await asyncio.sleep(0.05)

    asyncio.run(run())
    block = [gate.cmd("block", 3600, "203.0.113.77")]
    assert {n: c.sent for n, c in live.items()} == {"active": block, "failed": block, "never-loaded": [], "pending": []}


def _probe_and_block(monkeypatch, hid: int, ip: str) -> list[str]:
    """What the live connection of the server gets when an address is blocked after its next probe."""
    w = realtime.Watcher(hid)
    w.conn, w.access = _Live(), {"mode": "gate", "tier": "protect"}
    monkeypatch.setitem(realtime._watchers, hid, w)

    async def run():
        await engine.probe_host(hid)
        realtime.broadcast_block([ip])
        await asyncio.sleep(0.05)
    asyncio.run(run())
    return w.conn.sent


def test_a_failed_update_does_not_end_the_instant_blocks(monkeypatch):
    notes(monkeypatch)
    hid = add_host("still-loaded", status="online", shield_enabled=True, shield_status="active", shield_hash="x")
    connect(monkeypatch, Server(shield=LOADED))
    monkeypatch.setattr(gate, "shield_data", _no_rules)
    assert _probe_and_block(monkeypatch, hid, "203.0.113.78") == [gate.cmd("block", 3600, "203.0.113.78")]
    assert host(hid).shield_status.startswith(engine.SHIELD_ERROR)


class _Refuses(Server):
    """The server takes the new rules or refuses them; ``confirmed``: does the new connection that confirms them work?"""
    confirmed = True

    async def run_script(self, script, privileged=True, timeout=300, env=None, limit=None, out=None):
        if 'sh "$G" shield-confirm' in script and not self.confirmed:
            raise SSHError("connection refused")
        if 'sh "$G" shield-sync' in script and not self.shield:
            return RunResult(5, "", "NOVASHIELD-GATE: could not store the data (is the disk full?)", 0.0)
        return await super().run_script(script, privileged, timeout, env, limit, out)


@pytest.mark.parametrize("problem", ["refused", "not-confirmed"])
def test_a_refused_update_does_not_end_the_instant_blocks(monkeypatch, problem):
    notes(monkeypatch)
    hid = add_host("keeps-its-rules", status="online", shield_enabled=True, shield_status="active", shield_hash="x")
    first = add_host("without-rules", status="online", shield_enabled=True)
    srv = _Refuses(shield="" if problem == "refused" else LOADED)
    srv.confirmed = problem == "refused"
    connect(monkeypatch, srv)
    block = [gate.cmd("block", 3600, "203.0.113.79")]
    for _ in range(2):  # the refusal lasts
        assert _probe_and_block(monkeypatch, hid, "203.0.113.79") == block
        assert ("disk full" if problem == "refused" else "rolled back") in host(hid).shield_status
    assert _probe_and_block(monkeypatch, first, "203.0.113.79") == []  # nothing is loaded there yet
    srv.shield, srv.confirmed = LOADED, True
    assert _probe_and_block(monkeypatch, hid, "203.0.113.79") == block and host(hid).shield_status == "active"  # the same rules were sent again


def test_a_block_the_server_does_not_take_is_in_the_debug_log(monkeypatch, caplog):
    w = realtime.Watcher(424244)
    w.conn, w.access = _Live(status=6), {"mode": "gate", "tier": "protect"}
    with caplog.at_level("DEBUG", logger="novashield.realtime"):
        asyncio.run(realtime._push(w, ["203.0.113.80"], 3600))
    assert "push to 424244 refused (6): NOVASHIELD-GATE: shield table not loaded" in caplog.text


def test_a_shield_that_failed_is_still_removed_when_it_is_switched_off(monkeypatch):
    notes(monkeypatch)
    hid = add_host("switched-off", status="online", shield_status=engine.SHIELD_ERROR, shield_hash="x")
    connect(monkeypatch, Server(shield="removed"))
    asyncio.run(engine.probe_host(hid))
    assert host(hid).shield_status == ""


def test_the_status_recovers_when_the_loaded_rules_are_wanted_again(monkeypatch):
    notes(monkeypatch)
    hid = add_host("recovers", status="online", shield_enabled=True)
    srv = Server(shield=LOADED)
    connect(monkeypatch, srv)
    asyncio.run(engine.sync_shield(srv, hid))
    assert host(hid).shield_status == "active"
    change(hid, shield_status="error: something else")
    assert asyncio.run(engine.sync_shield(srv, hid, table_present=True)) == "synced" and host(hid).shield_status == "active"
    assert asyncio.run(engine.sync_shield(srv, hid, table_present=True)) == "unchanged"


def test_an_agent_keeps_its_rules_and_its_lines_are_taken_once(monkeypatch):
    notes(monkeypatch)
    tok, th = agent_routes.new_token()
    hid = add_host("agent-shield", shield_enabled=True, options={"agent_token_hash": th, "access": {"mode": "agent", "tier": "protect"}})
    auth = {"Authorization": f"Bearer {tok}"}
    with TestClient(create_app(), base_url="https://testserver") as c:
        def push() -> dict:
            realtime._shield_cache.clear()
            engine.agent_shields.clear()
            r = c.post("/api/agent/v1/stream", headers=auth, content="")
            assert r.status_code == 200
            return dict(line.split("=", 1) for line in r.text.split())

        loaded = push()["shield"]
        assert len(loaded) == 24
        assert c.post(f"/api/agent/v1/shield?hash={loaded}&status=loaded", headers=auth, content="ok").status_code == 200
        with monkeypatch.context() as m:
            m.setattr(gate, "shield_data", _no_rules)
            assert push()["shield"] == ""  # nothing to fetch: the agent leaves its rules alone
            assert c.get("/api/agent/v1/shield", headers=auth).status_code == 503
        assert host(hid).shield_status.startswith(engine.SHIELD_ERROR) and host(hid).status == "online"
        assert push()["shield"] == loaded and host(hid).shield_status == "active"
    realtime.forget(hid)


# --------------------------------------------------------------------------- two changes of the rules at the same time


class _OneToken:
    """The gate of a server: it confirms only what was loaded last."""

    def __init__(self, hangs: bool = False):
        self.hangs, self.sent, self.token, self.rules, self.open = hangs, [], None, "", 0

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None

    async def run(self, command, input=None, timeout=120, limit=None, out=None):
        verb, *args = command.split()[1:]
        if verb == "version":
            return RunResult(0, f"NOVASHIELD-GATE version={gate.version()} tier=manage forced=1 user=novashield from=- files={gate.files_hash()} removes=1 shield=-\nroot=ok\n", "", 0.0)
        self.sent.append(verb)
        await asyncio.sleep(0.02)
        if self.hangs:
            raise SSHError(f"command timed out after {timeout}s")
        if verb == "shield-sync":
            self.token = f"token{len(self.sent)}"
            return RunResult(0, f"NOVASHIELD: shield loaded - confirm token={self.token} within 90s", "", 0.0)
        if verb == "shield-confirm" and args != [self.token]:
            return RunResult(6, "", "NOVASHIELD-GATE: no change waiting for this token (rolled back already?)", 0.0)
        return RunResult(0, "NOVASHIELD: ok", "", 0.0)


SERVERS: dict[int, _OneToken] = {}


def _gated(monkeypatch, srv, name: str) -> int:
    hid = add_host(name, username="novashield", status="online", shield_enabled=True, options={"access": {"mode": "gate", "tier": "manage", "version": gate.version()}})
    SERVERS[hid] = srv

    async def opener(host_id, purpose="scan"):
        return SERVERS[host_id]
    monkeypatch.setattr(engine, "open_host", opener)
    return hid


def test_two_changes_at_the_same_time_are_both_confirmed(monkeypatch):
    sent, srv = notes(monkeypatch), _OneToken()
    hid = _gated(monkeypatch, srv, "twice")

    async def both(*kinds: dict):
        return await asyncio.gather(*(engine.sync_shield(srv, hid, **k) for k in kinds))
    # a probe and a scan: the second one leaves it to the first
    assert asyncio.run(both({"table_present": False}, {"table_present": False})) == ["synced", "unchanged"]
    assert srv.sent == ["shield-sync", "shield-confirm"] and sent == []
    srv.sent.clear()
    # a probe that has a new blocklist to load, and "Update gates"
    change(hid, shield_hash="an older list")
    assert asyncio.run(both({"table_present": True}, {"force": True})) == ["synced", "synced"]
    assert srv.sent == ["shield-sync", "shield-confirm"] * 2 and sent == [] and host(hid).shield_status == "active"
    assert not engine._shield_turns


def test_a_server_that_hangs_holds_up_nobody_else(monkeypatch):
    sent, stuck, fine = notes(monkeypatch), _OneToken(hangs=True), _OneToken()
    a, b = _gated(monkeypatch, stuck, "stuck"), _gated(monkeypatch, fine, "fine")

    async def go(*calls):
        return await asyncio.gather(*(engine.sync_shield(s, h, **k) for s, h, k in calls))
    assert asyncio.run(go((stuck, a, {}), (stuck, a, {}), (fine, b, {}))) == ["error", "unchanged", "synced"]
    assert stuck.sent == ["shield-sync"]  # it does not take the same time once more
    assert "timed out" in host(a).shield_status and sent == []
    stuck.hangs = False
    assert asyncio.run(go((stuck, a, {}))) == ["synced"]
    stuck.hangs = True
    stuck.sent.clear()
    assert asyncio.run(go((stuck, a, {"force": True}), (stuck, a, {"force": True}))) == ["error", "error"] and stuck.sent == ["shield-sync"] * 2


def test_the_tier_is_lowered_when_the_rules_are_confirmed(monkeypatch):
    sent, srv = notes(monkeypatch), _OneToken()
    hid = _gated(monkeypatch, srv, "lowered")
    with session_scope() as db:
        h, c = db.get(Host, hid), Credential(name=f"lowered-{hid}", kind="ssh_key", secret_enc=get_vault().encrypt("key", "credential"), public_key="ssh-ed25519 AAAA nova")
        h.credential = c

    async def both():
        sync = asyncio.create_task(engine.sync_shield(srv, hid))
        await asyncio.sleep(0.01)
        return await asyncio.gather(sync, engine.restrict_access(hid, "monitor"))
    assert asyncio.run(both())[0] == "synced"
    assert srv.sent[:3] == ["shield-sync", "shield-confirm", "lower"] and sent == []
