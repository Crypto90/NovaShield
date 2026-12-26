# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Where the Active Shield is off - in NovaShield, on the server or by its tier - no firewall rules stay behind."""
import asyncio
import re
import time
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from gate_lab import NS_IP, SHELLS, Lab
from novashield import engine, gate, realtime, scheduler
from novashield.api import host_routes
from novashield.connectors.ssh import RunResult, SSHError
from novashield.main import create_app
from novashield.models import utcnow
from scan_helpers import add_host, change, connect, host, notes, quiet_scheduler
from test_review_fixes import _login

DATA = gate.shield_data({"allow4": [], "allow6": [], "block4": ["203.0.113.0/24"], "block6": []}, [22], False, False)


@pytest.fixture(params=SHELLS)
def lab(request, tmp_path):
    lab = Lab(tmp_path, request.param)
    lab.conf(TIER="protect")
    # like the real one: "list tables" names the tables; "stuck": it does not let go of them
    lab.tool("nft", f'case "$1 $2" in "-c -f") ;; "-f "*) cp "$2" {lab.table} ;; "delete table") [ ! -f {tmp_path}/stuck ] || {{ echo "Error: busy" >&2; exit 1; }}\n'
                    f'[ "$4" != novashield ] || rm -f {lab.table} ;; "list tables") [ ! -f {lab.table} ] || echo "table inet novashield" ;; list*) [ -f {lab.table} ] ;; esac')
    return lab


def load(lab) -> None:
    r = lab.ssh("shield-sync", data=DATA)
    assert lab.ssh("shield-confirm", re.search(r"token=([a-z0-9]+)", r.stdout).group(1)).returncode == 0 and loaded(lab) == (True, True)


def loaded(lab) -> tuple[bool, bool]:
    """(rules in the kernel, rules for the next start)"""
    return lab.table.exists(), (lab.etc / "shield.nft").exists()


@pytest.mark.parametrize("how", [("lower", "monitor"), ("set-tier", "monitor")])
def test_a_tier_without_the_shield_has_no_rules(lab, how):
    load(lab)
    assert "removes=1" in lab.ssh("version").stdout
    r = (lab.ssh if how[0] == "lower" else lab.run)(*how)
    assert r.returncode == 0 and "access tier: monitor" in r.stdout and loaded(lab) == (False, False)
    assert lab.ssh("shield-sync", data=DATA).returncode == 77 and lab.ssh("block", "60", "203.0.113.9").returncode == 77


@pytest.mark.parametrize("verb", ["shield-remove", "cleanup"])
def test_rules_can_be_taken_back_at_every_tier(lab, verb):
    load(lab)
    lab.conf(TIER="monitor")  # lowered while an older gate was installed
    r = lab.ssh(verb)
    assert r.returncode == 0 and loaded(lab) == (False, False)
    if verb == "shield-remove":
        load_agent = lab.run("__agent", NS_IP, "shield-remove")
        assert load_agent.returncode == 0


def test_rules_that_stay_are_not_called_removed(lab):
    load(lab)
    (lab.root / "stuck").write_text("")
    for args in (("shield-remove",), ("cleanup",)):
        r = lab.ssh(*args)
        assert r.returncode == 5 and "could not be removed: Error: busy" in r.stdout and "shield removed" not in r.stdout
    r = lab.run("set-tier", "monitor")
    assert r.returncode == 5 and "shield-off" in r.stderr
    (lab.root / "stuck").unlink()
    assert lab.ssh("shield-remove").returncode == 0 and loaded(lab) == (False, False)


# ----------------------------------------------------------------------------------------------- NovaShield's side

class Gated:
    """A gated server: its tier, the rules loaded there, and the commands it got."""

    def __init__(self, tier="protect", older=False, rules=True):
        self.tier, self.older, self.rules, self.sent, self.down = tier, older, rules, [], False

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None

    async def run(self, command, input=None, timeout=120, limit=None, out=None):
        verb, *args = command.split()[1:]
        if self.down:
            raise SSHError("the server does not answer")
        if verb == "version":
            return RunResult(0, f"NOVASHIELD-GATE version={gate.version()} tier={self.tier} forced=1 user=novashield from=- files={gate.files_hash()} pg=2,10,100 "
                             f"{'' if self.older else 'removes=1 '}shield={'x' if self.rules else '-'}\nroot=ok\n", "", 0.0)
        self.sent.append(" ".join([verb, *args]))
        if verb == "shield-remove":
            if self.older and self.tier == "monitor":
                return RunResult(77, "", "needs access tier 'protect'", 0.0)
            self.rules = False
        elif verb == "lower":
            self.tier = args[0]
        return RunResult(0, "NOVASHIELD: ok", "", 0.0)

    def access(self):
        return {"mode": "gate", "tier": self.tier, "removes": not self.older, "shield_gate": "x" if self.rules else "-", "version": gate.version()}


def shielded(srv, **fields):
    return add_host("rules", username="novashield", status="online", options={"access": srv.access()}, **{"shield_status": "active", "shield_hash": "h", **fields})


def sync(srv, hid):
    asyncio.run(engine.detect_access(srv, hid))
    return asyncio.run(engine.sync_shield(srv, hid, table_present=srv.rules))


@pytest.mark.parametrize("status", ["active", "error: rolled back", ""])
def test_switched_off_the_rules_go_and_a_failure_is_tried_again(monkeypatch, status):
    notes(monkeypatch)
    srv = Gated()
    hid = shielded(srv, shield_enabled=False, shield_status=status)
    srv.down = True
    with pytest.raises(SSHError):
        asyncio.run(engine.sync_shield(srv, hid, table_present=True))
    row = host_routes.fleet_row(host(hid), None, {}, utcnow())
    assert host(hid).shield_status == status and (not status or any("off, but its rules may still be loaded" in i["text"] for i in row["issues"]))
    srv.down = False
    assert sync(srv, hid) == "disabled" and srv.sent == ["shield-remove"] and (host(hid).shield_status, host(hid).shield_hash) == ("", "")
    assert sync(srv, hid) == "disabled" and srv.sent == ["shield-remove"]


@pytest.mark.parametrize("enabled", [True, False])
def test_a_server_lowered_before_loses_its_rules(monkeypatch, enabled):
    notes(monkeypatch)
    srv = Gated("monitor")
    hid = shielded(srv, shield_enabled=enabled)
    sync(srv, hid)
    assert srv.sent == ["shield-remove"] and not srv.rules and host(hid).shield_hash == ""
    want = "error: this server grants NovaShield 'monitor' access" if enabled else ""
    assert host(hid).shield_status.startswith(want) and bool(host(hid).shield_status) == enabled
    for _ in range(3):  # nothing is left to do
        sync(srv, hid)
    assert srv.sent == ["shield-remove"]


@pytest.mark.parametrize("enabled", [True, False])
def test_an_older_gate_that_keeps_the_rules_is_said(monkeypatch, enabled):
    notes(monkeypatch)
    srv = Gated("monitor", older=True)
    hid = shielded(srv, shield_enabled=enabled)
    sync(srv, hid)
    assert srv.sent == [] and "novashield-gate shield-off" in host(hid).shield_status and "still on the server" in host(hid).shield_status
    connect(monkeypatch, srv)
    assert "novashield-gate shield-off" in asyncio.run(host_routes._cleanup_host(hid))
    srv.older = False  # "Update gates"
    monkeypatch.setattr(engine, "signed_update_possible", lambda access: True)
    asyncio.run(engine.update_gate(hid, "admin"))
    assert srv.sent[-1] == "shield-remove" and not srv.rules and "still on" not in host(hid).shield_status


@pytest.mark.parametrize("older", [True, False])
def test_novashield_lowers_the_tier_after_the_rules_are_gone(monkeypatch, older):
    from novashield.db import session_scope
    from novashield.models import Credential, Host

    notes(monkeypatch)
    srv = Gated(older=older)
    hid = shielded(srv, shield_enabled=True)
    with session_scope() as db:
        key = Credential(name=f"k{time.time_ns()}", kind="ssh_key", secret_enc="x", public_key="ssh-ed25519 AAAA x")
        db.add(key)
        db.flush()
        db.get(Host, hid).credential_id = key.id
    connect(monkeypatch, srv)
    monkeypatch.setattr(engine, "build_target", lambda h: None)
    assert asyncio.run(engine.restrict_access(hid, "monitor"))["tier"] == "monitor"
    assert srv.sent == (["shield-remove", "lower monitor"] if older else ["lower monitor", "shield-remove"]) and not srv.rules
    assert "needs 'protect'" in host(hid).shield_status and host(hid).shield_hash == ""


def test_the_rules_go_at_once_not_at_the_next_health_check(monkeypatch):
    quiet_scheduler(monkeypatch)
    hid = add_host("off-now", status="online", shield_enabled=True, shield_status="active", last_probe_at=utcnow(), last_scan_at=utcnow(), credential_id=None)
    probed = []

    async def probe(host_id, pushed=None):
        probed.append(host_id)
    monkeypatch.setattr(engine, "probe_host", probe)
    with TestClient(create_app(), base_url="https://testserver") as c:
        realtime.take_sync_request()
        assert _login(c, "admin").patch(f"/api/hosts/{hid}", json={"shield_enabled": False}, headers={"X-NovaShield": "1"}).status_code == 200

    async def tick():
        scheduler._watch_hosts({"scan_interval_minutes": 360, "probe_interval_minutes": 5})
        await asyncio.sleep(0.01)
    asyncio.run(tick())
    assert hid in probed


# ----------------------------------------------------------------------------------------------- push agents

def pushed(table: bool, nft: bool = True) -> dict:
    return {"shield": {"nft": nft, "lines": ["table=1"] if table else []}}


def told(hid, facts):
    from novashield.db import session_scope
    from novashield.models import Host

    with session_scope() as db:
        engine.agent_rules(db, db.get(Host, hid), facts)
    return host(hid).shield_status


def test_an_agents_report_says_whether_the_rules_are_loaded():
    hid = add_host("agent", shield_enabled=True, shield_status="active", shield_last_sync=utcnow() - timedelta(minutes=10),
                   options={"access": {"mode": "agent", "tier": "protect", "removes": True}})
    first = engine.agent_shield(hid)[0]
    change(hid, shield_hash=first)
    assert told(hid, pushed(True)) == told(hid, pushed(False, nft=False)) == "active" and engine.agent_shield(hid)[0] == first
    change(hid, shield_last_sync=utcnow() - timedelta(minutes=2))  # the report may be older than the rules
    assert told(hid, pushed(False)) == "active"
    change(hid, shield_last_sync=utcnow() - timedelta(minutes=10))
    assert told(hid, pushed(False)).startswith("error: the rules were gone from the server")
    again = engine.agent_shield(hid)[0]
    assert again not in (first, "off", "") and told(hid, pushed(False)).startswith("error: ") and engine.agent_shield(hid)[0] == again  # asked once
    change(hid, shield_status="active", shield_hash=again)
    assert told(hid, pushed(True)) == "active"


@pytest.mark.parametrize("access,why", [({"tier": "monitor"}, "needs 'protect'"), ({"tier": "protect", "shield_disabled": True}, "switched off on the server")])
def test_an_agent_whose_server_allows_no_rules(access, why):
    hid = add_host("agent-off", shield_enabled=True, shield_status="active", shield_hash="x", options={"access": {"mode": "agent", **access}})
    assert engine.agent_shield(hid) == ("off", "")
    assert "still on the server" in told(hid, pushed(True))
    assert "still on the server" in told(hid, {"shield": {}})  # a report that ends before this part says nothing
    assert why in told(hid, pushed(False)) and host(hid).shield_hash == ""
    change(hid, shield_enabled=False)
    assert told(hid, pushed(False)) == ""
