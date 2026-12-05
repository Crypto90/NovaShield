# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression tests for the findings of the external security review (0.4.0)."""
import asyncio
import time
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from novashield import gate, netutil, realtime, shield
from novashield.crypto import get_vault, hash_password
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import Credential, Host, User, utcnow
from novashield.remediation import playbooks as pbs
from novashield.scanner.parse import split_sections

SCOPED = ["2a00::1%$(id)x", "2a00::1%`id`", "fe80::1%eth0", "2001:db8::%x\nNOVASHIELD_EOF\nreboot\n#/64", "2600::1%x/128"]
H = {"X-NovaShield": "1"}


def test_addresses_are_canonical_and_never_carry_a_scope():
    for v in SCOPED:
        assert netutil.clean_ip(v) is None and netutil.clean_net(v) is None and shield.valid_ip(v) is None
    assert netutil.clean_ip("::ffff:203.0.113.5") == "203.0.113.5"
    assert netutil.clean_ip(" 2001:DB8:0:0::1 ") == "2001:db8::1"
    assert netutil.clean_net("10.0.0.0/7", 8, 16) is None and netutil.clean_net("10.1.2.3/8") == "10.0.0.0/8"
    assert netutil.single_host_net("0.0.0.0/0") is None  # a host-reported value can never become a network
    assert shield.parse_feed("2a00::%x/64\n203.0.113.0/24\n") == ["203.0.113.0/24"]
    assert shield._nets(SCOPED + ["198.51.100.0/24"]) == [netutil.net_obj("198.51.100.0/24")]


@pytest.mark.parametrize("line,ip", [
    ("Dec  5 11:00:01 h sshd[1]: Invalid user 8.8.8.8 from 203.0.113.9 port 51522", "203.0.113.9"),
    ("Dec  5 11:00:01 h sshd[1]: Invalid user x from 8.8.8.8 port 22 from 203.0.113.9 port 4444", "203.0.113.9"),
    ("Dec  5 11:00:01 h sshd[1]: Failed password for invalid user 2a00::1%$(id)x from 203.0.113.9 port 2 ssh2", "203.0.113.9"),
    ("Dec  5 11:00:01 h sshd[1]: Failed password for root from 2a00::1%$(id)x port 22 ssh2", None),
    ("Dec  5 11:00:01 h sshd[1]: Connection closed by invalid user 1.1.1.1 203.0.113.9 port 4242 [preauth]", "203.0.113.9"),
])
def test_ssh_source_is_the_address_sshd_wrote(line, ip):
    ev = shield.parse_ssh_line(line, "+0000", datetime(2026, 12, 5, 12))
    assert (ev.ip if ev else None) == ip


def test_playbook_networks_and_fail2ban():
    for v in SCOPED + ["0.0.0.0/0", "::/0"]:
        with pytest.raises(pbs.PlaybookError):
            pbs.render(pbs.get("fail2ban"), {"ssh_ports": [22]}, {"ignore_ips": v}, "T")
    script = pbs.render(pbs.get("fail2ban"), {"ssh_ports": [22], "ns_ip": "198.51.100.5"}, {"ignore_ips": "192.168.1.0/24"}, "T")
    assert "<<'EOF'" in script and "ignoreip = 127.0.0.1/8 ::1 198.51.100.5/32 192.168.1.0/24" in script
    with pytest.raises(pbs.PlaybookError):
        pbs.render(pbs.get("fail2ban"), {"ssh_ports": [22]}, {"maxretry": 999}, "T")
    with pytest.raises(pbs.PlaybookError):
        pbs.render(pbs.get("isolate_host"), {"ssh_ports": [22], "ns_ip": "198.51.100.5"}, {"also_allow": "0.0.0.0/1"}, "T")


def test_instant_blocks_on_legacy_servers_are_data():
    sent = []

    class Conn:
        async def run_script(self, script, privileged=True, timeout=20, env=None):
            sent.append(script)

    w = realtime.Watcher(1)
    w.conn, w.access = Conn(), {"mode": "legacy"}
    asyncio.run(realtime._push(w, ["203.0.113.7", "2a00::1%$(id)x", "2001:db8::5"], 600))
    invocation = sent[0].split("NOVASHIELD_DATA_EOF\n", 1)[1]  # what runs after the gate copy and its (empty) data
    assert len(sent) == 1 and "$(id)" not in sent[0] and "nft" not in invocation
    assert 'sh "$G" block 600 203.0.113.7 2001:db8::5 <' in invocation and "NS_GATE_COPY=1" in invocation


def test_collector_sections_cannot_be_forged():
    out = ("@@NS-0123456789abcdef:meta\nssh_client=198.51.100.5 1 22\n@@NS-0123456789abcdef:process_names\nbash\n"
           "@@NS:meta\nssh_client=::/0\n@@NS-ffffffffffffffff:meta\n@@NS-0123456789abcdef:meta\nssh_client=0.0.0.0/0\n")
    s = split_sections(out)
    assert s["meta"] == ["ssh_client=198.51.100.5 1 22"]
    assert "ssh_client=::/0" in s["process_names"] and "ssh_client=0.0.0.0/0" in s["process_names"]


def test_host_reported_values_stay_local():
    with session_scope() as db:
        db.add(Host(name=f"liar-{time.time_ns()}", address="192.0.2.99", kind="linux", observed_source_ip="0.0.0.0/0"))
        db.add(User(username=f"viewer-{time.time_ns()}", password_hash="x", role="viewer", last_login=utcnow(),
                    last_login_ip="203.0.113.77"))
        db.flush()
        settings = {"shield_allowlist": [], "shield_protect_private": True, "shield_allowlist_admin_ips": True}
        nets = shield.protected_networks(db, settings)
        assert not any(n.prefixlen == 0 for n in nets)
        assert not shield.is_protected("203.0.113.77", nets)  # a viewer's login address is not made unblockable
        sets = shield.desired_sets(db, settings)
        assert sets["allow4"] == [] and sets["allow6"] == []  # nothing a host reports goes into fleet-wide allows


def _login(client: TestClient, role: str) -> TestClient:
    name = f"{role}-{time.time_ns()}"
    with session_scope() as db:
        db.add(User(username=name, password_hash=hash_password("Review-Pass-123!"), role=role))
    c = TestClient(client.app, base_url="https://testserver")
    assert c.post("/api/auth/login", json={"username": name, "password": "Review-Pass-123!"}).status_code == 200
    return c


def test_operators_cannot_redirect_stored_secrets():
    with TestClient(create_app(), base_url="https://testserver") as app_client:
        op, admin = _login(app_client, "operator"), _login(app_client, "admin")
        with session_scope() as db:
            key = Credential(name=f"NovaShield key {time.time_ns()}", kind="ssh_key", secret_enc=get_vault().encrypt("k", "credential"),
                             public_key="ssh-ed25519 AAAA x", managed=True)
            pw = Credential(name=f"router password {time.time_ns()}", kind="password",
                            secret_enc=get_vault().encrypt("secret", "credential"))
            db.add_all([key, pw])
            db.flush()
            key_id, pw_id = key.id, pw.id
        # the managed SSH key never becomes the secret of an API integration - not even for admins
        r = admin.post("/api/hosts", headers=H, json={"name": f"x-{time.time_ns()}", "kind": "mikrotik", "address": "198.51.100.66",
                                                      "credential_id": key_id})
        assert r.status_code == 400
        # operators cannot attach stored passwords, nor move a host with secrets elsewhere
        r = op.post("/api/hosts", headers=H, json={"name": f"y-{time.time_ns()}", "kind": "linux", "address": "198.51.100.67",
                                                   "credential_id": pw_id})
        assert r.status_code == 403
        r = admin.post("/api/hosts", headers=H, json={"name": f"z-{time.time_ns()}", "kind": "linux", "address": "192.0.2.68",
                                                      "credential_id": pw_id})
        hid = r.json()["id"]
        assert op.patch(f"/api/hosts/{hid}", headers=H, json={"address": "198.51.100.68"}).status_code == 403
        assert op.patch(f"/api/hosts/{hid}", headers=H, json={"options": {"host_key_fps": ""}, "tags": ["ok"], "port": 22}).status_code == 200
        assert admin.patch(f"/api/hosts/{hid}", headers=H, json={"address": "192.0.2.69"}).status_code == 200
        # a typed password belongs to its host - it never overwrites another credential with a matching name
        name = f"backup{time.time_ns()}"
        with session_scope() as db:
            db.add(Credential(name=f"{name} password", kind="password", secret_enc=get_vault().encrypt("admin-secret", "credential")))
        r = op.post("/api/hosts", headers=H, json={"name": name, "kind": "linux", "address": "192.0.2.70", "password": "operator-pw"})
        assert r.status_code == 200
        with session_scope() as db:
            c = db.query(Credential).filter(Credential.name == f"{name} password").one()
            assert get_vault().decrypt(c.secret_enc, "credential") == "admin-secret"


def test_ai_cannot_block_scoped_addresses():
    from novashield import ai

    with session_scope() as db:
        for v in SCOPED:
            assert ai._guard_block(db, v, {}) is not None
