# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Port Guard: port ranges from the form to the firewall, and the lowest limits a server allows."""
import asyncio
import os
import re
import shutil
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from gate_lab import SHELLS, Lab
from novashield import engine, gate, portguard
from novashield.api import agent_routes
from novashield.connectors.ssh import RunResult
from novashield.crypto import hash_password
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import Host, User
from novashield.scanner import checks as checks_mod

SETS = {"allow4": [], "allow6": [], "block4": ["203.0.113.0/24"], "block6": []}
RANGE = {"proto": "udp", "ports": "27015-27020", "profile": "game_udp", "label": "", "pps": 400}
OLD_GATE = {"mode": "gate", "tier": "protect", "version": "0" * 12}
NEW_GATE = {**OLD_GATE, "pg": [2, 10, 100]}


@pytest.fixture(params=SHELLS)
def lab(request, tmp_path):
    lab = Lab(tmp_path, request.param)
    lab.conf(TIER="protect")
    return lab


def _data(rules, access=None):
    return gate.shield_data(SETS, [22], False, False, rules, access=access)


def _pg(data):
    return [l for l in data.splitlines() if l.startswith("pg ")]


def test_the_gate_renders_ranges(lab):
    r = lab.run("render", data="pg udp 27015-27020 400\npg tcp 443,80,8000-8100,8050-8200,8443,80 50 200\npg tcp 25565-25565 10 0\n")
    assert r.returncode == 0, r.stderr
    assert "udp dport { 27015-27020 } add @pg0u4" in r.stdout and "tcp dport { 80, 443, 8000-8200, 8443 } ct state new add @pg1r4" in r.stdout
    assert "tcp dport { 25565 } ct state new add @pg2r4" in r.stdout and "@pg2c4" not in r.stdout and "note" not in r.stdout
    # a range may cover the ports of the server's own connections: the answers to those are not counted
    chain = [l.strip() for l in r.stdout.split("chain portguard {")[1].splitlines()]
    assert chain.index("ct direction reply accept") < min(i for i, l in enumerate(chain) if " dport " in l)


@pytest.mark.parametrize("line", ["pg udp 20-10 400", "pg udp 0-10 400", "pg udp 10-70000 400", "pg udp 10- 400", "pg udp -10 400", "pg udp 10-20-30 400",
                                  "ssh_ports 20-30", "pg udp " + ",".join(map(str, range(1, 32))) + " 400"])
def test_the_gate_refuses_what_is_no_port_list(lab, line):
    r = lab.run("render", data=line + "\n")
    assert r.returncode != 0 and r.stdout == "" and "refused" in r.stderr


@pytest.mark.skipif(os.geteuid() != 0 or not shutil.which("nft") or not shutil.which("unshare"), reason="needs root, nft and unshare")
def test_ranges_load_in_nftables(tmp_path):
    f = tmp_path / "shield.nft"
    lab = Lab(tmp_path / "lab")
    f.write_text(lab.run("render", data=_data([RANGE, {"proto": "tcp", "ports": "80,80-90,85-100,443", "new_per_sec": 1, "max_conns": 1}])).stdout)
    r = subprocess.run(["unshare", "-n", "nft", "-f", str(f)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_limits_are_raised_to_the_minimum_of_the_server(lab):
    data = "pg udp 53,443 1\npg tcp 443 1 1\npg tcp 25565 5 0\n"
    r = lab.ssh("shield-sync", data=data)
    assert r.returncode == 0, r.stderr
    rules = lab.table.read_text()
    assert "limit rate over 100/second burst 200" in rules and "limit rate over 2/second burst 4" in rules and "ct count over 10 " in rules
    assert "limit rate over 5/second" in rules and rules.count("ct count over") == 2  # 0 = no limit stays
    assert "Port Guard rule 1: packets/s raised from 1 to 100" in r.stdout and "Port Guard rule 2: open connections raised from 1 to 10" in r.stdout
    # the server's admin may set another one, NovaShield may not
    assert lab.ssh("set-pg-min", "1", "1", "1").returncode == 127
    for bad in (("0", "1", "1"), ("1", "1"), ("a", "1", "1")):
        assert lab.run("set-pg-min", *bad).returncode == 2
    assert lab.run("set-pg-min", "1", "3", "20").returncode == 0
    assert lab.ssh("shield-sync", data=data).returncode == 0
    rules = lab.table.read_text()
    assert "limit rate over 20/second" in rules and "limit rate over 1/second" in rules and "ct count over 3 " in rules
    info = gate.parse_version(lab.run("version").stdout)
    assert info["pg"] == [1, 3, 20] and gate.pg_minimum(gate.access_record({**info, "forced": True}, "now")) == (1, 3, 20)


def test_the_login_limit_only_applies_to_the_ports_of_sshd(lab):
    data = "ratelimit 1\nssh_ports 22,443,2200,2222,8080\n"
    r = lab.ssh("shield-sync", data=data)
    assert r.returncode == 0 and "tcp dport { 22, 2200, 2222 } ct state new add @sshm4" in lab.table.read_text()
    assert lab.ssh("shield-sync", data="ratelimit 1\nssh_ports 443\n").returncode == 0 and "sshm4" not in lab.table.read_text()
    # the port NovaShield's own connection came in on belongs to it as well (e.g. a socket unit with its own port)
    r = lab.run("__root", "198.51.100.10,8080", "shield-sync", data=data, SUDO_USER="novashield", SUDO_UID="1000")
    assert r.returncode == 0 and "tcp dport { 22, 2200, 2222, 8080 }" in lab.table.read_text()
    lab.tool("sshd", "exit 255")  # it does not show its settings: the files, and the default port
    (lab.root / "etc/ssh/sshd_config").write_text("Port 2222\n#Port 443\n")
    assert lab.ssh("shield-sync", data=data).returncode == 0 and "tcp dport { 22, 2222 }" in lab.table.read_text()


def test_stored_rules_become_data_for_every_gate():
    assert gate.port_ranges(NEW_GATE) and not gate.port_ranges(OLD_GATE) and not gate.port_ranges({"mode": "agent"})
    assert gate.port_ranges({"mode": "legacy"})  # there NovaShield's own copy of the gate renders the rules
    assert _pg(_data([RANGE], NEW_GATE)) == ["pg udp 27015-27020 400"]
    assert _pg(_data([RANGE], OLD_GATE)) == ["pg udp 27015,27016,27017,27018,27019,27020 400"]
    assert gate.port_guard_notes([RANGE], OLD_GATE) == []
    # more than one line of 30 ports: several lines
    wide = _pg(_data([{**RANGE, "ports": "100-169"}], OLD_GATE))
    assert len(wide) == 3 and [len(l.split()[2].split(",")) for l in wide] == [30, 30, 10]
    # what does not fit is left out, everything else stays
    big = {**RANGE, "ports": "1000-9000"}
    data = _data([big, RANGE], OLD_GATE)
    assert len(_pg(data)) == 1 and "block4 203.0.113.0/24" in data
    note, = gate.port_guard_notes([big, RANGE], OLD_GATE)
    assert note.startswith("udp/1000-9000 was left out") and "does not know port ranges" in note
    assert _pg(_data([big], NEW_GATE)) == ["pg udp 1000-9000 400"]
    # too many rules for every gate: an update would not help
    single = [{"proto": "tcp", "ports": str(p), "new_per_sec": 20} for p in range(9000, 9021)]
    for access in (OLD_GATE, NEW_GATE):
        assert gate.port_guard_notes(single, access) == ["tcp/9020 was left out: a server takes 20 rules with 30 ports or ranges each"]
    note, = gate.port_guard_notes(single[:19] + [{**RANGE, "ports": "100-140"}], OLD_GATE)
    assert note.startswith("udp/100-140 was left out") and "update the gate" in note


@pytest.mark.parametrize("access", [None, NEW_GATE, OLD_GATE])
def test_no_stored_rule_stops_the_blocklist(access):
    rules = [{"proto": "udp", "ports": "53", "pps": 10}, {"proto": "tcp", "ports": "80, 81-90", "new_per_sec": 1, "max_conns": 3}, {}, {"ports": "x"},
             {"proto": "tcp", "ports": "443", "new_per_sec": "fast"}, None, {"proto": "tcp", "ports": ",".join(map(str, range(1, 100))), "max_conns": None}] + [
        {"proto": "tcp", "ports": str(p), "new_per_sec": 20, "max_conns": 0} for p in range(2000, 2040)]
    data = _data(rules, access)
    lines = _pg(data)
    assert "block4 203.0.113.0/24" in data and lines[0] == "pg udp 53 100"
    assert lines[1] == f"pg tcp {'80,81-90' if gate.port_ranges(access) else ','.join(map(str, range(80, 91)))} 2 10"
    assert len(lines) == 20 and all(len(l.split()[2].split(",")) <= 30 for l in lines)
    r = subprocess.run(["sh", str(gate.HERE / "gate.sh"), "render"], input=data, capture_output=True, text=True, env={"PATH": os.environ["PATH"]})
    assert r.returncode == 0, r.stderr
    notes = gate.port_guard_notes(rules, access)
    assert "udp/53: raised to the minimum of 100 packets/s" in notes and sum("left out" in n for n in notes) == 4 + 40 - (20 - 2 - 4)


def test_rules_are_checked_when_they_are_saved():
    clean = portguard.clean_rules
    assert clean([{"proto": "udp", "ports": " 443, 53,60 - 70,65-80", "pps": 5}])[0]["ports"] == "53,60-80,443"
    assert clean([{"proto": "udp", "ports": "53", "pps": 5}])[0]["pps"] == 100 and clean([{"ports": "53", "max_conns": 0}])[0]["max_conns"] == 0
    assert clean([{"proto": "udp", "ports": "53", "pps": 5}], minimum=(1, 1, 5))[0]["pps"] == 5
    for bad in ({"ports": "80", "new_per_sec": "x"}, {"ports": ""}, {"ports": "80-"}, {"ports": "0"}, {"ports": "80 81"}):
        with pytest.raises(ValueError):
            clean([{"proto": "tcp", **bad}])
    many = [{"proto": "tcp", "ports": str(p)} for p in range(1, 26)]
    for ranges in (True, False):
        with pytest.raises(ValueError, match="tcp/21 does not fit: a server takes 20 rules"):
            clean(many, ranges=ranges)
    assert len(clean(many[:24], stored=many)) == 24  # rules can be taken away one by one
    with pytest.raises(ValueError, match="does not know port ranges"):
        clean([{"proto": "udp", "ports": "1000-9000"}], ranges=False)
    assert clean([RANGE], ranges=False) == [RANGE]


def test_a_changed_rule_has_to_fit_like_a_new_one():
    clean, wide = portguard.clean_rules, {**RANGE, "ports": "27000-28000"}
    for new in ([wide], [wide, RANGE], [RANGE, wide]):  # changed, exchanged, added
        with pytest.raises(ValueError, match="udp/27000-28000 does not fit: the gate on this server does not know port ranges yet"):
            clean(new, ranges=False, stored=[RANGE])
    # rules from earlier that do not fit: everything about them may be changed but the ports, and every rule can be removed
    old = [{**RANGE, "ports": "28000, 27000-27999"}, RANGE, {"proto": "tcp", "ports": "443"}]
    assert clean([{**old[0], "label": "x"}, *old[1:]], ranges=False, stored=old)[0]["ports"] == "27000-27999,28000"
    for i in range(3):
        assert len(clean(old[:i] + old[i + 1:], ranges=False, stored=old)) == 2
    with pytest.raises(ValueError, match="27000-29000 does not fit"):
        clean([{**old[0], "ports": "27000-29000"}, *old[1:]], ranges=False, stored=old)
    # a rule that gives way to one from earlier: no more are left out than before
    three = [{"proto": "tcp", "ports": p} for p in ("1000-1149", "2000-2539", "3000-3449")]
    assert len(clean(three[1:], ranges=False, stored=three)) == 2


def test_a_long_text_is_no_port_list():
    start = time.monotonic()
    for text in ("8" + " " * 2_000_000 + "0", "8" + " \t" * 500_000, "80" + " ," * 500_000, "1-" * 500_000):
        with pytest.raises(ValueError):
            portguard.parse_ports(text + "x")
    assert time.monotonic() - start < 20
    assert portguard.parse_ports(" 80 ,\t443 , 27015 - 27020 ") == [(80, 80), (443, 443), (27015, 27020)]


def _admin(app):
    name = f"pg-{time.time_ns()}"
    with session_scope() as db:
        db.add(User(username=name, password_hash=hash_password("Port-Guard-Pass-1!"), role="admin"))
    c = TestClient(app, base_url="https://testserver")
    assert c.post("/api/auth/login", json={"username": name, "password": "Port-Guard-Pass-1!"}).status_code == 200
    return c


def test_a_range_reaches_a_push_agent_with_an_old_and_a_new_gate():
    tok, th = agent_routes.new_token()
    with session_scope() as db:
        h = Host(name="pg-agent", address="192.0.2.77", kind="linux", shield_enabled=True, username="", sudo_mode="none",
                 options={"agent_token_hash": th, "access": {"mode": "agent", "tier": "protect", "state": "waiting"}})
        db.add(h)
        db.flush()
        hid = h.id
    with TestClient(create_app(), base_url="https://testserver") as c:
        auth = {"Authorization": f"Bearer {tok}"}
        hello = "NOVASHIELD-GATE version={} tier=protect forced=0 user=root from=- files=x cover=3,14 {}shield=-\nroot=ok\n"
        assert c.post("/api/agent/v1/hello", headers=auth, content=hello.format("0" * 12, "")).status_code == 200
        admin, web = _admin(c.app), {"X-NovaShield": "1"}
        assert admin.patch(f"/api/hosts/{hid}", headers=web, json={"port_guard": [RANGE]}).status_code == 200
        r = admin.patch(f"/api/hosts/{hid}", headers=web, json={"port_guard": [RANGE, {**RANGE, "ports": "1000-9000"}]})
        assert r.status_code == 400 and "does not know port ranges" in r.json()["detail"]
        assert c.post("/api/agent/v1/stream", headers=auth, content="").status_code == 200
        assert "pg udp 27015,27016,27017,27018,27019,27020 400" in c.get("/api/agent/v1/shield", headers=auth).text
        assert c.post("/api/agent/v1/hello", headers=auth, content=hello.format(gate.version(), "pg=2,10,300 ")).status_code == 200
        with session_scope() as db:
            assert db.get(Host, hid).options["access"]["pg"] == [2, 10, 300]
        assert "pg udp 27015-27020 400" in c.get("/api/agent/v1/shield", headers=auth).text
        r = admin.patch(f"/api/hosts/{hid}", headers=web, json={"port_guard": [{**RANGE, "pps": 10, "ports": "1000-9000"}]})
        assert r.status_code == 200
        with session_scope() as db:
            assert db.get(Host, hid).port_guard[0]["pps"] == 300


def test_new_limits_on_the_server_reach_the_loaded_rules(monkeypatch):
    class Server:
        pg, cover, data = "2,10,100", "3,14", None

        async def run(self, command, input=None, timeout=120):
            if command.endswith(" shield-sync"):
                self.data = input
            line = f"NOVASHIELD-GATE version={gate.version()} tier=protect forced=1 user=novashield from=- files=x cover={self.cover} pg={self.pg} shield={gate.version()}\nroot=ok"
            return RunResult(0, line if command.endswith(" version") else "NOVASHIELD: shield loaded - confirm token=abc123 within 90s", "", 0.1)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return None

    srv = Server()

    async def opener(host_id, purpose="scan"):
        return srv

    monkeypatch.setattr(engine, "open_host", opener)
    monkeypatch.setattr(engine, "notify", lambda *a, **k: None)
    with session_scope() as db:
        h = Host(name=f"pg-{time.time_ns()}", address="192.0.2.78", kind="linux", shield_enabled=True, port_guard=[{"proto": "udp", "ports": "51820", "pps": 50}],
                 options={"access": {"mode": "gate", "tier": "protect"}})
        db.add(h)
        db.flush()
        hid = h.id

    def sync():
        srv.data = None
        asyncio.run(engine.detect_access(srv, hid))
        result = asyncio.run(engine.sync_shield(srv, hid, table_present=True))
        assert (result == "synced") == bool(srv.data) and result in ("synced", "unchanged")
        return _pg(srv.data) if srv.data else None

    assert sync() == ["pg udp 51820 100"] and sync() is None
    srv.pg = "2,10,50"
    assert sync() == ["pg udp 51820 50"] and sync() is None
    srv.pg = "2,10,200"
    assert sync() == ["pg udp 51820 200"] and sync() is None
    srv.pg = "5,10,200"  # nothing changes for the rules of this server
    assert sync() is None
    srv.cover = "2,12"
    assert sync() == ["pg udp 51820 200"] and sync() is None


def test_the_owner_sees_what_is_not_applied_as_written():
    def run(rules, access, shield=True):
        ctx = checks_mod.Context(kind="linux", facts={"access": access}, settings={"_port_guard": rules}, shield_enabled=shield, connect_user="novashield")
        return [r for r in checks_mod.novashield_access(ctx) if r.check_id == "NSA-008"]

    low = {**RANGE, "pps": 20}
    assert run([RANGE], NEW_GATE) == run([RANGE], OLD_GATE) == run([low], NEW_GATE, shield=False) == []
    found, = run([low], NEW_GATE)
    assert found.status == "warn" and "udp/27015-27020: raised to the minimum of 100 packets/s" in found.evidence


def test_the_version_line_is_read_by_name():
    line = "NOVASHIELD-GATE version=x tier=protect forced=1 user=u from=- files=y cover=3,14 {}shield=-\nroot=ok\n"
    assert gate.parse_version(line.format(""))["pg"] == [] and gate.parse_version(line.format("pg=2,10 "))["pg"] == []
    assert gate.parse_version(line.format("pg=2,10,100 "))["pg"] == [2, 10, 100]
    assert re.search(r" pg=\$PG_MIN ", (gate.HERE / "gate.sh").read_text())
    assert engine.access_of(Host(options={"access": NEW_GATE}))["pg"] == [2, 10, 100]
