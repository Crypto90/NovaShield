# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""NovaShield's address goes into a key or a permanent rule only as far as it is known to be a fixed one."""
import asyncio
import re
import socket
import time

import pytest
from fastapi.testclient import TestClient

from novashield import engine, selfaddr
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import Credential, Host, Job, Setting
from novashield.remediation import playbooks as pbs
from novashield.remediation import runner
from scan_helpers import add_host
from test_review_fixes import _login

V4, V6 = "203.0.113.45", "2001:db8:5:6:b8a1:22ff:9c01:77aa"
DYNAMIC, STATIC = "lfbn-1-45.w203-0.abo.example.net", "static-45.clients.example-hosting.net"


@pytest.fixture()
def dns(monkeypatch):
    """The reverse DNS: address -> name; an exception, or a number of seconds it takes to say nothing."""
    names, asked = {}, []

    def lookup(ip):
        asked.append(ip)
        n = names.get(ip, socket.herror(1, "Unknown host"))
        if isinstance(n, (int, float)):
            time.sleep(n)
            n = socket.herror(2, "Host name lookup failure")
        if isinstance(n, Exception):
            raise n
        return n, [], [ip]
    monkeypatch.setattr(socket, "gethostbyaddr", lookup)
    monkeypatch.setattr(selfaddr, "_rdns", {})
    with session_scope() as db:
        db.query(Setting).filter(Setting.key == "observed_sources").delete()
        for h in db.query(Host).all():
            h.observed_source_ip = ""
    names["asked"] = asked
    return names


def advice(ip):
    with session_scope() as db:
        return selfaddr.from_advice(db, ip)


@pytest.mark.parametrize("ip,net", [(V4, V4), (V6, "2001:db8:5:6::/64")])
def test_only_a_fixed_address_is_used(dns, ip, net):
    a = advice(ip)
    assert a["value"] == "" and "it has no reverse DNS name" in a["warning"] and f"enter {net} yourself only if it is fixed" in a["warning"]
    for name in (DYNAMIC, "p5b0a.dip0.example.net", "45-113-0-203.fixed.example.net", "mail.example.org"):
        dns[ip] = name
        selfaddr._rdns.clear()
        a = advice(ip)
        assert a["value"] == "" and name in a["warning"], name
    dns[ip] = STATIC
    selfaddr._rdns.clear()
    assert advice(ip)["value"] == net
    other = "203.0.113.46" if ip == V4 else "2001:db8:5:7::1"
    with session_scope() as db:
        selfaddr.note_seen(db, other)
    assert advice(ip)["value"] == "" and "changed recently" in advice(ip)["warning"]  # whatever its name says


def test_addresses_in_a_lan_or_vpn_stay(dns):
    assert advice("192.168.1.20") == {"value": "192.168.1.20", "warning": ""} and advice("100.64.1.2")["value"] == "100.64.1.2"
    assert advice("fd00:1:2:3::7")["value"] == "fd00:1:2:3::/64" and advice("") == {"value": "", "warning": ""} and dns["asked"] == []


def test_no_answer_is_not_remembered_for_a_day(dns, monkeypatch):
    dns[V4] = 0.3
    assert selfaddr.reverse_name(V4, 0.05) == "" and selfaddr._rdns[V4][0] - time.time() < 301
    time.sleep(0.5)
    dns[V4] = STATIC
    selfaddr._rdns[V4] = (time.time() - 1, "")
    assert selfaddr.reverse_name(V4) == STATIC and selfaddr._rdns[V4][0] - time.time() > 80000
    assert selfaddr.reverse_name(V4) == STATIC and dns["asked"] == [V4, V4]


def test_a_new_server_is_bound_only_to_a_fixed_address(dns, monkeypatch):
    calls = []

    async def restrict(host_id, tier, from_="", actor=""):
        calls.append(from_)
        return {"ok": True, "notes": ["A note."]}
    sent = []
    monkeypatch.setattr(engine, "restrict_access", restrict)
    monkeypatch.setattr(engine, "notify", lambda *a, **k: sent.append(a))
    dns["203.0.113.47"] = STATIC
    for ip in (V4, V6, "203.0.113.47"):
        with session_scope() as db:
            key = Credential(name=f"k {time.time_ns()}", kind="ssh_key", secret_enc="x", public_key="ssh-ed25519 AAAA x")
            db.add(key)
            db.flush()
            cid = key.id
        asyncio.run(engine._maybe_auto_gate(add_host("new", observed_source_ip=ip, credential_id=cid, options={"auto_gate": "protect"})))
    assert calls == ["", "", "203.0.113.47"] and "and only from 203.0.113.47" in sent[2][3] and "only from" not in sent[0][3] and "A note." in sent[0][3]


def test_the_setup_form_says_why_the_field_is_empty(dns):
    with TestClient(create_app(), base_url="https://testserver") as c:
        admin = _login(c, "admin")
        admin.get("/api/credentials")
        with session_scope() as db:
            cid = db.query(Credential).filter(Credential.managed.is_(True)).first().id
        r = admin.get(f"/api/credentials/{cid}/install", headers={"X-NovaShield": "1", "Host": V4}).json()
        assert (r["suggested_from"], r["from_source"], r["from"]) == (V4, "request", "") and "it has no reverse DNS name" in r["from_warning"]


# ----------------------------------------------------------------------------------------------- playbooks

def script(playbook, hid, **params):
    with session_scope() as db:
        info = runner.host_info(db, db.get(Host, hid), playbook)
    return pbs.render(pbs.get(playbook), info, params, "T1")


def test_firewall_sources_have_to_contain_an_address_that_may_change(dns):
    home, fixed = add_host("home", observed_source_ip=V4), add_host("fixed", observed_source_ip="203.0.113.47")
    dns["203.0.113.47"] = STATIC
    with pytest.raises(pbs.PlaybookError, match="locked out for good.* 203.0.113.45 itself only if it is fixed"):
        script("firewall_policy", home, ssh_sources="10.8.0.0/24")
    assert "NS_NETS=203.0.113.45;" in script("firewall_policy", home)  # without sources SSH stays open for the next address
    for sources in ("10.8.0.0/24 203.0.112.0/20", V4):  # the provider's network, or the operator says that it is fixed
        assert "SSH_SOURCES=" in script("firewall_policy", home, ssh_sources=sources)
    assert "SSH_SOURCES=10.8.0.0/24;" in script("firewall_policy", fixed, ssh_sources="10.8.0.0/24")


def test_a_job_asks_the_dns_beside_the_event_loop(dns, monkeypatch):
    dns[V4] = STATIC
    hid = add_host("job", observed_source_ip=V4, status="online")
    started = []

    async def opened(host_id, purpose=""):
        started.append(purpose)
        raise engine.SSHError("stop here")
    monkeypatch.setattr(engine, "open_host", opened)
    monkeypatch.setattr(runner, "notify", lambda *a, **k: None)

    async def go(**params):
        jid = runner.start_job(hid, "firewall_policy", params, "tester")
        assert dns["asked"] == asked
        await asyncio.gather(*runner._tasks)
        with session_scope() as db:
            return db.get(Job, jid).status, db.get(Job, jid).output
    asked: list = []
    assert asyncio.run(go(ssh_sources="10.8.0.0/24"))[0] == "failed" and started == ["job"]  # it got as far as the connection
    dns[V4], asked = DYNAMIC, [V4]
    selfaddr._rdns.clear()
    status, out = asyncio.run(go(ssh_sources="10.8.0.0/24"))
    assert status == "refused" and "looks like a dynamic home connection" not in started and "SSH was not restricted" in out and started == ["job"]


def test_isolation_the_sensor_and_fail2ban(dns):
    six, four = add_host("six", observed_source_ip=V6, username="novashield"), add_host("four", observed_source_ip=V4, username="novashield")
    text = script("isolate_host", six)  # (what these rules let through: test_isolation.py)
    assert "NS_NETS=2001:db8:5:6::/64;" in text and V6 not in text and "is not known to be a fixed one" in text
    assert "NS_NETS=203.0.113.45;" in script("isolate_host", four)
    assert "ignoreip = 127.0.0.1/8 ::1 2001:db8:5:6::/64" in script("fail2ban", six) and "::1 203.0.113.45/32" in script("fail2ban", four)

    def key_line(hid):
        return re.search(r"echo '(restrict,[^']*)'", script("honeypot_sensor", hid, ssh_port=2222, tcp_ports="")).group(1)
    assert "from=" not in key_line(six) and "from=" not in key_line(four)
    dns[V6] = dns[V4] = STATIC
    selfaddr._rdns.clear()
    assert 'from="2001:db8:5:6::/64"' in key_line(six) and 'from="203.0.113.45"' in key_line(four)
    assert "is not known to be a fixed one" not in script("isolate_host", four)
