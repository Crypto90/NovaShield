# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""IPv6 attackers are scored and blocked per network, their events keep the full address: both lead to the same entry and the same events."""
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from novashield import intel, realtime, shield
from novashield.auth import Principal, current_principal
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import HoneypotSession, Setting, ThreatEvent, ThreatIP, utcnow

H = {"X-NovaShield": "1"}
NET, FULL = "2001:db8:5:1::", "2001:db8:5:1:aaaa:bbbb:cccc:1"


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(realtime, "broadcast_block", lambda ips, *a: client.pushed.append(ips))
    client.pushed = []

    def clean():
        with session_scope() as db:
            for model in (ThreatEvent, ThreatIP, HoneypotSession):
                db.query(model).delete()
            db.query(Setting).filter(Setting.key == "shield_ipv6_prefix").delete()

    clean()
    app = create_app()
    app.dependency_overrides[current_principal] = lambda: Principal(1, "admin", "admin", "session", "127.0.0.1")
    with TestClient(app, base_url="https://testserver") as c:
        yield c
    clean()


def store(*rows):
    with session_scope() as db:
        for r in rows:
            db.add(r)


def attack(net: str = NET, prefix: int = 64, status: str = "blocked", addresses=(FULL, "2001:db8:5:1:aaaa:bbbb:cccc:2", NET), n: int = 20):
    store(ThreatIP(ip=net, prefix_len=prefix, score=60, status=status, events_total=n * len(addresses), kinds={"ssh_failed": 60}, host_ids=[], last_seen=utcnow()),
          *(ThreatEvent(ip=ip, kind="ssh_failed", count=n, ts=utcnow() - timedelta(minutes=i)) for i, ip in enumerate(addresses)))


@pytest.mark.parametrize("asked", [FULL, NET, FULL.upper(), "2001:db8:5:1::77"])
def test_the_page_of_an_address_is_the_page_of_its_network(client, asked):
    attack()
    store(ThreatEvent(ip="2001:db8:5:2::1", kind="ssh_failed", count=1), ThreatEvent(ip="2001:db8:5:11::1", kind="ssh_failed", count=1), ThreatEvent(ip="192.0.2.1", kind="ssh_failed", count=1),
          HoneypotSession(ip=FULL, attempts=[["root", "root"]]), HoneypotSession(ip="2001:db8:5:2::1", attempts=[]))
    r = client.get(f"/api/shield/ips/{asked}").json()
    assert (r["ip"]["status"], r["ip"]["target"], r["ip"]["events_total"]) == ("blocked", f"{NET}/64", 60)
    assert [e["ip"] for e in r["events"]] == [FULL, "2001:db8:5:1:aaaa:bbbb:cccc:2", NET] and [x["ip"] for x in r["honeypot"]] == [FULL]


@pytest.mark.parametrize("net,prefix,inside,outside", [
    ("2001:db8::", 64, ["2001:db8::1:2:3:4", "2001:db8::1", "2001:db8:0:0:1::"], ["2001:db8:0:1::1", "2001:db8:1::1"]),  # the text of an address leaves zeros out
    ("2001:db8:0:5::", 64, ["2001:db8:0:5::1", "2001:db8:0:5:1:2:3:4"], ["2001:db8::5", "2001:db8:0:50::1"]),
    ("2001:db8:5:100::", 56, ["2001:db8:5:100::1", "2001:db8:5:1ff::1"], ["2001:db8:5:200::1", "2001:db8:5:1::1"]),
    ("2001:db8:5::", 48, ["2001:db8:5::1", "2001:db8:5:ffff::1"], ["2001:db8:50::1", "2001:db8:4:ffff::1"]),
])
def test_events_of_a_network_whatever_its_addresses_look_like(client, net, prefix, inside, outside):
    attack(net, prefix, addresses=inside)
    store(*(ThreatEvent(ip=x, kind="ssh_failed", count=1) for x in outside))
    r = client.get(f"/api/shield/ips/{inside[0]}").json()
    assert r["ip"]["target"] == f"{net}/{prefix}" and {e["ip"] for e in r["events"]} == {shield.clean_ip(x) for x in inside}
    assert client.get(f"/api/shield/ips/{outside[0]}").json()["ip"] is None


def test_unblocked_is_unblocked(client):
    attack()
    store(ThreatIP(ip=FULL, score=0, status="blocked", source="manual", blocked_until=utcnow() + timedelta(hours=1)),
          ThreatIP(ip="2001:db8:5:1::99", score=0, status="blocked", source="manual"))
    assert client.get(f"/api/shield/ips/{FULL}").json()["ip"]["target"] == f"{NET}/64"  # what covers more
    assert client.post("/api/shield/unblock", headers=H, json={"ip": FULL}).json()["unblocked"] == [f"{NET}/64", FULL]
    with session_scope() as db:
        assert {t.ip: t.status for t in db.query(ThreatIP)} == {FULL: "observed", NET: "observed", "2001:db8:5:1::99": "blocked"}
    assert client.post("/api/shield/unblock", headers=H, json={"ip": "2001:db8:9::1"}).status_code == 404


def test_a_reputation_counts_for_the_network(client, monkeypatch):
    attack(status="observed")

    async def lookup(ip, cfg):
        return {"verdict": "malicious", "asked": ip}
    monkeypatch.setattr(intel, "configured", lambda cfg: True)
    monkeypatch.setattr(intel, "is_public", lambda ip: True)
    monkeypatch.setattr(intel, "lookup", lookup)
    monkeypatch.setattr(shield, "evaluate", lambda db, settings, ips: db.query(ThreatIP).filter(ThreatIP.ip.in_(ips)).all())
    client.pushed = []
    r = client.post(f"/api/shield/ips/{FULL}/reputation", headers=H).json()
    assert r == {"rep": {"verdict": "malicious", "asked": FULL}, "blocked": True}
    with session_scope() as db:
        assert db.query(ThreatIP).one().rep_verdict == "malicious"


def test_the_map_counts_a_network_once(client):
    attack()
    store(ThreatIP(ip="192.0.2.1", score=30, status="blocked", last_seen=utcnow()), ThreatEvent(ip="192.0.2.1", kind="ssh_failed", count=30))
    c = client.get("/api/shield/geo").json()["countries"]["??"]
    assert (c["ips"], c["events"], c["blocked"]) == (2, 90, 2)
    assert c["top"] == [[NET, 60, "blocked", f"{NET}/64"], ["192.0.2.1", 30, "blocked", "192.0.2.1"]]


def test_what_was_blocked_by_hand_is_in_the_list_with_many_attackers(client):
    now = utcnow()
    store(ThreatIP(ip="198.51.100.7", score=0, status="blocked", source="manual", last_seen=now - timedelta(days=3), blocked_until=now + timedelta(days=9)),
          *(ThreatIP(ip=f"2001:db8:{i:x}::1", score=100 + i, status="blocked", last_seen=now) for i in range(1000)))
    top = client.get("/api/shield/overview").json()["top"]
    assert top[0]["ip"] == "198.51.100.7" and len(top) == 201 and len({t["ip"] for t in top}) == 201
    assert [t["score"] for t in top[1:]] == sorted((t["score"] for t in top[1:]), reverse=True)
