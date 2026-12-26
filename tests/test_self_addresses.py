# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""NovaShield's own traffic is never an attack - and its key is not bound to an address that changes."""
import asyncio
import time
from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from novashield import intel, selfaddr, shield
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import AuditLog, Credential, Host, Setting, ThreatIP, utcnow

OWN = "2001:db8:1:2:aaaa:bbbb:cccc:1"  # NovaShield's current address (documentation prefix)
OLD = "2001:db8:1:2:1111:2222:3333:4444"  # an earlier privacy address of the same machine
FOREIGN = "2001:db8:dead:beef::66"
SETTINGS = {"shield_mode": "protect", "shield_threshold": 20, "shield_score_decay_hours": 24, "shield_ban_hours": [24],
            "shield_ipv6_prefix": 64, "shield_allowlist": [], "shield_protect_private": True,
            "shield_allowlist_admin_ips": True, "shield_single_host_block_limit": 0}
UA = "NovaShield-Scanner/0.1 (+security self-assessment)"
PATHS = ["/.git/config", "/.htpasswd", "/backup.sql", "/phpinfo.php", "/info.php", "/actuator/env", "/.env", "/db.sql"]


@pytest.fixture()
def own(monkeypatch):
    """NovaShield runs on a machine with OWN; nothing recorded from earlier tests."""
    monkeypatch.setattr(selfaddr, "interface_addresses", lambda: [OWN, "192.168.1.20"])
    monkeypatch.setattr(selfaddr, "default_sources", lambda: [OWN])
    with session_scope() as db:
        for key in ("own_addresses", "observed_sources"):
            row = db.get(Setting, key)
            if row is not None:
                db.delete(row)
        for t in db.query(ThreatIP).all():
            db.delete(t)
    selfaddr.invalidate()
    shield._release_state["t"] = 0.0
    yield
    selfaddr.invalidate()


def _lines(ip: str, ua: str, when, n: int = 3) -> list[str]:
    stamp = when.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return [f'{ip} - - [{stamp}] "GET {p} HTTP/1.1" 404 153 "-" "{ua}"' for _ in range(n) for p in PATHS]


def _run(lines: list[str]) -> list[ThreatIP]:
    now = utcnow()
    with session_scope() as db:
        host = Host(name=f"web-{time.time_ns()}", address="192.0.2.40", kind="linux")
        db.add(host)
        db.flush()
        events, _, _ = shield.parse_log_batch([], lines, "+0000", now, 0, 0, own_probe=selfaddr.own_probe)
        res = shield.ingest(db, host, events, SETTINGS, now)
        shield.evaluate(db, SETTINGS, res.touched, now)
        return [t for t in db.query(ThreatIP).all() if t.status == "blocked"]


def test_own_scan_over_ipv6_is_no_attack(own):
    when = utcnow() - timedelta(hours=2)  # no scan window: the address alone tells it is NovaShield
    assert _run(_lines(OLD, UA, when)) == []
    with session_scope() as db:
        assert db.query(ThreatIP).count() == 0  # not even scored


def test_spoofed_scanner_user_agent_is_still_an_attack(own):
    when = utcnow() - timedelta(hours=2)
    blocked = _run(_lines(FOREIGN, UA, when))
    assert [shield.target(t) for t in blocked] == ["2001:db8:dead:beef::/64"]


def test_own_ipv6_network_is_never_blocked(own):
    when = utcnow() - timedelta(hours=2)
    # NovaShield's address without the scanner's user agent (e.g. another device of the same home network)
    assert _run(_lines(OLD, "Mozilla/5.0", when)) == []
    with session_scope() as db:
        t = db.query(ThreatIP).one()
        assert (t.ip, t.prefix_len, t.status, t.note) == ("2001:db8:1:2::", 64, "observed", "protected")
        entries = shield.protected_entries(db, SETTINGS)
        assert shield.protected_reason("2001:db8:1:2::/64", entries) == "NovaShield's own IPv6 network"
        assert shield.protected_reason("2001:db8:1::/48", entries)  # a wider block would hit it too
        t.status, t.blocked_until = "blocked", utcnow() + timedelta(hours=1)  # forced: still never enforced
        db.flush()
        assert "2001:db8:1:2::/64" not in shield.desired_sets(db, SETTINGS)["block6"]


def test_blocks_of_own_addresses_are_lifted(own):
    with session_scope() as db:
        db.add(ThreatIP(ip=OLD, prefix_len=0, score=200, status="blocked", kinds={"web_exploit": 43, "web_404": 40},
                        host_ids=[], blocked_until=utcnow() + timedelta(days=5), block_count=2))
        db.add(ThreatIP(ip="2001:db8:dead:beef::", prefix_len=64, score=200, status="blocked", kinds={"web_exploit": 9},
                        host_ids=[], blocked_until=utcnow() + timedelta(days=1)))
    with session_scope() as db:
        shield.evaluate(db, SETTINGS)  # the periodic run (scheduler)
    with session_scope() as db:
        mine = db.query(ThreatIP).filter(ThreatIP.ip == OLD).one()
        assert mine.status == "observed" and mine.blocked_until is None and "NovaShield's own" in mine.note
        assert db.query(ThreatIP).filter(ThreatIP.ip == "2001:db8:dead:beef::").one().status == "blocked"
        assert db.query(AuditLog).filter(AuditLog.action == "shield.unblock_own").count() >= 1


def test_scan_window_and_recorded_source_addresses(own):
    scanned = "2001:db8:77:1:abcd::9"  # the address an outbound connection left from (e.g. behind another router)

    async def scan():
        async with selfaddr.scan_window():
            selfaddr.record((scanned, 443, 0, 0))
            assert selfaddr.in_scan_window(utcnow())  # while it runs
    asyncio.run(scan())
    nets = dict((str(n), why) for n, why in selfaddr.own_networks())
    assert nets["2001:db8:77:1::/64"] == "NovaShield's own IPv6 network (used by its scans)"
    assert selfaddr.in_scan_window(utcnow()) and not selfaddr.in_scan_window(utcnow() - timedelta(hours=1))
    # in the window, scanner lines from an address NovaShield does not know (NAT) count for nothing
    assert _run(_lines(FOREIGN, UA, utcnow())) == []
    # ... but the same requests without the scanner's user agent do
    assert [shield.target(t) for t in _run(_lines(FOREIGN, "curl/8", utcnow()))] == ["2001:db8:dead:beef::/64"]


def test_own_port_scan_events_are_dropped(own):
    async def scan():
        async with selfaddr.scan_window():
            pass
    asyncio.run(scan())
    now = utcnow()
    with session_scope() as db:
        host = Host(name=f"ssh-{time.time_ns()}", address="192.0.2.41", kind="linux")
        db.add(host)
        db.flush()
        ev = [shield.LogEvent(now, OLD, "ssh_probe", "Did not receive identification string"),
              shield.LogEvent(now, FOREIGN, "ssh_probe", "Did not receive identification string")]
        res = shield.ingest(db, host, ev, SETTINGS, now)
        assert res.touched == {"2001:db8:dead:beef::"}


def test_waf_entries_carry_the_user_agent():
    entry = {"transaction": {"client_ip": OLD, "time_stamp": "Mon Dec  7 13:04:44 2026", "request": {
        "method": "GET", "uri": "/.htpasswd", "headers": {"User-Agent": UA}}, "response": {"http_code": 403},
        "messages": [{"message": "Restricted file", "details": {"ruleId": "930130"}}]}}
    _, info = shield.parse_waf_entry(entry, utcnow())
    assert info["ua"] == UA


def test_observed_ipv6_address_protects_its_network(own):
    with session_scope() as db:
        for i in (1, 2):  # two servers NovaShield logs in to see it in the same network
            db.add(Host(name=f"v6-{i}-{time.time_ns()}", address=f"192.0.2.{41 + i}", kind="linux", host_key=f"key-{i}",
                        enabled=False, observed_source_ip=f"2001:db8:aa:bb::{i}"))
        db.flush()
        why = shield.protected_reason("2001:db8:aa:bb:ffff::9", shield.protected_entries(db, SETTINGS))
        assert why.startswith("NovaShield's address as v6-1-")


def test_lifting_takes_back_own_reports(own, monkeypatch):
    calls: list[httpx.Request] = []
    intel._report_queue.clear()  # reports queued by other tests
    intel._clear_queue.clear()
    monkeypatch.setattr(intel, "TRANSPORT", httpx.MockTransport(lambda r: calls.append(r) or httpx.Response(200, json={})))
    reported = "2a0e:1234:5678:9a00::42"  # a global address of NovaShield (clear-address needs a public one)
    monkeypatch.setattr(selfaddr, "interface_addresses", lambda: [reported])
    selfaddr.invalidate()
    shield._release_state["t"] = 0.0
    with session_scope() as db:
        intel.set_config(db, {"abuseipdb_enabled": True, "abuseipdb_key": "abuse-key", "abuseipdb_report": True})
        db.add(ThreatIP(ip=reported, score=90, status="blocked", kinds={"web_exploit": 20}, host_ids=[],
                        blocked_until=utcnow() + timedelta(hours=5), reported_at=utcnow()))
    with session_scope() as db:
        shield.evaluate(db, SETTINGS)
    intel.queue_report(reported, {"web_exploit": 20}, "queued before the block was lifted")
    asyncio.run(intel.flush_reports())
    assert [(r.method, r.url.path) for r in calls] == [("DELETE", "/api/v2/clear-address")]
    assert calls[0].url.params["ipAddress"] == reported
    with session_scope() as db:
        assert db.query(ThreatIP).filter(ThreatIP.ip == reported).one().reported_at is None
        intel.set_config(db, {"abuseipdb_enabled": False})


# ------------------------------------------------------------------------------------------------ from=

def test_from_advice(own, monkeypatch):
    names = {"93.184.216.34": "ip-93-184-216-34.hsi06.example-cable.de", "93.184.216.35": "p5db8d823.dip0.t-example.de",
             "93.184.216.36": "static.36.216.184.93.clients.example-hosting.de", "93.184.216.37": "mail.example.org"}
    monkeypatch.setattr(selfaddr, "reverse_name", lambda ip, timeout=2.0: names.get(ip, ""))
    with session_scope() as db:
        assert selfaddr.from_advice(db, "192.168.1.20") == {"value": "192.168.1.20", "warning": ""}
        names[OWN] = "static-2.example-hosting.de"
        v6 = selfaddr.from_advice(db, OWN)
        assert v6["value"] == "2001:db8:1:2::/64" and "privacy" in v6["warning"]
        for ip in ("93.184.216.34", "93.184.216.35"):
            adv = selfaddr.from_advice(db, ip)
            assert adv["value"] == "" and "dynamic" in adv["warning"], ip
        assert selfaddr.from_advice(db, "93.184.216.36")["value"] == "93.184.216.36"
        adv = selfaddr.from_advice(db, "93.184.216.37")  # this name says nothing about the line
        assert adv["value"] == "" and "reverse DNS mail.example.org" in adv["warning"] and "93.184.216.37 yourself only if it is fixed" in adv["warning"]
        # the address changed: no longer a good from=
        selfaddr.note_seen(db, "93.184.216.37")
        selfaddr.note_seen(db, "93.184.216.38")
        adv = selfaddr.from_advice(db, "93.184.216.37")
        assert adv["value"] == "" and "changed recently" in adv["warning"]


@pytest.mark.parametrize("name,ip,dynamic", [
    ("ip-093-184-216-039.um44.pools.example-ip.de", "93.184.216.39", True),  # zero-padded octets, "pools"
    ("host-093-184-216-040.example.net", "93.184.216.40", True),  # only the (padded) address
    ("40.216.184.93.example.net", "93.184.216.40", True),  # reversed
    ("cpe-12-34.dynamicip.example.net", "93.184.216.41", True),  # compound keyword
    ("a1-b2.dhcp-pool.example.net", "93.184.216.42", True),
    ("static-093-184-216-043.example.net", "93.184.216.43", False),
    ("mail.example.org", "93.184.216.44", False),
    ("ns1.example-1-2-3-4.org", "93.184.216.45", False),  # other digits
    ("", "93.184.216.46", False),
])
def test_dynamic_reverse_names(name, ip, dynamic):
    assert selfaddr.looks_dynamic(name, ip) is dynamic


def test_installer_leaves_from_empty_when_servers_see_different_addresses(own, monkeypatch):
    monkeypatch.setattr(selfaddr, "reverse_name", lambda ip, timeout=2.0: "static-37.example-hosting.de")
    with TestClient(create_app(), base_url="https://testserver") as c:
        from tests.test_review_fixes import _login

        admin = _login(c, "admin")
        admin.get("/api/credentials")  # creates the NovaShield key if needed
        with session_scope() as db:
            for h in db.query(Host).all():
                h.observed_source_ip = ""
            for i, seen in enumerate(("93.184.216.37", "93.184.216.37", "192.168.178.10")):
                db.add(Host(name=f"view-{i}-{time.time_ns()}", address=f"192.0.2.{50 + i}", kind="linux", observed_source_ip=seen))
            cid = db.query(Credential).filter(Credential.managed.is_(True)).first().id
        r = admin.get(f"/api/credentials/{cid}/install", headers={"X-NovaShield": "1"}).json()
        assert r["suggested_from"] == "93.184.216.37" and r["from"] == "" and "different addresses" in r["from_warning"]


def test_installer_does_not_bind_the_key_to_a_dynamic_address(own, monkeypatch):
    monkeypatch.setattr(selfaddr, "reverse_name", lambda ip, timeout=2.0: "ip-093-184-216-034.um44.pools.example-ip.de")
    with TestClient(create_app(), base_url="https://testserver") as c:
        from tests.test_review_fixes import _login

        admin = _login(c, "admin")
        with session_scope() as db:
            for h in db.query(Host).all():
                h.observed_source_ip = ""
            db.add(Host(name=f"home-{time.time_ns()}", address="192.0.2.43", kind="linux", observed_source_ip="93.184.216.34"))
            cid = db.query(Credential).filter(Credential.managed.is_(True)).first()
            cid = cid.id if cid else None
        if cid is None:
            admin.get("/api/credentials")  # creates the NovaShield key
            with session_scope() as db:
                cid = db.query(Credential).filter(Credential.managed.is_(True)).one().id
        r = admin.get(f"/api/credentials/{cid}/install", headers={"X-NovaShield": "1"}).json()
        assert r["suggested_from"] == "93.184.216.34" and r["from"] == "" and "dynamic" in r["from_warning"]
        assert "NS_FROM=''" in r["gate_setup"] or "NS_FROM= " in r["gate_setup"]
        chosen = admin.get(f"/api/credentials/{cid}/install?from_=93.184.216.34", headers={"X-NovaShield": "1"}).json()
        assert chosen["from"] == "93.184.216.34" and chosen["from_warning"] == ""  # the admin's own choice stays
