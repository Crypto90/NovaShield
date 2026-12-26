# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Whose word counts for an address that is never blocked: NovaShield's own one and those of the systems it manages."""
import asyncio
import ipaddress
import time
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from novashield import ai, engine, honeypot, netutil, realtime, selfaddr, shield, traps
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import AuditLog, BlockFeed, Host, Job, Setting, ThreatEvent, ThreatIP, utcnow

SEEN = "203.0.113.99"  # where the servers see NovaShield
SETTINGS = {"shield_mode": "protect", "shield_threshold": 20, "shield_score_decay_hours": 24, "shield_ban_hours": [24],
            "shield_ipv6_prefix": 64, "shield_allowlist": [], "shield_protect_private": True, "shield_allowlist_admin_ips": False,
            "shield_single_host_block_limit": 0}
GATE, AGENT = {"access": {"mode": "gate", "tier": "manage"}}, {"access": {"mode": "agent", "tier": "protect"}}


@pytest.fixture()
def fleet(monkeypatch):
    """fleet(name, **columns) adds a server; everything is gone after the test."""
    monkeypatch.setattr(selfaddr, "interface_addresses", lambda: ["192.168.1.20"])
    monkeypatch.setattr(selfaddr, "default_sources", lambda: ["192.168.1.20"])
    monkeypatch.setattr(selfaddr, "reverse_name", lambda ip, timeout=2.0: "")
    monkeypatch.setattr(shield, "notify", lambda event, sev, title, msg="", **k: add.sent.append((title, msg)))
    monkeypatch.setattr(realtime, "broadcast_block", lambda *a, **k: None)
    monkeypatch.setattr(realtime, "notify", lambda *a, **k: None)
    names = []

    def clean():
        with session_scope() as db:
            for model in (ThreatEvent, ThreatIP, BlockFeed, Job):
                db.query(model).delete()
            for h in db.query(Host).all():
                if h.name in names:
                    db.delete(h)
            for key in ("own_addresses", "observed_sources", "shield_mode", "shield_ipv6_prefix", selfaddr.ANSWERS):
                row = db.get(Setting, key)
                if row is not None:
                    db.delete(row)
        selfaddr.invalidate()
        shield._release_state["t"] = 0.0

    def add(name, **kw):
        with session_scope() as db:
            h = Host(**{"name": f"{name}-{time.time_ns()}", "kind": "linux", "enabled": False, "options": GATE, "host_key": f"key-{name}", **kw})
            db.add(h)
            db.flush()
            names.append(h.name)
            return h.id
    add.sent = []
    clean()
    with session_scope() as db:
        db.add(Setting(key="shield_mode", value="protect"))
        for h in db.query(Host).all():
            h.observed_source_ip = ""
    yield add
    clean()


def report(host_id: int, ip: str, kind: str = "ssh_failed", n: int = 40, **settings) -> str:
    """The server's logs name an address n times -> what became of it: blocked, observed or ""."""
    with session_scope() as db:
        res = shield.ingest(db, db.get(Host, host_id), [shield.LogEvent(utcnow(), ip, kind)] * n, {**SETTINGS, **settings})
        shield.evaluate(db, {**SETTINGS, **settings}, res.touched)
        t = shield.find_threat(db, ip)
        return t.status if t else ""


def decide() -> None:
    """The scheduler's run."""
    with session_scope() as db:
        shield.evaluate(db, SETTINGS)


def answer(ip: str, own: bool) -> None:
    with session_scope() as db:
        selfaddr.answer(db, selfaddr.network_of(ip), own)


def connected(host_id: int, client: str) -> None:
    """NovaShield logged in to a server, which saw it come from there."""
    with session_scope() as db:
        engine._mark_online(db, db.get(Host, host_id), {"meta": {"ssh_client": f"{client} 50000 22"}})


def minutes_later() -> None:
    """The servers have named their addresses for some minutes and still do."""
    with session_scope() as db:
        for h in db.query(Host).filter(Host.observed_since.isnot(None)):
            h.observed_since -= timedelta(seconds=1000)


def pass_time(seconds: float) -> None:
    """Everything stored so far is that much older."""
    with session_scope() as db:
        for h in db.query(Host).filter(Host.observed_since.isnot(None)):
            h.observed_since, h.observed_at, h.last_seen = (t - timedelta(seconds=seconds) for t in (h.observed_since, h.observed_at, h.last_seen))
        row = db.get(Setting, "observed_sources")
        row.value = {k: [first - seconds, last - seconds] for k, (first, last) in row.value.items()}


def blocklist(view: str = "") -> list[str]:
    s = shield.fleet_sets(SETTINGS, view)
    return s["block4"] + s["block6"]


def without(network: str, *addresses: str) -> list[str]:
    """What is left of a blocked network around protected addresses."""
    nets = [ipaddress.ip_network(network)]
    for a in map(ipaddress.ip_network, addresses):
        nets = [p for n in nets for p in (n.address_exclude(a) if a.subnet_of(n) else [n])]
    return [str(n) for n in sorted(nets)]


def push(host_id: int, client: str) -> None:
    asyncio.run(engine.probe_host(host_id, pushed=f"@@NS:meta\nhostname=a\nssh_client={client} 50000 22\n@@NS:health\nnproc=2\n"))


def test_a_push_agent_does_not_say_where_novashield_is(fleet):
    agent, other = fleet("nas", address="192.0.2.31", options=AGENT, host_key=None), fleet("web", address="192.0.2.32")
    assert report(other, SEEN) == "blocked"
    with session_scope() as db:
        db.add(BlockFeed(name="feed", url="https://feed.example.org/", entries=["198.51.100.0/24", "2001:db8:6000::/36"], last_fetch=utcnow()))
        db.get(Host, agent).observed_source_ip = SEEN  # stored by an earlier version
    want = blocklist()
    assert want == ["198.51.100.0/24", f"{SEEN}/32", "2001:db8:6000::/36"]
    for client in (SEEN, "198.51.100.1", "2001:db8:6001::1"):
        push(agent, client)
        assert blocklist() == want
    with session_scope() as db:
        assert db.get(Host, agent).observed_source_ip == ""


def test_one_servers_view_counts_for_itself_and_two_for_all(fleet):
    a = fleet("a", address="192.0.2.33", observed_source_ip=SEEN)
    b = fleet("b", address="192.0.2.34", observed_source_ip="203.0.113.98")
    assert report(a, SEEN) == "observed"  # what this server logs about NovaShield's address is stored, not scored
    with session_scope() as db:
        assert db.query(ThreatIP).one().score == 0 and db.query(ThreatEvent).one().count == 40
    answer(SEEN, False)
    assert report(b, SEEN) == "blocked"
    assert blocklist() == [f"{SEEN}/32"] and blocklist(SEEN) == []  # the server that sees NovaShield there never blocks it
    with session_scope() as db:
        db.get(Host, b).observed_source_ip = SEEN  # NovaShield's address changed; now both name the same
    assert blocklist() == []
    with session_scope() as db:
        shield.evaluate(db, SETTINGS)  # the scheduler's run
        t = db.query(ThreatIP).one()
        assert t.status == "observed" and "as a-" in t.note and "b-" in t.note
    assert report(fleet("c", address="192.0.2.35"), SEEN, "web_injection") == "observed"


def test_an_address_only_one_server_names_is_not_blocked_but_asked_about(fleet):
    """Four servers, one of them is reached over IPv4 - or a single server and a sensor or a push agent."""
    a, *others = (fleet(n, address=f"192.0.2.{i}") for i, n in enumerate("abcd", 33))
    connected(a, SEEN)
    for h in others:
        connected(h, "2001:db8:77:1::20")
    with session_scope() as db:
        db.add(BlockFeed(name="feed", url="https://feed.example.org/", entries=["203.0.113.96/28"], last_fetch=utcnow()))
    assert report(others[0], SEEN, "web_auth_fail") == "observed" and not fleet.sent  # another server may confirm it within minutes
    minutes_later()
    for _ in range(3):
        decide()
    assert report(others[1], SEEN, "mail_auth") == report(others[2], SEEN, "web_injection") == "observed"
    assert [t for t, _ in fleet.sent] == [f"{SEEN} is not blocked: is it your own address?"] and "a-" in fleet.sent[0][1]
    with session_scope() as db:
        assert "sees NovaShield itself" in ai._guard_block(db, SEEN, SETTINGS) and ai._guard_block(db, "203.0.113.98", SETTINGS) is None
    assert blocklist() == ["203.0.113.96/28"]  # one server's word takes nothing out of a feed
    answer(SEEN, True)
    decide()
    assert blocklist() == [] and report(others[0], SEEN, "web_injection") == "observed" and len(fleet.sent) == 1
    connected(a, "203.0.113.98")  # a dynamic line: the answer was about the other address
    assert report(others[0], SEEN, "web_injection") == "blocked" and report(others[0], "203.0.113.98") == "observed"


def test_the_admin_says_it_is_somebody_else(fleet):
    a, b = fleet("a", address="192.0.2.33"), fleet("b", address="192.0.2.34")
    connected(a, SEEN)
    minutes_later()
    assert report(b, SEEN) == "observed"
    answer(SEEN, False)
    decide()
    assert blocklist() == [f"{SEEN}/32"] and blocklist(SEEN) == []
    connected(b, SEEN)  # but two servers do not see the same wrong address
    decide()
    assert blocklist() == []


def test_the_question_on_the_active_shield_page(fleet):
    from tests.test_review_fixes import _login

    a, b = fleet("a", address="192.0.2.33"), fleet("b", address="192.0.2.34")
    connected(a, SEEN)
    connected(b, "192.168.1.20")  # in the local network: private addresses are never blocked anyway
    with TestClient(create_app(), base_url="https://testserver") as c:
        admin = _login(c, "admin")

        def asked():
            return [(x["address"], x["host"][:2], x["blocked"]) for x in admin.get("/api/shield/overview").json()["own_address"]]

        def say(network, own):
            return admin.post("/api/shield/own-address", json={"network": network, "own": own}, headers={"X-NovaShield": "1"}).status_code
        assert asked() == []  # the others have some minutes to confirm it
        minutes_later()
        assert asked() == [(SEEN, "a-", False)]
        with session_scope() as db:
            db.add(BlockFeed(name="feed", url="https://feed.example.org/", entries=["203.0.113.96/28"], last_fetch=utcnow()))
        assert asked() == [(SEEN, "a-", True)]
        assert say("203.0.113.98/32", True) == say(SEEN, True) == 404  # nothing but what was asked
        assert say(f"{SEEN}/32", True) == 200 and asked() == [] and say(f"{SEEN}/32", False) == 404
    assert report(b, SEEN) == "observed"
    with session_scope() as db:
        assert db.query(AuditLog).filter(AuditLog.action == "shield.own_address").count() == 1


def test_only_admins_get_the_buttons_for_the_answer(fleet):
    from tests.web_helpers import add_user, browser, drop_user

    connected(fleet("a", address="192.0.2.33"), SEEN)
    minutes_later()
    app = create_app()
    oper = browser(app, add_user("question-reader", "operator"))
    try:
        assert [x["address"] for x in oper.get("/api/shield/overview").json()["own_address"]] == [SEEN]
        assert oper.post("/api/shield/own-address", json={"network": f"{SEEN}/32", "own": True}).status_code == 403
        page = [l for l in oper.get("/assets/pages/shield.js").text.splitlines() if 'data-action="ownAddress"' in l]
        assert len(page) == 1 and page[0].strip().startswith('${state.me.role === "admin" ? html`') and "An admin can answer this here." in page[0]
    finally:
        drop_user("question-reader")


def test_an_address_that_may_be_novashields_own_is_not_blocked_by_hand(fleet, names):
    from tests.web_helpers import add_user, browser, drop_user

    a, *others = (fleet(n, address=f"192.0.2.{i}") for i, n in enumerate("abc", 33))
    for h in others:
        connected(h, "2001:db8:77:1::20")
    connected(a, SEEN)
    app = create_app()
    admin, oper = browser(app, add_user("block-admin")), browser(app, add_user("block-operator", "operator"))

    def block(ip, who):
        r = who.post("/api/shield/block", json={"ip": ip, "hours": 24})
        return "" if r.status_code == 200 else r.json()["detail"]
    try:
        for who in (oper, admin):
            assert block(SEEN, who).startswith("a-") and "the other servers confirm or correct that" in block(SEEN, who)
        minutes_later()
        for who in (oper, admin):
            assert block(SEEN, who).startswith("a-") and "answer the question on the Active Shield page first" in block(SEEN, who)
        assert [x["address"] for x in admin.get("/api/shield/overview").json()["own_address"]] == [SEEN]
        assert blocklist() == [] and block("198.51.100.9", oper) == "" and blocklist() == ["198.51.100.9/32"]
        answer(SEEN, False)
        assert block(SEEN, oper) == "" and blocklist() == ["198.51.100.9/32", f"{SEEN}/32"]
        agent = fleet("nas", address="nas.example.net", options=AGENT, host_key=None, last_seen=utcnow())
        names["nas.example.net"] = ["198.51.100.12"]
        push(agent, "")
        assert "only an admin can block it" in block("198.51.100.12", oper) and block("198.51.100.12", admin) == ""
    finally:
        drop_user("block-admin")
        drop_user("block-operator")


@pytest.mark.parametrize("prefix,named_by", [(56, "a server"), (64, "the DNS")])
def test_a_network_with_an_open_question_is_not_blocked_by_hand(fleet, names, prefix, named_by):
    """The page of an IPv6 attacker is about its network: what counts is everything a block of its entry covers."""
    from tests.web_helpers import add_user, browser, drop_user

    one, net = "2001:db8:44:18::8", "2001:db8:44::" if prefix == 56 else "2001:db8:44:18::"
    if named_by == "a server":
        connected(fleet("db", address="192.0.2.33"), one)
        minutes_later()
    else:
        names["db.example.net"] = [one]
        push(fleet("db", address="db.example.net", options=AGENT, host_key=None, last_seen=utcnow()), "")
    with session_scope() as db:
        db.add(Setting(key="shield_ipv6_prefix", value=prefix))
        db.add(ThreatIP(ip=net, prefix_len=prefix, score=5, kinds={}, host_ids=[]))
    oper = browser(create_app(), add_user("network-operator", "operator"))
    try:
        page = oper.get(f"/api/shield/ips/{net}77").json()
        assert page["ip"]["target"] == f"{net}/{prefix}" and page["protected_reason"] == ""
        for ip in (one, page["ip"]["ip"]):
            r = oper.post("/api/shield/block", json={"ip": ip, "hours": 24})
            assert r.status_code == 400 and ("answer the question" if prefix == 56 else "only an admin can block it") in r.json()["detail"]
        assert blocklist() == []
        with session_scope() as db:
            for x in selfaddr.unconfirmed(db):
                selfaddr.answer(db, x.net, False)
        assert oper.post("/api/shield/block", json={"ip": page["ip"]["ip"], "hours": 24}).status_code == 200 and blocklist() == [f"{net}/{prefix}"]
    finally:
        drop_user("network-operator")


def test_a_block_from_before_the_address_was_named_stays_until_the_admin_answers(fleet):
    a, b = fleet("a", address="192.0.2.33"), fleet("b", address="192.0.2.34")
    assert report(b, SEEN) == "blocked"
    connected(a, SEEN)
    minutes_later()
    fleet.sent.clear()
    for _ in range(3):
        decide()
    assert blocklist() == [f"{SEEN}/32"] and [t for t, _ in fleet.sent] == [f"{SEEN} is blocked: is it your own address?"]
    answer(SEEN, True)
    decide()
    assert blocklist() == []


def test_a_single_different_view_ends_when_the_real_address_is_known(fleet, monkeypatch):
    a, b, c = (fleet(n, address=f"192.0.2.{i}") for i, n in enumerate("abc", 33))
    web = fleet("web", address="192.0.2.36")
    for h in (a, b, c):
        connected(h, "203.0.113.98")
    connected(a, SEEN)  # the line got a new address, one server saw it already
    assert report(web, SEEN) == report(web, "203.0.113.98") == "observed"
    connected(b, SEEN)
    assert report(web, SEEN, "web_injection") == "observed"
    connected(b, "203.0.113.98")  # the others still see the known one
    minutes_later()
    assert report(web, SEEN) == "blocked" and not [t for t, _ in fleet.sent if "your own address" in t]
    connected(a, "2001:db8:77:1::1")  # nothing is known about IPv6
    minutes_later()
    assert report(web, "2001:db8:77:1::9") == "observed"
    with session_scope() as db:
        monkeypatch.setattr(selfaddr, "interface_addresses", lambda: ["192.168.1.20", "2001:db8:88:1::1"])
        selfaddr.invalidate()
        assert len(selfaddr.unconfirmed(db)) == 1  # a second line of this machine: who knows which one is used
        monkeypatch.setattr(selfaddr, "default_sources", lambda: ["192.168.1.20", "2001:db8:88:1::1"])
        selfaddr.invalidate()
        assert selfaddr.unconfirmed(db) == []  # it leaves with a public address of its own, and that is another one
    assert report(web, "2001:db8:77:1::9") == "blocked"


SECOND = "203.0.113.150"  # the address of a second line


@pytest.mark.parametrize("away", [1200, 5 * 3600, 20 * 86400])
def test_an_address_novashield_had_before_is_protected_like_a_new_one(fleet, away):
    """The line has one address, then another one for a while, then the first one again."""
    servers = [fleet(n, address=f"192.0.2.{i}") for i, n in enumerate("abcd", 33)]
    for line, seconds in ((SEEN, 7200), (SECOND, 300 if away == 1200 else away - 300), (SECOND, 240)):
        for h in servers:
            connected(h, line)
        pass_time(seconds)
    assert report(servers[2], "203.0.113.97") == "blocked"  # not known at all
    fleet.sent.clear()
    connected(servers[0], SEEN)
    assert report(servers[1], SEEN, n=25) == report(servers[2], SECOND) == "observed"  # the others may confirm it
    decide()
    connected(servers[1], SEEN)
    decide()
    assert report(servers[2], SEEN, "web_injection") == "observed" and SEEN not in str(blocklist())
    with session_scope() as db:
        assert "as a-" in shield.protected_reason(SEEN, shield.protected_entries(db, SETTINGS))
    assert fleet.sent == []


def test_an_address_from_before_is_asked_about_when_nobody_else_can_confirm_it(fleet):
    a, *others = (fleet(n, address=f"192.0.2.{i}") for i, n in enumerate("abc", 33))
    nas = fleet("nas", address="192.0.2.40", options=AGENT, host_key=None)
    for line, seconds in ((SEEN, 86400), (SECOND, 3600)):
        for h in (a, *others):
            connected(h, line)
        pass_time(seconds)
    for _ in range(6):  # the others are switched off since
        connected(a, SEEN)
        pass_time(300)
    assert report(nas, SEEN) == "observed" and [t for t, _ in fleet.sent] == [f"{SEEN} is not blocked: is it your own address?"]
    with session_scope() as db:  # a connection test is no new view
        db.get(Host, others[0]).last_seen = utcnow()
        assert [str(x.net) for x in selfaddr.unconfirmed(db)] == [f"{SEEN}/32"]


@pytest.mark.parametrize("second_answers", [True, False])
def test_nobody_is_asked_about_the_old_address_while_the_servers_still_name_the_new_one(fleet, second_answers):
    """NovaShield was off while the line got another address; two of the servers are reached over IPv4."""
    a, b, *others = (fleet(n, address=f"192.0.2.{i}") for i, n in enumerate("abcd", 33))
    for h, line in ((a, SEEN), (b, SEEN), *((h, "2001:db8:77:1::20") for h in others)):
        connected(h, line)
    pass_time(8 * 3600)
    connected(a, SECOND)  # the first one to answer
    assert report(others[0], SEEN) == "observed" and fleet.sent == []
    if second_answers:
        connected(b, SECOND)
        decide()
        assert blocklist() == [f"{SEEN}/32"] and not [t for t, _ in fleet.sent if "your own address" in t]
        assert report(others[0], SECOND) == "observed"
    else:
        pass_time(1000)
        decide()
        assert [t for t, _ in fleet.sent] == [f"{SEEN} is not blocked: is it your own address?"] and blocklist() == []


def test_a_server_that_was_not_reached_on_the_second_line_names_the_first_one_again(fleet):
    a, *others = (fleet(n, address=f"192.0.2.{i}") for i, n in enumerate("abcd", 33))
    for h in (a, *others):
        connected(h, SEEN)
    pass_time(86400)
    for _ in range(4):  # it lets only the first line in
        for h in others:
            connected(h, SECOND)
        pass_time(300)
    connected(a, SEEN)
    assert report(others[0], SEEN) == "observed" and blocklist() == []


def test_a_server_that_keeps_contradicting_the_others_protects_nothing(fleet):
    a, *others = (fleet(n, address=f"192.0.2.{i}") for i, n in enumerate("abc", 33))
    held = []
    for _ in range(36):  # three hours
        for h in others:
            connected(h, SECOND)
        connected(a, SEEN)
        with session_scope() as db:
            held.append(bool(selfaddr.unconfirmed(db)))
        pass_time(300)
    assert held[:3] == [True] * 3 and sum(held) <= 12
    assert report(others[0], SEEN) == "blocked" and not [t for t, _ in fleet.sent if "your own address" in t]


@pytest.mark.parametrize("inner", ["192.168.1.10", "100.100.1.10"])
def test_what_servers_in_the_same_lan_or_vpn_see_says_nothing_about_the_public_address(fleet, inner):
    lan = [fleet(n, address=inner[:-2] + f"{i}") for i, n in enumerate(("lan1", "lan2"), 21)]
    vps, nas, web = fleet("vps", address="192.0.2.33"), fleet("nas", address="192.0.2.34", options=AGENT, host_key=None), fleet("web", address="192.0.2.35")
    for _ in range(2):
        for h in lan:
            connected(h, inner)
        connected(vps, SEEN)
        connected(web, "2001:db8:77:1::20")
        minutes_later()
    for reporter in (nas, lan[0], web):
        assert report(reporter, SEEN, "web_auth_fail") == "observed"
    decide()
    assert blocklist() == [] and [t for t, _ in fleet.sent] == [f"{SEEN} is not blocked: is it your own address?"]
    with session_scope() as db:
        assert [str(n) for n, _ in selfaddr.confirmed_networks(selfaddr.host_rows(db), {})] == [f"{inner}/32"]
    connected(web, SEEN)  # a second server on the internet sees it too
    decide()
    assert report(nas, SEEN, "web_injection") == "observed" and blocklist() == []


@pytest.mark.parametrize("second", [{"address": "192.0.2.33", "host_key": "key-x"}, {"address": "192.0.2.36", "host_key": "key-a"},
                                    {"address": "a.example.net", "own_ips": ["a.example.net", "192.0.2.33"]},
                                    {"address": "192.0.2.36", "host_key": None}, {"address": "192.0.2.36", "options": AGENT}])
def test_the_same_server_twice_is_one_view(fleet, second):
    fleet("a", address="192.0.2.33", observed_source_ip=SEEN)
    fleet("again", observed_source_ip=SEEN, **second)
    with session_scope() as db:
        assert not selfaddr.confirmed_networks(selfaddr.host_rows(db), {})
        assert [str(n) for n, *_ in selfaddr.unconfirmed(db)] == [f"{SEEN}/32"]


def test_servers_not_reached_for_a_week_or_without_a_host_key_name_nothing(fleet):
    fleet("old", address="192.0.2.33", observed_source_ip=SEEN, last_seen=utcnow() - timedelta(days=8))
    fleet("new", address="192.0.2.34", observed_source_ip=SEEN, host_key=None)
    assert report(fleet("c", address="192.0.2.35"), SEEN) == "blocked"


def test_views_of_an_ipv6_network(fleet):
    for i in (1, 2):
        fleet(f"v6-{i}", address=f"192.0.2.{40 + i}", observed_source_ip=f"2001:db8:aa:cc::{i}")
    assert report(fleet("c", address="192.0.2.35"), "2001:db8:aa:cc:1:2:3:4") == "observed"


def test_the_routers_internet_address_is_protected(fleet):
    router = fleet("router", kind="fritzbox", address="192.168.1.1", options={}, host_key=None)
    with session_scope() as db:
        engine._mark_online(db, db.get(Host, router), {"fritzbox": {"wan_ip": SEEN}})
    assert report(fleet("web", address="192.0.2.35"), SEEN) == "observed"


def conn(peer: str):
    return SimpleNamespace(conn=SimpleNamespace(get_extra_info=lambda name: (peer, 22) if name == "peername" else None))


@pytest.fixture()
def names(monkeypatch):
    """What the DNS answers."""
    known: dict = {}

    async def resolve(name):
        return [netutil.ip_obj(a) for a in known.get(name, [])]
    monkeypatch.setattr(netutil, "resolve", resolve)
    return known


def test_a_server_added_by_name_is_protected_where_novashield_reached_it(fleet, names):
    names["db.example.net"] = ["198.51.100.8", "198.51.100.9", "2001:db8:44::8"]
    server, web = fleet("db", address="db.example.net"), fleet("web", address="192.0.2.35")
    assert report(web, "198.51.100.9") == report(web, "198.51.100.8") == "blocked"  # not known yet
    asyncio.run(engine._learn_addresses(server, "db.example.net", conn("198.51.100.9")))
    with session_scope() as db:
        h = db.get(Host, server)
        assert h.own_ips == ["db.example.net", "198.51.100.9"] and h.dns_ips == ["db.example.net", "198.51.100.8", "2001:db8:44::8"]
        assert shield.protected_reason("198.51.100.9", shield.protected_entries(db, SETTINGS)).startswith("address of your system db-")
        assert "managed system db-" in ai._guard_block(db, "198.51.100.8", SETTINGS)
    decide()
    assert blocklist() == ["198.51.100.8/32"]  # the block from before is lifted where NovaShield reached the server
    assert report(web, "198.51.100.9", "web_injection") == report(web, "2001:db8:44::8") == "observed"
    with session_scope() as db:
        db.get(Host, server).address = "db2.example.net"  # another machine: nothing is known about it yet
    assert report(web, "198.51.100.9", "web_injection") == "blocked"


def test_what_only_the_dns_says_about_a_system_blocks_nothing_and_lifts_nothing(fleet, names):
    agent, web = fleet("nas", address="nas.example.net", options=AGENT, host_key=None), fleet("web", address="192.0.2.35")
    names["nas.example.net"] = ["198.51.100.12", "198.51.100.13", "203.0.113.65", "2001:db8:6001::1", "2001:db8:7001::1", "2001:db8:7002::1"]
    with session_scope() as db:
        db.add(BlockFeed(name="feed", url="https://feed.example.org/", entries=["203.0.113.64/27", "2001:db8:6000::/36"], last_fetch=utcnow()))
        db.get(Host, agent).last_seen = utcnow()
    assert report(web, "198.51.100.12") == "blocked"
    fleet.sent.clear()
    want = blocklist()
    push(agent, "")
    with session_scope() as db:
        assert db.get(Host, agent).own_ips == ["nas.example.net"] and db.get(Host, agent).dns_ips == ["nas.example.net", *sorted(names["nas.example.net"])[:4]]
    for _ in range(3):
        decide()
    assert blocklist() == want == ["198.51.100.12/32", "203.0.113.64/27", "2001:db8:6000::/36"]
    assert report(web, "198.51.100.13", "web_injection") == "observed" and report(web, "2001:db8:7002::1") == "blocked"
    with session_scope() as db:
        nas = db.get(Host, agent).name
    assert [t for t, _ in fleet.sent if "nas-" in t] == [f"198.51.100.12 is blocked: is it an address of {nas}?", f"198.51.100.13 is not blocked: is it an address of {nas}?"]
    answer("198.51.100.13", False)
    answer("198.51.100.12", True)
    decide()
    assert "198.51.100.13/32" in blocklist() and "198.51.100.12/32" not in blocklist()
    assert report(web, "198.51.100.12", "web_injection") == "observed"
    names.clear()  # no answer: what is known stays
    asyncio.run(engine._learn_addresses(agent, "nas.example.net"))
    assert "198.51.100.12/32" not in blocklist()
    names["nas.example.net"] = ["198.51.100.20"]
    asyncio.run(engine._learn_addresses(agent, "nas.example.net"))
    assert report(web, "198.51.100.12", "web_injection") == "blocked"  # the answer was about the address the name had


def test_the_page_asks_about_the_dns_only_when_it_matters(fleet, names):
    from tests.test_review_fixes import _login

    agent, web = fleet("nas", address="nas.example.net", options=AGENT, host_key=None, last_seen=utcnow()), fleet("web", address="192.0.2.35")
    names["nas.example.net"] = ["198.51.100.12", "203.0.113.65"]
    push(agent, "")
    with TestClient(create_app(), base_url="https://testserver") as c:
        admin = _login(c, "admin")

        def asked():
            return [(x["address"], x["name"], x["blocked"]) for x in admin.get("/api/shield/overview").json()["own_address"]]
        assert asked() == []
        assert report(web, "198.51.100.12") == "observed"
        assert asked() == [("198.51.100.12", "nas.example.net", False)]
        with session_scope() as db:
            db.add(BlockFeed(name="feed", url="https://feed.example.org/", entries=["203.0.113.64/27"], last_fetch=utcnow()))
        assert asked() == [("198.51.100.12", "nas.example.net", False), ("203.0.113.65", "nas.example.net", True)]
        for network in ("198.51.100.12/32", "203.0.113.65/32"):
            assert admin.post("/api/shield/own-address", json={"network": network, "own": True}, headers={"X-NovaShield": "1"}).status_code == 200
        assert asked() == [] and blocklist() == without("203.0.113.64/27", "203.0.113.65")
    with session_scope() as db:
        assert db.query(AuditLog).filter(AuditLog.action == "shield.own_address", AuditLog.detail.like("an address of nas-%")).count() == 2


def test_a_login_does_not_depend_on_storing_the_addresses(fleet, monkeypatch):
    async def resolve(name):
        records.reverse()  # the name server changes the order with every answer
        return [netutil.ip_obj(a) for a in records]

    class Connected:
        host_key, closed = "key-db", False
        conn = conn("198.51.100.8").conn

        async def close(self):
            self.closed = True

    async def connect(target):
        return made[-1]

    def busy(*a):
        raise OperationalError("UPDATE", {}, Exception("database is locked"))
    records, made, written = ["198.51.100.8", "198.51.100.9"], [Connected()], []
    monkeypatch.setattr(netutil, "resolve", resolve)
    monkeypatch.setattr(engine, "connect", connect)
    server, real = fleet("db", address="db.example.net"), engine._store_addresses
    monkeypatch.setattr(engine, "_store_addresses", busy)
    assert asyncio.run(engine.open_host(server)) is made[0] and not made[0].closed
    monkeypatch.setattr(engine, "_store_addresses", real)
    for _ in range(4):
        asyncio.run(engine.open_host(server))
        with session_scope() as db:
            written.append(db.get(Host, server).own_ips + db.get(Host, server).dns_ips)
    assert written == [["db.example.net", "198.51.100.8", "db.example.net", "198.51.100.9"]] * 4
    made.append(Connected())
    made[1].host_key = "another key"
    monkeypatch.setattr(engine, "fingerprint", lambda key: key)
    monkeypatch.setattr(engine, "audit", busy)
    with pytest.raises(OperationalError):
        asyncio.run(engine.open_host(server))  # the new key cannot be stored: nobody gets the connection
    assert made[1].closed


def test_an_agent_server_added_by_address_is_protected_once_it_reported(fleet):
    agent, web = fleet("nas", address="198.51.100.20", options=AGENT, host_key=None), fleet("web", address="192.0.2.35")
    with session_scope() as db:
        assert not shield.protected_reason("198.51.100.20", shield.protected_entries(db, SETTINGS))
    realtime.agent_push(agent, "H\n")
    assert report(web, "198.51.100.20") == "observed"
    realtime._watchers.pop(agent, None)


def test_the_trap_playbooks_own_requests_count_for_nothing(fleet):
    web = fleet("web", address="web.example.net")

    def requests(ua, when):
        lines = [f'198.51.100.7 - - [{when:%d/%b/%Y:%H:%M:%S} +0000] "GET {p} HTTP/1.1" 404 1 "-" "{ua}"'
                 for p in ("/.env", "/.env.bak", "/.env.production", "/backup.sql", "/wp-config.php.bak", "/.aws/credentials")]
        with session_scope() as db:
            res = engine._ingest_logs(db, db.get(Host, web), {"meta": {}}, {"web_log": lines}, SETTINGS)
            found = res.attack_events
        realtime.Watcher(web)._process(["W " + l for l in lines])
        with session_scope() as db:
            found += sum(e.count for e in db.query(ThreatEvent)) - found
            db.query(ThreatEvent).delete()
            db.query(ThreatIP).delete()
            db.get(Host, web).log_cursors = {}
        return found
    now = utcnow()
    assert requests(traps.CHECK_UA, now) > 0  # no such job ran: a request like any other
    with session_scope() as db:
        db.add(Job(host_id=web, playbook="traps_web", status="success", started_at=now - timedelta(minutes=30), finished_at=now - timedelta(minutes=29)))
    assert requests(traps.CHECK_UA, now - timedelta(minutes=29, seconds=30)) == 0
    assert requests("Mozilla/5.0", now - timedelta(minutes=29, seconds=30)) > 0
    assert requests(traps.CHECK_UA, now) > 0
    with session_scope() as db:
        db.query(Job).update({"finished_at": None, "status": "running", "started_at": now - timedelta(hours=5)})
    assert requests(traps.CHECK_UA, now) > 0  # a job that never ended does not count for hours


def test_connection_tests_of_a_scan_count_for_nothing_where_only_one_server_knows_the_address(fleet):
    fleet("a", address="192.0.2.33", observed_source_ip=SEEN)
    b = fleet("b", address="192.0.2.34")

    async def scan():
        async with selfaddr.scan_window():
            pass
    asyncio.run(scan())
    assert report(b, SEEN, "ssh_probe") == report(b, SEEN, "web_probe") == ""
    assert report(b, "203.0.113.97", "web_probe") == "blocked"  # an address nobody names
    assert report(b, SEEN, "web_exploit") == "observed"
    answer(SEEN, False)
    assert report(b, SEEN, "web_probe") == "blocked"


def test_the_own_port_scan_of_a_sensor_counts_for_nothing(fleet, monkeypatch):
    monkeypatch.setattr(honeypot, "notify", lambda event, sev, title, msg="", **k: fleet.sent.append((title, msg)))
    sensor = fleet("sensor", address="192.0.2.33")
    connected(sensor, SEEN)
    minutes_later()

    async def scan():
        async with selfaddr.scan_window():
            honeypot.store([honeypot.Touch(ip, 5900, "", host_id=sensor) for ip in (SEEN, "203.0.113.97")])
    asyncio.run(scan())
    with session_scope() as db:
        assert {t.ip: t.status for t in db.query(ThreatIP)} == {"203.0.113.97": "blocked"}
        db.delete(db.get(Setting, "own_addresses"))
    selfaddr.invalidate()
    honeypot.store([honeypot.Touch(SEEN, 5900, "", host_id=sensor)])  # not during a scan: listed, but this server's own view is not scored
    with session_scope() as db:
        assert db.query(ThreatIP).filter(ThreatIP.ip == SEEN).one().score == 0
