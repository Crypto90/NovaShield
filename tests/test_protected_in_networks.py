# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A protected address inside a blocked network: only that address is taken out - unless it is one of NovaShield's own that may change:
then the whole network is not blocked. The page says so."""
import ipaddress
import random
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from novashield import gate, selfaddr, shield
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import BlockFeed, ThreatIP, User, utcnow
from test_protected_systems import AGENT, SETTINGS, answer, blocklist, connected, fleet, pass_time, without  # noqa: F401  (the fixture)
from test_review_fixes import _login


def nets(*names):
    return [ipaddress.ip_network(n) for n in names]


def addresses(networks) -> set:
    return {a for n in networks for a in range(int(n.network_address), int(n.broadcast_address) + 1)}


def test_what_is_left_of_a_network():
    rnd = random.Random(7)
    whole = ipaddress.ip_network("198.51.100.0/24")
    for _ in range(200):
        never = [ipaddress.ip_network((int(whole.network_address) - 256 + rnd.randrange(768), p), strict=False) for p in (rnd.choice((26, 29, 31, 32, 32)) for _ in range(rnd.randrange(1, 6)))]
        left = shield.NetSet(never).cut(whole)
        assert addresses(left) == addresses([whole]) - addresses(never) and len(addresses(left)) == sum(n.num_addresses for n in left)
    assert shield.NetSet(nets("198.51.0.0/16")).cut(whole) == [] and shield.NetSet([]).cut(whole) == [whole]
    six = shield.NetSet(nets("2001:db8:1:2::/64")).cut(ipaddress.ip_network("2001:db8::/32"))
    assert len(six) == 32 and sum(n.num_addresses for n in six) == 2 ** 96 - 2 ** 64


def test_a_country_block_stays_around_an_admins_address(fleet):
    with session_scope() as db:
        db.add_all([User(username="traveller", password_hash="x", role="admin", last_login=utcnow() - timedelta(days=20), last_login_ip="198.51.100.77"),
                    BlockFeed(name="country", url="country:XX", entries=["198.51.0.0/16", "203.0.113.0/24"], last_fetch=utcnow()),
                    ThreatIP(ip="203.0.113.9", status="blocked", score=50, blocked_until=utcnow() + timedelta(hours=1))])
    try:
        settings = {**SETTINGS, "shield_allowlist_admin_ips": True}
        left = shield.fleet_sets(settings)["block4"]
        assert left == without("198.51.0.0/16", "198.51.100.77/32") + ["203.0.113.0/24"] and len(left) == 17
        assert gate.shield_data({**dict.fromkeys(("allow4", "allow6", "block6"), []), "block4": left}, [22], False, False).count("block4 ") == 17
        with TestClient(create_app(), base_url="https://testserver") as c:
            feed = next(f for f in _login(c, "admin").get("/api/shield/overview").json()["feeds"] if f["name"] == "country")
            assert (feed["entries"], feed["own_out"], feed["around"]) == (2, [], 1)
    finally:
        with session_scope() as db:
            db.query(User).filter(User.username == "traveller").delete()


def feed(*entries, name="feed") -> None:
    with session_scope() as db:
        db.add(BlockFeed(name=name, url=f"https://feed.example.org/{name}", entries=list(entries), last_fetch=utcnow()))


def page() -> dict:
    """What the list of feeds says: name -> (networks NovaShield itself comes from, networks around other protected addresses)."""
    with session_scope() as db:
        out = shield.left_out(db, shield.NetSet(shield.protected_networks(db, SETTINGS)))
        return {f.name: out[f.id] for f in db.query(BlockFeed)}


@pytest.mark.parametrize("old,new,listed", [("198.51.100.7", "198.51.100.93", ["198.51.100.0/24"]), ("198.51.100.7", "198.51.100.200", ["198.51.100.0/25", "198.51.100.128/25"]),
                                            ("2001:db8:1:2::7", "2001:db8:1:93::7", ["2001:db8:1::/48"])])
def test_the_next_address_of_a_dynamic_line_is_not_on_the_list_either(fleet, old, new, listed):
    a, b, other = (fleet(n, address=f"192.0.2.{i}") for i, n in enumerate("abc", 90))
    fleet("nas", address="192.0.2.99", options=AGENT, host_key=None)
    feed(*listed, "203.0.113.0/24")
    with session_scope() as db:  # an attacker in the same network stays blocked
        db.add(ThreatIP(ip="198.51.100.9", status="blocked", score=50, blocked_until=utcnow() + timedelta(hours=1)))
    networks = [str(n) for n in ipaddress.collapse_addresses(nets(*listed))]
    connected(other, "192.168.1.20")
    connected(a, old)
    assert all(n in blocklist() for n in networks) and page()["feed"] == (networks, 0)  # one server's word counts for itself
    assert blocklist(old) == ["198.51.100.9/32", "203.0.113.0/24"]
    connected(b, old)
    for view in ("", old, "192.168.1.20"):  # two of them say so: for all servers, push agents included
        assert blocklist(view) == ["198.51.100.9/32", "203.0.113.0/24"]
        assert not shield.is_protected(new, nets(*blocklist(view)))
    assert page()["feed"] == (networks, 0)
    pass_time(86400)
    connected(a, new)
    connected(b, new)
    assert blocklist() == blocklist(new) == ["198.51.100.9/32", "203.0.113.0/24"]


def test_a_network_around_a_fixed_address_of_novashield_stays_blocked(fleet, monkeypatch):
    asked = []
    monkeypatch.setattr(selfaddr, "reverse_name", lambda ip, timeout=2.0: asked.append(ip) or "static-7.example-hosting.net")
    a, b = fleet("a", address="192.0.2.90"), fleet("b", address="192.0.2.91")
    connected(a, "198.51.100.7")
    feed("203.0.113.0/24")
    assert blocklist("198.51.100.7") == ["203.0.113.0/24"] and page()["feed"] == ([], 0) and asked == []  # no list has it: nothing to find out
    feed("198.51.100.0/24", name="other")
    assert blocklist("198.51.100.7") == without("198.51.100.0/24", "198.51.100.7/32") + ["203.0.113.0/24"] and set(asked) == {"198.51.100.7"}
    connected(b, "198.51.100.7")
    assert blocklist() == without("198.51.100.0/24", "198.51.100.7/32") + ["203.0.113.0/24"] and page()["other"] == ([], 1)
    connected(b, "198.51.100.8")  # it does change, whatever its name says
    assert blocklist("198.51.100.8") == blocklist("198.51.100.7") == ["203.0.113.0/24"]


def test_other_protected_addresses_do_not_change_that(fleet):
    """The admin sits behind the same line: the network around the address is split for the others, but not for the server that sees NovaShield."""
    fleet("web", address="198.51.100.40")
    connected(fleet("a", address="192.0.2.90"), "198.51.100.7")
    feed("198.51.100.0/24")
    settings = {**SETTINGS, "shield_allowlist": ["198.51.100.7"]}
    assert shield.fleet_sets(settings)["block4"] == without("198.51.100.0/24", "198.51.100.7/32", "198.51.100.40/32")
    assert shield.fleet_sets(settings, "198.51.100.7")["block4"] == []


def test_the_address_of_the_own_router_may_change_too(fleet):
    fleet("box", kind="fritzbox", address="192.168.1.1", own_ips=["192.168.1.1", "198.51.100.7"], options={})
    feed("198.51.100.0/24", "203.0.113.0/24")
    assert blocklist() == ["203.0.113.0/24"] and page()["feed"] == (["198.51.100.0/24"], 0)


def test_ipv6_networks_are_counted_like_all_others(fleet):
    feed("2606:4700::/28", "104.0.0.0/8", "198.51.100.0/24")
    assert page()["feed"] == ([], 2)


def test_the_list_does_not_grow_without_end(monkeypatch):
    monkeypatch.setattr(shield, "MAX_CUT", 20)
    never = shield.NetSet(nets("198.51.100.1/32", "203.0.113.1/32", "192.0.2.1/32"))
    out = shield.without(nets("198.51.0.0/16", "203.0.0.0/16", "192.0.2.0/24", "2001:db8::/32"), never)
    assert len(out) == 33 and ipaddress.ip_network("2001:db8::/32") in out  # the third one is left out as a whole: never a protected address in it
    assert not any(never.touches(n) for n in out)
