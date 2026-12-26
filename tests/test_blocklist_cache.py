# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The blocklist is computed once for all servers and again only when something it is made of has changed."""
import asyncio
import ipaddress
import random
import time
from datetime import timedelta

import pytest
from sqlalchemy import create_engine, inspect, text

from novashield import db as dbm
from novashield import engine, gate, shield
from novashield.api import agent_routes
from novashield.db import session_scope
from novashield.models import BlockFeed, Host, ThreatIP, utcnow
from novashield.settings_store import all_settings

SETTINGS = {"shield_mode": "protect", "shield_threshold": 20, "shield_score_decay_hours": 24, "shield_ban_hours": [24],
            "shield_ipv6_prefix": 64, "shield_allowlist": [], "shield_protect_private": True, "shield_allowlist_admin_ips": False,
            "shield_single_host_block_limit": 0}


@pytest.fixture()
def computed(monkeypatch):
    """How often the blocklist was computed."""
    calls, real = [], shield.desired_sets

    def count(*a, **k):
        calls.append(1)
        return real(*a, **k)
    monkeypatch.setattr(shield, "desired_sets", count)
    monkeypatch.setattr(shield, "notify", lambda *a, **k: None)

    def clean():
        with session_scope() as db:
            db.query(ThreatIP).delete()
            db.query(BlockFeed).delete()
            db.query(Host).filter(Host.name.like("cache-%")).delete()
    clean()
    yield calls
    clean()


def blocked(ip, hours=5, **kw):
    return ThreatIP(ip=ip, score=50, status="blocked", kinds={}, host_ids=[], blocked_until=utcnow() + timedelta(hours=hours), **kw)


def test_computed_again_only_after_a_change(computed):
    def sets(**kw):
        return shield.fleet_sets({**SETTINGS, **kw})
    with session_scope() as db:
        db.add_all([blocked("203.0.113.7"), blocked("2001:db8:5:1::", prefix_len=64), blocked("198.51.100.9", hours=-1),
                    BlockFeed(name="f", url="https://feed.example.org/", entries=["198.51.100.64/26"], last_fetch=utcnow())])
    first = sets()
    assert first == {"block4": ["198.51.100.64/26", "203.0.113.7/32"], "block6": ["2001:db8:5:1::/64"], "allow4": [], "allow6": []}
    assert sets() is first and sum(computed) == 1

    def change(fn, **kw):
        with session_scope() as db:
            fn(db)
        before = sum(computed)
        out = sets(**kw)
        assert sum(computed) == before + 1 and sets(**kw) is out
        return out["block4"]
    assert "203.0.113.8/32" in change(lambda db: db.add(blocked("203.0.113.8")))
    assert "203.0.113.8/32" not in change(lambda db: db.query(ThreatIP).filter(ThreatIP.ip == "203.0.113.8").update({"status": "observed"}))
    assert "203.0.113.7/32" not in change(lambda db: db.query(ThreatIP).filter(ThreatIP.ip == "203.0.113.7").update(
        {"blocked_until": utcnow() - timedelta(seconds=1)}))  # its time is over
    assert change(lambda db: db.query(BlockFeed).update({"entries": ["198.51.100.0/24", "203.0.113.128/28"], "last_fetch": utcnow()})) == [
        "198.51.100.0/24", "203.0.113.128/28"]
    # one of the own systems, and an address on the allowlist: the networks around them stay blocked
    around = ["198.51.100.0/31", "198.51.100.2/32", *(f"198.51.100.{2 ** i}/{32 - i}" for i in range(2, 8))]
    assert change(lambda db: db.add(Host(name=f"cache-{time.time_ns()}", address="198.51.100.3", kind="linux", host_key="k", enabled=False))) == [
        *around, "203.0.113.128/28"]
    assert change(lambda db: None, shield_allowlist=["203.0.113.128/29"]) == [*around, "203.0.113.136/29"]
    assert change(lambda db: None, shield_allowlist=["203.0.113.0/24"]) == around
    assert change(lambda db: db.query(BlockFeed).update({"enabled": False})) == []


def test_syncs_of_unchanged_servers_do_not_block_the_event_loop(computed, monkeypatch):
    with session_scope() as db:
        db.add(BlockFeed(name="f", url="https://feed.example.org/", last_fetch=utcnow(),
                         entries=[f"2001:db8:{i:x}:1::/64" for i in range(12000)]))
        hosts = [Host(name=f"cache-{i}-{time.time_ns()}", address=f"192.0.2.{i + 1}", kind="linux", host_key=f"k{i}", shield_enabled=True, enabled=False,
                      shield_status="active", options={"access": {"mode": "gate", "tier": "manage"}}) for i in range(30)]
        db.add_all(hosts)
        db.flush()
        ids, st = [h.id for h in hosts], all_settings(db)
    sets = shield.desired_sets
    with session_scope() as db:
        h = shield.sets_hash(sets(db, st), {"ssh_ports": [22], "rl": hosts[0].shield_ssh_ratelimit, "inv": hosts[0].shield_drop_invalid, "pg": [], "cover": None,
                                            "observe": False, "gate": gate.renderer(hosts[0].options["access"])})
        db.query(Host).filter(Host.id.in_(ids)).update({"shield_hash": h})
        db.add(blocked("203.0.113.7"))
        db.query(ThreatIP).delete()  # something was written: nothing is computed ahead
    computed.clear()

    async def run():
        gaps, last = [], time.monotonic()

        async def beat():
            nonlocal last
            while True:
                await asyncio.sleep(0.01)
                gaps.append(time.monotonic() - last)
                last = time.monotonic()
        t = asyncio.create_task(beat())
        out = await asyncio.gather(*(engine.sync_shield(None, i) for i in ids[:10]))
        t.cancel()
        return out, max(*gaps, time.monotonic() - last, 0)
    out, gap = asyncio.run(run())
    assert set(out) == {"unchanged"} and sum(computed) <= 1 and gap < 1.5


def test_the_list_for_a_push_agent_is_written_once_and_sent_one_at_a_time(computed, monkeypatch):
    written, real = [], gate.shield_data

    def write(*a):
        written.append(1)
        time.sleep(0.2)
        return real(*a)
    monkeypatch.setattr(gate, "shield_data", write)
    with session_scope() as db:
        h = Host(name=f"cache-{time.time_ns()}", address="192.0.2.50", kind="linux", shield_enabled=True, enabled=False,
                 options={"access": {"mode": "agent", "tier": "protect", "version": "aaaaaaaaaaaa"}})
        db.add_all([h, blocked("203.0.113.7")])
        db.flush()
        hid = h.id

    async def ask():
        return await asyncio.gather(*(agent_routes.shield_data(hid) for _ in range(5)), return_exceptions=True)
    first, *others = asyncio.run(ask())
    assert b"block4 203.0.113.7/32" in first.body and [e.status_code for e in others] == [429] * 4
    seen = [engine.agent_shield(hid)]
    assert seen[0] == (first.headers["X-Shield-Hash"], first.body.decode()) and len(written) == 1

    def change(fn):
        with session_scope() as db:
            fn(db, db.get(Host, hid))
        n = len(written)
        out = engine.agent_shield(hid)
        assert len(written) == n + 1 and engine.agent_shield(hid) == out and len(written) == n + 1 and out[0] not in [h for h, _ in seen]
        seen.append(out)
        return out[1]
    assert "block4 203.0.113.8/32" in change(lambda db, h: db.add(blocked("203.0.113.8")))
    assert "mode observe" in change(lambda db, h: setattr(h, "options", {**h.options, "shield_observe": True}))
    assert "ssh_ports 22,2222" in change(lambda db, h: setattr(h, "facts", {"ssh_ports": [2222]}))
    assert "pg udp 27015 300" in change(lambda db, h: setattr(h, "port_guard", [{"proto": "udp", "ports": "27015", "pps": 300}]))
    assert change(lambda db, h: setattr(h, "options", {**h.options, "access": {**h.options["access"], "version": "bbbbbbbbbbbb"}})) == seen[-2][1]
    with session_scope() as db:
        db.get(Host, hid).shield_enabled = False
    assert engine.agent_shield(hid) == ("off", "") and hid not in engine.agent_shields


def test_ranges_answer_like_a_comparison_of_all_networks():
    rnd = random.Random(7)

    def net(v):
        base = ipaddress.ip_network("203.0.113.0/24" if v == 4 else "2001:db8::/32")
        addr = base.network_address + rnd.getrandbits(base.max_prefixlen - base.prefixlen)
        return ipaddress.ip_network(f"{addr}/{rnd.randint(base.prefixlen + 2, min(base.prefixlen + 12, base.max_prefixlen))}", strict=False)
    for _ in range(20):
        nets = [net(v) for v in (4, 6) for _ in range(rnd.randint(0, 12))]
        ranges = shield.NetSet(nets)
        for _ in range(200):
            x = net(rnd.choice((4, 6)))
            assert ranges.touches(x) == any(n.version == x.version and n.overlaps(x) for n in nets)


def test_only_scores_above_the_threshold_are_decided(computed):
    now = utcnow()

    def row(i, score, hours):
        return ThreatIP(ip=f"203.0.113.{i}", score=score, status="observed", kinds={"ssh_failed": 1}, host_ids=[1], last_seen=now - timedelta(hours=hours))
    with session_scope() as db:
        db.add_all([row(1, 19.9, 0), row(2, 20.1, 0), row(3, 21, 24), row(4, 41, 24), row(5, 170, 72), row(6, 159, 72), row(7, 20.0 * 2 ** 18, 24 * 17),
                    row(8, 20.0 * 2 ** 18, 24 * 19)])
        db.flush()
        assert [t.ip for t in shield.evaluate(db, SETTINGS, now=now)] == ["203.0.113.7", "203.0.113.5", "203.0.113.4", "203.0.113.2"]
    with session_scope() as db:
        assert db.query(ThreatIP).filter(ThreatIP.status == "observed").count() == 4


def test_a_database_of_an_older_version_gets_the_new_columns_and_indexes(tmp_path):
    eng = create_engine(f"sqlite:///{tmp_path}/old.db")
    dbm.Base.metadata.create_all(eng)
    with eng.begin() as c:
        c.execute(text("DROP INDEX ix_threat_ips_status_score"))
        for col in ("own_ips", "dns_ips", "observed_since", "observed_at"):
            c.execute(text(f"ALTER TABLE hosts DROP COLUMN {col}"))
        c.execute(text("DROP INDEX ix_threat_ips_held_by"))
        for col in ("shares", "held_by"):
            c.execute(text(f"ALTER TABLE threat_ips DROP COLUMN {col}"))
        c.execute(text("INSERT INTO threat_ips (ip, prefix_len, score, status, source, first_seen, last_seen, events_total, kinds, host_ids, block_count, note, as_name, "
                       "country, rep, rep_verdict) VALUES ('203.0.113.7', 0, 30, 'blocked', 'manual', '2026-01-01', '2026-01-01', 1, '{}', '[]', 1, '', '', '', '{}', '')"))
    for _ in range(2):  # and nothing happens the second time
        dbm._add_missing_columns(eng)
    assert {"ix_threat_ips_status_score", "ix_threat_ips_held_by"} <= {i["name"] for i in inspect(eng).get_indexes("threat_ips")}
    assert {"shares", "held_by"} <= {c["name"] for c in inspect(eng).get_columns("threat_ips")}
    assert {"own_ips", "dns_ips", "observed_since", "observed_at"} <= {c["name"] for c in inspect(eng).get_columns("hosts")}
    with eng.begin() as c:
        assert c.execute(text("SELECT ip, status FROM threat_ips")).all() == [("203.0.113.7", "blocked")]
    eng.dispose()
