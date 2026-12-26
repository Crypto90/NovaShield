# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""How many blocks the reports of one server may justify for the whole fleet within an hour."""
import asyncio
import threading
import time
from datetime import timedelta

import pytest
from sqlalchemy import event

from novashield import honeypot, realtime, scheduler, shield, vitals
from novashield.db import get_engine, session_scope
from novashield.models import Host, Setting, ThreatEvent, ThreatIP, utcnow


def settings(**kw):
    return {"shield_mode": "protect", "shield_threshold": 20, "shield_score_decay_hours": 24, "shield_ban_hours": [24], "shield_ipv6_prefix": 64,
            "shield_allowlist": [], "shield_protect_private": True, "shield_allowlist_admin_ips": False, "shield_single_host_block_limit": 3, **kw}


@pytest.fixture()
def servers(monkeypatch):
    sent = []
    monkeypatch.setattr(shield, "notify", lambda event, sev, title, msg="", **k: sent.append((event, title, msg)))
    monkeypatch.setattr(honeypot, "notify", lambda *a, **k: None)
    monkeypatch.setattr(realtime, "broadcast_block", lambda *a, **k: None)

    def clean():
        with session_scope() as db:
            db.query(ThreatEvent).delete()
            db.query(ThreatIP).delete()
            db.query(Setting).filter(Setting.key.in_(("shield_mode", "shield_single_host_block_limit"))).delete()
        shield._single_host_blocks.clear()
        shield._named.clear()
    clean()
    with session_scope() as db:
        db.add_all([Setting(key="shield_mode", value="protect"), Setting(key="shield_single_host_block_limit", value=3)])
        hosts = [Host(name=f"{n}-{time.time_ns()}", address=f"192.0.2.{i}", kind="linux", enabled=False) for i, n in ((81, "a"), (82, "b"))]
        db.add_all(hosts)
        db.flush()
        ids = [h.id for h in hosts]
    yield (*ids, sent)
    clean()
    with session_scope() as db:
        for i in ids:
            db.delete(db.get(Host, i))


def report(host_id, sources, kind="ssh_failed", n=25, ago=timedelta(), stamp=timedelta(), **kw):
    """The logs of a server name every source n times. ago: when the report arrived, stamp: how much older its lines are.
    Returns the new blocks."""
    s, now = settings(**kw), utcnow() - ago
    with session_scope() as db:
        res = shield.ingest(db, db.get(Host, host_id), [shield.LogEvent(now - stamp, ip, kind, extra={"count": n}) for ip in sources], s, now)
        return [t.ip for t in shield.evaluate(db, s, res.touched, now)]


def run(later=timedelta(), **kw):
    """The scheduler's run."""
    for b in shield._single_host_blocks.values():
        b.looked = 0.0  # a minute has passed
    with session_scope() as db:
        return [t.ip for t in shield.evaluate(db, settings(**kw), now=utcnow() + later)]


def test_an_old_or_small_event_elsewhere_does_not_lift_the_limit(servers):
    a, b, sent = servers
    seen = [f"198.51.100.{i}" for i in range(1, 11)]
    report(b, seen[:5], n=1, ago=timedelta(days=20))
    report(b, seen[5:], n=2)
    assert len(report(a, seen + [f"203.0.113.{i}" for i in range(1, 11)])) == 3
    with session_scope() as db:
        assert db.query(ThreatIP).filter(ThreatIP.note == "held").count() == 17
    assert run() == []
    held = [m for e, t, m in sent if "blocks held" in t]
    assert len(held) == 1 and "17 further sources wait" in held[0]


def test_a_small_event_elsewhere_afterwards_does_not_lift_the_limit_either(servers):
    a, b, sent = servers
    seen = [f"198.51.100.{i}" for i in range(1, 11)]
    assert report(a, seen, n=19) == [] and len(report(b, seen, n=1)) == 3
    with session_scope() as db:
        rows = db.query(ThreatIP).all()
        assert {t.score for t in rows} == {30} and all(t.shares[str(a)][0] == 19 and t.shares[str(b)][0] == 1 for t in rows)
        assert sum(t.note == "held" and t.held_by == a for t in rows) == 7
    assert len([t for e, t, m in sent if "blocks held" in t]) == 1
    # a real share of the second server is worth as much as before, whoever came first
    other = [f"203.0.113.{i}" for i in range(1, 11)]
    assert report(a, other, n=15) == [] and len(report(b, other, n=5)) == 10


def test_scores_that_hardly_ever_fall(servers):
    a, b, _ = servers
    assert report(a, ["198.51.100.1"], shield_score_decay_hours=9999999) == ["198.51.100.1"]
    report(b, ["198.51.100.2"], stamp=timedelta(hours=20), shield_mode="monitor", shield_score_decay_hours=9999999)
    assert run(shield_score_decay_hours=9999999) == ["198.51.100.2"]


def test_what_two_servers_see_is_not_limited(servers):
    a, b, _ = servers
    both = [f"198.51.100.{i}" for i in range(1, 9)] + [f"2001:db8:5:{i:x}::1" for i in range(1, 9)]
    report(b, both, n=8)
    assert len(report(a, [ip.replace("::1", "::2") for ip in both], n=8)) == 16


def test_a_second_server_adds_points_only_while_its_event_is_recent(servers):
    a, b, _ = servers
    report(b, ["198.51.100.1"], n=1, ago=timedelta(days=3))
    report(b, ["198.51.100.2"], n=1)
    report(a, ["198.51.100.1", "198.51.100.2"], n=1)
    with session_scope() as db:
        score = {t.ip: t.score for t in db.query(ThreatIP)}
        assert 1 <= score["198.51.100.1"] < 1.3 and score["198.51.100.2"] == 12
        assert all(len(t.host_ids) == 2 for t in db.query(ThreatIP))


def test_the_limit_goes_by_the_time_a_report_arrived(servers):
    a, b, _ = servers
    seen = [f"198.51.100.{i}" for i in range(1, 13)]
    report(b, seen, n=1, ago=timedelta(days=2))
    assert len(report(a, seen[:6])) == 3
    assert report(a, seen[6:], n=80, stamp=timedelta(hours=25)) == []  # it is still the report of the same server
    assert run(timedelta(hours=25), shield_threshold=5) == []  # and a day later it was, too
    assert report(b, ["203.0.113.50"]) == ["203.0.113.50"]
    assert {h: len(x) for h, x in shield._single_host_blocks.items()} == {a: 3, b: 1}


def test_entries_from_before_the_shares_were_kept(servers):
    a, b, _ = servers
    with session_scope() as db:
        for i, hosts in enumerate(([a], [a, b], [])):
            db.add(ThreatIP(ip=f"198.51.100.{i + 1}", score=50, kinds={"ssh_failed": 50}, host_ids=hosts, shares=None))
    assert len(run()) == 3
    assert {h: len(x) for h, x in shield._single_host_blocks.items() if len(x)} == {a: 1, b: 1}  # nobody's word: NovaShield's own decoys


def test_the_limit_holds_for_honeypot_sensors(servers):
    a, _, _ = servers
    for i in range(1, 9):
        honeypot.store([honeypot.Touch(f"203.0.113.{i}", 5900, "x", host_id=a)])
    with session_scope() as db:
        assert db.query(ThreatIP).filter(ThreatIP.status == "blocked").count() == 3
        assert all(t.host_ids == [a] for t in db.query(ThreatIP))
    for i in range(11, 19):
        honeypot.store([honeypot.Touch(f"203.0.113.{i}", 5900, "x")])  # NovaShield's own decoy port: no limit
    with session_scope() as db:
        assert db.query(ThreatIP).filter(ThreatIP.status == "blocked").count() == 11
    again = run(timedelta(hours=24, minutes=5), shield_threshold=5)  # a day later, all blocks are over: the same holds
    assert sorted(again) == [f"203.0.113.{i}" for i in range(11, 19)]


def test_one_network_does_not_use_up_the_hour(servers):
    a, _, sent = servers
    many = {"shield_single_host_block_limit": 200}
    assert len(report(a, [f"2001:db8:5:{i:x}::1" for i in range(300)], **many)) == 20  # a tenth for one /48
    assert len(report(a, [f"198.51.100.{i}" for i in range(1, 100)], **many)) == 50  # a quarter for one IPv4 /24
    assert report(a, ["203.0.113.9"], "web_injection", **many) == ["203.0.113.9"]
    held = [m for e, t, m in sent if "blocks held" in t]
    assert "300 of these sources lie in the same network 2001:db8:5::/48" in held[0] and "IPv6 attackers count per" in held[0]
    assert "same network 198.51.100.0/24" in held[1]


def test_the_strongest_come_first_and_a_part_is_kept_for_them(servers):
    a, _, _ = servers
    limit = {"shield_single_host_block_limit": 10}
    weak = [f"198.51.100.{i}" for i in range(1, 13)]
    assert report(a, weak, **limit) == weak[:8]
    assert report(a, ["203.0.113.9"], n=110, **limit) == ["203.0.113.9"]  # far above the threshold
    shield._single_host_blocks.clear()  # an hour later
    report(a, ["203.0.113.10"], n=60, **{**limit, "shield_mode": "off"})
    assert run(**limit)[0] == "203.0.113.10" and run(**limit) == []
    with session_scope() as db:
        assert db.query(ThreatIP).filter(ThreatIP.status == "blocked", ThreatIP.note == "held").count() == 0


def test_a_strong_source_is_blocked_after_many_of_its_network(servers):
    a, _, _ = servers
    many = {"shield_single_host_block_limit": 200}
    assert len(report(a, [f"2001:db8:5:{i:x}::1" for i in range(1, 41)], **many)) == 20
    assert report(a, ["2001:db8:5:ffff::1"], n=500, **many) == ["2001:db8:5:ffff::"]
    assert len(report(a, [f"2001:db8:5:{i:x}::1" for i in range(256, 356)], n=500, **many)) == 9  # half as much again, then others
    assert report(a, ["203.0.113.9"], **many) == ["203.0.113.9"]


def test_sources_held_back_are_only_read_when_another_block_is_possible(servers, monkeypatch):
    a, b, _ = servers
    assert len(report(a, [f"198.51.100.{i}" for i in range(1, 41)])) == 3
    report(b, ["203.0.113.50"], n=2)
    real, read = shield._above, []
    monkeypatch.setattr(shield, "_above", lambda *x, **k: (lambda out: read.append(len(out)) or out)(real(*x, **k)))
    assert run() == [] and sum(read) == 0
    shield._single_host_blocks[a].blocks[0] = (time.time() - 3601, shield._single_host_blocks[a].blocks[0][1])
    assert len(run()) == 1  # an hour after the first one there is place for the next
    read.clear()
    with session_scope() as db:
        assert shield.evaluate(db, settings()) == [] and sum(read) == 0  # and the next look is a minute later
    shield._single_host_blocks.clear()
    assert len(run()) == 3
    assert len(run(shield_single_host_block_limit=0)) == 33  # the limit was switched off
    with session_scope() as db:
        assert db.query(ThreatIP).filter(ThreatIP.held_by.isnot(None)).count() == 0


def test_the_scheduler_decides_beside_the_event_loop_and_once_at_a_time(servers, monkeypatch):
    runs, pushed = [], []
    a, _, _ = servers

    def slow(db, st, *x):
        runs.append(threading.current_thread() is threading.main_thread())
        time.sleep(0.4)
        return real(db, st, *x)
    real = shield.evaluate
    report(a, ["203.0.113.9"], shield_mode="off")
    monkeypatch.setattr(shield, "evaluate", slow)
    monkeypatch.setattr(realtime, "broadcast_block", lambda ips, *x: pushed.append(ips))

    async def run_twice():
        began = time.monotonic()
        first = asyncio.create_task(scheduler._decide())
        await asyncio.sleep(0.05)
        await scheduler._decide()  # the first one is not finished
        waited = time.monotonic() - began
        await first
        return waited
    assert asyncio.run(run_twice()) < 0.3 and runs == [False]
    assert pushed == [["203.0.113.9"]]  # a block goes out at once, whoever decided it


def test_nothing_is_decided_while_the_database_cannot_be_written(servers, monkeypatch):
    """The decision could not be stored: the same source would be blocked again with every run and use up the server's hour."""
    a, _, _ = servers
    report(a, ["203.0.113.9"], shield_mode="off")
    runs = []
    monkeypatch.setattr(scheduler, "_decide_blocks", lambda: runs.append(1))
    vitals.failed("database", "database or disk is full")
    try:
        asyncio.run(scheduler._decide())
        assert runs == []
    finally:
        vitals.ok("database")
    asyncio.run(scheduler._decide())
    assert runs == [1]


def test_a_decision_does_not_depend_on_how_many_events_are_stored(servers):
    a, b, _ = servers
    report(b, ["2001:db8:0:5::1"], n=1)
    report(a, ["203.0.113.1", "203.0.113.2", "203.0.113.3"])
    report(a, ["2001:db8:0:5::1"], n=60)
    read = []

    def statement(conn, cursor, text, *rest):
        read.append(text)
    event.listen(get_engine(), "before_cursor_execute", statement)
    try:
        assert run() == []
    finally:
        event.remove(get_engine(), "before_cursor_execute", statement)
    assert any("threat_ips" in t for t in read) and not any("threat_events" in t for t in read)
    with session_scope() as db:
        assert db.query(ThreatIP).filter(ThreatIP.ip == "2001:db8:0:5::").one().note == "held"


def test_too_many_observed_sources_lose_the_oldest(servers, monkeypatch):
    now = utcnow()
    with session_scope() as db:
        db.add_all([ThreatIP(ip=f"198.51.100.{i}", score=1, last_seen=now - timedelta(hours=i), block_count=int(i == 30),
                             status="blocked" if i == 29 else "observed") for i in range(1, 31)])
    monkeypatch.setattr(shield, "MAX_OBSERVED", 10)
    with session_scope() as db:
        assert shield.tidy(db) == 19 and shield.tidy(db) == 0
        assert {int(t.ip.rsplit(".", 1)[1]) for t in db.query(ThreatIP)} == {*range(1, 10), 29, 30}  # and none that was blocked once


def test_no_limit(servers):
    a, _, _ = servers
    assert len(report(a, [f"198.51.100.{i}" for i in range(1, 13)], shield_single_host_block_limit=0)) == 12
