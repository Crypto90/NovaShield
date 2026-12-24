# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The traffic statistics of a server keep a fixed size, and a frequent browser signature stays in them among many rare ones."""
import random
from datetime import datetime, timedelta

import pytest

from novashield import botnet

NOW = datetime(2026, 12, 18, 12, 0, 0)
BOT_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
LETTERS = "abcdefghijklmnopqrstuvwxyz"


def rare(rng) -> str:
    return "".join(rng.choices(LETTERS, k=12))


def request(ip: str, ts: datetime, ua: str, path: str = "/viewtopic.php?t=1&sid=0123456789abcdef0123456789abcdef") -> dict:
    return {"ip": ip, "ts": ts, "status": 200, "ua": ua, "ref": "", "path": path}


def address(rng) -> str:
    return f"{rng.randrange(1, 223)}.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(256)}"


@pytest.mark.parametrize("order", ["rare ones first", "mixed", "rare ones in between"])
def test_a_frequent_signature_is_found_among_many_rare_ones(order):
    rng = random.Random(1)
    t = botnet.Traffic(0)
    for minute in range(10):
        at = NOW - timedelta(minutes=9 - minute)
        uas = [BOT_UA] * 3000 + [rare(rng) for _ in range(2500)]
        if order == "rare ones first":
            uas.reverse()
        elif order == "mixed":
            rng.shuffle(uas)
        else:
            uas = [ua for pair in zip(uas[:2500], uas[3000:]) for ua in pair] + [BOT_UA] * 500
        for ua in uas:
            t.add(request(address(rng), at, ua))
    snap = t.window(NOW, 10)
    det = botnet.analyse(snap, {}, NOW.date(), None, 10)
    assert det["level"] == "crit" and det["user_agents"] == [BOT_UA] and det["share"] > 0.5
    assert sum(g.req for g in snap["groups"].values()) == snap["total"] == 55000  # nothing is lost, only the detail


def test_the_size_does_not_follow_the_traffic():
    rng = random.Random(2)
    t = botnet.Traffic(0)
    t.keep = 15
    for minute in range(40):
        at = NOW + timedelta(minutes=minute)
        for _ in range(1500):
            t.add(request(address(rng), at, rare(rng), "/" + rare(rng)))
        for i in range(1500):  # one signature, every request with another version number, path and network
            t.add(request(address(rng), at, f"Mozilla/5.0 x/{i}.{minute}", f"/{i}"))
    assert len(t.buckets) == 16
    closed = [b for k, b in t.buckets.items() if k < t.latest]
    assert all(b.packed and len(b.groups) <= botnet.PACKED + 1 for b in closed)
    assert len(t.buckets[t.latest].groups) <= botnet.MAX_FAMILIES + 1
    for b in closed:
        for g in b.groups.values():
            assert len(g.members) <= 10 and len(g.paths) <= 10 and len(g.nets) <= 20 and len(g.ips.vals) <= botnet.Distinct.K
    big = t.buckets[t.latest].groups[botnet.family("Mozilla/5.0 x/1.1")]
    assert big.req == 1500 and len(big.members) <= botnet.MAX_MEMBERS and len(big.nets) <= botnet.MAX_NETS


@pytest.mark.parametrize("ahead", [-3, 0, 5, 12, 20, 40])
def test_the_clock_of_the_server_is_ahead(ahead):
    from novashield.db import session_scope
    from novashield.models import Host

    rng = random.Random(6)
    with session_scope() as db:
        host = Host(name=f"clock{ahead}", address="192.0.2.77")
        db.add(host)
        db.flush()
        botnet.forget(host.id)
        t = botnet.traffic(host.id)
        try:
            for minute in range(-60, 1):
                now = NOW + timedelta(minutes=minute)
                for _ in range(300):
                    t.add(request(address(rng), now + timedelta(minutes=ahead), BOT_UA))
                if minute % 5 == 0:
                    det = botnet.check(db, host, {"shield_botnet_window_minutes": 10}, now, force=True)
            assert det["level"] == "crit" and det["total"] == 300 * (10 + min(2, ahead))  # up to two minutes ahead are in the window
            assert len(t.buckets) <= 10 + 5 + max(0, ahead) + 1
        finally:
            botnet.forget(host.id)


def test_late_lines_and_many_servers(monkeypatch):
    t = botnet.Traffic(0)
    rng = random.Random(3)
    monkeypatch.setattr(botnet, "PACK_EVERY", 500)
    monkeypatch.setattr(botnet, "PACKED_ALL", 60 * 20)
    t.add(request("192.0.2.1", NOW, "x"))
    for i in range(3000):  # lines of minutes that are over
        t.add(request(address(rng), NOW - timedelta(minutes=1 + i % 3), rare(rng) if i % 2 else BOT_UA))
    assert len(t.buckets) == 4 and sum(b.packed for b in t.buckets.values()) >= 1
    t.add(request("192.0.2.1", NOW + timedelta(minutes=1), "x"))
    assert all(b.packed and len(b.groups) <= 21 for k, b in t.buckets.items() if k < t.latest)
    snap = t.window(NOW, 10)
    assert snap["groups"][botnet.family(BOT_UA)].req == 1500 and 1300 < snap["groups"][botnet.family(BOT_UA)].ips.count() < 1700


def test_the_last_request_of_a_blocked_signature_is_remembered_for_an_hour():
    rng = random.Random(4)
    t = botnet.Traffic(0)
    t.keep = 15
    t.add(request("192.0.2.1", NOW, BOT_UA))
    assert t.seen([BOT_UA]) and not t.seen(["another"])
    assert t.seen([BOT_UA])
    for minute in range(1, 80):
        for _ in range(300):
            t.add(request(address(rng), NOW + timedelta(minutes=minute), rare(rng)))
        if minute == 10:  # one request among many others, in a group that made room long ago
            t.add(request("192.0.2.1", NOW + timedelta(minutes=minute), BOT_UA))
            for _ in range(500):
                t.add(request(address(rng), NOW + timedelta(minutes=minute), rare(rng)))
        assert t.seen([BOT_UA]) == (minute <= 70)


def test_distinct_counts_survive_packing():
    small, big = botnet.Distinct(), botnet.Distinct()
    for i in range(700):
        small.add(f"a{i}")
    for i in range(1500):
        big.add(f"b{i}")
    small.pack()
    big.pack()
    assert small.count() == 700 and 1350 < big.count() < 1650
    both = botnet.Distinct()
    both.update(small)
    both.update(big)
    assert 1950 < both.count() < 2450
    small.add("a1")
    small.add("new")
    assert small.count() == 701


def test_no_user_agent_is_taken_for_the_rest():
    t = botnet.Traffic(0)
    for i in range(1300):
        t.add(request(f"198.51.{i % 250}.{i // 250}", NOW, botnet.OTHER))
    det = botnet.analyse(t.window(NOW, 10), {}, NOW.date(), None, 10)
    assert det["level"] == "crit" and det["user_agents"] == [botnet.OTHER]
