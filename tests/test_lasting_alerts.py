# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Things that last - a server that is down, a full disk, a website that does not answer: every beginning after an end is
told, what keeps changing is told once, and what it has become in the end."""
import asyncio

import pytest

from novashield import alarms, engine, monitors, realtime
from novashield.db import session_scope
from novashield.models import Host, Monitor
from phone_helpers import phone  # noqa: F401
from scan_helpers import add_host, change, host

FACTS = {"meta": {"hostname": "unit"}}


def _up(hid):
    with session_scope() as db:
        engine._mark_online(db, db.get(Host, hid), FACTS)


@pytest.fixture()
def server():
    from novashield.models import utcnow

    hid = add_host("web", status="online", last_seen=utcnow())
    return hid, host(hid).name


def test_the_next_outage_is_told_at_once(phone, server):
    hid, name = server
    phone.do(engine._mark_offline, hid, "timeout")
    assert phone.titles() == [f"{name} is unreachable"]
    phone.now += 60
    phone.do(engine._mark_offline, hid, "timeout")  # still down: nothing new
    phone.do(_up, hid)
    phone.now += 15 * 60
    phone.do(engine._mark_offline, hid, "timeout")
    assert phone.titles() == [f"{name} is unreachable"]
    phone.later(24 * 60)
    assert phone.titles() == []


def test_what_is_over_is_told_every_time(phone, server):
    hid, name = server
    phone.wants("low")
    for _ in range(2):
        phone.do(engine._mark_offline, hid, "timeout")
        phone.do(_up, hid)
        phone.now += 600
    assert phone.titles() == [f"{name} is unreachable", f"{name} is reachable again"] * 2


def test_a_server_that_comes_and_goes(phone, server):
    hid, name = server
    for _ in range(12):  # every five minutes
        phone.do(engine._mark_offline, hid, "timeout")
        phone.later(3, step=1)
        phone.do(_up, hid)
        phone.later(2, step=1)
    assert phone.titles() == [f"{name} is unreachable"] * 2 + [f"{name} is unreachable - this keeps changing"]
    phone.do(engine._mark_offline, hid, "no route to host")  # and then it stays down
    phone.later(12 * 60)
    (_, n), = phone.got
    assert n.title == f"{name} is unreachable" and "120 minutes" in n.message and "no route to host" in n.message
    phone.titles()
    phone.do(_up, hid)
    phone.later(26 * 60)
    phone.do(engine._mark_offline, hid, "timeout")  # a day later it is an outage like any other
    assert phone.titles() == [f"{name} is unreachable"]


@pytest.mark.parametrize("severity", ["medium", "high"])
def test_who_hears_that_it_keeps_changing_hears_the_end(phone, server, severity):
    hid, name = server
    phone.wants(severity)
    for _ in range(4):
        phone.do(engine._mark_offline, hid, "timeout")
        phone.later(3, step=1)
        phone.do(_up, hid)
        phone.later(2, step=1)
    assert phone.titles() == [f"{name} is unreachable"] * 2 + [f"{name} is unreachable - this keeps changing"]
    phone.later(12 * 60)
    (_, n), = phone.got
    assert n.title == f"{name} is reachable again" and n.severity == "low" and "for 40 minutes now" in n.message
    phone.titles()
    for _ in range(4):  # the same again on that day: each outage is told, the promise was kept
        phone.do(engine._mark_offline, hid, "timeout")
        phone.do(_up, hid)
        phone.later(3 * 60)
    assert phone.titles() == [f"{name} is unreachable"] * 4


@pytest.mark.parametrize("times,told", [(2, []), (4, ["{} is reachable again"])])
def test_when_novashield_stops_meanwhile_it_says_how_it_is_now(phone, server, times, told):
    from novashield import notify

    hid, name = server
    for _ in range(times):
        phone.do(engine._mark_offline, hid, "timeout")
        phone.later(3, step=1)
        phone.do(_up, hid)
        phone.later(2, step=1)
    phone.titles()
    phone.do(notify.stop)
    assert phone.titles() == [t.format(name) for t in told]


def test_slow_changes_all_day_are_told_once(phone, server):
    hid, name = server
    for _ in range(30):  # every 50 minutes, for a day
        phone.do(engine._mark_offline, hid, "timeout")
        phone.later(40)
        phone.do(_up, hid)
        phone.later(10)
    got = phone.titles()
    assert got[:6] == [f"{name} is unreachable"] * 5 + [f"{name} is unreachable - this keeps changing"] and len(got) <= 8


def test_a_disk_that_fills_up_again(phone, server):
    hid, name = server

    def disk(pct):
        with session_scope() as db:
            alarms.evaluate(db, db.get(Host, hid), {"disks": [{"mount": "/", "pct": pct}]}, {}, samples=[], parts=("disk",))

    for pct in (97, 80, 99):
        phone.do(disk, pct)
        phone.now += 10 * 60
    assert phone.titles() == [f"CRITICAL: Disk / 97% used on {name}", f"CRITICAL: Disk / 99% used on {name}"]
    phone.do(disk, 80)
    phone.do(disk, 88)  # the third time within the hour
    assert phone.titles() == [f"Warning: Disk / 88% used on {name} - this keeps changing"]
    phone.do(disk, 80)
    phone.do(disk, 89)
    assert phone.titles() == []
    phone.do(disk, 99)  # worse than what was said
    assert phone.titles() == [f"CRITICAL: Disk / 99% used on {name}"]


@pytest.mark.parametrize("pct,told", [(97, "Warning: Disk /srv 97%"), (99, "CRITICAL: Disk /srv 99%")])
def test_limits_of_its_own_end_an_alarm_quietly(phone, server, pct, told):
    """What the disk did before does not count any more: its new limits are news when it reaches them."""
    from types import SimpleNamespace

    from novashield.api import host_routes

    hid, name = server

    def disk(pct):
        with session_scope() as db:
            alarms.evaluate(db, db.get(Host, hid), {"disks": [{"mount": "/srv", "pct": pct}]}, {}, samples=[], parts=("disk",))

    phone.do(disk, 96)
    assert phone.titles() == [f"CRITICAL: Disk /srv 96% used on {name}"]
    with session_scope() as db:
        host_routes.set_disk_rule(hid, host_routes.DiskRuleIn(mount="/srv", mode="custom", warn=97, crit=99), SimpleNamespace(username="alice", ip=""), db)
    phone.now += 600
    phone.do(disk, 96)
    assert phone.titles() == []
    phone.do(disk, pct)
    assert phone.titles() == [f"{told} used on {name}"]


def test_a_mount_that_was_gone(phone, server):
    hid, name = server

    def disks(**pct):
        with session_scope() as db:
            alarms.evaluate(db, db.get(Host, hid), {"disks": [{"mount": f"/{m}", "pct": p} for m, p in pct.items()]}, {}, samples=[], parts=("disk", "inode"))
        phone.now += 600

    phone.do(disks, srv=96, x=1)
    phone.do(disks, x=1)
    assert phone.titles() == [f"CRITICAL: Disk /srv 96% used on {name}"]
    phone.do(disks, srv=90, x=1)
    assert phone.titles() == [f"Warning: Disk /srv 90% used on {name}"]


def test_gate_files_that_differ_again(phone, server):
    hid, name = server

    def state(value):
        phone.do(engine._store_access, hid, {"mode": "gate", "tier": "manage", "version": "x", "state": value})
        phone.now += 10 * 60
        return phone.titles()

    assert state("current") == []
    for _ in range(2):  # after an update of the gate
        assert state("modified") == [f"NovaShield gate on {name} was modified"] and state("modified") == []
        assert state("current") == []
    phone.wants("low")
    assert state("modified") == [f"NovaShield gate on {name} was modified"] and state("current") == [f"NovaShield gate on {name} is intact again"]
    state("modified")
    assert state("outdated") == []  # a new NovaShield version: nobody knows yet


def test_less_severe_than_it_was_is_no_news(phone):
    for severity, level in (("medium", "warn"), ("critical", "crit"), ("high", "warn"), ("critical", "crit")):
        phone.tell("attack_detected", severity, f"Distributed scraper on web1 ({level})", key=f"botnet:1:{level}")
        phone.now += 600
    assert phone.titles() == ["Distributed scraper on web1 (crit)"]  # the medium one waits for the summary


def test_a_website_that_fails_again(phone, monkeypatch):
    with session_scope() as db:
        m = Monitor(name="shop", kind="tcp", target="192.0.2.9:443", interval_s=60, timeout_s=5)
        db.add(m)
        db.flush()
        mid = m.id
    answers = []

    async def check_tcp(target, timeout):
        return (True, 5, None, "") if answers.pop(0) else (False, None, None, "timeout")

    monkeypatch.setattr(monitors, "check_tcp", check_tcp)
    for ok in (True, False, False, True, False, False, False):
        answers.append(ok)
        phone.do(monitors.run_check, mid)
        phone.now += 60
    assert phone.titles() == ["shop is DOWN"] * 2
    with session_scope() as db:
        db.delete(db.get(Monitor, mid))


def _stream_lost(hid):
    w = realtime.Watcher(hid)
    w.last_error = "connection reset"
    w._report_lost()


def test_one_message_when_a_server_is_gone(phone, server):
    """The live stream breaks first; the next probe tells that the whole server is down."""
    hid, name = server
    phone.do(_stream_lost, hid)
    phone.later(4, step=1)
    phone.do(engine._mark_offline, hid, "timeout")
    phone.later(180)
    assert phone.titles() == [f"{name} is unreachable"]


def test_a_lost_stream_of_a_server_that_answers(phone, server):
    hid, name = server
    phone.do(_stream_lost, hid)
    phone.later(10, step=1)
    assert phone.titles() == [f"Live monitoring of {name} lost"]


def test_a_stream_that_is_back_soon_is_no_message(phone, server):
    from novashield import notify

    hid, _ = server
    phone.wants("low")
    phone.do(_stream_lost, hid)
    phone.later(2, step=1)
    phone.tell("host_up", "low", "Live monitoring is back", key=f"stream-back:{hid}:1")
    phone.later(60)
    assert phone.titles() == [] and not notify._lastings[f"stream:{hid}"].open


@pytest.mark.parametrize("length", range(20, 32, 2))
def test_a_stream_that_follows_its_server_is_no_message(phone, server, length):
    """The live stream tries again every five minutes: the server is back before it."""
    hid, name = server
    phone.do(_stream_lost, hid)
    phone.later(3, step=1)
    phone.do(engine._mark_offline, hid, "timeout")
    phone.later(length, step=1)
    phone.tell("host_up", "low", f"{name} is reachable again", key=f"up:{hid}")
    phone.later(5, step=1)
    phone.tell("host_up", "low", "Live monitoring is back", key=f"stream-back:{hid}:1")
    phone.later(30, step=1)
    assert phone.titles() == [f"{name} is unreachable"]
    phone.do(engine._mark_offline, hid, "timeout")
    phone.do(_stream_lost, hid)
    phone.titles()
    phone.later(10, step=1)
    phone.tell("host_up", "low", f"{name} is reachable again", key=f"up:{hid}")
    phone.later(10, step=1)
    assert phone.titles() == [f"Live monitoring of {name} lost"]  # it did not follow


def test_both_messages_about_a_stream_name_the_server(monkeypatch, server):
    hid, name = server
    sent = []
    w = realtime.Watcher(hid)
    w.lost_reported = True

    async def opened(*a):
        return object()

    async def follow(*a):
        raise asyncio.CancelledError

    monkeypatch.setattr(realtime, "notify", lambda event, sev, title, *a, host="", **k: sent.append((title, host)))
    monkeypatch.setattr(engine, "open_host", opened)
    monkeypatch.setattr(w, "_stream", follow)
    asyncio.run(w._run())
    w._report_lost()
    assert sent == [(f"Live monitoring of {name} is back", name), (f"Live monitoring of {name} lost", name)]


def test_which_messages_are_about_something_that_lasts():
    from novashield.notify import _about

    assert _about("down:3") == _about("down:3") == ("down:3", True) and _about("up:3") == ("down:3", False)
    assert _about("stream-lost:3") == ("stream:3", True) and _about("stream-back:3:2999") == ("stream:3", False)
    assert _about("alarm:3:disk:/a:b:crit") == ("alarm:3:disk:/a:b", True) and _about("alarm:3:disk:/a:b:ok") == ("alarm:3:disk:/a:b", False)
    assert _about("health:3:HLT-012:crit") == ("health:3:HLT-012", True) and _about("health:3:1800000000") is None
    assert _about("mon:7:down") == ("mon:7", True) and _about("mon:7:up") == ("mon:7", False)
    assert _about(None) is None and _about("login:3:192.0.2.1") is None and _about("acct:3:new user: name=eve") is None


def test_nothing_is_kept_about_what_is_long_over(phone, server):
    from novashield import notify

    hid, _ = server
    phone.do(engine._mark_offline, hid, "timeout")
    phone.do(_up, hid)
    phone.later(25 * 60, step=60)
    assert notify._lastings == {}
    change(hid, status="online")


def test_messages_from_other_threads(phone, server):
    hid, name = server

    async def go():
        await asyncio.to_thread(engine._mark_offline, hid, "timeout")
        await asyncio.sleep(0.05)

    phone.do(go)
    assert phone.titles() == [f"{name} is unreachable"]
