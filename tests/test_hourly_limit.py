# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The hourly limit of a channel and the summaries: who gets which part of it, what comes first, and that nothing is lost."""
import asyncio
import logging
import smtplib

import httpx
import pytest

from novashield import honeypot, notify, realtime, traps
from novashield.db import session_scope
from novashield.models import Host, NotificationChannel, TrapHit, utcnow
from novashield.settings_store import all_settings
from phone_helpers import phone  # noqa: F401
from scan_helpers import add_host


def test_less_important_messages_do_not_keep_a_severe_one_back(phone):
    for i in range(30):
        phone.tell("job", "medium", f"Job {i} finished", host=f"srv-{i}")
    assert len(phone.titles()) == 20
    phone.tell("host_down", "high", "web1 is unreachable", host="web1", key="down:1")
    phone.tell("health", "high", "CRITICAL: Disk / 99% used on db1", host="db1", key="alarm:2:disk:/:crit")
    phone.tell("change", "high", "Changes detected on db1", host="db1")
    assert phone.titles() == ["web1 is unreachable", "CRITICAL: Disk / 99% used on db1", "Changes detected on db1"]


def test_one_server_gets_a_quarter(phone):
    for i in range(25):
        phone.tell("account", "high", f"New user account created: u{i} on srv-a", host="srv-a")
    phone.tell("host_down", "high", "srv-b is unreachable", host="srv-b", key="down:2")
    phone.tell("finding", "high", "1 new security issue(s) on srv-b", host="srv-b")
    phone.tell("gate", "high", "Shield change on srv-b was rolled back", host="srv-b")
    got = phone.titles()
    assert sum("srv-a" in t for t in got) == 5 and sum("srv-b" in t for t in got) == 3
    phone.tell("ai", "high", "AI Autopilot: many new accounts on srv-a", host="srv-a")  # it asks for a decision
    assert len(phone.titles()) == 1


def test_critical_alerts_of_one_server_come_together(phone):
    for i in range(400):
        phone.tell("login", "critical", f"Successful SSH login after brute force on srv-a ({i})", host="srv-a", key=f"susp:1:{i}")
    phone.tell("finding", "critical", "1 new security issue(s) on srv-b", host="srv-b")
    got = phone.titles()
    assert len(got) == 6 and got[-1].endswith("srv-b")
    phone.later(10)
    (_, n), = phone.got
    assert n.severity == "critical" and n.title.startswith("395 more alerts") and "+394 more like it" in n.message


def test_what_is_held_back_follows_with_the_most_important_first(phone):
    for i in range(6):
        phone.tell("job", "medium", f"Job {i} finished on web1", host="web1")
    for i in range(6):
        phone.tell("account", "high", f"New user account created: u{i} on web1", host="web1")
    phone.tell("host_down", "high", "web1 is unreachable", host="web1", key="down:1")
    phone.tell("account", "high", "User eve added to privileged group sudo on web1", host="web1")
    phone.titles()
    phone.later(4, step=1)
    assert phone.titles() == []
    phone.later(2, step=1)
    (_, n), = phone.got
    lines = n.message.split("\n")
    assert n.severity == "high" and n.title == "4 more alerts, first: New user account created: u5 on web1"
    assert lines == ["- [high] New user account created: u5 on web1", "- [high] web1 is unreachable",
                     "- [high] User eve added to privileged group sudo on web1", "- [medium] Job 5 finished on web1"]
    phone.titles()
    phone.later(180)
    assert phone.titles() == [] and not notify._held.get(phone.id)


def test_a_single_one_follows_as_it_is(phone):
    for i in range(6):
        phone.tell("job", "medium", f"Job {i} finished on web1", host="web1", message=f"output {i}")
    phone.titles()
    phone.later(50)
    assert phone.titles() == []
    phone.later(15)
    (_, n), = phone.got
    assert n.title == "Job 5 finished on web1" and n.message == "(sent 60 min late)\noutput 5"


def test_over_before_it_was_told(phone):
    phone.wants("low")
    for i in range(5):
        phone.tell("account", "high", f"New user account created: u{i} on web1", host="web1")
    phone.tell("host_down", "high", "web1 is unreachable", host="web1", key="down:1")
    phone.tell("health", "high", "CRITICAL: Memory 98% on web1", host="web1", key="alarm:1:mem:crit")
    phone.titles()
    phone.now += 60
    phone.tell("host_up", "low", "web1 is reachable again", host="web1", key="up:1")
    assert phone.titles() == []  # nobody has heard that it was gone
    phone.later(10)
    (_, n), = phone.got
    assert n.message == "- [high] CRITICAL: Memory 98% on web1\n- [high] web1 is unreachable - over by now"
    assert n.title == "2 more alerts, first: CRITICAL: Memory 98% on web1"


@pytest.mark.parametrize("disk,title,severity", [("", "3 more alerts, all over by now", "medium"), ("medium", "4 more alerts, first: Disk / 91% used on db1", "medium"),
                                                 ("critical", "4 more alerts, first: Disk / 91% used on db1", "critical")])
def test_the_title_names_what_still_goes_on(phone, disk, title, severity):
    """The service was away for a while. The list goes by severity, the title and the severity of the message by what is not over."""
    phone.refuse = notify.DeliveryError(401, "invalid token")
    for i, name in enumerate(("db1", "web1", "mail1")):
        phone.tell("host_down", "high", f"{name} is unreachable", host=name, key=f"down:{i}")
        phone.now += 60
    if disk:
        phone.tell("health", disk, "Disk / 91% used on db1", host="db1", key="alarm:0:disk:/:warn")
    for i, name in enumerate(("db1", "web1", "mail1")):
        phone.tell("host_up", "low", f"{name} is reachable again", host=name, key=f"up:{i}")
    phone.refuse = None
    phone.later(70)
    (_, n), = phone.got
    assert (n.title, n.severity) == (title, severity) and n.message.count("over by now") == 3 and n.message.startswith(f"- [{'critical' if disk == 'critical' else 'high'}]")


def test_an_outage_that_is_over_stays_in_a_long_list(phone):
    phone.refuse = notify.DeliveryError(401, "invalid token")
    phone.tell("host_down", "critical", "db1 is unreachable", host="db1", key="down:1")
    for i, word in enumerate("alpha bravo charlie delta echo foxtrot golf hotel india".split()):
        phone.tell("change", "medium", f"{word}: something of this server is not what it was before, look at it", host=f"web{i % 4}", key=f"c:{i}")
    phone.now += 25 * 60
    phone.tell("host_up", "low", "db1 is reachable again (after 25 minutes)", host="db1", key="up:1")
    phone.refuse = None
    phone.later(70)
    (_, n), = phone.got
    assert n.message.startswith("- [critical] db1 is unreachable - over by now\n") and "other kinds: " in n.message
    assert (n.severity, n.title[:33]) == ("medium", "10 more alerts, first: alpha: som")


@pytest.mark.parametrize("wants,more", [("medium", 0), ("low", 1)])
def test_the_title_names_an_outage_not_the_daily_routine(phone, wants, more):
    """The hourly summary of attackers, and that something else is fine again, waits after almost every outage of the line."""
    phone.wants("low")
    phone.tell("host_down", "high", "nas is unreachable", host="nas", key="down:2")
    phone.titles()
    phone.wants(wants)
    phone.refuse = notify.DeliveryError(401, "invalid token")
    phone.tell("host_down", "high", "game1 is unreachable", host="game1", key="down:1")
    for i in range(4):
        phone.tell("attack_blocked", "high", f"Blocked 198.51.100.{i} for 24h", key=f"b{i}")
    phone.later(65)
    phone.tell("host_up", "low", "nas is reachable again", host="nas", key="up:2")
    phone.tell("host_up", "low", "game1 is reachable again", host="game1", key="up:1")
    phone.refuse = None
    phone.later(35)
    (_, n), = phone.got
    assert (n.title, n.severity) == (f"{2 + more} more alerts, first: game1 is unreachable - over by now", "medium")
    assert "Active Shield: 4 attackers blocked" in n.message and ("nas is reachable again" in n.message) is bool(more)


def test_a_long_list_fits_on_a_phone(phone):
    for i in range(60):
        phone.tell("health", "high", f"CRITICAL: Disk /srv/data-{'x' * 60}-{i} on storage", host="storage")
        phone.tell("finding", "high", f"{chr(97 + i % 26)}{chr(97 + i // 26)} new {'long ' * 20}words", host=f"srv-{i}")
    phone.titles()
    phone.later(10)
    (_, n), = phone.got
    n.link = "https://novashield.example.com/#/"
    assert len(n.text()) <= 1024 and "other kinds: " in n.message and "+54 more like it" in n.message


def test_no_limit(phone):
    with session_scope() as db:
        from novashield.settings_store import set_settings

        set_settings(db, {"notify_max_per_hour": 0})
    try:
        for i in range(50):
            phone.tell("job", "medium", f"Job {i}", host="web1")
        assert len(phone.titles()) == 50
    finally:
        with session_scope() as db:
            set_settings(db, {"notify_max_per_hour": 20})


def test_every_channel_has_its_own_limit(phone):
    phone.channel("chat", "high")
    for i in range(6):
        phone.tell("job", "medium", f"Job {i}", host="web1")
    phone.tell("host_down", "high", "web1 is unreachable", host="web1", key="down:1")
    assert [c for c, _ in phone.got] == ["phone"] * 5 + ["phone", "chat"]


def test_what_the_service_refused_comes_when_it_works_again(phone, caplog):
    caplog.set_level(logging.INFO, logger="novashield.notify")
    phone.refuse = notify.DeliveryError(401, "invalid token")
    phone.tell("host_down", "high", "web1 is unreachable", host="web1", key="down:1")
    phone.tell("job", "high", "WAF roll-out stopped")
    phone.later(24 * 60, step=20)
    assert phone.titles() == []
    with session_scope() as db:
        assert "HTTP 401" in db.get(NotificationChannel, phone.id).last_status
    phone.refuse = None
    phone.later(40)
    (_, n), = phone.got
    assert n.title.startswith("2 more alerts") and "web1 is unreachable" in n.message and "WAF roll-out stopped" in n.message
    with session_scope() as db:
        assert db.get(NotificationChannel, phone.id).last_status == "ok"


def test_a_message_the_service_does_not_want_does_not_block_the_others(phone):
    phone.tell("job", "high", "Fine", message="x")
    phone.refuse = notify.DeliveryError(400, "message is not valid")
    phone.tell("finding", "high", "1 new security issue(s) on web1", message="the long text")
    seen = []
    real, phone.refuse = notify.send, None

    async def send(kind, cfg, n):
        seen.append(n)
        if "the long text" in n.message:
            raise notify.DeliveryError(400, "message is not valid")
        await real(kind, cfg, n)

    phone.titles()
    notify.send = send
    try:
        phone.later(60)
    finally:
        notify.send = real
    assert len(seen) == 2 and phone.titles() == ["1 new security issue(s) on web1"]


def test_a_channel_that_is_gone_keeps_nothing(phone, caplog):
    phone.refuse = notify.DeliveryError(401)
    phone.tell("host_down", "high", "web1 is unreachable", host="web1", key="down:1")
    with session_scope() as db:
        db.get(NotificationChannel, phone.id).enabled = False
    phone.later(10)
    assert not notify._held.get(phone.id) and "'web1 is unreachable'" in caplog.records[-1].getMessage()


def test_a_flood_is_counted_not_stored(phone):
    for i in range(notify.MAX_WAITING + 300):
        notify._hold(phone.id, notify.Notification("job", "medium", f"Job {i}", ""))
        if i == 100:
            notify._hold(phone.id, notify.Notification("host_down", "high", "web1 is unreachable", "", "web1"))
    assert len(notify._held[phone.id]) == notify.MAX_WAITING
    phone.later(10)
    (_, n), = phone.got
    assert n.title == f"{notify.MAX_WAITING + 301} more alerts, first: web1 is unreachable"


def test_nothing_is_forgotten_when_novashield_stops(phone):
    for i in range(3):
        phone.tell("attack_blocked", "medium", f"Blocked 198.51.100.{i} for 24h")
    for i in range(7):
        phone.tell("account", "high", f"New user account created: u{i} on web1", host="web1")
    phone.titles()
    phone.do(notify.stop)
    assert sorted(phone.titles()) == ["2 more alerts, first: New user account created: u5 on web1", "Active Shield: 3 attackers blocked in the last 60 min"]


def test_messages_from_threads_are_waited_for_when_novashield_stops(phone, monkeypatch):
    """What the logs say - logins, accounts, blocks - is told by worker threads."""
    send = notify.send

    async def slow(*a):
        await asyncio.sleep(0.05)
        await send(*a)
    monkeypatch.setattr(notify, "send", slow)

    async def stopping():
        await asyncio.to_thread(notify.notify, "login", "high", "SSH login from new address on web1")
        await notify.stop()
        return phone.titles()
    assert phone.loop.run_until_complete(stopping()) == ["SSH login from new address on web1"]


def test_the_promised_end_comes_also_when_novashield_stops_and_the_hour_is_used_up(phone):
    """Two websites keep changing, one more message about each was promised, and all websites together have had their share of the hour."""
    sites = {1: "Shop", 2: "Mail"}
    for n in range(4):
        for i, name in sites.items():
            phone.tell("monitor", "high", f"{name} is DOWN", key=f"mon:{i}:down")
        if n < 3:  # the last time they stay away
            phone.later(5, step=1)
            for i, name in sites.items():
                phone.tell("monitor", "low", f"{name} is back up", key=f"mon:{i}:up")
        phone.later(10, step=1)
    assert [t for t in phone.titles() if "keeps changing" in t]
    phone.do(notify.stop)
    said = "\n".join(n.title + "\n" + n.message for _, n in phone.got)
    assert all(f"{name} is DOWN" in said for name in sites.values()) and not any(notify._held.values())


# --------------------------------------------------------------------------- summaries


def test_a_device_of_the_own_network_is_told_at_once(phone):
    phone.do(honeypot.store, [honeypot.Touch(f"203.0.113.{i}", 2323, "GET /") for i in range(1, 13)] + [honeypot.Touch("192.168.1.50", 2323, "hello")])
    assert phone.titles() == ["Device 192.168.1.50 is probing your network"]
    phone.later(61)
    assert "Active Shield: 12 honeypot hits in the last 60 min" in phone.titles()


def test_floods_are_told_at_once_attackers_together(phone):
    hid = add_host("web", status="online")
    w = realtime.Watcher(hid)
    phone.do(w._process, ["S Jan  1 10:00:00 web kernel: Possible SYN flooding on port 443. Sending cookies.",
                          "S Jan  1 10:00:00 web kernel: nf_conntrack: nf_conntrack: table full, dropping packet"])
    assert len(phone.titles()) == 2
    for hour in range(1, 13):  # it goes on for half a day
        phone.now += 3600
        phone.do(w._process, [f"S Jan  1 {10 + hour}:00:00 web kernel: Possible SYN flooding on port 443. Sending cookies."])
    assert len(phone.titles()) == 2
    phone.tell("attack_detected", "medium", "Attacker 203.0.113.7 crossed the block threshold (monitor mode)")
    assert phone.titles() == []


def test_the_summary_names_the_most_severe_first(phone):
    for i in range(20):
        phone.tell("attack_blocked", "medium", f"Blocked 198.51.100.{i} for 24h")
    phone.tell("attack_blocked", "high", "Blocked 203.0.113.9 for 24h")
    phone.later(61)
    (_, n), = phone.got
    lines = n.message.split("\n")
    assert lines[0] == "- Blocked 203.0.113.9 for 24h" and lines[1] == "- Blocked 198.51.100.0 for 24h" and len(lines) == 9
    assert lines[-1].startswith("... and 13 more")


@pytest.fixture()
def bait():
    hid = add_host("shop", status="online")
    with session_scope() as db:
        b = traps.ensure(db, "web", db.get(Host, hid))
        name = b.username
    yield hid, name
    with session_scope() as db:
        db.query(TrapHit).filter(TrapHit.host_id == hid).delete()


def _requests(hid, name, ips):
    lines = [f'W {ip} - {name} [{utcnow():%d/%b/%Y:%H:%M:%S} +0000] "GET /x HTTP/1.1" 200 9 "-" "curl/8"' for ip in ips]
    realtime.Watcher(hid)._process(lines)


@pytest.mark.parametrize("ips", [[f"2001:db8:1:2::{i:x}" for i in range(1, 301)], [f"198.51.100.{i}" for i in range(1, 101)]], ids=["one network", "many"])
def test_a_login_from_a_website_trap_from_many_addresses(phone, bait, ips):
    hid, name = bait
    phone.do(_requests, hid, name, ips)
    phone.tell("login", "high", "SSH login from new address on db1", host="db1", key="login:9:192.0.2.1")
    first, other = phone.titles()
    assert first.startswith(f"Trap: {ips[0]} used a fake login") and other == "SSH login from new address on db1"
    phone.later(61)
    rest = [t for t in phone.titles() if t.startswith("Trap")]
    with session_scope() as db:
        rows = db.query(TrapHit).filter(TrapHit.host_id == hid, TrapHit.kind == "use").all()
        if ":" in ips[0]:  # one network is one source
            assert rest == [] and len(rows) == 1 and rows[0].count == 300
        else:
            assert rest == ["Traps: fake logins used 99 more times in the last 60 min"] and len(rows) == 100


def test_rows_about_used_logins_are_limited(bait, monkeypatch):
    hid, name = bait
    monkeypatch.setattr(traps, "HIT_DAY_LIMIT", 10)
    with session_scope() as db:
        h, s = db.get(Host, hid), all_settings(db)
        b = traps.index(db)[traps.ensure(db, "web", h).tag]
        for i in range(30):
            traps.report_use(db, b, 0, h, f"198.51.100.{i + 1}", "web login", s)
        rows = db.query(TrapHit).filter(TrapHit.host_id == hid, TrapHit.kind == "use").all()
        assert len(rows) == 10 and sum(r.count for r in rows) == 30


def test_a_bait_login_from_an_address_nobody_blocks(phone, bait):
    """Somebody has to look at it: always told at once."""
    hid, name = bait
    phone.do(_requests, hid, name, ["198.51.100.1"])

    def use(ip):
        with session_scope() as db:
            h = db.get(Host, hid)
            traps.report_use(db, traps.index(db)[traps.ensure(db, "web", h).tag], 0, h, ip, "web login", all_settings(db))

    phone.do(use, "192.168.1.50")
    assert len(phone.titles()) == 2


def test_retries_run_beside_everything_else(phone, monkeypatch):
    """A message that waits for a busy service does not keep the others back."""
    waits = []

    class Aio:
        def __getattr__(self, name):
            async def sleep(s):
                waits.append(s)
                phone.refuse = None
            return sleep if name == "sleep" else getattr(asyncio, name)

    monkeypatch.setattr(notify, "asyncio", Aio())
    phone.refuse = notify.DeliveryError(503)
    phone.tell("host_down", "high", "web1 is unreachable", host="web1", key="down:1")
    assert len(waits) == 1 and phone.titles() == ["web1 is unreachable"] and not notify._held.get(phone.id)


@pytest.mark.parametrize("works_after,late", [(4, "over by now, delivered 13 min late"), (9, "over by now, sent 60 min late")])
def test_over_while_the_service_was_away(phone, monkeypatch, works_after, late):
    """The server is back after a minute, the service later: during the attempts, or after the last one."""
    tries = []

    class Aio:
        def __getattr__(self, name):
            async def sleep(s):
                if s:
                    tries.append(s)
                    phone.now += s
                    if len(tries) == 1:
                        notify._lastings["down:1"].open = False
                    if len(tries) == works_after:
                        phone.refuse = None
                else:
                    await asyncio.sleep(0)
            return sleep if name == "sleep" else getattr(asyncio, name)

    monkeypatch.setattr(notify, "asyncio", Aio())
    monkeypatch.setattr(notify.random, "uniform", lambda a, b: 1)
    phone.refuse = notify.DeliveryError(503)
    began = phone.now
    phone.tell("host_down", "high", "web1 is unreachable", host="web1", key="down:1")
    if works_after > len(tries):
        phone.now, phone.refuse = began + 59 * 60, None
        phone.later(1, step=1)
    (_, n), = phone.got
    assert n.title == "web1 is unreachable" and n.message.startswith(f"({late}")


@pytest.fixture()
def tries(phone, monkeypatch):
    """The waits between two attempts: each lasts until the test ends it."""
    waits = []

    class Aio:
        def __getattr__(self, name):
            async def sleep(seconds):
                if seconds:
                    waits.append(asyncio.get_running_loop().create_future())
                    await waits[-1]
                await asyncio.sleep(0)
            return sleep if name == "sleep" else getattr(asyncio, name)
    monkeypatch.setattr(notify, "asyncio", Aio())
    phone.wants("low")
    return waits


@pytest.mark.parametrize("seconds,remark", [(13 * 60, "over by now, delivered 13 min late"), (59, "over by now"), (1, "over by now")])
def test_nobody_hears_the_end_before_the_beginning(phone, tries, seconds, remark):
    """The line is away as well: the outage is tried again after a while, and what comes in between was told first."""
    phone.refuse = ConnectionError("no route")
    phone.tell("host_down", "high", "db1 is unreachable", "db1", "down:1", message="timed out")
    phone.now, phone.refuse = phone.now + seconds, None  # ... and the line is back
    phone.tell("host_up", "low", "web1 is reachable again", host="web1", key="up:2")
    phone.tell("host_up", "low", "db1 is reachable again", host="db1", key="up:1")
    assert len(tries) == 1 and phone.titles() == ["web1 is reachable again"]
    phone.do(tries[0].set_result, None)
    (_, n), = phone.got
    assert (n.title, n.message) == ("db1 is unreachable", f"({remark} - the first attempt failed)\ntimed out")
    phone.titles()
    phone.tell("host_down", "high", "db1 is unreachable", host="db1", key="down:1")
    phone.tell("host_up", "low", "db1 is reachable again", host="db1", key="up:1")
    assert phone.titles() == ["db1 is unreachable", "db1 is reachable again"]


@pytest.mark.parametrize("attempt", [1, 2])
@pytest.mark.parametrize("arrives", [True, False])
def test_the_end_while_the_beginning_is_being_sent(phone, tries, monkeypatch, attempt, arrives):
    """Nobody knows yet whether it arrives, and it can no longer say that it is over: the end is a message of its own."""
    send = notify.send

    async def slow(kind, cfg, n):
        if n.title == "site is down":
            sent.append(asyncio.get_running_loop().create_future())
            await sent[-1]
        await send(kind, cfg, n)
    sent = []
    monkeypatch.setattr(notify, "send", slow)
    phone.tell("monitor_down", "high", "site is down", key="mon:3:down")
    if attempt == 2:
        phone.do(sent[0].set_exception, ConnectionError("no route"))
        phone.do(tries[0].set_result, None)
    phone.tell("monitor_up", "low", "site is up", key="mon:3:up")
    assert len(sent) == attempt and phone.titles() == ["site is up"]
    if arrives:
        phone.do(sent[-1].set_result, None)
        assert [(n.title, n.message) for _, n in phone.got] == [("site is down", "")]
    else:
        phone.do(sent[-1].set_exception, ConnectionError("no route"))
        phone.do(tries[-1].set_result, None)
        phone.do(sent[-1].set_result, None)
        assert [(n.title, n.message) for _, n in phone.got] == [("site is down", "(over by now - the first attempt failed)")]


@pytest.mark.parametrize("answer,minutes", [(ConnectionError("no route"), 5), (TimeoutError("timed out"), 5), (httpx.ConnectTimeout("no answer"), 5), (notify.DeliveryError(503), 5), (notify.DeliveryError(503, retry_after=600), 10),
                                            (notify.DeliveryError(429), 30)])  # the service is there and asks for less
def test_what_waits_comes_soon_after_the_line_is_back(phone, answer, minutes):
    phone.refuse = notify.DeliveryError(401)
    phone.tell("host_down", "high", "web1 is unreachable", host="web1", key="down:1")
    phone.refuse = answer
    phone.later(47, step=1)  # tried again and again
    phone.refuse = None
    phone.later(min(minutes, 6), step=1)
    assert phone.titles() == ["web1 is unreachable"] * (minutes == 5)
    phone.later(minutes, step=1)
    assert phone.titles() == ["web1 is unreachable"] * (minutes != 5)


@pytest.mark.parametrize("answer", [httpx.ReadTimeout("no answer in time"), smtplib.SMTPServerDisconnected("Connection unexpectedly closed: timed out")])
def test_a_service_that_answers_too_late_does_not_get_it_every_few_minutes(phone, monkeypatch, answer):
    """It may have taken the message: nobody can tell. When it answers in time again, what waits arrives."""
    phone.refuse = notify.DeliveryError(401)
    phone.tell("host_down", "high", "web1 is unreachable", host="web1", key="down:1")
    tries, phone.refuse = [], answer
    deliver = notify._deliver_held
    monkeypatch.setattr(notify, "_deliver_held", lambda cid: (tries.append(phone.now), deliver(cid))[1])
    phone.later(24 * 60, step=1)
    assert 6 <= len(tries) <= 9 and phone.titles() == []
    phone.refuse = None
    phone.later(241, step=1)
    assert phone.titles() == ["web1 is unreachable"]
    phone.refuse = notify.DeliveryError(401)  # that is over: after another outage what waits comes soon again
    phone.tell("host_down", "high", "web2 is unreachable", host="web2", key="down:2")
    phone.refuse = ConnectionError("no route")
    phone.later(47, step=1)
    phone.refuse = None
    phone.later(6, step=1)
    assert phone.titles() == ["web2 is unreachable"]


def test_nothing_that_waits_is_lost_when_its_channel_cannot_be_read(phone, monkeypatch):
    phone.refuse = notify.DeliveryError(401)
    phone.tell("host_down", "high", "web1 is unreachable", host="web1", key="down:1")
    phone.refuse, read = None, notify._decrypt_config

    def fails(ch):
        raise RuntimeError("database is locked")
    monkeypatch.setattr(notify, "_decrypt_config", fails)
    phone.later(20, step=1)
    monkeypatch.setattr(notify, "_decrypt_config", read)
    phone.later(31, step=1)
    assert phone.titles() == ["web1 is unreachable"]


def test_a_new_outage_is_not_over_because_the_last_one_is(phone):
    phone.refuse = notify.DeliveryError(401)
    phone.tell("host_down", "high", "web1 is unreachable", host="web1", key="down:1")
    for minutes, event, title, key in ((5, "host_up", "web1 is reachable again", "up:1"), (5, "host_down", "web1 is unreachable", "down:1")):
        phone.now += minutes * 60
        phone.tell(event, "low" if event == "host_up" else "high", title, host="web1", key=key)
    phone.refuse = None
    phone.later(40)
    (_, n), = phone.got
    assert n.message == "- [high] web1 is unreachable +1 more like it"
