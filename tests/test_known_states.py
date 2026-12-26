# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What is known and has not changed is not repeated: attackers in monitor mode, a certificate that runs out, a used-up AI limit."""
from datetime import timedelta

import pytest

from novashield import ai, monitors, shield
from novashield.db import session_scope
from novashield.models import Monitor, Setting, ThreatIP, utcnow
from phone_helpers import phone  # noqa: F401

SETTINGS = {"shield_mode": "monitor", "shield_threshold": 20, "shield_score_decay_hours": 24, "shield_ban_hours": [24, 168, 720]}


@pytest.fixture()
def attackers(phone):  # noqa: F811
    with session_scope() as db:
        db.query(ThreatIP).delete()
    phone.start = utcnow()
    phone.zero = phone.now

    def at():
        return phone.start + timedelta(seconds=phone.now - phone.zero)

    def seen(ip, score):
        with session_scope() as db:
            t = db.query(ThreatIP).filter(ThreatIP.ip == ip).first()
            if t is None:
                t = ThreatIP(ip=ip, score=0, status="observed", kinds={"ssh_failed": 9}, host_ids=[1], last_seen=at(), note="")
                db.add(t)
            shield.credit(t, 1, score, at(), at(), 24)

    def look(ips=None, **kw):
        def run():
            with session_scope() as db:
                return [t.ip for t in shield.evaluate(db, {**SETTINGS, **kw}, ips, now=at())]
        return phone.do(run)

    def days(n, each=lambda h: None, step=60):
        for m in range(0, int(n * 1440), step):
            each(m // 60)
            look()
            phone.later(step, step=step)
        return [t for t in phone.titles() if "attackers" in t]

    phone.seen, phone.look, phone.days = seen, look, days
    yield phone
    with session_scope() as db:
        db.query(ThreatIP).delete()


def test_an_attacker_is_reported_once(attackers):
    p = attackers
    p.seen("203.0.113.9", 640)
    p.look(["203.0.113.9"])
    assert p.days(7) == ["Active Shield: 1 attackers crossed the block threshold in the last 60 min"]


def test_one_that_goes_on_for_days_is_reported_once(attackers):
    p = attackers

    def more(hour):
        p.seen("203.0.113.9", 5)
        p.look(["203.0.113.9"])

    assert len(p.days(6, more)) == 1


def test_one_that_comes_back_is_reported_again(attackers):
    p = attackers
    p.seen("203.0.113.9", 30)
    assert len(p.days(5)) == 1
    p.seen("203.0.113.9", 30)
    assert len(p.days(5)) == 1


def test_new_ones_are_named(attackers):
    p = attackers
    for i in range(30):
        p.seen(f"198.51.100.{i}", 600)
    assert p.days(1) == ["Active Shield: 30 attackers crossed the block threshold in the last 60 min"]
    p.seen("203.0.113.9", 25)
    p.look()
    p.later(61)
    (_, n), = p.got
    assert n.title.startswith("Active Shield: 1 attackers") and "203.0.113.9" in n.message


def test_the_report_does_not_keep_an_attacker_from_being_blocked(attackers):
    p = attackers
    p.seen("203.0.113.9", 640)
    p.look()
    assert p.look(shield_mode="protect") == ["203.0.113.9"]


def test_after_a_restart_nothing_is_repeated(attackers, monkeypatch):
    p = attackers
    p.seen("203.0.113.9", 640)
    p.look()
    p.later(61)
    p.titles()
    from novashield import notify

    for store in ("_recent", "_summary", "_summary_since"):
        monkeypatch.setattr(notify, store, {})
    if hasattr(shield, "_reported"):
        shield._reported.clear()
    assert p.days(1) == []


def test_another_program_or_disk_is_news(phone):  # noqa: F811
    from novashield import realtime
    from scan_helpers import add_host

    w, start = realtime.Watcher(add_host("kern", status="online")), phone.now

    def lines(hour, *texts):
        phone.now = start + hour * 3600
        phone.do(w._process, [f"S Jan  1 10:00:00 web kernel: {t}" for t in texts])
        return [t.rpartition(" on ")[0] for t in phone.titles()]

    def killed(hour, name):
        return lines(hour, f"Out of memory: Killed process 11 ({name}) total-vm:1kB")

    assert [killed(h, n) for h, n in ((0, "mysqld"), (2, "php-fpm"), (5, "postgres"))] == [[f"OOM killer terminated {n}"] for n in ("mysqld", "php-fpm", "postgres")]
    assert [bool(killed(h, "mysqld")) for h in (6, 8, 12, 24, 30, 46)] == [True, False, True, False, True, False]  # the same one: less and less often
    assert lines(100, *(f"I/O error, dev {d}, sector 1" for d in ("sda", "sda", "sdb"))) == ["Disk / filesystem errors (sda)", "Disk / filesystem errors (sdb)"]
    assert lines(102, "blk_update_request: I/O error, dev sdb, sector 1", "EXT4-fs error (device nvme0n1p2): bad entry") == \
        ["Disk / filesystem errors (sdb)", "Disk / filesystem errors (nvme0)"]
    many = lines(200, *(f"Out of memory: Killed process 1 (worker-{i}) total-vm:1kB" for i in range(realtime.MAX_ALERTS + 5)))
    assert len(many) == 5  # its share of the hour; the others follow in one message
    phone.later(10)
    (_, n), = phone.got
    assert n.title.startswith("6 more alerts") and "OOM killer terminated worker-5" in n.message


def test_a_certificate_that_runs_out(phone, monkeypatch):  # noqa: F811
    days = iter([20, 15, 13, 13, 12, 9, 8, 6, 6, 5, 4, 3, 2, 2, 1, 1, 0, 89, 88])

    async def left(target):
        return next(days)

    async def fine(*a):
        return True, 5, 200, ""

    monkeypatch.setattr(monitors, "_cert_days", left)
    monkeypatch.setattr(monitors, "check_http", fine)
    with session_scope() as db:
        m = Monitor(name="shop", kind="http", target="https://shop.example.com/", interval_s=60, timeout_s=5)
        db.add(m)
        db.flush()
        mid = m.id
    for _ in range(19):
        with session_scope() as db:
            db.get(Monitor, mid).cert_checked = None
        phone.do(monitors.run_check, mid)
        phone.now += 12 * 3600
    assert phone.titles() == [f"Certificate of shop expires in {d} days" for d in (13, 6, 2, 0)]
    with session_scope() as db:
        db.delete(db.get(Monitor, mid))


@pytest.fixture()
def autopilot(phone, monkeypatch):  # noqa: F811
    done = []

    async def triage(event, severity, title, *a):
        done.append(title)

    monkeypatch.setattr(ai, "triage", triage)
    monkeypatch.setattr(ai, "get_config", lambda db: {**ai.DEFAULT_CONFIG, "enabled": True, "autopilot": "advise"})
    monkeypatch.setattr(ai, "_recent_keys", {})
    ai._incident_times.clear()

    def usage(**kw):
        with session_scope() as db:
            db.merge(Setting(key="ai_usage", value={"day": utcnow().strftime("%Y-%m-%d"), "tokens": 0, "incidents": 0, "notified": False, **kw}))

    phone.usage, phone.done = usage, done
    yield phone
    ai._incident_times.clear()
    with session_scope() as db:
        db.delete(db.get(Setting, "ai_usage"))


@pytest.mark.parametrize("used", [{"incidents": 100}, {"tokens": 2_000_000}], ids=["investigations", "tokens"])
def test_a_daily_ai_limit_is_told_once(autopilot, used):
    p = autopilot
    p.usage()
    p.tell("login", "critical", "Login 0", host="web1")
    assert p.done == ["Login 0"] and p.titles() == ["Login 0"]
    p.usage(**used)
    for i in range(1, 5):
        p.tell("login", "critical", f"Login {i}", host="web1")
    assert p.done == ["Login 0"] and [t for t in p.titles() if t.startswith("AI")] == ["AI daily budget reached"]


def test_a_used_up_hour_of_the_ai_is_told_once_a_day(autopilot):
    p = autopilot
    p.usage()
    for hour in range(6):
        ai._incident_times.extend([ai.time.time()] * 50)
        p.tell("login", "critical", f"Login {hour}", host=f"web{hour}")
        ai._incident_times.clear()
        p.now += 3600
    assert [t for t in p.titles() if t.startswith("AI")] == ["AI Autopilot budget reached"] and p.done == []


