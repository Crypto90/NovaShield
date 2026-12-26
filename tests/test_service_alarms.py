# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Failed services, restart loops and crashing containers are told once, together, and once more when they work again."""
import asyncio
from datetime import timedelta

import pytest

from novashield import engine, notify, service_alarms
from novashield.api.system_routes import build_dashboard
from novashield.db import session_scope
from novashield.models import Host, RiskAcceptance, utcnow
from novashield.settings_store import DEFAULTS
from phone_helpers import phone  # noqa: F401
from scan_helpers import Server, add_host, connect, host, notes, report


@pytest.fixture
def clock(monkeypatch):
    class Clock:
        now = 1_800_000_000.0

        def time(self):
            return self.now
    c = Clock()
    monkeypatch.setattr(service_alarms, "time", c)
    return c


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(service_alarms, "notify", lambda event, sev, title, text="", *a, **k: out.append((sev, title, text)))
    return out


def told(sent: list) -> list[str]:
    out = [t.split(": ", 1)[1].split(" on ")[0] if t.startswith("Recovered") else f"{'!!' if t.startswith('Keeps failing') else '!'}{t.split(': ', 1)[1]}" for _, t, _ in sent]
    sent.clear()
    return out


def look(hid: int, clock, minutes: float = 5, failed=(), restarts=None, containers=None, state=None, tell=True, unread=()) -> dict:
    """The next report, so many minutes later."""
    clock.now += minutes * 60
    facts = {"health": {"failed_units": list(failed), "system_state": ("degraded" if failed else "running") if state is None else state},
             "restarts": [{"unit": u, "restarts": n, "state": s} for u, n, s in restarts or [("cron.service", 0, "active")]]}
    if containers is not None:
        facts["containers"] = {"runtimes": {"docker": "27"}, "containers": containers, "unread": list(unread)}
    with session_scope() as db:
        service_alarms.evaluate(db, db.get(Host, hid), facts, DEFAULTS, tell=tell)
    return host(hid).alarm_state.get("services") or {}


def test_failed_units_are_told_together_and_once(clock, sent):
    hid = add_host("units")
    three = ["nginx.service", "mariadb.service", "postfix.service"]
    assert "level" not in look(hid, clock, failed=three) and told(sent) == []  # one report may be a restart under way
    s = look(hid, clock, failed=three)
    assert s["level"] == "warn" and s["title"] == "Not working: mariadb.service, nginx.service, postfix.service"
    assert sent[0][0] == "medium" and "nginx.service: failed" in sent[0][2] and told(sent) == ["!mariadb.service, nginx.service, postfix.service"]
    for _ in range(300):
        look(hid, clock, failed=three)
    assert told(sent) == []
    look(hid, clock, failed=[*three, "redis.service"])
    look(hid, clock, failed=[*three, "redis.service"])
    assert told(sent) == ["!redis.service"]
    for _ in range(3):
        look(hid, clock, restarts=[(u, 0, "active") for u in [*three, "redis.service"]])
    assert told(sent) == ["mariadb.service, nginx.service, postfix.service and 1 more"]
    assert "level" not in host(hid).alarm_state["services"]


def test_what_was_accepted_as_a_risk_is_no_alarm(clock, sent):
    """A unit or container accepted on the findings page: only another one is told, and nothing is said to work again."""
    hid, a, b = add_host("accepted"), "old-raid.service", "nginx.service"
    crashed = [{"name": "job", "state": "exited", "exit_code": 1, "restart_policy": "always", "restarts": 0}]
    for _ in range(2):
        look(hid, clock, failed=[a], containers=crashed)
    assert told(sent) == ["!job", f"!{a}"]
    now = utcnow()
    with session_scope() as db:
        for check, item in (("HLT-006", a), ("HLT-014", "job")):
            db.add(RiskAcceptance(check_id=check, host_id=hid, reason="known", expires_at=now + timedelta(days=30),
                                  covers={"x": {"severity": "medium", "items": [item], "until": None}}))
    try:
        assert "level" not in look(hid, clock, failed=[a], containers=crashed)
        for _ in range(2):
            s = look(hid, clock, failed=[a, b], containers=crashed)
        assert told(sent) == [f"!{b}"] and s["title"] == f"Not working: {b}"
        look(hid, clock, 60 * 40, containers=[{**crashed[0], "state": "running"}])
        look(hid, clock, 60 * 40)
        assert told(sent) == [b]
    finally:
        with session_scope() as db:
            db.query(RiskAcceptance).delete()


def test_a_scan_and_a_probe_at_the_same_moment_are_one_look(clock, sent):
    hid = add_host("same-moment")
    look(hid, clock, failed=["a.service"])
    look(hid, clock, 0.2, failed=["a.service"])
    assert told(sent) == []


@pytest.mark.parametrize("hours", [1, 3, 24])
def test_a_job_that_fails_every_other_time_is_mentioned_once(clock, sent, hours):
    hid, shown = add_host("timer"), set()
    for hour in range(24 * 7):
        for _ in range(4):
            shown.add((hour // hours % 2, look(hid, clock, 15, failed=["refresh.service"] if hour // hours % 2 else []).get("title")))
    assert told(sent) == ["!refresh.service"]
    assert (1, "Not working: refresh.service") in shown and (0, "Not working: refresh.service") not in shown  # the dashboard shows how it is


def test_a_job_that_succeeds_again(clock, sent):
    hid = add_host("daily")
    for _ in range(2):
        for hour in range(24 * 5):
            look(hid, clock, 60, failed=["backup.service"] if hour < 24 else [])
            assert told(sent) == ({1: ["!backup.service"], 24 + 36: ["backup.service"]}.get(hour, []))


def test_a_service_that_was_repaired_and_fails_again_is_told(clock, sent):
    hid = add_host("again")
    for _ in range(3):
        for _ in range(4):
            look(hid, clock, failed=["nginx.service"])
        assert told(sent) == ["!nginx.service"]
        for _ in range(50):
            look(hid, clock, 60, restarts=[("nginx.service", 0, "active")])
        assert told(sent) == ["nginx.service"]
    for _ in range(4):
        look(hid, clock, failed=["nginx.service"])
    look(hid, clock, restarts=[("nginx.service", 0, "active")])
    assert told(sent) == ["!nginx.service", "nginx.service"]
    for n in range(48):  # the repair did not last: said again three hours after the first message
        assert look(hid, clock, failed=["nginx.service"]).get("title") == ("Not working: nginx.service" if n else None)
        assert told(sent) == (["!nginx.service"] if n == 32 else [])


def test_a_service_that_fails_now_and_then(clock, sent):
    """The third time in a row it is said to keep failing, and the end follows when nothing was wrong with it for a day and a half."""
    hid, said = add_host("now-and-then"), []

    def hours(n: int, failing=lambda h: False) -> None:
        for quarter in range(n * 4):
            bad = failing(quarter // 4)
            s = look(hid, clock, 15, failed=["app.service"] if bad else [], restarts=[("app.service", 0, "failed" if bad else "active"), ("cron.service", 0, "active")])
            said.extend((quarter // 4, t) for t in told(sent))
            shown.add((bad, s.get("title")))
    for _ in range(2):  # and the same again a week after it was repaired
        shown = set()
        hours(7 * 24, lambda h: h % 4 == 0)
        assert said == [(0, "!app.service"), (1, "app.service"), (4, "!app.service"), (5, "app.service"), (8, "!!app.service")]
        assert shown - {(True, None)} == {(True, "Not working: app.service"), (False, None)}  # the dashboard shows how it is
        said.clear()
        hours(7 * 24)
        assert said == [(33, "app.service")]
        said.clear()


@pytest.mark.parametrize("one_in,most", [(2, 5), (3, 5), (4, 5)])
def test_a_container_that_is_unhealthy_now_and_then(clock, sent, one_in, most):
    hid = add_host("sometimes")
    for n in range(4 * 14):  # two weeks of scans
        look(hid, clock, 360, containers=[ctr("db", health="healthy" if n % one_in else "unhealthy")])
    assert len(sent) == most and "again and again" in sent[-1][2] and told(sent)[-1] == "!!db"


def test_what_keeps_failing_is_named_beside_what_is_new(clock, sent):
    hid = add_host("both")
    for n in range(3):
        for bad in (["a.service"] if n < 2 else ["a.service", "b.service"], []):
            for _ in range(2):
                look(hid, clock, 100, failed=bad, restarts=[(u, 0, "failed" if u in bad else "active") for u in ("a.service", "b.service")])
    texts = [x for _, _, x in sent]
    assert told(sent) == ["!a.service", "a.service", "!a.service", "a.service", "!a.service, b.service", "b.service"]
    assert ["again and again" in line for line in texts[4].splitlines()] == [True, False]


def test_no_answer_of_systemctl_says_nothing(clock, sent):
    hid = add_host("busy")
    for _ in range(3):
        look(hid, clock, failed=["a.service"])
    for state in ("", "degraded", "", "degraded"):
        assert look(hid, clock, state=state)["level"] == "warn"
    assert told(sent) == ["!a.service"]


def test_only_restarts_that_are_added_count(clock, sent):
    hid = add_host("loops")
    old = ("old.service", 900, "active")
    for n in range(6):
        look(hid, clock, restarts=[old, ("app.service", 3 + n, "active")])
    s = host(hid).alarm_state["services"]
    assert "unit:old.service" not in s.get("bad", {}) and "restarted 5 times" in sent[0][2] and told(sent) == ["!app.service"]
    for _ in range(10):
        look(hid, clock, restarts=[old, ("app.service", 8, "active")])
    assert told(sent) == []  # quiet for less than an hour
    for _ in range(4):
        look(hid, clock, restarts=[old, ("app.service", 8, "active")])
    assert told(sent) == ["app.service"]
    for n in range(48):  # once in two hours is no loop
        look(hid, clock, 60, restarts=[old, ("app.service", 8 + n // 2, "active")])
    assert told(sent) == []


def test_a_restart_loop_that_comes_back_is_told(clock, sent):
    hid, n = add_host("loops-again"), 0
    for day in range(3):
        for i in range(8):
            n += 3
            look(hid, clock, restarts=[("app.service", n, "activating")])
        assert told(sent) == ["!app.service"]
        for i in range(50 * 4):
            look(hid, clock, 15, restarts=[("app.service", n, "active")])
        assert told(sent) == ["app.service"]


def test_a_restart_loop_that_ends_because_systemd_gives_up(clock, sent):
    hid = add_host("gives-up")
    for n in (0, 4, 9):
        look(hid, clock, restarts=[("app.service", n, "activating")])
    assert told(sent) == ["!app.service"]
    for _ in range(3 * 24 * 12):
        assert look(hid, clock, failed=["app.service"], restarts=[("app.service", 10, "failed")])["title"] == "Not working: app.service"
    assert told(sent) == []  # nothing works again, and nothing new is broken
    look(hid, clock, restarts=[("app.service", 0, "active")])
    assert told(sent) == ["app.service"]


def ctr(name, **kw):
    return {"name": name, "state": "running", "health": "", "restarts": 0, "exit_code": 0, "restart_policy": "unless-stopped", **kw}


def test_a_container_that_crashes_again_is_told(clock, sent):
    hid = add_host("crashes")
    for _ in range(3):
        for _ in range(3):
            s = look(hid, clock, 360, containers=[ctr("db", state="exited", exit_code=1), ctr("web")])
            assert s["title"] == "Not working: db"
        assert told(sent) == ["!db"]
        for _ in range(9):
            assert "title" not in look(hid, clock, 360, containers=[ctr("db"), ctr("web")])
        assert told(sent) == ["db"]


def test_a_container_that_is_not_seen_running_does_not_work_again(clock, sent):
    """Docker answers, but its list does not arrive in time - or the container has just been started."""
    hid, bad = add_host("no-list"), [ctr("db", state="restarting")]
    look(hid, clock, 360, containers=bad)
    assert told(sent) == ["!db"]
    for rows in ([], [ctr("db", health="starting"), ctr("web")], []):
        look(hid, clock, 360, containers=rows)
        look(hid, clock, 360, containers=bad)
    assert told(sent) == []
    for _ in range(8):  # it was removed
        look(hid, clock, 360, containers=[ctr("web")])
    assert told(sent) == ["db"]
    look(hid, clock, 360, containers=[])
    look(hid, clock, 360, containers=[ctr("web", restarts=9)])  # nine more than when the list was complete
    assert told(sent) == ["!web"]


def test_containers_of_a_list_that_is_never_complete(clock, sent):
    hid = add_host("incomplete-list")
    for _ in range(3):
        look(hid, clock, 360, containers=[ctr("db", state="restarting"), ctr("web", health="unhealthy")], unread=["docker"])
    assert told(sent) == ["!db, web"]
    for _ in range(8):
        s = look(hid, clock, 360, containers=[ctr("db")], unread=["docker"])
    assert told(sent) == ["db"] and s["title"] == "Not working: web"  # nobody has seen web work, or knows that it is gone


def test_containers(clock, sent):
    hid = add_host("containers")
    fine = [ctr("web"), ctr("old", restarts=40), ctr("db"), ctr("stopped", state="exited", exit_code=137), ctr("job", state="exited", exit_code=1, restart_policy="no")]
    look(hid, clock, 360, containers=fine)
    look(hid, clock, 360, containers=fine)
    assert told(sent) == []
    bad = [ctr("web", health="unhealthy"), ctr("old", restarts=46), ctr("db", state="restarting"), ctr("proxy", state="exited", exit_code=128)]
    look(hid, clock, 360, containers=bad)
    assert "container proxy: stopped with exit code 128" in sent[0][2] and told(sent) == ["!db, old, proxy and 1 more"]
    look(hid, clock)  # a probe does not list containers
    assert host(hid).alarm_state["services"]["level"] == "warn" and told(sent) == []
    look(hid, clock, 360, containers=[*fine, ctr("proxy")])
    assert told(sent) == ["db, old, proxy and 1 more"]
    assert "level" not in look(hid, clock, 360, containers=[])


def test_what_is_remembered_has_a_limit(clock, sent):
    hid = add_host("many-names")
    for n in range(60):
        s = look(hid, clock, failed=[f"u{n}-{i}.service" for i in range(500)], restarts=[(f"u{n}-{i}.service", 9, "active") for i in range(500)])
        s = look(hid, clock, failed=[f"u{n}-{i}.service" for i in range(500)], restarts=[(f"u{n}-{i}.service", 9, "active") for i in range(500)])
    assert len(s["bad"]) <= 200 and len(s["runs"]) <= 50
    for n in range(60):
        for state in ("failed", "active"):
            for _ in range(2):
                s = look(hid, clock, failed=[f"v{n}-{i}.service" for i in range(50)] if state == "failed" else [], restarts=[(f"v{n}-{i}.service", 0, state) for i in range(50)])
    assert len(s["bad"]) <= 200 and len(s["past"]) <= 300


def test_switched_off_with_the_other_alarms(clock, sent):
    hid = add_host("no-alarms")
    with session_scope() as db:
        for _ in range(3):
            clock.now += 300
            service_alarms.evaluate(db, db.get(Host, hid), {"health": {"failed_units": ["a.service"]}}, {**DEFAULTS, "health_alarms": False})
    assert host(hid).alarm_state == {} and sent == []


def test_a_probe_reports_a_failed_service(monkeypatch, sent):
    """From the collector's text to the message and the dashboard."""
    notes(monkeypatch)
    monkeypatch.setattr(service_alarms, "APART_S", 0)
    hid = add_host("whole-way", status="online", last_scan_at=utcnow(), last_seen=utcnow())
    text = report().replace("nproc=2\n", "nproc=2\nfailed_units=nginx.service mariadb.service \nsystem_state=degraded\n")
    connect(monkeypatch, Server(text))
    for _ in range(3):
        asyncio.run(engine.probe_host(hid))
    assert host(hid).health_status == "healthy" and told(sent) == ["!mariadb.service, nginx.service"]
    with session_scope() as db:
        assert [a["title"] for a in build_dashboard(db)["alarms"] if a["host_id"] == hid] == ["Not working: mariadb.service, nginx.service"]
    connect(monkeypatch, Server(report(extra="@@NS:restarts\nId=nginx.service\nNRestarts=0\nActiveState=active\n\nId=mariadb.service\nNRestarts=0\nActiveState=active\n")
                                .replace("nproc=2\n", "nproc=2\nfailed_units=\nsystem_state=running\n")))
    for _ in range(3):
        asyncio.run(engine.probe_host(hid))
    assert told(sent) == ["mariadb.service, nginx.service"]


def test_what_recovers_is_told_next_to_what_fails(phone, monkeypatch):
    """Both messages of one report arrive: the second is no repetition of the first."""
    monkeypatch.setattr(service_alarms, "time", notify.time)
    phone.wants("info")
    hid = add_host("both", status="online")

    def seen(*failed):
        def go():
            with session_scope() as db:
                service_alarms.evaluate(db, db.get(Host, hid), {"health": {"failed_units": list(failed), "system_state": "running"}, "restarts": [
                    {"unit": u, "restarts": 0, "state": "failed" if u in failed else "active"} for u in ("app.service", "nginx.service")]}, DEFAULTS)
        phone.do(go)
        phone.later(5)
        return [t.split(" on ")[0] for t in phone.titles()]
    got = [seen(*failed) for failed in (["nginx.service"], ["nginx.service"], ["nginx.service", "app.service"], ["app.service"], [])]
    assert got == [[], ["Not working"], [], ["Not working", "Recovered: nginx.service"], ["Recovered: app.service"]]
