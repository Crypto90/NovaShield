# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Health problems without a level (read-only root, out of memory): the probe or scan that sees one first tells it, once, and
every time it begins again."""
import pytest
from sqlalchemy import null

from novashield import engine, findings
from novashield.db import session_scope
from novashield.models import Finding, RiskAcceptance
from phone_helpers import phone  # noqa: F401
from scan_helpers import Server, add_host, change, connect, host, report


class Web:
    """A server whose report a test writes by hand, looked at every few minutes."""

    def __init__(self, monkeypatch, phone):
        self.phone, self.server, self.health, self.disk = phone, Server(), {"rootfs_opts": "rw,relatime", "oom_24h": "0"}, 40
        connect(monkeypatch, self.server)
        self.id = add_host("web", status="online")
        self.name = host(self.id).name
        self.look("scan")  # (what is wrong at the first scan is one message: test_first_scan_message.py)

    def look(self, what="probe", minutes=5) -> list[str]:
        """The messages of one probe or scan, without the name of the server."""
        extra = "\n".join(["mem_MemAvailable=2000000", *(f"{k}={v}" for k, v in self.health.items())])
        self.server.collector = report(extra="@@NS:sshd\npermitrootlogin no\n").replace("mem_MemAvailable=2000000", extra).replace("60 40% /", f"60 {self.disk}% /")
        self.phone.do({"probe": engine.probe_host, "scan": engine.scan_host}[what], self.id)
        self.phone.later(minutes)
        got = [f"{n.severity}: {n.title.replace(' on ' + self.name, '')}" for _, n in self.phone.got]
        self.phone.got.clear()
        return got


@pytest.fixture()
def web(monkeypatch, phone):  # noqa: F811
    yield Web(monkeypatch, phone)
    with session_scope() as db:
        db.query(RiskAcceptance).delete()


RO, RW = {"rootfs_opts": "ro,relatime"}, {"rootfs_opts": "rw,relatime"}
READ_ONLY, OUT_OF_MEMORY = "critical: Root filesystem read-only", "high: Out-of-memory kills (24h)"


@pytest.mark.parametrize("first,then", [("probe", "scan"), ("scan", "probe")])
@pytest.mark.parametrize("bad,good,told", [(RO, RW, READ_ONLY), ({"oom_24h": "3"}, {"oom_24h": "0"}, OUT_OF_MEMORY)])
def test_every_beginning_is_told_once(web, bad, good, told, first, then):
    assert web.look() == web.look("scan") == []
    for _ in range(2):  # the second time within the hour
        web.health.update(bad)
        assert web.look(first) == [told] and web.look(then) == web.look() == []
        web.health.update(good)
        assert web.look(first) == web.look(then) == []
    web.health.update(bad)
    assert web.look() == [f"{told} - this keeps changing"]
    got = [t for _ in range(100) for t in web.look()]  # and then it stays
    assert got == [told]


def test_the_end_is_told_who_wants_to_hear_it(web):
    web.phone.wants("low")
    web.health.update(RO)
    assert web.look() == [READ_ONLY]
    web.health.update(RW)
    assert web.look() == ["low: Recovered: Root filesystem read-only"] and web.look("scan") == []


def test_one_problem_does_not_hide_another(web):
    web.disk = 97
    assert web.look() == ["high: CRITICAL: Disk / 97% used"]
    web.health["oom_24h"] = "2"
    assert web.look() == [OUT_OF_MEMORY]
    for _ in range(2):
        web.health.update(RO)
        assert web.look() == [READ_ONLY]
        web.health.update(RW)
        assert web.look() == []


def test_after_a_restart_nothing_is_repeated(web, monkeypatch):
    from novashield import notify

    web.health.update(RO)
    assert web.look() == [READ_ONLY]
    for store in ("_recent", "_lastings"):
        monkeypatch.setattr(notify, store, {})
    assert web.look() == web.look("scan") == []


def test_a_report_without_the_answer_says_nothing(web):
    web.health.update(RO)
    assert web.look() == [READ_ONLY]
    del web.health["rootfs_opts"]
    web.phone.wants("low")
    assert web.look() == []
    web.health.update(RO)
    assert web.look() == []


def test_an_accepted_problem_is_silent(web):
    web.health.update(RO)
    assert web.look("scan") == [READ_ONLY] and host(web.id).health_status == "critical"
    with session_scope() as db:
        assert findings.accept(db, "HLT-012", web.id, None, "a live system", "boss", None)
    web.phone.wants("low")
    for _ in range(3):
        assert web.look() == [] and host(web.id).health_status == "healthy"
        assert web.look("scan", 90) == [] and host(web.id).health_status == "healthy"
    with session_scope() as db:
        db.query(RiskAcceptance).delete()
    assert web.look() == [READ_ONLY]


def test_a_problem_accepted_with_an_older_version_stays_silent(web):
    web.health.update(RO)
    web.look("scan")
    with session_scope() as db:
        db.query(Finding).filter(Finding.host_id == web.id).update({"items": null()})
        db.add(RiskAcceptance(check_id="HLT-012", host_id=web.id, reason="a live system", created_by="boss"))
    change(web.id, alarm_state={}, health_status="healthy")
    web.phone.wants("low")
    for what in ("probe", "scan", "probe"):  # a probe is the first to look after the update
        assert web.look(what, 90) == [] and host(web.id).health_status == "healthy"


def test_probe_and_scan_judge_a_disk_without_alarm_alike(web):
    change(web.id, options={"disk_alarms": {"/": {"mode": "off"}}})
    web.disk = 99
    for what in ("scan", "probe", "scan"):
        assert web.look(what) == [] and host(web.id).health_status == "healthy"


def test_smaller_problems_are_told_when_they_add_up(web):
    web.health.update(failed_units="a.service", dstate="4")
    assert web.look() == []
    web.health["zombies"] = "9"
    for _ in range(2):
        web.health["mem_MemAvailable"] = "100000"
        assert web.look() == ["medium: Several health problems"]
        assert web.look("scan") == web.look() == []
        web.health["mem_MemAvailable"] = "2000000"
        web.health["zombies"] = "0"
        assert web.look() == []
