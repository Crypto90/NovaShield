# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What is wrong with a system when it is added is told in one message with its first complete scan, later only what is new."""
import asyncio
from datetime import timedelta

import pytest

from novashield import alarms, engine, realtime, service_alarms, shield
from novashield.db import session_scope
from novashield.models import Host, utcnow
from scan_helpers import Server, add_host, connect, host, report, scans
from test_scanner import SAMPLE

FULL = report().replace("40% /", "97% /").replace("nproc=2\n", "nproc=2\nfailed_units=nginx.service\nsystem_state=degraded\n")


@pytest.fixture
def sent(monkeypatch):
    out = []
    for module in (engine, alarms, service_alarms):
        monkeypatch.setattr(module, "notify", lambda event, sev, title, text="", *a, **k: out.append((event, sev, title, text, k.get("actions"))))
    return out


def test_one_message_for_everything(monkeypatch, sent):
    hid = add_host("added", status="unknown")
    connect(monkeypatch, Server(SAMPLE))
    asyncio.run(engine.scan_host(hid))
    assert scans(hid) == [("done", "")] and len(sent) == 1
    event, sev, title, text, actions = sent[0]
    assert (event, sev) == ("finding", "critical") and "First scan of added" in title and "grade F" in title and "critical" in title
    assert "[critical]" in text.splitlines()[0] and len(text.splitlines()) <= 11 and actions[0]["action"] == "isolate_host"
    sent.clear()
    asyncio.run(engine.scan_host(hid))
    assert [t for e, _, t, _, _ in sent if e != "vulnerability"] == []


def test_health_problems_are_part_of_it(monkeypatch, sent):
    hid = add_host("full", status="unknown")
    connect(monkeypatch, Server(FULL))
    asyncio.run(engine.scan_host(hid))
    assert len(sent) == 1 and sent[0][0] == "health" and "Disk space" in sent[0][3] and "nginx.service" in sent[0][3] and sent[0][4] is None
    assert set(host(hid).alarm_state) == {"disk:/", "services"}  # active alarms from the beginning
    monkeypatch.setattr(service_alarms, "APART_S", 0)
    for _ in range(3):
        asyncio.run(engine.probe_host(hid))
    asyncio.run(engine.scan_host(hid))
    assert len(sent) == 1
    connect(monkeypatch, Server(report(extra="@@NS:restarts\nId=nginx.service\nNRestarts=0\nActiveState=active\n")
                                .replace("nproc=2\n", "nproc=2\nfailed_units=\nsystem_state=running\n")))
    for _ in range(3):
        asyncio.run(engine.probe_host(hid))
    assert sorted(t.split(" on ")[0] for _, _, t, _, _ in sent[1:]) == ["Recovered: Disk /", "Recovered: nginx.service"]


def test_a_read_only_disk_is_part_of_it(monkeypatch, sent):
    hid = add_host("read-only", status="unknown")
    connect(monkeypatch, Server(report().replace("nproc=2\n", "nproc=2\nrootfs_opts=ro,relatime\n")))
    asyncio.run(engine.probe_host(hid))  # probes and the live stream wait for the first scan
    assert sent == [] and not host(hid).alarm_state
    asyncio.run(engine.scan_host(hid))
    assert len(sent) == 1 and "Root filesystem read-only" in sent[0][3] and set(host(hid).alarm_state) == {"health:HLT-012"}
    for look in (engine.probe_host, engine.scan_host):
        asyncio.run(look(hid))
    assert len(sent) == 1


def test_nothing_is_said_when_nothing_is_wrong(monkeypatch, sent):
    hid = add_host("fine", status="unknown")
    connect(monkeypatch, Server(report()))
    asyncio.run(engine.scan_host(hid))
    assert scans(hid) == [("done", "")] and [t for _, sev, t, _, _ in sent if sev in ("critical", "high")] == []


@pytest.mark.parametrize("added", [timedelta(0), timedelta(days=3)])
def test_probes_and_the_stream_wait_for_the_first_scan(monkeypatch, sent, added):
    """However long after it was added the first values come: a push agent may be installed days later."""
    hid = add_host("waiting", status="unknown", created_at=utcnow() - added)
    connect(monkeypatch, Server(FULL))
    asyncio.run(engine.probe_host(hid))
    w = realtime.Watcher(hid)
    w._metrics("M 1 0.1 2 5 40 0|/dev/sda1 97% /")
    assert sent == [] and host(hid).alarm_state == {} and host(hid).last_report_at
    with session_scope() as db:  # there was none for hours, or it was told that scans fail: alarms do not wait any longer
        db.get(Host, hid).scan_told = True
    w._metrics("M 1 0.1 2 5 40 0|/dev/sda1 97% /")
    assert [t.split(" on ")[0] for _, _, t, _, _ in sent] == ["CRITICAL: Disk / 97% used"]


def test_alarms_do_not_wait_longer_than_two_hours(monkeypatch, sent):
    hid = add_host("no-scan", status="unknown")
    connect(monkeypatch, Server(FULL))
    asyncio.run(engine.probe_host(hid))
    for hours, told in ((1.9, []), (2.1, ["CRITICAL: Disk / 97% used"])):
        with session_scope() as db:
            h = db.get(Host, hid)
            shield.set_marks(db, h, {"first_values": h.log_cursors["first_values"] - hours * 3600})
        asyncio.run(engine.probe_host(hid))
        assert [t.split(" on ")[0] for _, _, t, _, _ in sent] == told


def test_a_lasting_health_problem_is_not_told_with_every_scan(monkeypatch, sent):
    hid = add_host("killed", status="online")
    connect(monkeypatch, Server(report()))
    asyncio.run(engine.scan_host(hid))
    sent.clear()
    connect(monkeypatch, Server(report().replace("nproc=2\n", "nproc=2\noom_24h=3\n")))
    for _ in range(4):
        asyncio.run(engine.scan_host(hid))
    assert [e for e, *_ in sent] == ["health"] and "Out-of-memory" in sent[0][2]
