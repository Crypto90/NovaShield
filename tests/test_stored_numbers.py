# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Numbers of servers are finite wherever they are stored, so every page that shows them can be delivered."""
import asyncio
import json
import time
from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from novashield import alarms, engine, migrations, realtime
from novashield.api import agent_routes
from novashield.crypto import hash_password
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import HealthSample, Scan, Setting, ThreatEvent, ThreatIP, User, utcnow
from novashield.values import MAX_DEPTH, MAX_INT, clean, number
from scan_helpers import Server, add_host, connect, host, notes, report, scans

INF, NAN = float("inf"), float("nan")


def _pages(*paths: str) -> list[int]:
    with session_scope() as db:
        if not db.query(User).filter(User.username == "page-viewer").count():
            db.add(User(username="page-viewer", password_hash=hash_password("correct horse battery"), role="viewer"))
    with TestClient(create_app(), base_url="https://testserver", raise_server_exceptions=False) as c:
        assert c.post("/api/auth/login", headers={"X-NovaShield": "1"},
                      json={"username": "page-viewer", "password": "correct horse battery"}).status_code == 200
        return [c.get(p).status_code for p in paths]


def test_values_are_made_storable():
    assert clean({"a": [1.5, NAN, -INF, 7, 10**400, True, None, "ok"], "b\ud800": "x\udfff"}) == {
        "a": [1.5, None, None, 7, MAX_INT, True, None, "ok"], "b?": "x?"}
    assert number("12.5", 0, 100) == 12.5 and number(12, 0, 100) == 12 and type(number(12, 0, 100)) is int
    assert [number(v, 0, 100) for v in (NAN, INF, "1e999", "abc", None, -1, 101, 10**400, [], {})] == [0] * 10
    nested: list = []
    for _ in range(2000):
        nested = [nested]
    assert json.dumps(clean({"a": nested, "b": [[1]]})) == '{"a": ' + "[" * (MAX_DEPTH - 1) + "null" + "]" * (MAX_DEPTH - 1) + ', "b": [[1]]}'


def test_values_are_changed_in_place():
    data = {"a": [[1.5, NAN], {"b": [INF]}], "c\udfff": [{}], "t": (1, NAN)}
    inner, named = data["a"][0], data["c\udfff"]
    assert clean(data) is data and data["a"][0] is inner and data["c?"] is named
    assert data == {"a": [[1.5, None], {"b": [None]}], "c?": [{}], "t": [1, None]}


def test_a_report_with_numbers_that_are_none(monkeypatch):
    notes(monkeypatch)
    hid = add_host("numbers")
    connect(monkeypatch, Server(report(uptime="nan", loadavg="inf nan 1e999", nproc="9" * 30)))
    asyncio.run(engine.probe_host(hid))
    asyncio.run(engine.scan_host(hid))
    h = host(hid)
    assert h.facts["uptime_s"] == 0 and h.facts["health_now"]["load1"] is None and 1 <= h.facts["health_now"]["nproc"] <= MAX_INT
    assert _pages("/api/hosts", f"/api/hosts/{hid}", f"/api/hosts/{hid}/health", "/api/dashboard") == [200] * 4


def test_values_stored_earlier_are_brought_into_shape():
    hid = add_host("stored", facts={"uptime_s": NAN, "health_now": {"load1": INF, "nproc": 2}, "hostname": "x"}, log_cursors={"win": INF, "ssh": 5.0},
                   alarm_state={"load": {"level": "crit", "value": INF}, "mem": {"level": "warn", "value": 91.5}})
    with session_scope() as db:
        db.add_all([Scan(host_id=hid, status="done", facts={"health": {"load1": INF}}, summary={"duration_s": NAN}),
                    HealthSample(host_id=hid, load1=INF, mem_pct=50.0), HealthSample(host_id=hid, load1=0.5)])
        db.get(Setting, migrations.KEY).value = 2  # as the version before stored it
    pages = ("/api/hosts", f"/api/hosts/{hid}", f"/api/hosts/{hid}/health", "/api/dashboard")
    assert _pages(*pages) == [200] * 4  # the start of NovaShield brings the database up to date
    h = host(hid)
    assert h.facts == {"uptime_s": None, "health_now": {"load1": None, "nproc": 2}, "hostname": "x"}
    assert h.log_cursors == {"win": None, "ssh": 5.0} and h.alarm_state == {"mem": {"level": "warn", "value": 91.5}}
    with session_scope() as db:
        s = db.query(Scan).filter(Scan.host_id == hid).one()
        json.dumps([s.facts, s.summary], allow_nan=False)
        assert sorted(((x.load1, x.mem_pct) for x in db.query(HealthSample).filter(HealthSample.host_id == hid)), key=str) == [(0.5, None), (None, 50.0)]
        assert db.get(Setting, migrations.KEY).value >= 3


def test_stored_log_positions_ahead_of_the_clock_start_over(monkeypatch):
    """More than a day ahead, that is; the position of a Windows server is its own time and stays."""
    notes(monkeypatch)
    now, far = time.time(), 29348006400.0
    hid = add_host("positions", log_cursors={"ssh": far, "web": far, "waf": far, "app": far, "auto": {"reboot": 5.0}, "login_ips": ["192.0.2.3"]})
    other = add_host("positions-near", log_cursors={"ssh": now - 60, "web": now + 3600, "app": 0})
    win = add_host("positions-win", kind="windows", log_cursors={"win": far})
    with session_scope() as db:
        db.get(Setting, migrations.KEY).value = 2
        migrations.run(db)
    assert host(hid).log_cursors == {"ssh": 0, "web": 0, "waf": 0, "app": 0, "auto": {"reboot": 5.0}, "login_ips": ["192.0.2.3"]}
    assert host(other).log_cursors == {"ssh": now - 60, "web": now + 3600, "app": 0}
    assert host(win).log_cursors == {"win": far}  # the server's own time, only sent back to it
    lines = [f"{utcnow():%Y-%m-%dT%H:%M:%S}+00:00 unit sshd[{n}]: Failed password for root from 203.0.113.61 port 1 ssh2" for n in range(2)]
    connect(monkeypatch, Server(report(extra="@@NS:ssh_log\n" + "\n".join(lines) + "\n")))
    asyncio.run(engine.probe_host(hid))
    with session_scope() as db:
        seen = db.query(ThreatIP).filter(ThreatIP.ip == "203.0.113.61").one()
        assert seen.score == 2 and seen.status == "observed"
        db.query(ThreatEvent).filter(ThreatEvent.host_id == hid).delete()
        db.delete(seen)
    assert now - 86400 < host(hid).log_cursors["ssh"] < now + 60


def test_stored_values_that_cannot_be_read_start_empty():
    """The start of NovaShield never depends on what is stored about a server."""
    hid, other = add_host("unreadable", log_cursors={"ssh": 5.0}), add_host("readable", facts={"hostname": "y"})
    with session_scope() as db:
        s = Scan(host_id=hid, status="done", summary={"duration_s": 1})
        db.add(s)
        db.flush()
        db.execute(text("UPDATE hosts SET facts = :v WHERE id = :i"), {"v": '{"hostname":', "i": hid})
        db.execute(text("UPDATE scans SET facts = :v WHERE id = :i"), {"v": '{"a": ' + "[" * 2000 + "]" * 2000 + "}", "i": s.id})
        db.get(Setting, migrations.KEY).value = 2
    assert _pages("/api/hosts", f"/api/hosts/{hid}", "/api/dashboard") == [200] * 3
    assert host(hid).facts == {} and host(hid).log_cursors == {"ssh": 5.0} and host(other).facts == {"hostname": "y"}
    with session_scope() as db:
        s = db.query(Scan).filter(Scan.host_id == hid).one()
        assert len(json.dumps(s.facts)) < 1000 and s.summary == {"duration_s": 1} and s.status == "done"


# --------------------------------------------------------------------------- 10-second metrics

DISK = "|/dev/sda1 40% /"


@pytest.mark.parametrize("line", ["M 1 inf 2 10 20 0" + DISK, "M 1 nan 2 10 20 0" + DISK, "M 1 1 inf 10 20 0" + DISK, f"M 1 1 {'9' * 400} 10 20 0" + DISK,
                                  f"M 1 {'9' * 400} 2 10 20 0" + DISK, "M 1 -1 2 10 20 0" + DISK, "M 1 x 2 10 20 0" + DISK, "M 1 1 2 10 20" + DISK, "M garbage"])
def test_metrics_without_a_usable_load_are_left_out(line):
    assert realtime.parse_metrics(line) is None


def test_metrics_keep_what_was_measured():
    s = realtime.parse_metrics(f"M 1 0.50 0 nan 1e999 {'9' * 400}|/dev/sda1 40% /|/dev/sdb1 {'9' * 400}% /b|/dev/sdc1 nan% /c|/dev/sdd1 -5% /d|/dev/sde1 100% /e")
    assert (s.load1, s.cpu_count, s.cpu_pct, s.mem_pct, s.swap_pct, s.disk_pct) == (0.5, 1, None, None, None, 100)
    assert [(d["mount"], d["pct"]) for d in s.disks] == [("/", 40), ("/e", 100)]
    s = realtime.parse_metrics("M 1 12.25 16 100.2 99.96 -1.0" + DISK)
    assert (s.load1, s.cpu_count, s.cpu_pct, s.mem_pct, s.swap_pct) == (12.25, 16, 100.0, 100.0, None) and type(s.cpu_count) is int


def test_the_pages_of_all_systems_with_unusual_metrics_of_one(monkeypatch):
    sent = notes(monkeypatch, alarms)
    tok, th = agent_routes.new_token()
    hid = add_host("metrics", last_scan_at=utcnow(), options={"agent_token_hash": th, "access": {"mode": "agent", "tier": "monitor"}})
    pages = ("/api/hosts", f"/api/hosts/{hid}", f"/api/hosts/{hid}/live", "/api/dashboard")
    odd = ["M 1 inf 2 10 20 0" + DISK, "M 1 nan 2 10 20 0" + DISK, f"M 1 1 {'9' * 400} 10 20 0" + DISK, f"M 1 1 2 10 20 0|/dev/sda1 {'9' * 400}% /", "M 1 1 2 nan inf 0" + DISK]
    with TestClient(create_app(), base_url="https://testserver") as c:
        for line in odd:
            assert c.post("/api/agent/v1/stream", headers={"Authorization": f"Bearer {tok}"}, content=line + "\n").status_code == 200
    assert _pages(*pages) == [200] * 4
    w = realtime.agent_watcher(hid)
    for _ in range(30):  # the same for longer than an alarm needs
        for s in w.metrics:
            s.ts -= timedelta(minutes=1)
        for line in odd:
            w._metrics(line)
    assert w.metrics and host(hid).alarm_state == {} and sent == [] and _pages(*pages) == [200] * 4
    for _ in range(30):
        for s in w.metrics:
            s.ts -= timedelta(minutes=1)
        w._metrics("M 1 9.00 2 10 20 0" + DISK)
    assert host(hid).alarm_state["load"]["level"] == "crit" and host(hid).alarm_state["load"]["value"] == 4.5
    realtime.forget(hid)
    assert _pages(*pages) == [200] * 4


# --------------------------------------------------------------------------- devices with an API


def test_the_version_text_of_a_device(monkeypatch):
    notes(monkeypatch)
    connect(monkeypatch, Server())
    answers = {"/api/status": r'{"Version": "2.19\ud800"}', "/api/users/me": '{"Role": 2}', "/api/endpoints": "[]", "/api/stacks": "[]"}
    hid = add_host("device", kind="portainer")
    api = engine.integrations.ApiTarget(address="192.0.2.10", port=9443, username="", secret="unit", options={"port": 9443}, transport=httpx.MockTransport(
        lambda r: httpx.Response(200, content=answers.get(r.url.path, "{}").encode(), headers={"content-type": "application/json"})))
    monkeypatch.setattr(engine, "build_api_target", lambda h: api)
    asyncio.run(engine.scan_host(hid))
    assert scans(hid) == [("done", "")] and host(hid).status == "online" and host(hid).facts["os_pretty"].endswith("2.19?")
    assert _pages("/api/hosts", f"/api/hosts/{hid}", "/api/dashboard") == [200] * 3
    assert asyncio.run(engine.test_connection(hid))["uname"].endswith("2.19?")
