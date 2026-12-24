# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Odd numbers and characters from one server: every page still loads."""
import json
import math

import pytest

from novashield import metrics
from novashield.api.common import SafeJSONResponse, json_safe
from novashield.auth import throttle
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import HealthSample, Host, Scan, ThreatEvent, utcnow
from web_helpers import add_user, browser, drop_user


def test_values_json_cannot_carry():
    data = {"a": float("nan"), "b": [float("inf"), -math.inf, 1.5], "c": "x\ud800y", "d": 10**400, "e": 7, "f": True, "g": None,
            float("nan"): 1, 3: "three", "smile": "\U0001f600"}
    out = json.loads(SafeJSONResponse(data).body)
    assert out == {"a": None, "b": [None, None, 1.5], "c": "x\ufffdy", "d": None, "e": 7, "f": True, "g": None, "nan": 1, "3": "three",
                   "smile": "\U0001f600"}
    assert json.loads(SafeJSONResponse({"n": 10**5000}).body) == {"n": None}
    assert json_safe({"x": (1, 2)}) == {"x": [1, 2]}


@pytest.fixture()
def fleet():
    throttle.clear()
    app = create_app()
    uid = add_user("boss")
    with session_scope() as db:
        good = Host(name="json-good", address="192.0.2.10", kind="linux", status="online", facts={"uptime_s": 5.0})
        odd = Host(name="json-odd", address="192.0.2.11", kind="linux", status="online",
                   facts={"uptime_s": float("nan"), "health_now": {"load": float("inf")}, "note": "\udcff",
                          "websites": ["[odd", "www.example.org"]},
                   alarm_state={"load": {"level": "crit", "title": "Load", "since": "2026-01-01T00:00:00Z", "value": float("inf")}})
        db.add_all([good, odd])
        db.flush()
        ids = good.id, odd.id
        db.add(Scan(host_id=odd.id, status="done", started_at=utcnow(), finished_at=utcnow(),
                    summary={"nproc": 10**400, "uptime_s": "abc", "security_updates": 10**400, "counts": {}}))
        db.add(ThreatEvent(ip="198.51.100.7", host_id=odd.id, kind="waf_block", count=1, ts=utcnow(), sample="GET /odd -> 403 [\u00b2,942100]"))
        db.add(HealthSample(host_id=odd.id, online=True, load1=3.0, cpu_pct=5.0, mem_pct=5.0, disk_pct=5.0))
    yield app, browser(app, uid), ids
    with session_scope() as db:
        for i in ids:
            db.delete(db.get(Host, i))
        db.query(ThreatEvent).filter(ThreatEvent.sample.like("GET /odd%")).delete(synchronize_session=False)
    drop_user("boss")


def test_one_server_does_not_break_the_pages_of_all(fleet):
    app, c, (good, odd) = fleet
    rows = {h["id"]: h for h in c.get("/api/hosts").json()}
    assert rows[good]["facts"]["uptime_s"] == 5.0
    assert rows[odd]["facts"]["uptime_s"] is None and rows[odd]["resources"] is None
    assert [s["name"] for s in c.get("/api/monitors").json()["suggestions"] if s["host_id"] == odd] == ["www.example.org"]
    assert [h["rule"] for h in c.get("/api/waf").json()["hits"] if h["path"] == "/odd"] == [942100]
    for url in ("/api/dashboard", f"/api/hosts/{odd}", f"/api/hosts/{odd}/health", f"/api/hosts/{odd}/live", "/api/fleet",
                "/api/shield/overview", "/api/report", "/api/monitors", "/api/waf", "/api/shield/traps"):
        r = c.get(url)
        assert r.status_code == 200, (url, r.text[:200])
        json.loads(r.content, parse_constant=pytest.fail)
    alarm = next(a for a in c.get("/api/dashboard").json()["alarms"] if a["host_id"] == odd)
    assert alarm["value"] is None and alarm["level"] == "crit"
    assert c.patch(f"/api/hosts/{odd}", json={"enabled": False}).status_code == 200  # and it can be changed
    text = c.get("/api/metrics").text
    assert 'novashield_host_up{host="json-odd",kind="linux"} 1' in text
    assert 'host_security_updates{host="json-odd"' not in text


def test_metrics_skip_what_is_no_number():
    assert metrics._num("7") == "7" and metrics._num(10**400) is None and metrics._num("abc") is None


def test_a_refused_request_body_is_answered(fleet):
    app, c, _ = fleet
    r = c.post("/api/auth/login", content=b'{"username": "\\ud800", "password": NaN}', headers={"content-type": "application/json"})
    assert r.status_code == 422 and r.json()["detail"]
