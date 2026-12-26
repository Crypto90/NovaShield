# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Uptime monitors, public status page and the weekly report."""
import asyncio
import socket
from datetime import datetime, timedelta

import httpx
import pytest
from sqlalchemy import event, text

from novashield import monitors, report
from novashield.api.system_routes import build_dashboard
from novashield.db import get_engine, session_scope
from novashield.models import Monitor, MonitorDaily, MonitorResult, Setting, ThreatEvent, utcnow


@pytest.fixture()
def alerts(monkeypatch):
    sent = []
    monkeypatch.setattr(monitors, "notify", lambda *a, **k: sent.append((a, k)))
    return sent


def _mon(**kw) -> int:
    with session_scope() as db:
        m = Monitor(**{"name": "shop", "kind": "http", "target": "https://shop.example.test/", "verify_tls": False, **kw})
        db.add(m)
        db.flush()
        return m.id


def test_status_ranges():
    assert monitors.status_ok(200, "200-399") and monitors.status_ok(301, "200-399") and not monitors.status_ok(500, "200-399")
    assert monitors.status_ok(401, "200,401") and not monitors.status_ok(403, "200,401") and monitors.status_ok(204, "bogus,204")


def test_http_monitor_down_after_two_failures_and_recovery(monkeypatch, alerts):
    state = {"code": 200}
    monkeypatch.setattr(monitors, "TRANSPORT", httpx.MockTransport(
        lambda req: httpx.Response(state["code"], text="welcome to the shop - Add to cart")))
    mid = _mon(expect_text="Add to cart")
    assert asyncio.run(monitors.run_check(mid))["ok"] is True
    state["code"] = 503
    r = asyncio.run(monitors.run_check(mid))
    assert r["ok"] is False and r["error"] == "HTTP 503"
    with session_scope() as db:
        assert db.get(Monitor, mid).status == "up"  # one failure is not an outage
    asyncio.run(monitors.run_check(mid))
    with session_scope() as db:
        assert db.get(Monitor, mid).status == "down"
    assert alerts[-1][0][2] == "shop is DOWN"
    state["code"] = 200
    asyncio.run(monitors.run_check(mid))
    assert alerts[-1][0][2] == "shop is back up"
    with session_scope() as db:
        m = db.get(Monitor, mid)
        assert m.status == "up" and m.fails == 0
        assert monitors.uptime(db, mid, utcnow() - timedelta(hours=1)) == 50.0
        day = db.query(MonitorDaily).filter(MonitorDaily.monitor_id == mid).one()
        assert (day.checks, day.ok) == (4, 2)
        assert monitors.daily_bars(db, mid, 3)[-1] == 50.0 and monitors.daily_bars(db, mid, 3)[0] is None
        inc = monitors.incidents(db, mid)
        assert len(inc) == 1 and inc[0]["end"] and inc[0]["error"] == "HTTP 503"
    # missing keyword fails even with HTTP 200
    monkeypatch.setattr(monitors, "TRANSPORT", httpx.MockTransport(lambda req: httpx.Response(200, text="maintenance")))
    assert "keyword" in asyncio.run(monitors.run_check(mid))["error"]


def test_tcp_monitor(alerts):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    mid = _mon(name="game", kind="tcp", target=f"127.0.0.1:{port}")
    assert asyncio.run(monitors.run_check(mid))["ok"] is True
    srv.close()
    r = asyncio.run(monitors.run_check(mid))
    assert r["ok"] is False and r["error"]


def test_monitor_api_status_page_and_report(alerts, monkeypatch):
    from fastapi.testclient import TestClient

    from novashield.main import create_app
    from tests.test_api import H

    monkeypatch.setattr(monitors, "TRANSPORT", httpx.MockTransport(lambda req: httpx.Response(200, text="ok")))
    with TestClient(create_app(), base_url="https://testserver") as c:
        from novashield.api import auth_routes

        if c.get("/api/status").json()["setup_required"]:
            c.post("/api/setup", json={"token": auth_routes.SETUP_STATE["token"], "username": "admin", "password": "Adm1n-Password!"})
        else:
            assert c.post("/api/auth/login", json={"username": "admin", "password": "Adm1n-Password!"}).status_code == 200
        assert c.post("/api/monitors", headers=H, json={"name": "api", "target": "ftp://x"}).status_code == 400
        assert c.post("/api/monitors", headers=H, json={"name": "db", "kind": "tcp", "target": "db.internal"}).status_code == 400
        m = c.post("/api/monitors", headers=H, json={"name": "Public API", "target": "https://api.example.test/health", "public": True}).json()
        c.post("/api/monitors", headers=H, json={"name": "Secret admin", "target": "https://admin.internal.test/"})
        assert c.post(f"/api/monitors/{m['id']}/check", headers=H).json()["ok"] is True
        d = c.get(f"/api/monitors/{m['id']}").json()
        assert d["status"] == "up" and d["uptime_24h"] == 100.0 and len(d["bars90"]) == 90
        assert c.get("/api/public/status").status_code == 404  # disabled by default
        assert c.put("/api/settings", headers=H, json={"status_page_enabled": True, "status_page_title": "Example status"}).status_code == 200
        anon = TestClient(c.app, base_url="https://testserver")
        pub = anon.get("/api/public/status").json()
        assert pub["title"] == "Example status" and [x["name"] for x in pub["monitors"]] == ["Public API"]
        assert "api.example.test" not in str(pub) and "admin" not in str(pub).lower()  # names and uptime only
        assert anon.get("/status").status_code == 200 and anon.get("/api/monitors").status_code == 401
        assert c.patch(f"/api/monitors/{m['id']}", headers=H, json={"interval_s": 10}).status_code == 422
        r = c.get("/api/report?days=7").json()
        assert r["period"]["days"] == 7 and any(x["name"] == "Public API" for x in r["monitors"])
        assert c.post("/api/report/send", headers=H).json()["ok"] is True
        assert c.delete(f"/api/monitors/{m['id']}", headers=H).json()["ok"]


def test_report_render_and_schedule():
    with session_scope() as db:
        r = report.build(db, 7)
        html = report.render_html(r, "https://ns.example/#/report")
        assert "Weekly security report" in html and "https://ns.example/#/report" in html
        assert "attack events" in report.summary_line(r)
        settings = {"report_weekly": True, "report_day": 1, "report_hour": 8}
        monday = datetime(2026, 12, 7, 9, 0)
        db.query(Setting).filter(Setting.key == "_report_last_week").delete()
        assert report.due(db, settings, monday) is True
        assert report.due(db, settings, monday + timedelta(hours=2)) is False  # once per week
        assert report.due(db, settings, datetime(2026, 12, 8, 9, 0)) is False  # wrong weekday
        assert report.due(db, settings, datetime(2026, 12, 14, 7, 0)) is False  # too early
        assert report.due(db, settings, datetime(2026, 12, 14, 8, 30)) is True  # next week
        assert report.due(db, {**settings, "report_weekly": False}, datetime(2026, 12, 21, 9, 0)) is False


def test_retention():
    mid = _mon(name="old")
    with session_scope() as db:
        db.add(MonitorResult(monitor_id=mid, ts=utcnow() - timedelta(days=20), ok=True))
        db.add(MonitorDaily(monitor_id=mid, day="2001-01-01", checks=1, ok=1))
    with session_scope() as db:
        monitors.retention(db)
    with session_scope() as db:
        assert db.query(MonitorResult).filter(MonitorResult.monitor_id == mid).count() == 0
        assert db.query(MonitorDaily).filter(MonitorDaily.monitor_id == mid).count() == 0


def test_attack_numbers_are_read_by_time():
    """However long the history is: only the events of the period are looked at."""
    now, seen = utcnow(), []
    with session_scope() as db:
        db.query(ThreatEvent).delete()
        db.add_all([ThreatEvent(ip=f"203.0.113.{n % 5}", kind="ssh_failed", count=2, ts=now - timedelta(hours=1)) for n in range(20)])
        db.add_all([ThreatEvent(ip=f"203.0.113.{100 + n}", kind="web_scan", count=1, ts=now - timedelta(days=days)) for days in (3, 20) for n in range(10 * days)])

    def statement(conn, cursor, sql, parameters, *rest):
        if "threat_events.ts >= ?" in sql:
            seen.append((sql, parameters))
    with session_scope() as db:
        event.listen(get_engine(), "before_cursor_execute", statement)
        try:
            day, week = build_dashboard(db)["attacks"], report.build(db, 7)["attacks"]
        finally:
            event.remove(get_engine(), "before_cursor_execute", statement)
        assert (day["total_24h"], day["unique_ips_24h"], sum(day["timeline"])) == (40, 5, 40) and (week["events"], week["ips"]) == (70, 35)
        plans = [str(db.connection().exec_driver_sql(f"EXPLAIN QUERY PLAN {sql}", parameters).all()) for sql, parameters in seen]
        assert len(plans) >= 5 and not [p for p in plans if "SCAN threat_events" in p]
        assert db.execute(text("SELECT count(*) FROM threat_events")).scalar() == 250
        db.query(ThreatEvent).delete()


@pytest.mark.parametrize("url,host,name", [("https://[2001:db8::a]:8443/", "2001:db8::a", None), ("https://192.0.2.1/", "192.0.2.1", None), ("https://www.own.example/", "www.own.example", "www.own.example")])
def test_a_certificate_is_checked_for_a_name_only(monkeypatch, url, host, name):
    from novashield.scanner import external

    asked = []
    monkeypatch.setattr(external, "tls_info", lambda *a: asked.append(a[:3]) or {"days_left": 9})
    assert asyncio.run(monitors._cert_days(url)) == 9 and asked[0][0] == host and asked[0][2] == name
