# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What the WAF only noticed: a list of its own on the page of the WAF, with an example for each application and rule, and no part of the
numbers of attacks."""
import itertools
import time
from datetime import timedelta

import pytest

from novashield import ai, metrics, report, shield
from novashield.api import host_routes, system_routes, waf_routes
from novashield.auth import Principal
from novashield.db import session_scope
from novashield.models import Host, ThreatEvent, ThreatIP, utcnow
from novashield.settings_store import DEFAULTS, all_settings

ME, SETTINGS = Principal(1, "unit", "admin", "session", "192.0.2.3"), {**DEFAULTS, "shield_mode": "protect"}
_ip = itertools.count(150)


@pytest.fixture
def server():
    shield._event_rows.clear()
    with session_scope() as db:
        h = Host(name=f"waf-numbers-{time.time_ns()}", address="192.0.2.96", kind="linux", enabled=True)
        db.add(h)
        db.flush()
        hid = h.id
    yield hid
    with session_scope() as db:
        ips = {ip for ip, in db.query(ThreatEvent.ip).filter(ThreatEvent.host_id == hid)}
        db.query(ThreatEvent).filter(ThreatEvent.host_id == hid).delete()
        db.query(ThreatIP).filter(ThreatIP.ip.in_(ips)).delete()
        db.query(Host).filter(Host.id == hid).delete()
    shield._event_rows.clear()


def address():
    ip = f"203.0.113.{next(_ip)}"
    with session_scope() as db:
        db.query(ThreatIP).filter(ThreatIP.ip == ip).delete()
    return ip


def deliver(hid, ip, *samples, kind="waf_protocol"):
    """One report of the server with these hits. The addresses it blocks."""
    with session_scope() as db:
        events = [shield.LogEvent(utcnow() - timedelta(seconds=5), ip, kind, s) for s in samples]
        res = shield.ingest(db, db.get(Host, hid), events, SETTINGS)
        return [t.ip for t in shield.evaluate(db, SETTINGS, res.touched)], res.attack_events


def hits(hid, *kinds):
    with session_scope() as db:
        name = db.get(Host, hid).name
        return {(r["rule"], r["path"]): r for r in waf_routes._hits(db, *kinds) if name in r["hosts"]}


def test_every_path_and_rule_of_a_report_gets_its_example(server):
    ip = address()
    deliver(server, ip, "POST /api/broken -> 422 [200002] text", "POST /form?x=1 -> 413 [109010] text", "POST /form?x=2 -> 413 [109010] text",
            "POST /api/big -> 413 [109010] text", kind="waf_body")
    deliver(server, ip, "POST /a -> 200 [942100] text", "POST /b -> 200 [932100, 932105, 932150, 933210] text", kind="waf_alert")
    seen = hits(server, "waf_body", "waf_alert")
    assert {k: r["count"] for k, r in seen.items()} == {(200002, "/api/broken"): 1, (109010, "/form"): 2, (109010, "/api/big"): 1, (942100, "/a"): 1,
                                                        (932100, "/b"): 1, (932105, "/b"): 1, (932150, "/b"): 1, (933210, "/b"): 1}
    with session_scope() as db:
        assert db.query(ThreatIP).filter(ThreatIP.ip == ip).one().events_total == 6


def test_rare_rules_of_a_busy_client_are_listed(server):
    """A sync client asks for thousands of paths: its hits are listed by the first folder, and what it does rarely is there as well."""
    ip = address()
    for n in range(3):
        deliver(server, ip, *(f"PROPFIND /remote.php/dav/files/a/{n}/{i} -> 207 [911100] text" for i in range(400)),
                "UNLOCK /remote.php/dav/files/a/x -> 204 [911100, 920350, 920420, 920450] text", "PUT /api/items/7 -> 200 [911100] text")
    seen = hits(server, "waf_protocol")
    assert {k: r["count"] for k, r in seen.items()} == {(911100, "/remote.php/"): 1203, (920350, "/remote.php/"): 3, (920420, "/remote.php/"): 3, (920450, "/remote.php/"): 3,
                                                        (911100, "/api/"): 3}
    assert all(r["here"] and not r["blocked"] for r in seen.values())
    with session_scope() as db:
        assert db.query(ThreatEvent).filter(ThreatEvent.host_id == server).count() == 9


def test_many_paths_of_one_source_do_not_fill_the_table(server):
    deliver(server, address(), *(f"POST /p{i} -> 200 [942100] text" for i in range(500)), kind="waf_alert")
    with session_scope() as db:
        rows = db.query(ThreatEvent).filter(ThreatEvent.host_id == server).all()
        assert len(rows) == shield.ROWS_PER_NETWORK + 1 and sum(r.count for r in rows) == 500


def test_an_older_hit_stays_on_the_page(server):
    """The newest 5000 of a client that is not blocked and the other hits are two lists."""
    now = utcnow()
    with session_scope() as db:
        db.add(ThreatEvent(host_id=server, ip=address(), kind="waf_alert", sample="POST /login -> 200 [942100] SQL", count=1, ts=now - timedelta(days=2)))
        db.add_all([ThreatEvent(host_id=server, ip="203.0.113.149", kind="waf_protocol", sample=f"PROPFIND /dav{i % 70}/x -> 207 [911100] text", count=1, ts=now - timedelta(seconds=i))
                    for i in range(5100)])
    with session_scope() as db:
        out = waf_routes.overview(ME, db)
    assert (942100, "/login") in {(r["rule"], r["path"]) for r in out["hits"]} and 911100 not in {r["rule"] for r in out["hits"]}
    assert {r["rule"] for r in out["protocol"] if r["path"].startswith("/dav")} == {911100}


def test_a_client_whose_method_is_refused_is_not_blocked(server):
    """Neither by the entries of the WAF nor by the answers in the access log. A refused attack counts as before."""
    ip = address()
    now = utcnow().replace(microsecond=0)
    lines = [f'{ip} - - [{now - timedelta(seconds=200 - i):%d/%b/%Y:%H:%M:%S} +0000] "{("PUT", "PROPFIND", "PATCH")[i % 3]} /account/{i} HTTP/1.1" 403 9 "-" "sync"' for i in range(150)]
    events, _, _ = shield.parse_log_batch([], lines, "+0000", now, 0, 0)
    assert events == []
    events, _, _ = shield.parse_log_batch([], [x.replace('" 403', '" 401') for x in lines], "+0000", now, 0, 0)
    assert [(e.kind, e.extra["count"]) for e in events] == [("web_auth_fail", 100)]  # that is a login, whatever its method
    events, _, _ = shield.parse_log_batch([], [x.replace('"PUT', '"POST').replace('"PROPFIND', '"GET').replace("account", "dav") for x in lines], "+0000", now, 0, 0)
    assert [(e.kind, e.extra["count"]) for e in events] == [("web_errors", 100)]
    assert deliver(server, ip, *["PUT /dav/x -> 403 [911100] refused: text"] * 60) == ([], 0)
    assert deliver(server, ip, *["POST /x -> 403 [942100] text"] * 4, kind="waf_block") == ([ip], 4)


def test_what_the_waf_only_noticed_is_no_attack_in_the_numbers(server):
    quiet, loud = address(), address()

    def numbers():
        with session_scope() as db:
            board, week, o = system_routes.build_dashboard(db)["attacks"], report.build(db)["attacks"], system_routes.shield_overview(ME, db)
            world = system_routes.shield_geo(24, ME, db)["countries"].values()
            return (board["total_24h"], sum(board["timeline"]), board["unique_ips_24h"], week["events"], week["ips"], o["counts"]["events_24h"],
                    host_routes.host_out(db, db.get(Host, server))["attacks_24h"], len(host_routes.host_threats(server, ME, db)),
                    sum(c["events"] for c in world), sum(c["ips"] for c in world))

    def shown(ip):
        with session_scope() as db:
            return [ip in [e["ip"] for e in system_routes.build_dashboard(db)["recent_attacks"]], ip in [t["ip"] for t in system_routes.shield_overview(ME, db)["top"]]]
    before = numbers()
    deliver(server, quiet, *["PUT /api/x -> 200 [911100] text"] * 300)
    deliver(server, quiet, *["POST /big -> 413 [109010] text"] * 300, kind="waf_body")
    assert numbers() == before and shown(quiet) == [False, False]
    with session_scope() as db:
        assert "has seen no attack from this address" in ai._seen_attacking(db, quiet, all_settings(db))  # so the AI does not block it either
    deliver(server, loud, *["POST /x -> 200 [942100] text"] * 2, kind="waf_alert")
    assert [b - a for a, b in zip(before, numbers())] == [2, 2, 1, 2, 1, 2, 2, 1, 2, 1] and shown(loud) == [True, True]
    with session_scope() as db:
        text = metrics.render(db)
        assert 'kind="waf_alert"' in text and 'kind="waf_protocol"' not in text and 'kind="waf_body"' not in text
        db.query(ThreatIP).filter(ThreatIP.ip == quiet).update({"status": "blocked"})  # by hand, for example
    assert shown(quiet)[1]
