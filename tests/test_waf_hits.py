# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Entries of the WAF's log as events: what was refused, what was only noticed, and bodies the WAF cannot read."""
import json
import re
import time
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from novashield import shield
from novashield.api import waf_routes
from novashield.db import session_scope
from novashield.models import Host, ThreatEvent, ThreatIP, utcnow
from novashield.remediation import playbooks as pbs
from novashield.settings_store import DEFAULTS

NOW = datetime(2026, 12, 8, 12, 0)
SQL = '[file "x"] [line "1"] [id "942100"] [msg "SQL Injection Attack Detected via libinjection"]'
SCORE = 'Operator GE matched 5 at TX:anomaly_score. [id "949110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 5)"]'
LARGE = 'Operator EQ matched 1 at TX:ns_large. [id "109010"] [msg "Request body larger than the WAF reads"]'


def apache(*messages, status=None, **data):
    """mod_security 2.9 with the parts ABHZ: the answer has no status. (Without H, but with F it has.)"""
    return json.dumps({"transaction": {"time": "08/Dec/2026:11:58:00.123456 +0000", "transaction_id": "x", "remote_address": "203.0.113.9", "remote_port": 1},
                       "request": {"request_line": "POST /api?q=1 HTTP/1.1", "headers": {"User-Agent": "Mozilla/5.0"}}, "response": {"protocol": "HTTP/1.1", "status": status, "headers": {}} if status else {},
                       "audit_data": {"messages": list(messages), "handler": "proxy-server", **data} if messages or data else {}})


DETECTS = {"producer": {"modsecurity": "x", "secrules_engine": "DetectionOnly"}}


def nginx(code, *rules, **more):
    return json.dumps({"transaction": {"client_ip": "203.0.113.9", "time_stamp": "Tue Dec  8 11:58:00 2026", "request": {"method": "POST", "uri": "/api?q=1", "headers": {}},
                                       "response": {"http_code": code}, **({"messages": [{"message": "text", "details": {"ruleId": r}} for r in rules]} if rules != (None,) else {}), **more}})


@pytest.mark.parametrize("line,kind,sample", [
    (apache(f"Warning. detected SQLi. {SQL}", f"Access denied with code 403 (phase 2). {SCORE}", action={"intercepted": True}), "waf_block", "-> 403 [942100]"),
    (apache(f"Warning. detected SQLi. {SQL}", f"Warning. {SCORE}"), "waf_alert", "-> 0 [942100]"),
    (apache('Access denied with code 403 (phase 1). [id "5000"] [msg "own rule"]'), "waf_block", "-> 403 [5000]"),
    (apache(f"Access denied with code 413 (phase 1). {LARGE}"), "waf_body", "-> 413 [109010]"),
    (apache(f"Warning. {LARGE}"), "waf_body", "-> 0 [109010]"),
    (apache(f"Warning. {LARGE.replace('109010', '1109010')}"), "waf_body", "-> 0 [109010]"),
    (apache("Request body no files data length is larger than the configured limit (524288).. Deny with code (413)"), "waf_body", "-> 413 [109010]"),
    (apache(status=200), "waf_alert", "-> 200 [] too many hits to list"),
    (apache(status=403), "waf_block", "-> 403 [] too many hits to list"),
    (apache(), None, None),
    (apache(*[f"Warning. detected SQLi. {SQL}"] * 8, 'Warning. [id "941100"] [msg "XSS"]', f"Warning. {SCORE}"), "waf_alert", "-> 0 [942100, 941100] SQL Injection Attack Detected via libinjection; XSS"),
    (apache(handler="proxy-server"), None, None),  # the application's own answer
    (nginx(403, "942100", "949110"), "waf_block", "-> 403 [942100]"),
    (nginx(200, "942100", "949110"), "waf_alert", "-> 200 [942100]"),
    (nginx(403, "1942100"), "waf_block", "-> 403 [942100]"),  # many hits of that rule
    (nginx(200, "1942100", "942100", "941100", "949110"), "waf_alert", "-> 200 [942100, 941100]"),
    (nginx(413, "109010"), "waf_body", "-> 413 [109010]"),
    (nginx(422, "200002"), "waf_body", "-> 422 [200002]"),
    (nginx(400, "200002"), "waf_body", "-> 400 [200002]"),
    (nginx(200, "200002", "942100", "949110"), "waf_alert", "-> 200 [200002, 942100]"),
    (nginx(403, None), "waf_block", "too many hits to list"),
    (nginx(200, None), "waf_alert", "too many hits to list"),
    # the method or a detail of the protocol alone
    (nginx(200, "911100", "949110"), "waf_protocol", "-> 200 [911100]"),
    (nginx(204, "920420", "911100", "109010", "949110", "980130"), "waf_protocol", "-> 204 [920420, 911100, 109010]"),
    (apache('Warning. [id "911100"] [msg "Method is not allowed by policy"]', f"Warning. {SCORE}"), "waf_protocol", "-> 0 [911100] Method is not allowed"),
    (nginx(200, "911100", "942100", "949110"), "waf_alert", "-> 200 [911100, 942100]"),
    (nginx(200, "949110"), "waf_alert", "-> 200 []"),
    (nginx(200, *["920270"] * 30, "949110"), "waf_alert", "-> 200 [920270]"),  # what else there was the collector may have left out
    (nginx(403, "911100", "949110"), "waf_block", "-> 403 [911100]"),
    # a 403 of the application, the WAF only detects
    (nginx(403, "911100", "949110", **DETECTS), "waf_protocol", "-> 403 [911100]"),
    (nginx(403, "942100", "949110", **DETECTS), "waf_alert", "-> 403 [942100]"),
    (nginx(403, "920350", **DETECTS), None, None),
    (nginx(413), None, None),
    (nginx(403), None, None),
])
def test_what_an_entry_says(line, kind, sample):
    ev, info = shield.parse_web_line(line, NOW)
    assert info["ip"] == "203.0.113.9" and info["waf"]
    assert (ev and ev.kind) == kind and (kind is None or sample in ev.sample)


@pytest.mark.parametrize("mode,first,server,text", [("On", False, "apache", 524288), ("DetectionOnly", False, "apache", 13107200), ("On", True, "apache", 13107200),
                                                    ("On", False, "nginx", 524288), ("DetectionOnly", False, "nginx", 524288)])
def test_a_waf_that_only_detects_takes_more_than_it_reads(mode, first, server, text):
    base = pbs._waf_base(mode, 1, 5, [], first=first, server=server)
    assert f"\nSecRequestBodyNoFilesLimit {text}\n" in base and ('"id:1109010,' in base) is ('"id:109090,' in base) is (text > 524288)
    assert "\nSecRequestBodyLimit " + ("13107200\n" if server == "nginx" else "134217728\n") in base


def test_every_base_rule_is_known():
    text = pbs._waf_base("On", 1, 5, []) + pbs._waf_base("On", 1, 5, [], server="apache")
    refusing = {i for i in ("109010", "200002", "200003", "200004", "200005", "200007") if f'"id:{i},' in text}
    assert refusing == shield.WAF_BODY_RULES and text.count(",deny,") == 14  # (200004 and the counts of the multiMatch rules only on nginx)
    # the web server's own log has the same answers: they are no errors of the client there (403: an attack)
    assert {shield.rate_kind({"status": int(s)}) for s in re.findall(r"status:(\d+)", text) if s != "403"} == {""}
    assert [f"1{i}" in text for i in pbs.WAF_MULTI_RULES] == [True, True, True, False]  # the last one belongs to paranoia 2


def test_a_body_that_is_too_large_blocks_nobody():
    """Somebody who sends the same large form again and again is no attacker - and still shows in the hits."""
    name, ip = f"waf-body-{time.time_ns()}", "198.51.100.201"
    long, article, longer = "/archive/" + "x" * 90 + "/" + "y" * 90, "/" + "a-long-title-" * 11, "/" + "z" * 200
    with session_scope() as db:
        h = Host(name=name, address="192.0.2.95", kind="linux", enabled=True)
        db.add(h)
        db.flush()
        for path, code in (("/import", 413), ("/dav", 422), (long[:160], 0), (article, 0), (longer[:160], 0), ("/", 0)):
            shield.ingest(db, h, [shield.LogEvent(utcnow(), ip, "waf_body", f"POST {path} -> {code} [109010] large") for _ in range(200)], {**DEFAULTS, "shield_mode": "protect"})
        t = db.query(ThreatIP).filter(ThreatIP.ip == ip).one()
        assert t.score == 0 and t.status != "blocked"
        hits = {r["path"]: r for r in waf_routes._hits(db) if name in r["hosts"]}
        assert hits["/import"]["rule"] == 109010 and hits["/import"]["blocked"] == hits["/dav"]["blocked"] == 1
        folder, cut = "/archive/" + "x" * 90 + "/", longer[:160] + "…"  # a path that is cut in the log: its folder, if it has one
        assert set(hits) == {"/import", "/dav", folder, article, cut, "/"} and hits[folder]["blocked"] == 0
        assert [p for p, r in hits.items() if not r["here"]] == [cut]
        db.query(ThreatEvent).filter(ThreatEvent.host_id == h.id).delete()
        db.delete(t)
        db.delete(h)


def test_an_application_that_saves_with_put_blocks_nobody():
    """Where the WAF only detects, whatever the application answers. An attack in between counts."""
    name, ip = f"waf-put-{time.time_ns()}", "203.0.113.9"
    put = [nginx(200, "911100", "949110", **DETECTS), nginx(403, "911100", "949110", **DETECTS), apache('Warning. [id "911100"] [msg "Method"]', f"Warning. {SCORE}")]
    events = lambda *lines: [replace(shield.parse_web_line(line, NOW)[0], ts=utcnow()) for line in lines]  # noqa: E731
    with session_scope() as db:
        h = Host(name=name, address="192.0.2.95", kind="linux", enabled=True)
        db.add(h)
        db.flush()
        settings = {**DEFAULTS, "shield_mode": "protect"}

        def blocked(*lines):
            return [t.ip for t in shield.evaluate(db, settings, shield.ingest(db, h, events(*lines), settings).touched)]
        assert blocked(*put * 50) == []
        row, = [r for r in waf_routes._hits(db) if name in r["hosts"]]
        assert (row["rule"], row["path"], row["blocked"]) == (911100, "/api", 0)
        assert blocked(*[nginx(200, "911100", "942100", "949110", **DETECTS)] * 8) == [ip]
        db.query(ThreatEvent).filter(ThreatEvent.host_id == h.id).delete()
        db.query(ThreatIP).filter(ThreatIP.ip == ip).delete()
        db.delete(h)


def test_the_interface_names_what_block_mode_refuses():
    """What counts nothing while the WAF detects is refused afterwards, and a few refusals reach the default threshold."""
    rules = ("911100", "920420", "920450")
    for rule in rules:
        assert [shield.parse_web_line(line, NOW)[0].kind for line in (nginx(200, rule, "949110", **DETECTS), nginx(403, rule, "949110"))] == ["waf_protocol", "waf_block"]
    assert 2 * shield.WEIGHTS["waf_block"] < DEFAULTS["shield_threshold"] <= 5 * shield.WEIGHTS["waf_block"]
    root = Path(shield.__file__).parent
    for file in (root / "web/assets/pages/shield.js", root.parent / "docs/SECURITY.md"):
        text = " ".join(file.read_text(encoding="utf-8").split())
        said = text[text.index("shows in the hits and counts nothing."):][:500]
        assert "Block mode refuses PUT, PATCH, DELETE, WebDAV, git and uploads of container images with 403" in said, file.name
        assert f"({', '.join(rules)})" in said, file.name


def test_requests_with_too_many_hits_show_their_path():
    name = f"waf-many-{time.time_ns()}"
    with session_scope() as db:
        h = Host(name=name, address="192.0.2.95", kind="linux", enabled=True)
        db.add(h)
        db.flush()
        for code, line in ((200, nginx(200, None)), (403, apache(status=403)), (403, nginx(403, "942100", "949110"))):
            ev = shield.parse_web_line(line, utcnow())[0]
            db.add(ThreatEvent(host_id=h.id, ip=ev.ip, kind=ev.kind, sample=ev.sample, count=1, ts=utcnow()))
        db.flush()
        rows = {r["rule"]: r for r in waf_routes._hits(db) if name in r["hosts"]}
        assert set(rows) == {0, 942100} and rows[0]["path"] == "/api" and (rows[0]["count"], rows[0]["blocked"]) == (2, 1)
        db.query(ThreatEvent).filter(ThreatEvent.host_id == h.id).delete()
        db.delete(h)


def test_rules_that_can_be_excluded():
    p = SimpleNamespace(username="alice", ip="192.0.2.1")
    with session_scope() as db:
        before = pbs.waf_policy_clean(waf_routes.get_setting(db, "waf_policy") or {})
        try:
            out = waf_routes.add_exclusion(waf_routes.ExclusionIn(id=109010, path="/import"), p, db)
            assert out["policy"]["rules"][-1]["id"] == 109010
        finally:
            waf_routes.set_settings(db, {"waf_policy": before})
    for rid in (109000, 109003, 109011, 109100, 109999):
        with pytest.raises(pbs.PlaybookError):
            pbs.waf_policy_clean({"rules": [{"id": rid}]})
