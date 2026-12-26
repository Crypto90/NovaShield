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
METHOD, UNREAD = 'Warning. [id "911100"] [msg "Method is not allowed by policy"]', 'Warning. [id "200002"] [msg "Failed to parse request body"]'
GAVE_UP = 'Rule 7f00c0de0000 [id "941140"][file "x"][line "165"] - Execution error - PCRE limits exceeded (-47): (null).'
HITS = ("waf_block", "waf_alert", "waf_body")


def apache(*messages, status=None, **data):
    """mod_security 2.9 with the parts ABHZ: the answer has no status. (Without H, but with F it has.)"""
    return json.dumps({"transaction": {"time": "08/Dec/2026:11:58:00.123456 +0000", "transaction_id": "x", "remote_address": "203.0.113.9", "remote_port": 1},
                       "request": {"request_line": "POST /api?q=1 HTTP/1.1", "headers": {"User-Agent": "Mozilla/5.0"}}, "response": {"protocol": "HTTP/1.1", "status": status, "headers": {}} if status else {},
                       "audit_data": {"messages": list(messages), "handler": "proxy-server", **data} if messages or data else {}})


DETECTS, CRS = {"secrules_engine": "DetectionOnly"}, {"producer": ["ModSecurity for Apache/2.9.7", "OWASP_CRS/3.3.5"]}


def nginx(code, *rules, method="POST", uri="/api?q=1", crs="3.3.5", **producer):
    """A rule is its number, and behind a blank what it matched. (The text around that is whatever the visitor sent.)"""
    hits = [{"message": "text", "details": {"ruleId": r.partition(" ")[0], "data": f"Matched Data: {r.partition(' ')[2]} found within ARGS:t: <p>data:text/html</p>"}} for r in rules if r]
    return json.dumps({"transaction": {"client_ip": "203.0.113.9", "time_stamp": "Tue Dec  8 11:58:00 2026", "request": {"method": method, "uri": uri, "headers": {}},
                                       "response": {"http_code": code}, "producer": {"modsecurity": "x", **producer, "components": [f'OWASP_CRS/{crs}"']},
                                       **({"messages": hits} if rules != (None,) else {})}})


@pytest.mark.parametrize("line,kind,sample", [
    (apache(f"Warning. detected SQLi. {SQL}", f"Access denied with code 403 (phase 2). {SCORE}", action={"intercepted": True}), "waf_block", "-> 403 [942100]"),
    (apache(f"Warning. detected SQLi. {SQL}", f"Warning. {SCORE}"), "waf_alert", "POST /api?q=1 [942100]"),
    (apache('Access denied with code 403 (phase 1). [id "5000"] [msg "own rule"]'), "waf_block", "-> 403 [5000]"),
    (apache(f"Access denied with code 413 (phase 1). {LARGE}"), "waf_body", "-> 413 [109010]"),
    (apache(f"Warning. {LARGE}"), "waf_body", "POST /api?q=1 [109010]"),
    (apache(f"Warning. {LARGE.replace('109010', '1109010')}"), "waf_body", "POST /api?q=1 [109010]"),
    (apache("Request body no files data length is larger than the configured limit (524288).. Deny with code (413)"), "waf_body", "-> 413 [109010]"),
    (apache(status=200), "waf_alert", "-> 200 [] too many hits to list"),
    (apache(status=403), "waf_block", "-> 403 [] too many hits to list"),
    (apache(), None, None),
    (apache(*[f"Warning. detected SQLi. {SQL}"] * 8, 'Warning. [id "941100"] [msg "XSS"]', f"Warning. {SCORE}"), "waf_alert", "POST /api?q=1 [942100, 941100] SQL Injection Attack Detected via libinjection; XSS"),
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
    (apache('Warning. [id "911100"] [msg "Method is not allowed by policy"]', f"Warning. {SCORE}"), "waf_protocol", "POST /api?q=1 [911100] Method is not allowed"),
    (nginx(200, "911100", "942100", "949110"), "waf_alert", "-> 200 [911100, 942100]"),
    (nginx(200, "949110"), "waf_alert", "-> 200 []"),
    (nginx(200, *["920270"] * 30, "949110"), "waf_alert", "-> 200 [920270]"),  # what else there was the collector may have left out
    (nginx(403, "911100", "949110"), "waf_protocol", "-> 403 [911100] refused: text"),
    (nginx(403, "911100", "942100", "949110"), "waf_block", "-> 403 [911100, 942100] text"),
    # what an editor saves: tags, comments, pasted pictures. What runs something hits more, or matched something else
    (nginx(200, "941160", "941180", "949110"), "waf_protocol", "-> 200 [941160, 941180] text"),
    (nginx(200, "911100", "941100", "941130", "941160 <p>", "941170", "949110", method="PUT"), "waf_protocol", "-> 200 [911100, 941100, 941130, 941160, 941170]"),
    (nginx(403, "941180", "949110"), "waf_protocol", "-> 403 [941180] refused: text"),
    (nginx(200, "941100", "941110", "941160", "949110"), "waf_alert", "-> 200 [941100, 941110, 941160]"),
    (nginx(200, "941160", "949110", method="GET"), "waf_alert", "-> 200 [941160]"),  # nobody saves that way
    (nginx(200, "941130 g;base64", '941170 "data:image/png;', "949110"), "waf_protocol", "-> 200 [941130, 941170]"),
    (nginx(200, "941100", "941130 <!ENTITY x SYSTEM", "949110"), "waf_alert", "-> 200 [941100, 941130]"),
    (nginx(403, "941100", '941130 "data:text/html', "941160 <iframe src=", "949110"), "waf_block", "-> 403 [941100, 941130, 941160]"),
    (nginx(200, "941130 n;base64", "941170 data://text/plain;base64", "949110"), "waf_alert", "-> 200 [941130, 941170]"),
    (nginx(200, "941130 n;base64", "941170 data:text/plain;", "949110"), "waf_alert", "-> 200 [941130, 941170]"),
    (nginx(200, "941130 :;base64", "941170 data:;", "949110"), "waf_alert", "-> 200 [941130, 941170]"),
    (nginx(200, "941130 formaction", "949110"), "waf_alert", "-> 200 [941130]"),
    (nginx(200, "941180 document.cookie", "949110"), "waf_alert", "-> 200 [941180]"),
    # in CRS 4 the rules for event handlers belong to a higher paranoia, and an entry without this was shortened on the server
    (nginx(200, "941100", "941160 <x onclick=", "949110", crs="4.10.0"), "waf_alert", "-> 200 [941100, 941160]"),
    (nginx(200, "941160", "949110").replace("OWASP_CRS", ""), "waf_alert", "-> 200 [941160]"),
    (nginx(200, "200002", "941180", "949110"), "waf_protocol", "-> 200 [200002, 941180]"),
    # what Apache's module says itself: about a body it cannot read, and about a rule it gave up
    (apache("JSON parsing error: parse error: trailing garbage\n", UNREAD, METHOD, f"Warning. {SCORE}"), "waf_protocol", "POST /api?q=1 [200002, 911100] JSON parsing error: parse error: trailing garbage; "),
    (apache("XML parser error: XML: Failed parsing document.", METHOD, f"Warning. {SCORE}"), "waf_protocol", "POST /api?q=1 [911100]"),
    (apache("JSON parsing error: lexical error", UNREAD, METHOD, f"Warning. detected SQLi. {SQL}", f"Warning. {SCORE}"), "waf_alert", "POST /api?q=1 [200002, 911100, 942100]"),
    (apache("JSON parsing error: lexical error", UNREAD), "waf_body", "POST /api?q=1 [200002]"),
    (apache('Warning. [id "941130"] [msg "XSS"] [data "Matched Data: g;base64 found within ARGS:t: formaction"]', GAVE_UP, f"Warning. {SCORE}", **CRS), "waf_protocol", "POST /api?q=1 [941130] XSS"),
    (apache('Warning. [id "941130"] [msg "XSS"] [data "Matched Data: <!ENTITY x SYSTEM found within ARGS:t: x"]', f"Warning. {SCORE}", **CRS), "waf_alert", "POST /api?q=1 [941130] XSS"),
    (apache(GAVE_UP, f"Warning. detected SQLi. {SQL}", f"Warning. {SCORE}"), "waf_alert", "POST /api?q=1 [942100]"),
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
    assert f"\nSecRequestBodyNoFilesLimit {text}\n" in base and ("ARGS_COMBINED_SIZE" in base) is ('"id:109090,' in base) is (text > 524288)
    assert base.count('"id:1109010,') == (server == "nginx" or text > 524288) and ("\nSecPcreMatchLimit 100000\n" in base) is (server == "nginx")
    assert "\nSecRequestBodyLimit " + ("13107200\n" if server == "nginx" else "134217728\n") in base


def test_every_base_rule_is_known():
    text = pbs._waf_base("On", 1, 5, []) + pbs._waf_base("On", 1, 5, [], server="apache")
    refusing = {i for i in ("109010", "200002", "200003", "200004", "200005", "200007") if f'"id:{i},' in text}
    assert refusing == shield.WAF_BODY_RULES and text.count(",deny,") == 15  # (200004 and the counts of the multiMatch rules only on nginx)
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
        for path, code in (("/import", " -> 413"), ("/dav", " -> 422"), (long[:160], ""), (article, ""), (longer[:160], ""), ("/", " -> 0")):  # (0: stored before 0.6.4)
            shield.ingest(db, h, [shield.LogEvent(utcnow(), ip, "waf_body", f"POST {path}{code} [109010] large") for _ in range(200)], {**DEFAULTS, "shield_mode": "protect"})
        t = db.query(ThreatIP).filter(ThreatIP.ip == ip).one()
        assert t.score == 0 and t.status != "blocked"
        hits = {r["path"]: r for r in waf_routes._hits(db, *HITS) if name in r["hosts"]}
        assert hits["/import"]["rule"] == 109010 and hits["/import"]["blocked"] == hits["/dav"]["blocked"] == 1
        folder, cut = "/archive/" + "x" * 90 + "/", longer[:160] + "…"  # a path that is cut in the log: its folder, if it has one
        assert set(hits) == {"/import", "/dav", folder, article, cut, "/"} and hits[folder]["blocked"] == 0
        assert [p for p, r in hits.items() if not r["here"]] == [cut]
        db.query(ThreatEvent).filter(ThreatEvent.host_id == h.id).delete()
        db.delete(t)
        db.delete(h)


@pytest.mark.parametrize("rule", ["911100", "941180"])
def test_an_application_that_saves_with_put_blocks_nobody(rule):
    """Nor does an editor, whatever the application answers, and also where the WAF refuses it. An attack in between counts."""
    name, ip = f"waf-put-{time.time_ns()}", "203.0.113.9"
    put = [nginx(200, rule, "949110", **DETECTS), nginx(403, rule, "949110", **DETECTS), apache(f'Warning. [id "{rule}"] [msg "text"]', f"Warning. {SCORE}", **CRS),
           nginx(403, rule, "949110")]
    events = lambda *lines: [replace(shield.parse_web_line(line, NOW)[0], ts=utcnow()) for line in lines]  # noqa: E731
    with session_scope() as db:
        h = Host(name=name, address="192.0.2.95", kind="linux", enabled=True)
        db.add(h)
        db.flush()
        settings = {**DEFAULTS, "shield_mode": "protect"}

        def blocked(*lines):
            return [t.ip for t in shield.evaluate(db, settings, shield.ingest(db, h, events(*lines), settings).touched)]
        assert blocked(*put * 50) == []
        assert [r for r in waf_routes._hits(db, *HITS) if name in r["hosts"]] == []
        row, = [r for r in waf_routes._hits(db, "waf_protocol") if name in r["hosts"]]
        assert (row["rule"], row["path"], row["count"], row["blocked"]) == (int(rule), "/api", 200, 1)
        assert blocked(*[nginx(200, "911100", "942100", "949110", **DETECTS)] * 8) == [ip]
        db.query(ThreatEvent).filter(ThreatEvent.host_id == h.id).delete()
        db.query(ThreatIP).filter(ThreatIP.ip == ip).delete()
        db.delete(h)


def test_the_interface_names_what_block_mode_refuses():
    """Methods, protocol details and HTML count nothing, but it is refused: the page, the dialog, the playbook and the docs say so."""
    rules = ("911100", "920420", "920450")
    for rule in (*rules, *shield.WAF_HTML_RULES):
        assert [shield.parse_web_line(line, NOW)[0].kind for line in (nginx(200, rule, "949110", **DETECTS), nginx(403, rule, "949110"))] == ["waf_protocol"] * 2
    root = Path(shield.__file__).parent
    page, docs = (" ".join(f.read_text(encoding="utf-8").split()) for f in (root / "web/assets/pages/shield.js", root.parent / "docs/SECURITY.md"))
    for text in (page, docs):
        assert f"({', '.join(sorted(shield.WAF_HTML_RULES))})" in text and f"({', '.join(rules)})" in text
    methods = "PUT, PATCH, DELETE, WebDAV, git and uploads of container images"
    assert f"Block mode refuses {methods} with 403" in docs and f"In block mode the WAF refuses {methods}" in page and f"so {methods} no longer work" in page
    assert "have no size limit in the WAF" in page  # the web server can have one of its own
    assert all("already while the WAF only detects: some blocks of a WordPress page look like commands" in text for text in (page, docs))
    mode = next(p for p in pbs.PLAYBOOKS["waf_modsecurity"].params if p.name == "mode")
    assert f"also for {methods}" in mode.help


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
        rows = {r["rule"]: r for r in waf_routes._hits(db, *HITS) if name in r["hosts"]}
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
