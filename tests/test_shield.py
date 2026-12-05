# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
from datetime import datetime, timezone

from novashield import shield
from novashield.db import session_scope
from novashield.models import Host, ThreatIP

NOW = datetime(2026, 12, 5, 12, 0, 0)


def test_parse_ssh_line_formats():
    ev = shield.parse_ssh_line("2026-12-05T11:59:00.123456+00:00 web sshd[1]: Failed password for root from 203.0.113.7 port 5 ssh2", "+0000", NOW)
    assert ev.kind == "ssh_failed" and ev.ip == "203.0.113.7" and ev.user == "root"
    ev = shield.parse_ssh_line("2026-12-05T11:59:00+0100 web sshd-session[2]: Invalid user oracle from 2001:db8::5 port 22", "+0000", NOW)
    assert ev.kind == "ssh_invalid_user" and ev.ip == "2001:db8::5" and ev.ts == datetime(2026, 12, 5, 10, 59)
    ev = shield.parse_ssh_line("Dec  5 12:58:00 web sshd[3]: Did not receive identification string from 198.51.100.4 port 1", "+0100", NOW)
    assert ev.kind == "ssh_probe" and ev.ts == datetime(2026, 12, 5, 11, 58)
    ev = shield.parse_ssh_line("2026-12-05T11:59:00Z web sshd[4]: Accepted publickey for deploy from 198.51.100.9 port 2 ssh2", "+0000", NOW)
    assert ev.kind == "ssh_login" and ev.user == "deploy"
    assert shield.parse_ssh_line("2026-12-05T11:59:00Z web sshd[5]: Server listening on 0.0.0.0 port 22.", "+0000", NOW) is None


def test_parse_web_lines():
    line = '198.51.100.50 - - [05/Dec/2026:11:58:00 +0000] "GET /.env HTTP/1.1" 404 153 "-" "Mozilla/5.0"'
    ev, info = shield.parse_web_line(line, NOW)
    assert ev.kind == "web_exploit" and info["status"] == 404
    ev, _ = shield.parse_web_line('example.com:443 198.51.100.51 - - [05/Dec/2026:11:58:00 +0000] "GET /p?id=1%27%20union%20select%201,2 HTTP/1.1" 200 1 "-" "x"', NOW)
    assert ev.kind == "web_injection" and ev.ip == "198.51.100.51"
    ev, _ = shield.parse_web_line('198.51.100.52 - - [05/Dec/2026:11:58:00 +0000] "GET / HTTP/1.1" 200 1 "-" "sqlmap/1.7"', NOW)
    assert ev.kind == "web_scanner"
    ev, _ = shield.parse_web_line('198.51.100.53 - - [05/Dec/2026:11:58:00 +0000] "GET / HTTP/1.1" 200 1 "-" "Mozilla/5.0 (compatible; GPTBot/1.2)"', NOW)
    assert ev.kind == "web_ai_crawler"
    ev, info = shield.parse_web_line('198.51.100.54 - - [05/Dec/2026:11:58:00 +0000] "GET /blog/hello-world?q=select%20a%20plan HTTP/1.1" 200 1 "-" "Mozilla/5.0"', NOW)
    assert ev is None and info["ip"] == "198.51.100.54"  # normal traffic is not flagged
    ev, _ = shield.parse_web_line('{"ts": 1796472000.0, "status": 404, "request": {"client_ip": "198.51.100.55", "uri": "/.git/config", "method": "GET", "headers": {"User-Agent": ["curl"]}}}', NOW)
    assert ev.kind == "web_exploit" and ev.ip == "198.51.100.55"


def test_batch_cursor_and_flood():
    web = [f'198.51.100.60 - - [05/Dec/2026:11:5{i // 600}:{(i // 10) % 60:02d} +0000] "GET /x{i} HTTP/1.1" 404 1 "-" "Mozilla"' for i in range(30)]
    events, _, c_web = shield.parse_log_batch([], web, "+0000", NOW, 0, 0, flood_threshold=25)
    kinds = {e.kind for e in events}
    assert "web_404" in kinds and "web_flood" in kinds
    events2, _, _ = shield.parse_log_batch([], web, "+0000", NOW, 0, c_web)
    assert events2 == []  # cursor prevents double counting


def _settings(**kw):
    base = {"shield_mode": "protect", "shield_threshold": 20, "shield_ban_hours": [24, 168], "shield_protect_private": True,
            "shield_allowlist": [], "shield_allowlist_admin_ips": True, "shield_score_decay_hours": 24, "shield_block_ai_crawlers": True}
    base.update(kw)
    return base


def test_ingest_scores_blocks_and_protects():
    with session_scope() as db:
        h = Host(name="t1", address="192.0.2.10", observed_source_ip="198.51.100.250")
        db.add(h)
        db.flush()
        evs = [shield.LogEvent(NOW, "203.0.113.20", "ssh_failed") for _ in range(25)]
        evs += [shield.LogEvent(NOW, "10.0.0.8", "ssh_failed") for _ in range(50)]
        evs += [shield.LogEvent(NOW, "198.51.100.250", "web_injection") for _ in range(5)]
        res = shield.ingest(db, h, evs, _settings(), NOW)
        newly = shield.evaluate(db, _settings(), res.touched, NOW)
        blocked = {t.ip for t in newly}
        assert blocked == {"203.0.113.20"}  # private and NovaShield's own address are never blocked
        t = db.query(ThreatIP).filter(ThreatIP.ip == "203.0.113.20").one()
        assert t.status == "blocked" and t.block_count == 1
        sets = shield.desired_sets(db, _settings(), NOW)
        assert "203.0.113.20/32" in sets["block4"] and "198.51.100.250/32" in sets["allow4"]


def test_monitor_mode_does_not_block():
    with session_scope() as db:
        h = Host(name="t2", address="192.0.2.11")
        db.add(h)
        db.flush()
        res = shield.ingest(db, h, [shield.LogEvent(NOW, "203.0.113.30", "web_scanner") for _ in range(5)], _settings(), NOW)
        assert shield.evaluate(db, _settings(shield_mode="monitor"), res.touched, NOW) == []


def test_render_and_feed_parsing():
    rules = shield.render_nft({"block4": ["203.0.113.0/24"], "block6": [], "allow4": ["198.51.100.1/32"], "allow6": []}, [22], True, True)
    assert "table inet novashield" in rules and "203.0.113.0/24" in rules and "priority -300" in rules
    feed = shield.parse_feed("# comment\n10.0.0.0/8\n203.0.113.0/24 ; SBL1\n0.0.0.0/0\nnot-an-ip\n198.51.100.7\n")
    assert feed == ["203.0.113.0/24", "198.51.100.7/32"]  # private, huge and invalid entries dropped
    cmd = shield.realtime_block_cmd(["203.0.113.5", "2001:db8::1"], 60)
    assert "rt4 { 203.0.113.5 timeout 60s }" in cmd and "rt6" in cmd


def test_web_behaviour_detection():
    from datetime import datetime

    now = datetime(2026, 12, 5, 12, 0)

    def line(req, st=200, ua="Mozilla/5.0", ip="203.0.113.5"):
        return f'{ip} - - [05/Dec/2026:11:59:00 +0000] "{req}" {st} 0 "-" "{ua}"'

    def kind(req, st=200, ua="Mozilla/5.0"):
        ev, _ = shield.parse_web_line(line(req, st, ua), now)
        return ev.kind if ev else None
    assert kind(r"\x16\x03\x01\x00\xCA\x01\x00", 400) == "web_probe"  # TLS handshake sent to the HTTP port
    assert kind("SSH-2.0-Go", 400) == "web_probe"
    assert kind("CONNECT www.google.com:443 HTTP/1.1", 400) == "web_probe"  # open proxy test
    assert kind("GET http://example.org/ HTTP/1.1") == "web_probe"
    assert kind("TRACE / HTTP/1.1", 405) == "web_probe"
    assert kind("GET /api?q=%3C!ENTITY%20xxe%20SYSTEM%20%22file:///etc/passwd%22%3E HTTP/1.1", 400) == "web_injection"
    assert kind("GET /login?user[$ne]=x HTTP/1.1") == "web_injection"
    assert kind("GET /?__proto__[admin]=1 HTTP/1.1") == "web_injection"
    assert kind("GET /static/..%252f..%252fetc/passwd HTTP/1.1", 400) == "web_injection"
    assert kind("GET /img/..%c0%ae/x HTTP/1.1", 400) == "web_injection"
    assert kind("GET /search?q=%0d%0aSet-Cookie:%20a=b HTTP/1.1") == "web_injection"
    for ok in ("GET /blog/post-1 HTTP/1.1", "GET /docs/sessions-guide HTTP/1.1", "GET /account/settings HTTP/1.1",
               "GET /search?q=how+to+select+a+laptop HTTP/1.1", "POST /api/orders HTTP/1.1"):
        assert kind(ok) is None, ok
    # credential stuffing: rejected login submissions are aggregated per address; polling with GET is not counted
    lines = [line("POST /api/auth/login HTTP/1.1", 401, ip="198.51.100.9") for _ in range(8)]
    lines += [line("GET /api/session HTTP/1.1", 401, ip="198.51.100.10") for _ in range(50)]
    lines += [line(f"GET /p{i} HTTP/1.1", 403, ip="198.51.100.11") for i in range(40)]
    evs, _, _ = shield.parse_log_batch([], lines, "+0000", now, 0, 0)
    by = {(e.ip, e.kind): e for e in evs}
    assert by[("198.51.100.9", "web_auth_fail")].extra["count"] == 8
    assert not any(ip == "198.51.100.10" for ip, _ in by)
    assert by[("198.51.100.11", "web_errors")].extra["count"] == 40


def test_modsecurity_audit_log_entries():
    import json
    from datetime import datetime

    now = datetime(2026, 12, 5, 12, 0)
    v3 = {"transaction": {"client_ip": "45.155.205.7", "time_stamp": "Sat Dec  5 13:15:37 2026", "request": {"method": "POST", "uri": "/api/login"},
                          "response": {"http_code": 403}, "messages": [
                              {"message": "Host header is a numeric IP address", "details": {"ruleId": "920350"}},
                              {"message": "SQL Injection Attack Detected via libinjection", "details": {"ruleId": "942100"}},
                              {"message": "Inbound Anomaly Score Exceeded (Total Score: 8)", "details": {"ruleId": "949110"}}]}}
    ev, info = shield.parse_web_line(json.dumps(v3), now, "+0100")
    assert ev.kind == "waf_block" and ev.ip == "45.155.205.7" and "942100" in ev.sample and "numeric" not in ev.sample
    assert ev.ts == datetime(2026, 12, 5, 12, 15, 37) and info["waf"]  # host time zone respected
    # a low-score notice for an ordinary visitor is not an attack
    quiet = {"transaction": {"client_ip": "198.51.100.3", "time_stamp": "Sat Dec  5 13:15:37 2026", "request": {"method": "GET", "uri": "/"},
                             "response": {"http_code": 200}, "messages": [{"message": "Host header is a numeric IP address",
                                                                            "details": {"ruleId": "920350"}}]}}
    ev, info = shield.parse_web_line(json.dumps(quiet), now)
    assert ev is None and info["ip"] == "198.51.100.3"
    # detection mode: threshold exceeded but request passed
    v3["transaction"]["response"]["http_code"] = 200
    assert shield.parse_web_line(json.dumps(v3), now)[0].kind == "waf_alert"
    # Apache mod_security2 JSON
    v2 = {"transaction": {"time": "05/Dec/2026:12:00:01.123456 +0000", "remote_address": "45.155.205.8"},
          "request": {"request_line": "GET /?q=<script> HTTP/1.1"}, "response": {"status": 403},
          "audit_data": {"messages": ['Warning. detected XSS using libinjection. [file "x"] [id "941100"] [msg "XSS Attack Detected via libinjection"]',
                                      'Access denied with code 403. [id "949110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 5)"]']}}
    ev, _ = shield.parse_web_line(json.dumps(v2), now)
    assert ev.kind == "waf_block" and ev.ip == "45.155.205.8" and "941100" in ev.sample and ev.ts == datetime(2026, 12, 5, 12, 0, 1)
    # own cursor: the access log line of the same second does not hide the WAF entry
    access = '45.155.205.7 - - [05/Dec/2026:12:15:37 +0000] "POST /api/login HTTP/1.1" 403 0 "-" "curl/8"'
    cur = {}
    evs, _, web = shield.parse_log_batch([], [access], "+0100", now, 0, 0, cursors=cur)
    v3["transaction"]["response"]["http_code"] = 403
    evs, _, _ = shield.parse_log_batch([], [access, json.dumps(v3)], "+0100", now, 0, web, cursors={})
    assert [e.kind for e in evs] == ["waf_block"]
