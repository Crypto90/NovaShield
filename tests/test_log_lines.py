# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Log text into lines, the length limit of a line, and lines with values that make no sense."""
import json
import time
from datetime import datetime, timedelta, timezone

import pytest

from novashield import shield
from novashield.scanner import parse

NOW = datetime(2026, 12, 8, 12, 0, 0)
ODD = ["\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"]  # str.splitlines() would cut at these
epoch = lambda d: d.replace(tzinfo=timezone.utc).timestamp()  # noqa: E731


def clf(ip: str, at: str = "08/Dec/2026:11:58:00 +0000", request: str = "GET /.env HTTP/1.1", ua: str = "x") -> str:
    return f'{ip} - - [{at}] "{request}" 404 153 "-" "{ua}"'


def caddy(ip: str = "203.0.113.9", ts=1796731080.5, uri: str = "/", ua: str = "sqlmap/1.7", **headers) -> str:
    """The fields in the order Caddy 2 writes them, characters beyond ASCII as they are."""
    return json.dumps({"level": "info", "ts": ts, "logger": "http.log.access.log0", "msg": "handled request",
                       "request": {"remote_ip": ip, "remote_port": "4711", "client_ip": ip, "proto": "HTTP/2.0", "method": "GET", "host": "example.org",
                                   "uri": uri, "headers": {**headers, "User-Agent": [ua]}}, "user_id": "", "status": 404}, ensure_ascii=False, separators=(",", ":"))


def access(name: str = "", query: str = "", ref: str = "-", status: int = 401, request: str = "POST /login?{} HTTP/1.1", ua: str = "sqlmap/1.7") -> str:
    return f'203.0.113.9 - {name or "-"} [08/Dec/2026:11:58:00 +0000] "{request.replace("{}", query)}" {status} 153 "{ref}" "{ua}"'


# --------------------------------------------------------------------------- lines


def test_only_a_newline_ends_a_line():
    text = "".join(f"a{c}b\r\n" for c in ODD) + "c\n\nd\r\r\ne"
    assert shield.split_lines(text) == [f"a{c}b" for c in ODD] + ["c", "", "d\r", "e"]
    assert shield.split_lines("") == [] and shield.split_lines("x\n") == ["x"] and shield.split_lines is parse.split_lines


@pytest.mark.parametrize("c", ODD)
def test_collector_lines_stay_whole(c):
    vw = json.dumps({"log": f"[x][ERROR] Username or password is incorrect. Try again. IP: 203.0.113.12. Username: a{c}Username or password is incorrect. "
                            "Try again. IP: 198.51.100.7. Username: b\n", "stream": "stdout", "time": "2026-12-08T11:58:05Z"}, ensure_ascii=False)
    web = caddy(ua=f"sqlmap{c}2026-12-08T11:59:00+0000 web sshd[1]: Invalid user a from 198.51.100.7 port 5")
    out = f"@@NS:meta\nuid=0\n@@NS:ssh_log\n@@NS:web_log\n{web}\n@@NS:app_log\n{vw}\n@@NS:shield\nnft=1\n"
    facts, raw = parse.parse_all(out)
    assert raw["web_log"] == [web] and raw["app_log"] == [vw] and facts["shield"]["nft"]
    events, _, _ = shield.parse_log_batch(raw["ssh_log"], raw["web_log"], "+0000", NOW, 0, 0, app_lines=raw["app_log"])
    assert sorted((e.ip, e.kind) for e in events) == [("203.0.113.12", "vaultwarden_auth"), ("203.0.113.9", "web_scanner")]


def test_line_limits():
    long = "x" * 1_000_000
    assert [len(shield.clip_line(s, long)) for s in ("ssh", "S", "app", "A", "web", "W", "M", "T")] == [4096] * 4 + [32768] * 3 + [4096]
    assert len(shield.clip_line("web", "{" + long)) == len(shield.clip_line("A", "A {" + long)) == 262144
    assert len(shield.clip_line("ssh", "{" + long)) == 4096 and shield.clip_line("web", "short") == "short"
    for line in (access(*[long] * 4), access(*['\\"' * 500_000] * 4), access() + ' "x"' * 100_000, "{" + long):
        for prefix in ("", "W "):
            cut = shield.clip_line("W", prefix + line)
            assert len(cut) <= 262144 and shield.clip_line("web", cut) == cut and cut.startswith(prefix)


@pytest.mark.parametrize("piece", ["a", "\\xE9", '\\"', "\\\\", '\\x22 ', "] [x"])
@pytest.mark.parametrize("size", [1000, 6000, 9000, 40000, 300_000])
def test_long_fields_of_an_access_log_line_leave_the_others_readable(piece, size):
    fill = (piece * size)[: size * len(piece)]
    for fields in ((fill, "", "-"), ("", fill, "-"), ("", "", fill), (fill, fill, fill)):
        line = access(fields[0], fields[1], fields[2])
        ev, info = shield.parse_web_line(line, NOW)
        assert (ev.ip, ev.kind, info["status"], info["ua"], info["ts"]) == ("203.0.113.9", "web_scanner", 401, "sqlmap/1.7", datetime(2026, 12, 8, 11, 58))
        assert info["auth"] and info["path"].startswith("/login?")
        assert shield.parse_web_line(shield.clip_line("web", line), NOW)[1] == info


def test_long_requests_count_like_short_ones():
    name = "\\xE9" * 5000
    lines = [access(name, "\\xC3" * 4000)] * 10 + [access(name, status=404, request="GET /a{}" + "\\xC3" * 4000 + " HTTP/1.1", ua="x")] * 30
    assert min(map(len, lines)) > 32768
    events, _, _ = shield.parse_log_batch([], lines, "+0000", NOW, 0, 0)
    assert {(e.kind, e.sample) for e in events if e.extra} == {("web_404", "30 x 404"), ("web_auth_fail", "10 rejected logins (401/403)")}
    fetched = access(name, status=200, request="GET /backup.sql{} HTTP/1.1", ua="\\xE9" * 5000)
    assert shield.parse_web_line(fetched, NOW)[1]["status"] == 200


@pytest.mark.parametrize("parser,line", [
    (shield.parse_ssh_line, "Dec  8 11:00:01 h sshd[1]: " + "authentication failure;" * 60000),
    (shield.parse_ssh_line, "Dec  8 11:00:01 h sshd[1]: Failed password for " + "x from 1 port 1 " * 60000),
    (shield.parse_app_line, "Dec  8 11:00:01 h dovecot: imap-login: " + "(auth failed): " * 60000),
    (shield.parse_app_line, "Login failed: " + "(Remote IP: '1" * 60000),
    (shield.parse_web_line, "a" * 120000),
    (shield.parse_web_line, "a " * 60000),
    (shield.parse_web_line, "203.0.113.9 -" + " [" * 60000),
    (shield.parse_web_line, '203.0.113.9 - - [08/Dec/2026:11:58:00 +0000] "' + '\\"' * 60000),
    (shield.parse_web_line, '203.0.113.9 - - [08/Dec/2026:11:58:00 +0000] "' + 'a" "' * 300_000),
    (shield.parse_web_line, '203.0.113.9 - - [08/Dec/2026:11:58:00 +0000] "' + "\\" * 1_000_001),
    (shield.parse_web_line, '{"request":' * 60000),
    (shield.parse_web_line, '{"level":"info","ts":1,"logger":"","msg":"","request":{"remote_ip":"203.0.113.9","proto":"' + '\\"' * 1_000_000),
    (shield.parse_web_line, '{"transaction":{"client_ip":"203.0.113.9","time_stamp":"x",' + '"ruleId":"1",[id \\"' * 60_000),
    (shield.parse_app_line, json.dumps({"log": "Login failed: " + "(Remote IP: '1" * 60_000 + "\n", "time": "x"})),
    (shield.parse_app_line, json.dumps({"log": "imap-login: " + "(auth failed): rip=" * 13_000 + "\n", "time": "x"})),
])
def test_long_lines_are_read_in_no_time(parser, line):
    t = time.monotonic()
    args = (NOW,) if parser is shield.parse_web_line else ("+0000", NOW)
    parser(line, *args)
    assert time.monotonic() - t < 1


def test_patterns_need_time_in_proportion_to_the_text():
    t = time.monotonic()
    for part in ("<svg", "<svg on", "union/*", "union/*a*/", "union /**", "<!doctype", "/cgi-bin/", "/cgi-bin/.", "select ", "{{ ", "union select ", "union select a,", "union select (", "union select ''",
                 "1 union ", "1)", "((", "from/*", "from(", "sleep (", "and ", "<script a", "javascript: ", ";curl a.", ";nc a-"):
        for rx in (shield.INJECTION, shield.EXPLOIT_PATHS):
            rx.search(part * (40000 // len(part)))
    for text in ("sleep(5" + "+" * 40000, "sleep(5" + " " * 40000 + "*", "sleep(5" + "+*" * 20000, "benchmark(" + "5" * 40000 + "+" * 40000, "sleep(5.1+++" * 4000):
        for rx in (shield.INJECTION, shield.EXPLOIT_PATHS):
            rx.search(text)
    assert time.monotonic() - t < 5


@pytest.mark.parametrize("query,hit", [
    ("union/**/select+1", True), ("union/*a*/all/**/select 1", True), ("union/*a**b*/+/*c*/select 1", True), ("union/*union/*/select 1", True),
    ("union /*x union /*y*/ select 1", True), ("union+all+select 1", True), ("union of select people", False),
    ("<svg/a='1' onbegin=x>", True), ("<svg><svg onclick=x", True), ("<svg> on the road", False),
    ("<!DOCTYPE a SYSTEM 'x'>", True), ("<!doctype html> system", False)])
def test_injection_patterns(query, hit):
    ev, _ = shield.parse_web_line(clf("203.0.113.9", request="GET /?q=" + query.replace(" ", "%20") + " HTTP/1.1"), NOW)
    assert (ev is not None and ev.kind == "web_injection") == hit


def test_very_long_json_lines():
    line = caddy(uri="/?q=<script>", **{"X-A": ["a" * 100_000]})
    assert shield.parse_web_line(line, NOW)[0].kind == "web_injection"
    for more in ({"X-A": ["a" * 1_000_000]}, {f"X-{i}": ["a\\\"," * 9] for i in range(20_000)}, {"X-A": ['\\"' * 500_000]}, {"X-A": ['"status":200,'] * 90_000}):
        line = caddy(uri="/?q=<script>\u00e9\"", **more)  # longer than the limit
        ev, info = shield.parse_web_line(line, NOW)
        assert (ev.ip, ev.kind, info["status"], info["ua"]) == ("203.0.113.9", "web_injection", 404, "sqlmap/1.7")
        assert info["path"] == "/?q=<script>\u00e9\"" and ev.ts == datetime(2026, 12, 8, 11, 58, 0, 500000)
    line = caddy(uri="/.env?" + "a" * 1_000_000, ua="x")
    assert shield.parse_web_line(line, NOW)[0].kind == "web_exploit"
    assert shield.parse_web_line(line, NOW)[0].kind == "web_exploit"
    assert shield.parse_web_line('{"level":"info","msg":"' + line, NOW) == (None, None)


@pytest.mark.parametrize("host,header", [(270_000, 0), (140_000, 140_000), (131_000, 200_000)])
def test_a_request_with_a_very_long_host_name(host, header):
    line = caddy(uri="/.env", ua="x", **{"X-A": ["a" * header]}).replace("example.org", "example.org:" + "0" * host)
    ev, info = shield.parse_web_line(line, NOW)
    assert (ev.ip, ev.kind, info["path"], info["status"], ev.ts) == ("203.0.113.9", "web_exploit", "/.env", 404, datetime(2026, 12, 8, 11, 58, 0, 500000))
    ev, info = shield.parse_web_line(line[:130_000], NOW)  # the line ends inside the host name: the request still counts
    assert (info["ip"], info["path"], info["status"], info["dated"]) == ("203.0.113.9", "", 0, True)


@pytest.mark.parametrize("piece", ["a", '\\"', "\\\\", "\\u00e4", "\\ud83d\\ude00", "\\\\u00", "\u00e4", "\\n"])
def test_a_long_text_is_not_cut_inside_a_character(piece):
    for shift in range(12):
        line = '{"a":"x","b":["' + "b" * shift + piece * 300_000 + '"],"status":404}'
        cut = shield.clip_line("web", line)
        d = json.loads(cut)
        assert (d["a"], d["status"]) == ("x", 404) and 4080 < len(cut) < 4140 and line.startswith(cut[:4096])


@pytest.mark.parametrize("name,entry,status", [
    ("status", lambda text: caddy(uri="/.env", ua="x", **{"X-A": [text]}), 404),
    ("http_code", lambda text: waf_nginx(1, **{"X-A": text}), 403),
    ("status", lambda text: waf_apache(1, **{"X-A": text}), 403),
])
def test_the_status_of_a_long_json_line_wherever_it_is_cut(name, entry, status, monkeypatch):
    monkeypatch.setitem(shield.LINE_MAX, "json", 4096)
    monkeypatch.setattr(shield, "FIELD_MAX", 100_000)  # the texts stay as they are, the line loses its middle
    text = f'"{name}":200,'
    for front in range(len(text) + 4):  # the cut goes through the text at every place, on both sides
        for back in range(len(text) + 4):
            line = entry("a" * front + text * 400 + "b" * back)
            cut = shield.clip_line("web", line)
            assert len(cut) <= 4096 and shield.clip_line("web", cut) == cut
            assert shield.parse_web_line(cut, NOW)[1]["status"] == status
    for front in range(20, 60):  # the status itself is in the middle, at the cut or next to it
        assert shield.parse_web_line(waf_nginx(front, **{"X-A": "a" * 2100}), NOW)[0].kind == "waf_block"
        assert shield.parse_web_line(waf_nginx(5, **{"X-A": "a" * (1200 + front * 10)}), NOW)[1]["status"] == 403


# --------------------------------------------------------------------------- times


BAD_TIMES = ["2026-13-01T00:00:00+00:00", "2026-02-31T00:00:00+00:00", "2026-12-08T25:00:00Z", "0001-01-01T00:00:00+14:00",
             "9999-12-31T23:59:59-10:00"]
OK_SSH = "2026-12-08T11:58:0{}+0000 web sshd[1]: Failed password for root from 203.0.113.9 port 5 ssh2"


def nextcloud(at: str, ip: str = "203.0.113.9") -> str:
    return json.dumps({"time": at, "remoteAddr": ip, "message": "Login failed: a"})


@pytest.mark.parametrize("at", BAD_TIMES)
def test_an_impossible_time_does_not_end_the_batch(at):
    ssh = [OK_SSH.format(1), at + " web sshd[1]: Failed password for root from 203.0.113.9 port 5 ssh2", OK_SSH.format(2)]
    web = [clf("203.0.113.9"), clf("203.0.113.9", "31/Feb/2026:11:58:00 +0000"), clf("203.0.113.9", "08/Dec/9999:11:58:00 +0000"), caddy(ts=1e300), caddy(ts=at),
           caddy(ts=None), clf("203.0.113.9")]
    app = [nextcloud("2026-12-08T11:58:01+00:00"), nextcloud(at), nextcloud("2026-12-08T11:58:02+00:00")]
    cur = {}
    events, c_ssh, c_web = shield.parse_log_batch(ssh, web, "+0000", NOW, 0, 0, app_lines=app, cursors=cur)
    kinds = [e.kind for e in events]
    assert (kinds.count("ssh_failed"), kinds.count("web_exploit"), kinds.count("nextcloud_auth"), kinds.count("web_scanner")) == (2, 2, 2, 0)
    # the cursors stand at the last real time: what comes next is not taken for old
    assert (c_ssh, c_web, cur["app"]) == (epoch(datetime(2026, 12, 8, 11, 58, 2)), epoch(datetime(2026, 12, 8, 11, 58)), epoch(datetime(2026, 12, 8, 11, 58, 2)))
    # the live stream reads a line once, as it comes: there it counts now
    for ev in (shield.parse_ssh_line(ssh[1], "+0000", NOW), shield.parse_app_line(app[1], "+0000", NOW), shield.parse_web_line(web[4], NOW)[0]):
        assert (ev.ip, ev.ts, ev.dated) == ("203.0.113.9", NOW, False)


@pytest.mark.parametrize("line", ["Feb 31 11:00:00 ", "Feb 29 11:00:00 ", "Dec  8 25:00:00 ", "Xyz  8 11:00:00 ", ""])
def test_syslog_dates_that_do_not_exist(line):
    assert shield.parse_syslog_ts(line + "web sshd[1]: x", "+0000", NOW) is None


def test_syslog_date_of_last_year_and_a_strange_time_zone():
    assert shield.parse_syslog_ts("Dec 31 23:59:00 h x", "+0000", datetime(2027, 1, 1, 0, 5)) == datetime(2026, 12, 31, 23, 59)
    for tz in ("+9999", "", "x", "-2400"):
        assert shield.parse_syslog_ts("Dec  8 11:00:00 h x", tz, NOW) == datetime(2026, 12, 8, 11, 0)
    assert shield.parse_syslog_ts("2026-12-08T11:00:00+99:99 h x", "+0000", NOW) == datetime(2026, 12, 8, 11, 0)
    assert shield.parse_syslog_ts("Dec  8 11:00:00 h x", "-0330", NOW) == datetime(2026, 12, 8, 14, 30)


def test_a_server_clock_a_little_ahead_is_fine():
    events, c, _ = shield.parse_log_batch(["2026-12-08T13:30:00+0000 web sshd[1]: Invalid user a from 203.0.113.9 port 5"], [], "+0000", NOW, 0, 0)
    assert len(events) == 1 and c == epoch(NOW + timedelta(minutes=90))


def test_caddy_with_iso_times():
    ev, info = shield.parse_web_line(caddy(ts="2026-12-08T11:58:00.123Z"), NOW)
    assert ev.kind == "web_scanner" and info["ts"] == datetime(2026, 12, 8, 11, 58) and info["dated"]


# --------------------------------------------------------------------------- other values


@pytest.mark.parametrize("line", ["{", "{}", "[]", '{"request": 5}', '{"request": {"remote_ip": 7}}', '{"transaction": 1}', '{"transaction": {"client_ip": "x"}}',
                                  '{"transaction": {"client_ip": "203.0.113.9", "messages": 7}}', '{"a":' * 60000, "", " ", "- - -", "\x00", "\ud800"])
def test_unreadable_lines_are_skipped(line):
    good = [clf("203.0.113.9")]
    login = OK_SSH.format(1)
    events, _, _ = shield.parse_log_batch([line, login], [line] + good, "+0000", NOW, 0, 0, app_lines=[line, line + "Login failed: ", nextcloud("2026-12-08T11:58:01Z")])
    assert sorted(e.kind for e in events) == ["nextcloud_auth", "ssh_failed", "web_exploit"]


@pytest.mark.parametrize("at", ["\u00b2", "9" * 5000, "-1", "x"])
def test_an_opened_file_needs_a_real_time(at):
    from novashield import traps
    from novashield.models import Host

    host = Host(name="h", options={"traps": {"files": {"paths": ["/opt/a/.env"]}}})
    assert traps.read_line(None, host, f"{at} direct /opt/a/.env") is None  # nothing is looked up or stored


def test_one_odd_field_does_not_cost_the_line():
    ev, info = shield.parse_web_line(json.dumps({"ts": 1796731080, "status": "x", "user_id": 7, "request": {
        "client_ip": "203.0.113.9", "uri": "/.env", "method": "GET", "headers": {"User-Agent": [], "Referer": None}}}), NOW)
    assert ev.kind == "web_exploit" and (info["status"], info["ua"], info["ref"], info["user"]) == (0, "", "", "7")
    ev, info = shield.parse_web_line('{"ts":1796731080,"status":404,"request":{"client_ip":"203.0.113.9","uri":"/.env?\\ud800","headers":[]}}', NOW)
    assert ev.sample.encode() and info["path"] == "/.env??"  # can be stored


@pytest.mark.parametrize("rule,shown", [("942100", "942100"), ("\u00b2", ""), ("9" * 40, ""), ("1 OR", ""), (None, ""), (942100, "942100")])
def test_waf_rule_numbers(rule, shown):
    entry = {"transaction": {"client_ip": "203.0.113.9", "time_stamp": "Tue Dec  8 11:58:00 2026", "request": {"method": "POST", "uri": "/api"},
                             "response": {"http_code": 403}, "messages": [{"message": "SQL", "details": {"ruleId": rule}}, "x", {"message": None}]}}
    ev, info = shield.parse_web_line(json.dumps(entry), NOW)
    assert ev.kind == "waf_block" and ev.sample == f"POST /api -> 403 [{shown}] SQL" and info["waf"]
    entry = {"transaction": {"time": "08/Dec/2026:11:58:00.1 +0000", "remote_address": "203.0.113.9"}, "request": {"request_line": "GET /x HTTP/1.1"},
             "response": {"status": 403}, "audit_data": {"messages": [f'x [id "{rule}"] [msg "SQL"]']}}
    assert shield.parse_web_line(json.dumps(entry), NOW)[0].sample == f"GET /x -> 403 [{shown}] SQL"


def waf_nginx(fields: int, code: int = 403, last: str = "949110", **headers) -> str:
    """The fields in the order ModSecurity 3 writes them."""
    hit = {"message": "XSS", "details": {"match": 'Matched "x" against "ARGS:a" (Value: "<script>")', "ruleId": "941100", "data": "x" * 120, "tags": ["a", "b"]}}
    return json.dumps({"transaction": {
        "client_ip": "203.0.113.9", "time_stamp": "Tue Dec  8 11:58:00 2026", "server_id": "x", "client_port": 5, "unique_id": "1",
        "request": {"method": "POST", "http_version": 1.1, "uri": "/app/save", "headers": {"Host": "example.org", **headers}},
        "response": {"body": '<a href="x">', "http_code": code, "headers": {}}, "producer": {"modsecurity": "x"},
        "messages": [hit] * fields + [{"message": "Score", "details": {"ruleId": last}}]}}, separators=(",", ":"))


def waf_apache(fields: int, last: str = "949110", **headers) -> str:
    """The same of ModSecurity 2: a rule and its number are inside the text of a message."""
    hit = 'Warning. Pattern match "x" at ARGS:a. [file "x.conf"] [line "5"] [id "941100"] [msg "XSS"] [data "Matched Data: \\x22"] ' + "x" * 400
    text = [hit] * fields + [f'Access denied with code 403. [id "{last}"] [msg "Score"]']
    return json.dumps({"transaction": {"time": "08/Dec/2026:11:58:00.123456 +0000", "transaction_id": "a@b", "remote_address": "203.0.113.9", "remote_port": 5},
                       "request": {"request_line": "POST /app/save HTTP/1.1", "headers": {"Host": "example.org", **headers}},
                       "response": {"protocol": "HTTP/1.1", "status": 403, "headers": {}},
                       "audit_data": {"messages": text, "error_messages": text, "action": {"intercepted": True}}}, separators=(",", ":"))


NAMES = {"http_code": "200", "status": "200", "User-Agent": "x"}  # header fields with the names of others


@pytest.mark.parametrize("entry", [waf_nginx(1200), waf_nginx(5000), waf_nginx(1200, last="1", **NAMES), waf_apache(400), waf_apache(3000), waf_apache(400, last="1", **NAMES)])
def test_long_waf_entries_count_like_short_ones(entry):
    assert len(entry) > 262144
    for line in (entry, entry[:130_000] + entry[-1000:], entry[:100_000]):  # also when the server sent only parts of it
        ev, info = shield.parse_web_line(line, NOW)
        assert (ev.ip, ev.kind, ev.status, ev.ts) == ("203.0.113.9", "waf_block", 403, datetime(2026, 12, 8, 11, 58)) and info["waf"]
        assert ev.sample.startswith("POST /app/save -> 403 [941100")


@pytest.mark.parametrize("entry", [waf_nginx(1200, last="1", **{"X-A": "a" * 150_000}), waf_apache(400, last="1", **{"X-A": "a" * 150_000})])
def test_waf_entries_with_a_long_request_and_many_messages(entry):
    ev, _ = shield.parse_web_line(entry, NOW)
    assert (ev.ip, ev.kind, ev.status) == ("203.0.113.9", "waf_block", 403) and "941100" in ev.sample


def test_a_long_waf_entry_of_a_request_that_was_let_through():
    assert shield.parse_web_line(waf_nginx(2000, 200), NOW)[0].kind == "waf_alert"  # over the threshold, only watched
    ev, info = shield.parse_web_line(waf_nginx(2000, 200, last="920350"), NOW)
    assert ev is None and info["status"] == 200


def test_requests_counted_before_are_not_judged_again(monkeypatch):
    lines = [clf("203.0.113.9", f"08/Dec/2026:11:{m}:00 +0000") for m in range(10, 50)]
    _, _, cursor = shield.parse_log_batch([], lines, "+0000", NOW, 0, 0)
    judged = []
    kind = shield._web_kind
    monkeypatch.setattr(shield, "_web_kind", lambda *a: judged.append(a) or kind(*a))
    events, _, again = shield.parse_log_batch([], lines + [clf("203.0.113.9", "08/Dec/2026:11:55:00 +0000")], "+0000", NOW, 0, cursor)
    assert len(judged) == len(events) == 1 and again > cursor
