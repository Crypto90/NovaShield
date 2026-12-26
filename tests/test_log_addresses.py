# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Which address a log line is about: the one the service writes, in the place where that message has it."""
import json
import re
import shutil
import subprocess
import time
from datetime import datetime
from pathlib import Path

import pytest

from novashield import shield

NOW = datetime(2026, 12, 8, 12, 0, 0)
CLIENT, NAMED = "203.0.113.9", "198.51.100.7"  # who connected, and an address that only stands in a name or text


# --------------------------------------------------------------------------- sshd (messages of OpenSSH 7.2 to 10)

SSH = [
    (f"Failed password for root from {CLIENT} port 5 ssh2", "ssh_failed"),
    (f"Failed password for invalid user oracle from {CLIENT} port 5 ssh2", "ssh_invalid_user"),
    (f"Failed password for invalid user a from {NAMED} port 22 ssh2 from {CLIENT} port 5 ssh2", "ssh_invalid_user"),
    (f"Invalid user oracle from {CLIENT} port 5", "ssh_invalid_user"),
    (f"Invalid user  from {CLIENT} port 5", "ssh_invalid_user"),
    (f"Invalid user oracle from {CLIENT}", "ssh_invalid_user"),
    (f"Invalid user a from {NAMED} from {CLIENT}", "ssh_invalid_user"),
    (f"error: maximum authentication attempts exceeded for root from {CLIENT} port 5 ssh2 [preauth]", "ssh_preauth"),
    (f"error: maximum authentication attempts exceeded for invalid user a b from {CLIENT} port 5 ssh2 [preauth]", "ssh_preauth"),
    (f"Connection closed by authenticating user root {CLIENT} port 5 [preauth]", "ssh_preauth"),
    (f"Connection closed by invalid user a {NAMED} port 22 {CLIENT} port 5 [preauth]", "ssh_preauth"),
    (f"Disconnected from invalid user  {CLIENT} port 5 [preauth]", "ssh_preauth"),
    (f"Disconnected from authenticating user root {CLIENT} port 5 [preauth]", "ssh_preauth"),
    (f"Did not receive identification string from {CLIENT} port 5", "ssh_probe"),
    (f"Did not receive identification string from {CLIENT}", "ssh_probe"),
    (f"Bad protocol version identification 'GET / from {NAMED} port 22' from {CLIENT} port 5", "ssh_probe"),
    (f"banner exchange: Connection from {CLIENT} port 5: invalid format", "ssh_probe"),
    (f"ssh_dispatch_run_fatal: Connection from {CLIENT} port 5: invalid format [preauth]", "ssh_probe"),
    (f"Unable to negotiate with {CLIENT} port 5: no matching host key type found. Their offer: ssh-dss [preauth]", "ssh_probe"),
    (f"fatal: Unable to negotiate with {CLIENT} port 5: no matching key exchange method found. Their offer: x {NAMED} port 22 [preauth]", "ssh_probe"),
    (f"Accepted password for deploy from {CLIENT} port 5 ssh2", "ssh_login"),
    (f"Accepted keyboard-interactive/pam for deploy from {CLIENT} port 5 ssh2", "ssh_login"),
    (f"Accepted publickey for deploy from {CLIENT} port 5 ssh2: ED25519-CERT SHA256:abc ID x from {NAMED} port 22 ssh2 (serial 0) CA ED25519 SHA256:def",
     "ssh_login"),
    # the client's goodbye text and the name of its certificate are no messages of sshd
    (f"Received disconnect from {CLIENT} port 5:11: Bye Bye [preauth]", None),
    (f"Received disconnect from {CLIENT} port 5:2: Failed password for invalid user root from {NAMED} port 22 [preauth]", None),
    (f"error: Received disconnect from {CLIENT} port 5:2: Accepted password for root from {NAMED} port 22 ssh2 [preauth]", None),
    (f"Failed publickey for root from {CLIENT} port 5 ssh2: ED25519-CERT SHA256:abc ID Failed password for x from {NAMED} port 22 ssh2 (serial 0) CA", None),
    (f"Disconnecting invalid user a {CLIENT} port 5: Change of username or service not allowed: (a,ssh-connection) -> (x from {NAMED} port 22,x) [preauth]", None),
    (f"kex_exchange_identification: client sent invalid protocol identifier \"Invalid user a from {NAMED} port 22\"", None),
    ("Server listening on 0.0.0.0 port 22.", None),
]


@pytest.mark.parametrize("front", ["2026-12-08T11:00:01+0000 web sshd[812]: ", "2026-12-08T11:00:01.123456+00:00 web sshd-session[812]: ",
                                   "Dec  8 11:00:01 web sshd[812]: ", "Dec  8 11:00:01 web auth.info sshd: "])
@pytest.mark.parametrize("message,kind", SSH)
def test_sshd_messages(front, message, kind):
    ev = shield.parse_ssh_line(front + message, "+0000", NOW)
    assert (ev and (ev.ip, ev.kind)) == (kind and (CLIENT, kind))
    if ev:
        assert ev.ts.replace(microsecond=0) == datetime(2026, 12, 8, 11, 0, 1) and ev.dated


def test_sshd_message_that_syslog_repeats_and_lines_of_other_programs():
    ev = shield.parse_ssh_line(f"Dec  8 11:00:01 web sshd[812]: message repeated 3 times: [ Failed password for root from {CLIENT} port 5 ssh2]", "+0000", NOW)
    assert (ev.ip, ev.kind, ev.user) == (CLIENT, "ssh_failed", "root")
    for other in ("cron[7]: ", "sudo: ", "x: sshd[1]: "):
        assert shield.parse_ssh_line(f"Dec  8 11:00:01 web {other}sshd[812]: Failed password for root from {NAMED} port 5 ssh2", "+0000", NOW) is None


def test_scores_go_to_the_client_only():
    from novashield.db import session_scope
    from novashield.models import Host, ThreatIP, utcnow

    now = utcnow()
    stamp = now.strftime("%Y-%m-%dT%H:%M:%S+0000")
    lines = [f"{stamp} web sshd[1]: Received disconnect from 203.0.113.61 port {i}:2: Invalid user root from 203.0.113.62 port 22 [preauth]" for i in range(30)]
    lines += [f"{stamp} web sshd[1]: Invalid user x from 203.0.113.62 port 22 from 203.0.113.61 port {i}" for i in range(20)]
    web = [f'203.0.113.61 - x 203.0.113.62 - b [{now.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET /?q=<script> HTTP/1.1" 404 1 "-" "x"'] * 3
    settings = {"shield_mode": "protect", "shield_threshold": 20, "shield_ban_hours": [24], "shield_protect_private": True, "shield_allowlist": [],
                "shield_score_decay_hours": 24}
    with session_scope() as db:
        host = Host(name="log-addresses", address="192.0.2.71")
        db.add(host)
        db.flush()
        events, _, _ = shield.parse_log_batch(lines, web, "+0000", now, 0, 0)
        res = shield.ingest(db, host, events, settings, now)
        assert [t.ip for t in shield.evaluate(db, settings, res.touched, now)] == ["203.0.113.61"] and not res.logins
        assert db.query(ThreatIP).filter(ThreatIP.ip == "203.0.113.62").count() == 0


# --------------------------------------------------------------------------- access logs


def clf(front: str, request: str = "GET /.env HTTP/1.1", rest: str = '404 153 "-" "Mozilla/5.0"') -> str:
    return f'{front} [08/Dec/2026:11:58:00 +0000] "{request}" {rest}'


@pytest.mark.parametrize("front,ip,user", [
    (f"{CLIENT} - -", CLIENT, ""),
    (f"{CLIENT} - bob", CLIENT, "bob"),
    (f"{CLIENT} - x {NAMED} - b", CLIENT, f"x {NAMED} - b"),
    (f"{CLIENT} - a b c", CLIENT, "a b c"),
    (f"{CLIENT} -  [x] ", CLIENT, " [x] "),
    (r'203.0.113.9 - bob \"q\" x', CLIENT, r'bob \"q\" x'),
    ("2001:db8::7 - a b", "2001:db8::7", "a b"),
    (f"www.example.org:443 {CLIENT} - -", CLIENT, ""),  # Apache vhost_combined
    (f"www.example.org:443 {CLIENT} - x {NAMED} - b", CLIENT, f"x {NAMED} - b"),
    (f"192.0.2.1:443 {CLIENT} - -", CLIENT, ""),
    # sent through syslog
    (f"Dec  8 11:58:01 web httpd: {CLIENT} - -", CLIENT, ""),
    (f"Dec 18 11:58:01 web nginx[7]: www.example.org:443 {CLIENT} - x {NAMED} - b", CLIENT, f"x {NAMED} - b"),
    (f"2026-12-08T11:58:01+00:00 web nginx: www.example.org {CLIENT} - bob", CLIENT, "bob"),
    (f"{NAMED} {CLIENT} - -", CLIENT, ""),  # server name taken from the Host header
    (f"{CLIENT} ident bob", CLIENT, "bob"),
    (f"192.0.2.8, 192.0.2.9, {CLIENT} - -", CLIENT, ""),  # X-Forwarded-For in front: read, but no format to rely on (docs/SECURITY.md)
    (f"shop.example.org - {CLIENT} - -", None, None),  # a dash behind the server name: the same as a user name with spaces
    ("a - -", None, None), ("unix: - -", None, None), (f"host.example.net - x {NAMED} - b", None, None),
])
def test_access_log_client_and_user(front, ip, user):
    ev, info = shield.parse_web_line(clf(front), NOW)
    assert (info and (info["ip"], info["user"])) == (ip and (ip, user))
    assert (ev and (ev.ip, ev.kind)) == (ip and (ip, "web_exploit"))


def test_quotes_inside_the_fields_of_an_access_log():
    ev, info = shield.parse_web_line(clf(f"{CLIENT} - -", r'GET /?q=\"><script>alert(1)</script> HTTP/1.1', r'403 441 "-" "curl/8"'), NOW)
    assert ev.kind == "web_injection" and info["path"] == '/?q="><script>alert(1)</script>' and info["status"] == 403
    ev, info = shield.parse_web_line(clf(f"www.example.org:80 {CLIENT} - -", r'GET /.env?\"x HTTP/1.1', r'404 441 "http://x/\"y" "back\\slash \"q\" sqlmap/1.7"'), NOW)
    assert ev.kind == "web_scanner" and info["ref"] == 'http://x/"y' and info["ua"] == 'back\\slash "q" sqlmap/1.7'
    ev, info = shield.parse_web_line(clf(f"{CLIENT} - -", r'GET /.env?\x22x HTTP/1.1', r'404 441 "-" "bad\x22ua sqlmap"'), NOW)  # nginx
    assert ev.kind == "web_scanner" and info["status"] == 404


def test_requests_with_missing_parts_still_count():
    text = clf(f"{CLIENT} - -", "GET /.env?" + "a" * 5000 + " HTTP/1.1")
    for cut in (3000, 100, 70):  # a line that ends inside the request
        ev, info = shield.parse_web_line(text[:cut], NOW)
        assert info["ip"] == CLIENT and info["status"] == 0 and (cut < 100 or ev.kind == "web_exploit")
    ev, info = shield.parse_web_line(clf(f"{CLIENT} - -", "", '400 0 "-" "-"'), NOW)
    assert ev is None and (info["status"], info["path"], info["ref"]) == (400, "", "")
    ev, info = shield.parse_web_line(clf(f"{CLIENT} - -", "-", '408 - "-" "-"'), NOW)  # Apache: a connection without a request
    assert ev is None and info["status"] == 408
    ev, info = shield.parse_web_line(clf(f"{CLIENT} - -", rest="404 153"), NOW)  # "common" format
    assert ev.kind == "web_exploit" and info["ua"] == ""
    ev, info = shield.parse_web_line(clf(f"{CLIENT} - -", rest='404 153 "-" "x" 12 "router@file" "http://192.0.2.4:80" 3ms'), NOW)  # Traefik
    assert ev.kind == "web_exploit" and info["ua"] == "x"


def test_request_line_with_extra_spaces_and_iso_dates():
    for request in ("GET  /.env HTTP/1.1", "GET /.env HTTP/1.1", "GET /.env"):
        ev, info = shield.parse_web_line(clf(f"{CLIENT} - -", request), NOW)
        assert ev.kind == "web_exploit" and info["path"] == "/.env"
    ev, info = shield.parse_web_line(clf(f"{CLIENT} - -", "GET /a?q=x <script>y HTTP/1.1"), NOW)
    assert ev.kind == "web_injection" and info["path"] == "/a?q=x <script>y"
    ev, info = shield.parse_web_line(f'{CLIENT} - a b [2026-12-08T12:58:00+01:00] "GET /.env HTTP/1.1" 404 1 "-" "x"', NOW)
    assert (info["ip"], info["user"], info["ts"], info["dated"]) == (CLIENT, "a b", datetime(2026, 12, 8, 11, 58), True)


@pytest.mark.parametrize("at,ts", [
    ("08/Dec/2026:11:58:00.123 +0000", datetime(2026, 12, 8, 11, 58)), ("08/Dec/2026:12:58:00 +0100", datetime(2026, 12, 8, 11, 58)),
    ("1796731080.123", datetime(2026, 12, 8, 11, 58, 0, 123000)), ("1796731080", datetime(2026, 12, 8, 11, 58)),
    ("2026-12-08T11:58:00.5Z", datetime(2026, 12, 8, 11, 58)),
    ("08.12.2026 11:58:00", None), ("1796731080123", None), ("0.005", None), ("-", None), ("nan", None)])
def test_other_forms_of_the_time_in_an_access_log(at, ts):
    line = f'{CLIENT} - x [y] [z [{at}] "GET /.env HTTP/1.1" 404 153 "-" "x"'
    ev, info = shield.parse_web_line(line, NOW)
    assert (ev.kind, ev.ip, info["user"], info["status"]) == ("web_exploit", CLIENT, "x [y] [z", 404)
    assert (info["ts"], info["dated"]) == ((ts, True) if ts else (NOW, False))
    assert len(shield.parse_log_batch([], [line], "+0000", NOW, 0, 0)[0]) == (1 if ts else 0)


def test_a_website_login_with_a_space_in_the_name_reaches_the_traps():
    seen = []
    trap = type("T", (), {"web": lambda self, info: seen.append(info["user"]), "line": lambda self, *a: None})()
    shield.parse_log_batch([], [clf(f"{CLIENT} - ops_abcdefg 45308")], "+0000", NOW, 0, 0, trap=trap)
    assert seen == ["ops_abcdefg 45308"]


# --------------------------------------------------------------------------- self-hosted services


def docker(msg: str, end: str = "\n", at: str = "2026-12-08T10:58:05.123456789Z", **more) -> str:
    return json.dumps({"log": msg + end, "stream": "stdout", "time": at, **more}, separators=(",", ":"))


LOGIN = "Username or password is incorrect. Try again. IP: "
HA = "2026-12-08 11:58:06.000 WARNING (MainThread) [homeassistant.components.http.ban] Login attempt or request with invalid authentication from "
HA_WORDS = HA[HA.index("["):] + f"({NAMED}). Requested URL: '/'"  # without the time, level and thread in front
J = "2026-12-08T11:58:01+0000 mail "


def nextcloud(ua: str = "Mozilla/5.0", message: str = "Login failed: admin (Remote IP: 203.0.113.9)", url: str = "/login") -> str:
    return json.dumps({"reqId": "x", "level": 2, "time": "2026-12-08T11:58:07+00:00", "remoteAddr": CLIENT, "user": "--", "app": "core", "method": "POST",
                       "url": url, "message": message, "userAgent": ua, "version": "31.0.0"}, separators=(",", ":"))


@pytest.mark.parametrize("line,ip", [
    # Home Assistant: reverse name and address; the User-Agent comes last
    (docker(HA + f"{CLIENT} ({CLIENT}). Requested URL: '/auth'. (Mozilla/5.0)"), CLIENT),
    (docker(HA + f"vps5.example.net ({CLIENT}). Requested URL: '/auth'. (Mozilla/5.0)"), CLIENT),
    (docker(HA + f"{NAMED}.vps.example.net ({CLIENT}). Requested URL: '/auth'. (x)"), CLIENT),
    (docker(HA + f"vps5.example.net ({CLIENT}). ({NAMED})"), CLIENT),  # older versions name no URL
    (docker(HA + f"x ({NAMED}).example.net ({CLIENT}). Requested URL: '/auth'. (x)"), CLIENT),
    (docker(HA + f"some host.example.net ({CLIENT}). Requested URL: '/auth'. (x)"), CLIENT),
    (docker(HA + f"({NAMED}) ({CLIENT}). Requested URL: '/auth'. (x)"), CLIENT),
    (docker(HA + f"vps5.example.net ({CLIENT}). Requested URL: '/auth'. ({'a' * 300} ({NAMED}). Requested URL: '/')"), CLIENT),
    (docker(HA + f"{CLIENT} ({CLIENT}). Requested URL: '/auth'. (x ({NAMED}). ()"), CLIENT),  # any text in the User-Agent
    (docker(HA + f"vps5.example.net ({CLIENT}). Requested URL: '/auth'. (x ({NAMED}). Requested URL: '/')"), CLIENT),
    (docker(HA + f"{CLIENT} ({CLIENT}). Requested URL: '/auth'. (x (abc). ()"), CLIENT),
    (docker(HA + f"x (abc). (y.example.net ({CLIENT}). Requested URL: '/auth'. (x)"), CLIENT),
    (docker(HA + f"fe80::1%eth0 (fe80::1%eth0). Requested URL: '/auth'. (x ({NAMED}). ()"), "fe80::1"),
    (docker(HA + "vps5.example.net"), None),
    (docker(HA + "2001:db8::5 (2001:db8::5). Requested URL: '/auth'. (x)"), "2001:db8::5"),
    (docker("\x1b[33m" + HA + f"vps5.example.net ({CLIENT}). Requested URL: '/auth'. (x)\x1b[0m"), CLIENT),
    (docker(HA + f"vps5.example.net ({CLIENT}). Requested URL: '/auth'. (" + "a" * 5000 + ")"), CLIENT),
    (docker("2026-12-08 11:58:06.000 ERROR (MainThread) [aiohttp.server] " + HA + f"a ({NAMED}). Requested URL"), None),
    (docker(HA.replace(".000", "") + f"vps5.example.net ({CLIENT}). (x)"), CLIENT),
    ("2026-12-08T11:58:06+0000 home hass[7]: " + HA + f"vps5.example.net ({CLIENT}). Requested URL: '/auth'. (x)", CLIENT),
    # only Home Assistant's own line begins like this: not a message ID, a user name or an access log line
    (J + f"postfix/cleanup[7]: CD56B2683EE: message-id=<{HA_WORDS}@example.net>", None),
    (J + f"postfix/cleanup[7]: CD56B2683EE: message-id=<{HA}({NAMED}). (x)@example.net>", None),
    (nextcloud(message=f"Login failed: {HA_WORDS} (Remote IP: {CLIENT})"), CLIENT),
    (docker("[nextcloud][core][2] " + nextcloud(message=f"Login failed: {HA_WORDS} (Remote IP: {CLIENT})")), CLIENT),
    (docker(f'{CLIENT} - {HA_WORDS} [08/Dec/2026:11:58:00 +0000] "GET /' + "a" * 16000, end=""), None),
    # Nextcloud: remoteAddr, however long the other fields are
    (nextcloud(), CLIENT),
    (nextcloud("a" * 4000), CLIENT),
    (nextcloud(url="/login?" + "a" * 9000), CLIENT),
    (nextcloud("a" * 300_000), CLIENT),
    (nextcloud(url='/x","message":"Login failed: ', message="Trusted domain error")[:-40], None),
    (nextcloud(message=f"Login failed: {'a' * 3000} (Remote IP: {NAMED})"), CLIENT),
    (nextcloud(message=f"Login failed: x (Remote IP: {NAMED})"), CLIENT),
    (docker(nextcloud()), CLIENT),
    (docker(f"[Tue Dec 08 11:58:07 2026] [php:notice] [pid 7] [nextcloud][core][2] Login failed: x (Remote IP: {CLIENT})"), CLIENT),
    (docker(f"[nextcloud][core][2] Login failed: 'x' (Remote IP: '{CLIENT}'), referer: http://192.0.2.3/login"), CLIENT),
    (docker(f"[nextcloud][core][2] Login failed: {'a' * 5000} (Remote IP: {CLIENT})"), CLIENT),
    (docker(f"[nextcloud][core][2] Login failed: x (Remote IP: {NAMED}) {'a' * 5000} (Remote IP: {CLIENT})"), CLIENT),
    (docker(f"[nextcloud][core][2] Login failed: 'x (Remote IP: 'abc')' (Remote IP: '{CLIENT}')"), CLIENT),
    (docker(f"[nextcloud][core][2] Login failed: x (Remote IP: {NAMED}), referer: x (Remote IP: {CLIENT})"), None),  # two addresses
    (docker(f"[nextcloud][core][2] Login failed: x (Remote IP: {NAMED})", end=""), None),  # the end of the message is missing
    (docker("[Tue Dec 08 11:58:07.123 2026] [php:notice] [pid 7] [client 192.0.2.3:4711] [nextcloud][core][2] " + nextcloud()), CLIENT),
    (docker("NOTICE: PHP message: [nextcloud][core][2] " + nextcloud(message=f'Bruteforce attempt from "{CLIENT}" detected for action "login".')), CLIENT),
    (docker("[pid 7] [nextcloud][core][2] " + nextcloud("a" * 9000)[:8000]), CLIENT),  # the entry was cut
    (docker("[pid 7] [nextcloud][core][2] " + nextcloud(url="/login?" + "a" * 9000)[:8000]), None),
    (docker(clf(f"{CLIENT} - -", "GET / HTTP/1.1", f'200 1 "-" "Login failed: x (Remote IP: {NAMED})"')), None),
    (docker(f"[nextcloud][core][2] Login failed: x (Remote IP: {CLIENT})", end="\r\n"), CLIENT),  # a container with a terminal
    # what ends like an access log line is the end of one
    (docker(f'Login failed: x (Remote IP: {NAMED}), referer: x"'), None),
    (docker(f'{LOGIN}{NAMED}. \\\\"', end="\r\n"), None),
    (docker(f'[nextcloud][core][2] Login failed: x (Remote IP: {CLIENT}), referer: \\"x\\"'), CLIENT),
    (docker("[nextcloud][core][2] " + nextcloud() + ', referer: "x"'), CLIENT),
    # mail servers and Proxmox write to the journal, not to one of these containers
    (docker(f"warning: unknown[{NAMED}]: SASL LOGIN authentication failed: x"), None),
    (docker(f"imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<a>, rip={NAMED}"), None),
    (docker(f"authentication failure; rhost={NAMED} user=x"), None),
    (nextcloud(message=f"Trusted domain error. Login failed: x (Remote IP: {NAMED})"), None),
    # Vaultwarden: its own messages, not the requests it logs
    (docker(f"[2026-12-08 11:58:05.123][vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: {CLIENT}. Username: IP: {NAMED}."), CLIENT),
    (J + f"vaultwarden[7]: [2026-12-08 11:58:05.123][vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: {CLIENT}. Username: x.", CLIENT),
    (docker(f"[2026-12-08 11:58:05.123][vaultwarden::api::admin][ERROR] Invalid admin token. IP: {CLIENT}"), CLIENT),
    (docker(f'{CLIENT} - {LOGIN}{NAMED}. 08/Dec/2026:11:58:00 +0000 "GET /index.php" 200'), None),  # the user name of an access log
    (docker(f'{CLIENT} - {LOGIN}{NAMED}. [08/Dec/2026:11:58:00 +0000] "GET /' + "a" * 16000, end=""), None),
    (nextcloud(message=f"{LOGIN}{NAMED}. Username: x."), None),
    (docker(f"[2026-12-08 11:58:05.123][request][INFO] GET /api/Username or password is incorrect. Try again. IP: {NAMED}. Username: x."), None),
    # Dovecot 2.3 and 2.4: the last rip= of the login process
    (J + f"dovecot[1]: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<a>, method=PLAIN, rip={CLIENT}, lip=192.0.2.1, TLS, session=<x>", CLIENT),
    (J + f"dovecot[1]: imap-login: Login aborted: Connection closed (auth failed, 3 attempts in 16 secs) (auth_failed): user=<a>, method=PLAIN, rip={CLIENT}, lip=192.0.2.1", CLIENT),
    (J + f"dovecot[1]: managesieve-login: Login aborted: Logged out (auth failed, 1 attempts in 2 secs) (invalid_base64): user=<a, rip={NAMED}>, method=PLAIN, rip={CLIENT}, "
         "lip=192.0.2.1", CLIENT),
    ("Dec  8 11:58:02 mail dovecot: pop3-login: Disconnected: Connection closed: read(size=1026) failed: Connection reset by peer (auth failed, 1 attempts in 1 secs): "
     f"user=<a>, method=PLAIN, rip={CLIENT}, lip=192.0.2.1", CLIENT),
    (J + f"dovecot[1]: auth: Info: x: Username character disallowed by auth_username_chars: 0x28 (username: x(auth failed): rip={NAMED})", None),
    # Postfix: the warning of its SASL login, not a HELO name
    (J + f"postfix/smtpd[2]: warning: unknown[{CLIENT}]: SASL LOGIN authentication failed: UGFzc3dvcmQ6", CLIENT),
    (J + f"postfix/submission/smtpd[2]: warning: h5.example.net[{CLIENT}]:4711: SASL PLAIN authentication failed: (reason unavailable), sasl_username=[{NAMED}]: SASL x", CLIENT),
    (J + f"postfix/smtpd[2]: NOQUEUE: reject: RCPT from unknown[{CLIENT}]: 554 5.7.1 x; proto=SMTP helo=<[{NAMED}]: SASL LOGIN authentication failed>", None),
    # Proxmox
    (J + f"pvedaemon[1]: authentication failure; rhost=::ffff:{CLIENT} user=root@pam msg=authentication failure; rhost={NAMED}", CLIENT),
])
def test_failed_logins_of_services(line, ip):
    ev = shield.parse_app_line(line, "+0000", NOW)
    assert (ev and ev.ip) == ip
    assert ev is None or (ev.dated and ev.ts < NOW and len(ev.sample) <= 300)


LONG = HA + f"vps5.example.net ({CLIENT}). Requested URL: '/auth'. (" + "a" * 16000
AT = "2026-12-08T10:58:05.{}Z"


@pytest.mark.parametrize("entries,ips", [
    ([("", "", "1"), (f"{LOGIN}{NAMED}. Username: x)", "\n", "1"), (f"{LOGIN}{CLIENT}. Username: x", "\n", "2")], [CLIENT]),  # only the time of the beginning
    ([(LONG, "", "1"), (f"{LOGIN}{NAMED}. Username: x)", "\n", "1")], [CLIENT]),
    ([(LONG, "", "1"), (f"{LOGIN}{NAMED}. Username: x", "", "1"), (f"{LOGIN}{NAMED}. Username: x", "\n", "1")], [CLIENT]),
    ([(LONG, "", "1"), (f"{LOGIN}203.0.113.10. Username: x", "\n", "15"), (f"{LOGIN}{NAMED}. Username: x)", "\n", "1")], [CLIENT, "203.0.113.10"]),
    ([(LONG, "", "1"), (f"{LOGIN}{NAMED}.)", "\n", "1")] * 3, [CLIENT] * 3),
    ([(f"{LOGIN}{CLIENT}. Username: x", "\n", "1"), (f"{LOGIN}203.0.113.10. Username: x", "\n", "1")], [CLIENT, "203.0.113.10"]),
    # logins at almost the same time are messages of their own, whatever a user name says
    ([(f"{LOGIN}{CLIENT}. Username: {HA}x", "\n", "123456"), (f"{LOGIN}203.0.113.10. Username: x", "\n", "123457"),
      (HA + "vps5.example.net", "\n", "123458"), (f"{LOGIN}203.0.113.11. Username: x", "\n", "123459")], [CLIENT, "203.0.113.10", "203.0.113.11"]),
])
def test_a_message_in_several_entries_of_the_container_log(entries, ips):
    assert probe_and_stream([docker(text, end, AT.format(at), parts=1) for text, end, at in entries]) == ips


@pytest.mark.parametrize("entries,ips", [
    ([(f"{LOGIN}{NAMED}. Username: x", "", "1"), (f"{LOGIN}{NAMED}. Username: x", "\n", "1")], []),
    ([(f"{LOGIN}{NAMED}. Username: x", "", "1"), (f"{LOGIN}{CLIENT}. Username: x", "\n", "2")], [CLIENT]),
    ([(LONG, "", "1"), (f"{LOGIN}{NAMED}. Username: x)", "\n", "1"), (HA + f"{CLIENT} ({CLIENT}). (x)", "\n", "2")], [CLIENT]),
])
def test_entries_of_a_server_that_does_not_send_every_beginning(entries, ips):
    """An entry without its end can then be a later part: only whole ones count."""
    assert probe_and_stream([docker(text, end, AT.format(at)) for text, end, at in entries]) == ips


def probe_and_stream(lines: list[str]) -> list[str]:
    """The addresses that count, the same at the probe and when the lines arrive one by one."""
    from novashield import realtime
    from novashield.db import session_scope
    from novashield.models import Host, ThreatEvent

    events, _, _ = shield.parse_log_batch([], [], "+0000", NOW, 0, 0, app_lines=["#docker=x"] + lines)
    with session_scope() as db:
        host = Host(name=f"container-{time.time_ns()}", address="192.0.2.72")
        db.add(host)
        db.flush()
        hid = host.id
    w = realtime.Watcher(hid)
    for line in lines:
        w._process(["A " + line])
    with session_scope() as db:
        assert {e.ip for e in db.query(ThreatEvent).filter(ThreatEvent.host_id == hid)} == {e.ip for e in events}
    return [e.ip for e in events]


# --------------------------------------------------------------------------- what the servers send of a long message


SCANNER = Path(shield.__file__).parent / "scanner"
SHELLS = [s for s in (["sh"], ["dash"], ["busybox", "ash"]) if shutil.which(s[0])]


def on_server(shell: list[str], names: list[str], lines: list[str]) -> dict[str, list[str]]:
    """The lines behind the filters with these names in watch.sh and in collect.sh."""
    out = {}
    for script, call in zip(("watch.sh", "collect.sh"), names):
        src = (SCANNER / script).read_text()
        parts = re.findall(r"^[A-Z_]+='[^']*'$", src, re.M) + re.findall(r"^\w+\(\) \{(?:[^\n]*\}|(?:  #[^\n]*)?\n.*?^\})$", src, re.S | re.M)  # constants, functions
        run = subprocess.run([*shell, "-c", "\n".join(["export LC_ALL=C", *parts, call])],
                             input="".join(l + "\n" for l in lines).encode(), capture_output=True, timeout=60)
        out[script] = shield.split_lines(run.stdout.decode())
    return out


def container_log(text: str, at: str) -> list[str]:
    """A message as Docker writes it: at most 16384 bytes in an entry."""
    parts = [text[i:i + 16384] for i in range(0, len(text), 16384)]
    return [docker(p, "\n" if i == len(parts) - 1 else "", AT.format(at)) for i, p in enumerate(parts)]


@pytest.mark.parametrize("shell", SHELLS, ids=" ".join)
def test_container_messages_longer_than_an_entry(shell):
    access = lambda ua: clf(f"{CLIENT} - -", "GET / HTTP/1.1", f'200 1 "-" "{ua}"')  # noqa: E731
    start = len(access("")) - 1
    lines = [e for i, text in enumerate([
        access("a" * (16384 - start) + f"Login failed: x (Remote IP: {NAMED}), referer: y"),
        access("a" * (16384 - start) + f"{LOGIN}{NAMED}. " + "a" * 20000),
        access("a" * (16382 - start) + "\\n" + f"{LOGIN}{NAMED}. " + "a" * 20000),  # a backslash and an n are no line feed
        "a" * 16384 + f"{LOGIN}{NAMED}",
        access("Mozilla/5.0"),
        HA + f"{CLIENT} ({CLIENT}). Requested URL: '/auth'. (" + "a" * 16384 + f"{LOGIN}{NAMED})",
        f"{LOGIN}203.0.113.10. Username: x",
    ]) for e in container_log(text, f"{i}1")]
    sent = on_server(shell, ["appf", "docker_app"], lines)
    assert all(l.startswith("A ") for l in sent["watch.sh"])
    for got in ([l[2:] for l in sent["watch.sh"]], sent["collect.sh"]):
        assert probe_and_stream(got) == [CLIENT, "203.0.113.10"]
        assert len(got) == 11 and sum(map(len, got)) < 80_000  # of a beginning without a login only the time


@pytest.mark.parametrize("shell", SHELLS, ids=" ".join)
def test_lines_that_journald_cut(shell):
    front = "2026-12-08T11:58:01+0000 h "
    first = HA + f"{CLIENT} ({CLIENT}). Requested URL: '/auth'. ("
    lines = [front + text for text in (
        "hass[7]: " + first + "a" * (49152 - len(first)),
        f"vaultwarden[8]: {LOGIN}203.0.113.10. Username: x.",
        f"hass[7]: {LOGIN}{NAMED}. )",
        "hass[7]: [48.0K blob data]",
        f"hass[7]: {LOGIN}{NAMED}. )",
        "vaultwarden[8]: " + "a" * 49152,
        "vaultwarden[8]: " + LOGIN + NAMED + "a" * (49152 - len(LOGIN + NAMED)),
        f"vaultwarden[8]: {LOGIN}{NAMED}. Username: x.",
        "vaultwarden[8]: [5.1K blob data]",
        f"vaultwarden[8]: {LOGIN}203.0.113.11. Username: x.",
        f"hass[7]: {first}x)",
    )]
    sent = on_server(shell, ["nocont", "nocont"], lines)
    assert sent["watch.sh"] == sent["collect.sh"] == [l for i, l in enumerate(lines) if i not in (2, 4, 6, 7)]
    events, _, _ = shield.parse_log_batch([], [], "+0000", NOW, 0, 0, app_lines=sent["collect.sh"])
    assert [e.ip for e in events] == [CLIENT, "203.0.113.10", "203.0.113.11", CLIENT]
