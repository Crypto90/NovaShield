# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""0.4.8: failed logins of self-hosted services feed the Active Shield."""
import json
import os
import re
import shutil
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from novashield import shield
from novashield.db import session_scope
from novashield.models import Host, ThreatIP, utcnow
from novashield.scanner import parse

SCANNER = Path(__file__).resolve().parent.parent / "novashield" / "scanner"
NOW = datetime(2026, 12, 8, 12, 0, 0)


def _docker(msg: str, t: str = "2026-12-08T10:58:05.123456789Z") -> str:
    return json.dumps({"log": msg + "\n", "stream": "stdout", "time": t})


CASES = [
    ("2026-12-08T11:58:01+0100 mail postfix/smtpd[2211]: warning: unknown[203.0.113.9]: SASL LOGIN authentication failed: "
     "UGFzc3dvcmQ6", "203.0.113.9", "mail_auth"),
    ("2026-12-08T11:58:02+0100 mail dovecot[812]: imap-login: Disconnected: Connection closed (auth failed, 3 attempts in 15 "
     "secs): user=<info>, method=PLAIN, rip=2001:db8:dead::7, lip=192.0.2.1, TLS, session=<x>", "2001:db8:dead::7", "mail_auth"),
    ("2026-12-08T11:58:03+0100 pve pvedaemon[1201]: authentication failure; rhost=::ffff:203.0.113.10 user=root@pam "
     "msg=Authentication failure", "203.0.113.10", "proxmox_auth"),
    ("2026-12-08T11:58:04+0100 pbs proxmox-backup-proxy[900]: authentication failure; rhost=[::ffff:203.0.113.11]:51234 "
     "user=admin@pbs msg=authentication failed", "203.0.113.11", "proxmox_auth"),
    (_docker("[2026-12-08 11:58:05.123][vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. "
             "IP: 203.0.113.12. Username: a@b.c."), "203.0.113.12", "vaultwarden_auth"),
    (_docker("2026-12-08 11:58:06.000 WARNING (MainThread) [homeassistant.components.http.ban] Login attempt or request with "
             "invalid authentication from 203.0.113.13 (203.0.113.13). Requested URL: '/auth/login_flow/x'. (Mozilla/5.0)"),
     "203.0.113.13", "homeassistant_auth"),
    (json.dumps({"reqId": "x", "level": 2, "time": "2026-12-08T11:58:07+01:00", "remoteAddr": "203.0.113.14", "app": "core",
                 "message": "Login failed: 'admin' (Remote IP: '203.0.113.14')"}), "203.0.113.14", "nextcloud_auth"),
    (json.dumps({"time": "2026-12-08T11:58:08+01:00", "remoteAddr": "203.0.113.15", "app": "core",
                 "message": 'Bruteforce attempt from "203.0.113.15" detected for action "login".'}), "203.0.113.15", "nextcloud_auth"),
]


@pytest.mark.parametrize("line,ip,kind", CASES)
def test_failed_logins_of_self_hosted_services(line, ip, kind):
    ev = shield.parse_app_line(line, "+0100", NOW)
    assert ev is not None and (ev.ip, ev.kind) == (ip, kind)
    assert ev.ts < NOW and NOW - ev.ts < timedelta(hours=2)  # the line's own time, in UTC


def test_names_chosen_by_the_attacker_do_not_pick_the_address():
    # the user name comes before the address in these formats: the address the service writes last/itself counts
    nc = json.dumps({"time": "2026-12-08T11:58:07+01:00", "remoteAddr": "203.0.113.66",
                     "message": "Login failed: 'x' (Remote IP: '198.51.100.1')' (Remote IP: '203.0.113.66')"})
    assert shield.parse_app_line(nc, "+0000", NOW).ip == "203.0.113.66"
    dove = ("2026-12-08T11:58:02+0100 mail dovecot[812]: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): "
            "user=<a>, rip=198.51.100.1, x=<>, method=PLAIN, rip=203.0.113.67, lip=192.0.2.1, session=<y>")
    assert shield.parse_app_line(dove, "+0000", NOW).ip == "203.0.113.67"
    vw = _docker("Username or password is incorrect. Try again. IP: 203.0.113.68. Username: IP: 198.51.100.1.")
    assert shield.parse_app_line(vw, "+0000", NOW).ip == "203.0.113.68"
    for other in ("2026-12-08T11:58:09+0100 mail postfix/smtpd[2211]: connect from unknown[203.0.113.9]",
                  _docker("Login failed for a reason without an address"), "{broken json Login failed"):
        assert shield.parse_app_line(other, "+0000", NOW) is None


def test_app_lines_have_their_own_cursor_and_block_after_about_ten_failures():
    now = utcnow()
    stamp = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S+0000")  # noqa: E731
    lines = [f"{stamp(now - timedelta(minutes=30 - i))} vw vaultwarden[7]: Username or password is incorrect. Try again. "
             f"IP: 198.51.100.77. Username: x." for i in range(11)]
    epoch = lambda d: d.replace(tzinfo=timezone.utc).timestamp()  # noqa: E731 - utcnow() is naive UTC, not local time
    cursors = {"app": epoch(now - timedelta(minutes=25, seconds=30))}
    events, _, _ = shield.parse_log_batch([], [], "+0000", now, 0, 0, cursors=cursors, app_lines=["#source=journal"] + lines)
    assert len(events) == 6  # the five older ones were read before
    assert cursors["app"] > epoch(now - timedelta(minutes=22))
    events, _, _ = shield.parse_log_batch([], [], "+0000", now, 0, 0, cursors={}, app_lines=lines)
    settings = {"shield_mode": "protect", "shield_threshold": 20, "shield_score_decay_hours": 24, "shield_ban_hours": [24],
                "shield_allowlist": [], "shield_protect_private": True, "shield_single_host_block_limit": 0}
    with session_scope() as db:
        host = Host(name=f"vw-{time.time_ns()}", address="192.0.2.60", kind="linux")
        db.add(host)
        db.flush()
        res = shield.ingest(db, host, events, settings, now)
        newly = shield.evaluate(db, settings, res.touched, now)
        assert [t.ip for t in newly] == ["198.51.100.77"]
        assert db.query(ThreatIP).filter(ThreatIP.ip == "198.51.100.77").one().kinds == {"vaultwarden_auth": 11}


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
def test_stream_passes_only_failed_logins():
    src = (SCANNER / "watch.sh").read_text()
    fn = re.search(r"^appf\(\) \{.*?^\}", src, re.S | re.M).group(0)
    lines = "\n".join([CASES[0][0], CASES[2][0], "2026-12-08T11:58:09+0100 mail postfix/smtpd[2211]: connect from x[1.2.3.4]",
                       CASES[4][0], CASES[6][0], "Dec  8 10:00:00 h dovecot: imap(user): Logged out"]) + "\n"
    out = subprocess.run(["sh", "-c", fn + "\nappf"], input=lines, capture_output=True, text=True, timeout=10).stdout.splitlines()
    assert len(out) == 4 and all(l.startswith("A ") for l in out)


@pytest.mark.skipif(shutil.which("sh") is None or shutil.which("timeout") is None, reason="needs a POSIX shell")
def test_collector_reads_the_service_journal_and_app_containers(tmp_path):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    log = tmp_path / "abc123-json.log"
    log.write_text(CASES[4][0] + "\n" + _docker("vaultwarden started") + "\n")
    (bin_ / "journalctl").write_text("#!/bin/sh\ncase \" $* \" in *\" -u \"*) printf '%s\\n' \"$NS_FAKE_LINE\" "
                                     "'2026-12-08T11:00:00+0100 mail postfix/smtpd[1]: connect from x[1.2.3.4]' ;; esac\nexit 0\n")
    (bin_ / "docker").write_text(f"#!/bin/sh\ncase \"$1\" in ps) [ \"$2\" = -q ] && echo abc123 ;; "
                                 f"inspect) echo 'vaultwarden/server:1.32 {log}'; echo 'nginx:1.27 {tmp_path}/other-json.log' ;; esac\nexit 0\n")
    for f in bin_.iterdir():
        f.chmod(0o755)
    # the collector puts the system directories first in PATH: a copy that looks in the fake ones before them
    src = (SCANNER / "collect.sh").read_text()
    line = next(l for l in src.splitlines() if l.startswith("export PATH="))
    script = tmp_path / "collect.sh"
    script.write_text(src.replace(line, line + f"\nPATH={bin_}:$PATH", 1))
    env = {"NS_MODE": "probe", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "NS_FAKE_LINE": CASES[0][0]}
    out = subprocess.run(["sh", str(script)], env=env, capture_output=True, text=True, timeout=120).stdout
    _, raw = parse.parse_all(out)
    app = raw["app_log"]
    assert CASES[0][0] in app and CASES[4][0][:-1] + ',"parts":1}' in app and not any("connect from" in l or "started" in l for l in app)
    evs = [shield.parse_app_line(l, "+0100", NOW) for l in app if not l.startswith("#")]
    assert {(e.ip, e.kind) for e in evs} == {("203.0.113.9", "mail_auth"), ("203.0.113.12", "vaultwarden_auth")}
    assert os.path.exists(log)
