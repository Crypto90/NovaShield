# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The live log stream: what waits is limited, logins never wait behind web requests, and it finds what the periodic
check finds (rejected logins, bursts of refused requests)."""
import asyncio
import json
import time
from datetime import timedelta
from types import SimpleNamespace

import pytest

from novashield import engine, realtime, shield
from novashield.db import session_scope
from novashield.models import Host, ThreatEvent, ThreatIP, utcnow


@pytest.fixture()
def host(monkeypatch):
    sent = []
    monkeypatch.setattr(realtime, "notify", lambda event, sev, title, msg="", **k: sent.append(title))
    monkeypatch.setattr(shield, "notify", lambda *a, **k: None)
    with session_scope() as db:
        db.query(ThreatEvent).delete()
        db.query(ThreatIP).delete()
        h = Host(name=f"live-{time.time_ns()}", address="192.0.2.71", kind="linux", options={"access": {"mode": "gate", "tier": "monitor"}})
        db.add(h)
        db.flush()
        hid = h.id
    yield SimpleNamespace(id=hid, sent=sent)
    realtime._watchers.pop(hid, None)
    with session_scope() as db:
        db.delete(db.get(Host, hid))
        db.query(ThreatEvent).delete()
        db.query(ThreatIP).delete()


def web(ip: str, request: str = "GET / HTTP/1.1", status: int = 200, ago: float = 0) -> str:
    return f'W {ip} - - [{utcnow() - timedelta(seconds=ago):%d/%b/%Y:%H:%M:%S} +0000] "{request}" {status} 1 "-" "Mozilla/5.0"'


def ssh(ip: str) -> str:
    return f"S {utcnow():%Y-%m-%dT%H:%M:%S}+00:00 web sshd[7]: Failed password for root from {ip} port 4711 ssh2"


def kinds() -> dict:
    with session_scope() as db:
        return {(t.ip, k): n for t in db.query(ThreatIP) for k, n in (t.kinds or {}).items()}


def rejected(login: str, refused: str) -> list[str]:
    return ([web(login, "POST /api/login HTTP/1.1", 401) for _ in range(40)] + [web(refused, f"GET /p{i} HTTP/1.1", 403) for i in range(60)]
            + [web("203.0.113.30", "GET /api/session HTTP/1.1", 401) for _ in range(50)]  # an app that polls while logged out
            + [web("203.0.113.31", "POST /api/login HTTP/1.1", 401) for _ in range(4)]  # somebody mistyped
            + [web("203.0.113.32", "GET /old HTTP/1.1", 404) for _ in range(25)])


def test_stream_counts_rejected_logins_and_refused_requests(host):
    w = realtime.Watcher(host.id)
    lines = rejected("203.0.113.77", "203.0.113.78")
    for i in range(0, len(lines), 30):  # arrives in small parts
        w._process(lines[i:i + 30])
    assert kinds() == {("203.0.113.77", "web_auth_fail"): 40, ("203.0.113.78", "web_errors"): 60, ("203.0.113.32", "web_404"): 20}


def test_agent_lines_count_the_same(host):
    realtime.agent_push(host.id, "\n".join(rejected("203.0.113.79", "2001:db8:9:9::5")))
    assert kinds() == {("203.0.113.79", "web_auth_fail"): 40, ("2001:db8:9:9::", "web_errors"): 60, ("203.0.113.32", "web_404"): 20}


def test_waiting_lines_are_limited_and_logins_have_their_own_place(monkeypatch):
    monkeypatch.setattr(realtime, "MAX_WAITING", 100)
    b = realtime.Backlog()
    for i in range(500):
        b.add(web("203.0.113.5"))
        b.add(f'W {{"level":"info","request":{{"remote_ip":"203.0.113.6","client_ip":"203.0.113.7","uri":"/{i}"}}}}')
    b.add("W ---")
    for i in range(3):
        b.add(ssh(f"203.0.113.{40 + i}"))
        b.add("H")
        b.add(f"M {i}")
    assert (len(b.web), len(b.other), list(b.metrics)) == (100, 3, ["M 0", "M 1", "M 2"])
    lines, floods, skipped = b.take()
    assert len(lines) == 103 and lines[0].startswith("S ") and skipped == 901
    assert floods == {"203.0.113.5": 450, "203.0.113.7": 450}  # skipped, but still counted for floods
    assert b.take() == ([], {}, 0) and b.chars == {"web": 0, "other": 0}


def test_a_skipped_request_counts_for_the_address_its_line_is_read_with(monkeypatch):
    at = f"[{utcnow():%d/%b/%Y:%H:%M:%S} +0000]"
    caddy = {"level": "info", "ts": time.time(), "logger": "http.log.access.log0", "msg": "handled request",
             "request": {"remote_ip": "203.0.113.6", "remote_port": "4711", "client_ip": "203.0.113.7", "method": "GET", "host": "example.org", "uri": "/",
                         "headers": {"User-Agent": ["x"], "client_ip": "198.51.100.5"}}, "client_ip": "198.51.100.6", "status": 200}
    older = {**caddy, "request": {k: v for k, v in caddy["request"].items() if k != "client_ip"}}
    short = {"ts": caddy["ts"], "request": {k: v for k, v in caddy["request"].items() if k in ("remote_ip", "client_ip", "method", "uri")}, "status": 200}
    named = f'198.51.100.5 203.0.113.8 - - {at} "GET / HTTP/1.1" 200 1 "-" "x"'  # the name of the website first
    lines = [(web("203.0.113.5")[2:], "203.0.113.5"), (web("2001:db8:7::5")[2:], "2001:db8:7::5"), (named, "203.0.113.8"),
             (f'example.org:443 203.0.113.8 - some body {at} "GET / HTTP/1.1" 200 1', "203.0.113.8"),
             *((json.dumps(d, separators=s), ip) for d, ip in ((caddy, "203.0.113.7"), (older, "203.0.113.6"), (short, "203.0.113.7"))
               for s in ((",", ":"), (", ", ": "))),
             ("203.0.113.5 is not a request", ""), ('{"request":{}}', "")]
    for line, ip in lines:
        info = shield.parse_web_line(line, utcnow())[1]
        assert realtime.request_source(line) == ip == (info["ip"] if info else ""), line
    # the access log has a line about the same request as well
    asked = {"method": "GET", "uri": "/", "headers": {"client_ip": "198.51.100.5", "User-Agent": "x"}}
    waf = [{"transaction": {"client_ip": "203.0.113.7", "time_stamp": f"{utcnow():%a %b %d %H:%M:%S %Y}", "request": asked, "response": {"http_code": 200}}},
           {"transaction": {"time": f"{utcnow():%d/%b/%Y:%H:%M:%S} +0000", "transaction_id": "x", "remote_address": "203.0.113.7"}, "request": asked}]
    monkeypatch.setattr(realtime, "MAX_WAITING", 1)
    b = realtime.Backlog()
    for line in [web("203.0.113.5")[2:], *(json.dumps(d, separators=(",", ":")) for d in waf), named]:
        b.add("W " + line)
    assert b.take()[1:] == ({"203.0.113.8": 1}, 3)


def test_long_waiting_lines_are_limited_by_size(monkeypatch):
    monkeypatch.setattr(realtime, "MAX_WAITING_CHARS", 300_000)
    b = realtime.Backlog()
    for _ in range(50):
        b.add("W " + "x" * 90_000)
        b.add("A " + "x" * 300_000)
    assert len(b.web) == 4 and all(len(l) == 2 + 90_000 for l in b.web)
    assert len(b.other) == 50 and all(len(l) == 2 + 4096 for l in b.other) and b.skipped == 46


def test_a_flood_of_skipped_requests_is_still_a_flood(host):
    w = realtime.Watcher(host.id)
    realtime._watchers[host.id] = w
    w._process([web("203.0.113.8")], realtime.Counter({"203.0.113.8": 4000, "203.0.113.9": 3}), 4003)
    assert kinds() == {("203.0.113.8", "web_flood"): 1}
    assert "4,003 log entries skipped" in realtime.skipped_note(host.id)
    w._process([web("203.0.113.8")], None, 10)
    assert len([t for t in host.sent if "reports more than" in t]) == 1  # said once, not with every batch


def test_more_new_sources_than_recorded_are_named_on_the_servers_page(host, monkeypatch):
    monkeypatch.setattr(shield, "NEW_SOURCES_HOUR", 5)
    shield._named.clear()
    w = realtime._watchers[host.id] = realtime.Watcher(host.id)
    w._process([web(f"203.0.113.{i}", "GET /.env HTTP/1.1", 404) for i in range(1, 21)])
    assert len(kinds()) == 5 and "15 of the last ones, most of them from 203.0.113.0/24, are only remembered" in realtime.skipped_note(host.id)
    assert "log entries skipped" not in realtime.skipped_note(host.id) and not host.sent
    w._process([web("203.0.113.20", "GET /.env HTTP/1.1", 404)] * 3)
    assert kinds()[("203.0.113.20", "web_exploit")] == 4
    w.crowd = (w.crowd[0], time.time() - 3700)
    assert realtime.skipped_note(host.id) == ""
    shield._named.clear()


class Process:
    """What asyncssh hands out for a running command; the server has sent all of it already."""

    def __init__(self, text: str):
        self.text, self.stdout = text, self
        self.stdin = SimpleNamespace(write=lambda *a: None, write_eof=lambda: None)

    async def read(self, n: int = -1) -> str:
        part, self.text = self.text[:n], self.text[n:]
        return part

    async def __aiter__(self):
        for line in self.text.split("\n"):
            yield line + "\n"

    def close(self):
        pass


def run_stream(host_id: int, text: str) -> realtime.Watcher:
    async def run():
        async def create_process(*a, **k):
            return Process(text)
        w = realtime.Watcher(host_id)
        w.conn = SimpleNamespace(conn=SimpleNamespace(create_process=create_process))
        with pytest.raises(ConnectionError, match="log stream ended"):
            await w._stream()
        return w
    return asyncio.run(run())


def test_stream_skips_web_lines_of_a_flood_but_no_login(host, monkeypatch):
    monkeypatch.setattr(realtime, "MAX_WAITING", 300, raising=False)
    lines = [web("203.0.113.5")] * 3000
    lines[2000:2000] = [ssh("203.0.113.44")] * 25
    w = run_stream(host.id, "READY\n" + "\n".join(lines) + "\nM 1 0.1 1 5 5 0\n")
    assert kinds()[("203.0.113.44", "ssh_failed")] == 25 and kinds()[("203.0.113.5", "web_flood")] == 1
    assert w.skipped == 2700 and w.lines == 3025 and len(w.metrics) == 1


def test_a_batch_that_fails_does_not_end_the_stream(host, monkeypatch):
    real, seen = realtime.Watcher._read, []

    def read(self, lines, *a):
        seen.append(len(lines))
        if len(seen) == 1:
            raise RuntimeError("database is locked")
        return real(self, lines, *a)
    monkeypatch.setattr(realtime.Watcher, "_read", read)
    monkeypatch.setattr(realtime, "BATCH", 10)
    w = run_stream(host.id, "\n".join([web("203.0.113.5")] * 10 + [ssh("203.0.113.45")] * 10 + [web("203.0.113.5")] * 10) + "\n")
    assert sum(seen) == 30 and "not evaluated" in w.last_error


def test_a_line_that_cannot_be_read_is_skipped(host, monkeypatch):
    real = shield.parse_ssh_line

    def parse(line, *a):
        if "203.0.113.46" in line:
            raise ValueError("day is out of range for month")
        return real(line, *a)
    monkeypatch.setattr(shield, "parse_ssh_line", parse)
    realtime.Watcher(host.id)._process([ssh("203.0.113.46"), ssh("203.0.113.47")])
    assert kinds() == {("203.0.113.47", "ssh_failed"): 1}


def test_repeated_and_many_alerts_leave_room_for_the_others(host):
    def line(text):
        return f"S {utcnow():%Y-%m-%dT%H:%M:%S}+00:00 web {text}"
    last = [line(t) for t in ("useradd[9]: new user: name=backup2, UID=1002, GID=1002, home=/home/backup2", "usermod[9]: add 'backup2' to group 'sudo'",
                              "kernel: Out of memory: Killed process 77 (mysqld) total-vm:1kB")]
    with session_scope() as db:
        name = db.get(Host, host.id).name
    named = {f"{t} on {name}" for t in ("New user account created: backup2", "User backup2 added to privileged group sudo", "OOM killer terminated mysqld")}
    wrong = line("sudo: www-data : 1 incorrect password attempt ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh")
    disk = [line(f"kernel: Buffer I/O error on dev sdb1, logical block {i}, async page read") for i in range(60)]
    realtime.agent_push(host.id, "\n".join([wrong] * 60 + disk + last))
    assert sorted(host.sent) == sorted({f"Failed sudo password for www-data on {name}", f"Disk / filesystem errors (sdb) on {name}"} | named)
    assert realtime.skipped_note(host.id) == ""  # every line was read
    host.sent.clear()
    many = [line(f"su[9]: FAILED SU (to user{i}) www-data on pts/0") for i in range(realtime.MAX_ALERTS + 5)] * 2
    realtime.Watcher(host.id)._process(many + last)
    assert named < set(host.sent) and len(host.sent) == realtime.MAX_ALERTS + 1 + len(named)
    assert f"5 more on {name}: Failed su to ... by ..." in host.sent


def test_agent_lines_are_counted_once_whatever_follows(host, monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("no blocklist")
    realtime._shield_cache.clear()
    monkeypatch.setattr(engine, "agent_shield", broken)
    monkeypatch.setattr(shield, "evaluate", broken)
    out = realtime.agent_push(host.id, "\n".join([ssh("203.0.113.48")] * 3))
    assert "shield" not in out and out["scan"] == 0  # the agent keeps its blocklist and does not send the lines again
    assert kinds() == {("203.0.113.48", "ssh_failed"): 3}


def test_agent_sends_again_what_was_not_counted(host, monkeypatch):
    def busy(*a, **k):
        raise RuntimeError("database is locked")
    monkeypatch.setattr(shield, "ingest", busy)
    with pytest.raises(RuntimeError):
        realtime.agent_push(host.id, ssh("203.0.113.49"))
    assert kinds() == {}


def test_agent_flood_keeps_a_selection_of_the_whole_time(host, monkeypatch):
    real, read, turned_away = realtime.Watcher._read, [], []

    def record(self, lines, floods, *a):
        read.extend(lines)
        turned_away.extend(floods)
        return real(self, lines, floods, *a)
    monkeypatch.setattr(realtime.Watcher, "_read", record)
    monkeypatch.setattr(realtime, "MAX_WAITING", 200, raising=False)
    lines = [web("203.0.113.5")] * 1600 + [web("203.0.113.50", "GET /?id=1+union+select+1 HTTP/1.1")] * 400 + [ssh("203.0.113.51")]
    realtime.agent_push(host.id, "\n".join(lines))
    assert kinds()[("203.0.113.51", "ssh_failed")] == 1 and 10 < kinds().get(("203.0.113.50", "web_injection"), 0) < 100
    # as many as fit: with more, the last ones would be turned away, and those are not from the whole time
    assert sum(l.startswith("W ") for l in read) == 200 and not turned_away


H = 3600
MONITOR = [(t, web("203.0.113.60", "HEAD /admin HTTP/1.1", 403, t)) for t in range(12 * H, 0, -60)]
APP = [(t, web("203.0.113.61", "POST /api/auth/refresh HTTP/1.1", 401, t)) for t in range(12 * H, 0, -300)]
ROBOT = [(t, web("203.0.113.62", f"GET /old/{t} HTTP/1.1", 404, t)) for t in range(12 * H, 0, -480)]
BUSY = [(t, web("203.0.113.63", ago=t)) for t in range(12 * H, 0, -20)]
BURSTS = ([(6 * H - i * 5, web("203.0.113.64", f"GET /{i} HTTP/1.1", 403, 6 * H - i * 5)) for i in range(35)]
          + [(6 * H - i * 5, web("203.0.113.65", f"GET /{i} HTTP/1.1", 404, 6 * H - i * 5)) for i in range(20)]
          + [(6 * H - i * 50, web("203.0.113.66", "POST /login HTTP/1.1", 401, 6 * H - i * 50)) for i in range(5)]
          # well above the limit of 1500: a selection shows only roughly how many there were
          + [(6 * H - i // 20, web("203.0.113.67", ago=6 * H - i // 20)) for i in range(2000)])


@pytest.mark.parametrize("way", ["the lines an agent kept", "more of them than one turn takes", "the first report"])
def test_lines_of_half_a_day_are_no_burst(host, monkeypatch, way):
    """After an outage the lines of hours come at once: what counts is when each request was made."""
    if way == "more of them than one turn takes":
        monkeypatch.setattr(realtime, "MAX_WAITING", 1900)

    def read(lines):
        lines = [l for _, l in sorted(lines, reverse=True)]
        if way != "the first report":
            realtime.agent_push(host.id, "\n".join(lines))
            return kinds()
        events, _, _ = shield.parse_log_batch([], [l[2:] for l in lines], "+0000", utcnow(), 0, 0)
        return {(e.ip, e.kind): e.extra.get("count", 1) for e in events}
    assert read(MONITOR + APP + ROBOT + BUSY) == {}
    found = read(BUSY + BURSTS)
    if way == "more of them than one turn takes":  # a selection still shows the flood
        assert found[("203.0.113.67", "web_flood")] == 1
    else:
        assert found == {("203.0.113.64", "web_errors"): 35 if way == "the first report" else 30, ("203.0.113.65", "web_404"): 20,
                         ("203.0.113.66", "web_auth_fail"): 5, ("203.0.113.67", "web_flood"): 1}


def test_requests_without_a_time_count_when_they_arrive(host):
    w = realtime.Watcher(host.id)
    w._process(['W 203.0.113.68 - - [then] "GET /x HTTP/1.1" 404 1 "-" "x"'] * 20)
    assert kinds() == {("203.0.113.68", "web_404"): 20}


def test_window_counts_five_minutes():
    w = realtime.Window()
    assert [w.add("a", 1000), w.add("a", 1005, 3), w.add("b", 1005), w.add("a", 1290)] == [1, 4, 1, 5]
    assert w.add("a", 1305) == 2  # the first ones are more than five minutes old
    # several logs, not quite in order: a line counts with those in the five minutes before it
    assert [w.add("a", 1200), w.add("a", 1305), w.add("a", 900), w.add("a", 1305)] == [5, 4, 1, 5]
    for i in range(500):
        n = w.add("a", 10_000 + i * 10)
    assert n == w.STEPS and len(w.seen["a"]) == 2 * w.STEPS
    w = realtime.Window()
    w.MAX_KEYS = 3
    for key in "abcd":
        w.add(key, 1306 if key != "d" else 2000)
    assert set(w.seen) == {"d"}
