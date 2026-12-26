# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a server logs while no live stream follows it is read from the log afterwards, whatever arrives live before that, and
every line counts once."""
import asyncio
import json
import time

import pytest

from novashield import engine, realtime, shield
from novashield.db import session_scope
from novashield.models import ThreatIP
from novashield.settings_store import all_settings
from scan_helpers import add_host, change, host, report
from test_log_addresses import SHELLS, on_server
from test_ssh_commands import GATE, fleet  # noqa: F401  (the fixture)
from test_stream_start import app, counted, forget, ssh, web


def login(ip: str, ago: float) -> str:
    return ssh(ip, ago).replace("Failed password", "Accepted password")


@pytest.fixture
def logins(monkeypatch):
    sent = []
    monkeypatch.setattr(shield, "notify", lambda event, sev, title, text="", *a, **k: sent.append(f"{title}: {text}") if event == "login" else None)
    monkeypatch.setattr(realtime, "notify", lambda *a, **k: None)
    forget()
    yield sent
    forget()


class Follower:
    """A server with a log and a stream."""

    def __init__(self, monkeypatch, name: str, since: float = 300):
        self.hid = add_host(name, status="online", last_scan_at=engine.utcnow(), log_cursors={k: time.time() - since for k in ("ssh", "web", "app")})
        self.w = realtime.Watcher(self.hid)
        monkeypatch.setitem(realtime._watchers, self.hid, self.w)

    def live(self, *lines: str) -> None:
        self.w._process(list(lines))

    def report(self, asked: float | None = None, **logs: list[str]) -> None:
        raw = {f"{k}_log": v for k, v in logs.items()}
        if asked is not None:
            raw["asked"] = asked
        with session_scope() as db:
            settings = all_settings(db)
        engine._read_logs(self.hid, "linux", {"meta": {"tz": "+0000"}}, raw, settings)

    def cursor(self, name: str = "ssh") -> float:
        return host(self.hid).log_cursors[name]


@pytest.mark.parametrize("kind,letter,line", [("ssh", "S", ssh), ("web", "W", web), ("app", "A", app)])
def test_a_live_line_does_not_hide_what_was_logged_before(monkeypatch, logins, kind, letter, line):
    f = Follower(monkeypatch, "gap")
    before, live = [line("203.0.113.40", 120)] * 25, line("203.0.113.41", 3)
    old = f.cursor(kind)
    f.w.overlap.begin()
    f.live(f"{letter} {live}")
    assert f.cursor(kind) == old and counted() == {"203.0.113.41": 1}
    f.report(time.monotonic(), **{kind: [*before, live]})
    assert counted() == {"203.0.113.40": 25, "203.0.113.41": 1} and f.cursor(kind) > time.time() - 60
    f.report(time.monotonic(), **{kind: [*before, live]})  # the next one has nothing new
    f.live(f"{letter} {line('203.0.113.42', 1)}")
    assert counted() == {"203.0.113.40": 25, "203.0.113.41": 1, "203.0.113.42": 1} and f.cursor(kind) > time.time() - 60


def test_a_login_while_nobody_followed_the_log_is_told(monkeypatch, logins):
    f = Follower(monkeypatch, "gap-login")
    f.w.overlap.begin()
    own, bad, stranger = login("192.0.2.9", 4), ssh("203.0.113.43", 3), login("203.0.113.44", 100)
    f.live(f"S {bad}", f"S {own}")
    logins.clear()
    f.report(time.monotonic(), ssh=[stranger, bad, own])
    assert len(logins) == 1 and "203.0.113.44" in logins[0] and counted() == {"203.0.113.43": 1}


def test_a_report_from_before_the_stream_does_not_close_the_gap(monkeypatch, logins):
    f = Follower(monkeypatch, "early-report")
    asked = time.monotonic()
    f.w.overlap.begin()
    live, early = [ssh("203.0.113.45", 5), ssh("203.0.113.45", 4)], ssh("203.0.113.46", 200)
    f.live(*(f"S {l}" for l in live))
    f.report(asked, ssh=[early])  # a long scan had read the log early
    f.live(f"S {ssh('203.0.113.45', 2)}")
    f.report(time.monotonic(), ssh=[early, ssh("203.0.113.47", 60), *live])
    assert counted() == {"203.0.113.45": 3, "203.0.113.46": 1, "203.0.113.47": 1}


def test_a_line_that_the_report_had_first(monkeypatch, logins):
    f = Follower(monkeypatch, "report-first")
    f.w.overlap.begin()
    f.report(time.monotonic(), ssh=[])
    same = [ssh("203.0.113.48", 2)] * 3
    f.report(time.monotonic(), ssh=same)
    f.live(*(f"S {l}" for l in same), f"S {same[0]}")  # one more was logged in the same second
    assert counted() == {"203.0.113.48": 4}


def test_the_first_lines_of_an_agent_after_a_pause(monkeypatch, logins):
    f = Follower(monkeypatch, "agent-pause")
    f.w.push = True
    before, live = ssh("203.0.113.65", 100), ssh("203.0.113.66", 3)
    assert realtime.agent_push(f.hid, f"S {live}\n")["hello"] == 1
    f.report(ssh=[before, live])
    assert realtime.agent_push(f.hid, f"S {ssh('203.0.113.66', 1)}\n")["hello"] == 0
    assert counted() == {"203.0.113.65": 1, "203.0.113.66": 2} and f.cursor() > time.time() - 60


LIM = 'lim() { shift; "$@"; }; NS_TAG=x; export NS_TAG; '  # (time limits are not looked at here)


def long_lines(n: int) -> dict[str, list[tuple[str, str]]]:
    """Log lines a report shortens, as (address, line): entries of the WAF (nginx, Apache), of Caddy, nginx and Nextcloud."""
    at, more = time.gmtime(time.time() - 5), "ab%20" * 600
    url = f"/search?q=&n={n}&next=%2F" + "&x=1" * 200
    waf3 = {"transaction": {"client_ip": "203.0.113.60", "time_stamp": time.strftime("%a %b %d %H:%M:%S %Y", at), "server_id": "x" * 40, "client_port": 5000 + n,
                            "request": {"method": "GET", "http_version": 1.1, "uri": url, "headers": {"Host": "www.example.com", "Cookie": more, "User-Agent": "Mozilla/5.0"}},
                            "response": {"body": more, "http_code": 403, "headers": {"Server": "nginx"}},
                            "messages": [{"message": "Rule matched", "details": {"match": more, "ruleId": "942100", "data": more}},
                                         {"message": "Score Exceeded (Total Score: 5)", "details": {"ruleId": "949110"}}]}}
    waf2 = {"transaction": {"time": time.strftime("%d/%b/%Y:%H:%M:%S.123456 +0000", at), "transaction_id": f"t{n}", "remote_address": "203.0.113.61"},
            "request": {"request_line": f"GET {url} HTTP/1.1", "headers": {"Cookie": more}}, "response": {"protocol": "HTTP/1.1", "status": 403},
            "audit_data": {"messages": [f'Access denied [id "942100"] [msg "Rule matched"] [data "{more}"]', '[id "949110"] [msg "Score Exceeded"]']}}
    caddy = {"level": "info", "ts": time.time() - 5 + n / 100, "logger": "http.log.access", "msg": "handled request",
             "request": {"remote_ip": "203.0.113.62", "remote_port": "4711", "method": "GET", "uri": f"/.env?{url}", "headers": {"Cookie": [more], "User-Agent": ["Mozilla/5.0"]}},
             "status": 404, "resp_headers": {"Server": ["Caddy"]}}
    nginx = f'203.0.113.63 - - [{time.strftime("%d/%b/%Y:%H:%M:%S", at)} +0000] "GET /.env?{url} HTTP/1.1" 403 1 "https://www.example.com/?{more}" "Mozilla/5.0"'
    cloud = {"reqId": f"r{n}", "level": 2, "time": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", at), "remoteAddr": "203.0.113.64", "user": "--", "app": "no app in context",
             "method": "POST", "url": url, "message": "Login failed: " + "\u00e4" * 200 + " (Remote IP: 203.0.113.64)", "userAgent": more}
    text = lambda d: json.dumps(d, separators=(",", ":"))  # noqa: E731
    return {"web": [("203.0.113.60", text(waf3)), ("203.0.113.61", text(waf2)), ("203.0.113.62", text(caddy).replace("&", "\\u0026")), ("203.0.113.63", nginx)],
            "app": [("203.0.113.64", text(cloud))]}


@pytest.mark.parametrize("shell", SHELLS, ids=" ".join)
@pytest.mark.parametrize("kind,filters", [("web", ["pfx W", LIM + "clip 20000000 0"]), ("app", ["appf", LIM + "clip 2000000"])])
@pytest.mark.parametrize("first", ["stream", "report"])
def test_a_long_line_counts_once(monkeypatch, logins, shell, kind, filters, first):
    """The stream sends it as it is, a report has a shorter one."""
    f = Follower(monkeypatch, "long-lines")
    written = [x for n in range(2) for x in long_lines(n)[kind]]
    sent = on_server(shell, filters, [l for _, l in written])
    live, shorter = sent["watch.sh"], [l for l in sent["collect.sh"] if l.startswith(("{", "203."))]
    assert len(live) == len(shorter) == len(written) and all(len(b) < len(a) - 100 for a, b in zip(live, shorter))
    f.w.overlap.begin()
    if first == "report":
        f.report(time.monotonic(), web=[], ssh=[])
        f.report(time.monotonic(), **{kind: shorter})
    f.live(*live)
    once = {ip: 2 for ip, _ in written}
    assert counted() == once
    f.report(time.monotonic(), **{kind: shorter})
    f.report(time.monotonic(), **{kind: shorter})
    assert counted() == once and f.cursor(kind) > time.time() - 60


def test_a_flood_is_not_compared(monkeypatch, logins):
    monkeypatch.setattr(realtime.Overlap, "MAX_LINES", 50)
    f = Follower(monkeypatch, "flood")
    f.w.overlap.begin()
    f.live(*(f"W {web(f'198.51.100.{n}', 3)}" for n in range(1, 60)))
    assert not f.w.overlap.open and not f.w.overlap.streamed
    f.live(f"W {web('203.0.113.49', 1)}")
    assert f.cursor("web") > time.time() - 60
    with session_scope() as db:
        db.query(ThreatIP).filter(ThreatIP.ip.like("198.51.100.%")).delete()


def test_servers_without_a_stream(monkeypatch, logins):
    hid = add_host("no-stream", status="online")
    with session_scope() as db:
        settings = all_settings(db)
    line = ssh("203.0.113.50", 30)
    for _ in range(2):
        engine._read_logs(hid, "linux", {"meta": {"tz": "+0000"}}, {"ssh_log": [line]}, settings)
    assert counted() == {"203.0.113.50": 1} and hid not in realtime._watchers


@pytest.mark.parametrize("first", ["fails", "slow"])
def test_a_first_report_that_does_not_arrive(fleet, logins, monkeypatch, first):  # noqa: F811
    """The whole way: the stream begins, its report fails or takes long, a line arrives, and a later report has the gap."""
    monkeypatch.setattr(realtime, "_watchers", {})
    real = engine.probe_first
    monkeypatch.setattr(engine, "probe_first", lambda hid, conn: real(hid, conn, 0.5))
    change(fleet.hid, log_cursors={"ssh": time.time() - 300})
    gap, live, asked = login("203.0.113.51", 100), ssh("203.0.113.52", 1), []

    async def answer(p, cmd):
        what = cmd.split()[1]
        if what == "watch":
            p.stdout.write(f"S {live}\n")
            await p.stdout.drain()
            await asyncio.sleep(30)
        elif what == "collect":
            asked.append(cmd)
            if first == "fails" and len(asked) == 1:
                return p.exit(1)
            await asyncio.sleep(1.5)
            p.stdout.write(report() + f"@@NS:ssh_log\n{gap}\n{live}\n")
        elif what == "version":
            p.stdout.write(GATE)
        p.exit(0)

    async def go():
        w = realtime.Watcher(fleet.hid)
        realtime._watchers[fleet.hid] = w
        w.start()
        for _ in range(200):
            await asyncio.sleep(0.05)
            if logins and len(asked) > 1 and not engine._bg:
                break
        w.stop()
        await asyncio.wait({w.task, *engine._bg}, timeout=10)
    fleet.serve(answer, go)
    assert len(logins) == 1 and "203.0.113.51" in logins[0] and counted() == {"203.0.113.52": 1}
    assert host(fleet.hid).log_cursors["ssh"] > time.time() - 60
