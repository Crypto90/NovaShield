# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The start of a live stream: what arrives before the first report is evaluated waits, all of it is read, and no line counts twice."""
import asyncio
import time
from datetime import timedelta

import pytest

from novashield import engine, gate, realtime, shield
from novashield.db import session_scope
from novashield.models import ThreatEvent, ThreatIP, utcnow
from scan_helpers import change, report
from test_ssh_commands import GATE, collector, fleet  # noqa: F401  (the fixture)


def ssh(ip: str, ago: float) -> str:
    return f"{utcnow() - timedelta(seconds=ago):%Y-%m-%dT%H:%M:%S}+00:00 web sshd[7]: Failed password for root from {ip} port 4711 ssh2"


def web(ip: str, ago: float) -> str:
    return f'{ip} - - [{utcnow() - timedelta(seconds=ago):%d/%b/%Y:%H:%M:%S} +0000] "GET /.env HTTP/1.1" 403 1 "-" "Mozilla/5.0"'


def app(ip: str, ago: float) -> str:
    return (f"{utcnow() - timedelta(seconds=ago):%Y-%m-%dT%H:%M:%S}+00:00 web postfix/smtpd[7]: warning: unknown[{ip}]: SASL LOGIN "
            "authentication failed: UGFzc3dvcmQ6")


def account(name: str, ago: float) -> str:
    return f"{utcnow() - timedelta(seconds=ago):%Y-%m-%dT%H:%M:%S}+00:00 web useradd[9]: new user: name={name}, UID=1009, GID=1009, home=/home/{name}"


# section of the report -> letter of the stream, line, last number of its first address
SOURCES = {"ssh_log": ("S", ssh, 10), "web_log": ("W", web, 20), "app_log": ("A", app, 30)}


def counted() -> dict[str, int]:
    with session_scope() as db:
        return {t.ip: t.events_total for t in db.query(ThreatIP).filter(ThreatIP.ip.like("203.0.113.%")).all()}


def forget() -> None:
    with session_scope() as db:
        db.query(ThreatEvent).delete()
        db.query(ThreatIP).delete()


@pytest.fixture()
def said(monkeypatch):
    sent = []
    monkeypatch.setattr(realtime, "notify", lambda event, sev, title, *a, **k: sent.append(title))
    monkeypatch.setattr(shield, "notify", lambda *a, **k: None)
    forget()
    yield sent
    forget()


@pytest.mark.parametrize("scanned", [True, False])
def test_lines_that_arrive_during_the_first_report_are_read_once(fleet, said, scanned):
    n, texts = 25, {}
    for section, (letter, line, first) in SOURCES.items():
        texts[section] = ([line(f"203.0.113.{first}", 60)] * n, [line(f"203.0.113.{first + 1}", 40)] * n, [line(f"203.0.113.{first + 2}", 5)] * n)

    def logs(*parts):  # which of the lines a report has: the server reads its logs early in it
        return report() + "".join(f"@@NS:{section}\n" + "\n".join(l for i in parts for l in t[i]) + "\n" for section, t in texts.items())
    live = ["S " + account("early", 50), *(f"{SOURCES[s][0]} {l}" for s, (_, both, new) in texts.items() for l in [*both, *new]), "S " + account("late", 4)]
    asked, before, done = [], [], asyncio.Event()

    async def answer(p, cmd):
        what = cmd.split()[1]
        asked.append(what + cmd.split()[2] if what == "collect" else what)
        if what == "watch":
            p.stdout.write("\n".join(live) + "\n")
            await p.stdout.drain()
            await asyncio.sleep(30)
        elif cmd.split()[2:3] == ["scan"]:  # takes longer than everything else
            await asyncio.wait_for(done.wait(), 20)
            p.stdout.write(logs(0))
        elif what == "collect":
            await asyncio.sleep(0.5)
            before.append(counted())
            p.stdout.write(logs(0, 1))
        elif what == "version":
            p.stdout.write(GATE)
        p.exit(0)

    async def go():
        scan = asyncio.create_task(engine.scan_host(fleet.hid)) if scanned else None
        while scan and "collectscan" not in asked:
            await asyncio.sleep(0.05)
        w = realtime.Watcher(fleet.hid)
        w.start()
        for _ in range(200):
            await asyncio.sleep(0.05)
            if len(counted()) == 9:
                break
        done.set()
        await asyncio.wait({*engine._bg, *([scan] if scan else [])}, timeout=10)
        w.stop()
        await asyncio.wait({w.task}, timeout=10)
        assert w.lines == len(live)
    fleet.serve(answer, go)
    assert [a for a in asked if a.startswith(("collect", "watch"))] == (["collectscan", "watch", "collectprobe"] if scanned else ["watch", "collectprobe", "collectprobe"])
    assert before[0] == {}  # nothing is judged before the server has said where it sees NovaShield
    assert counted() == {f"203.0.113.{first + i}": n for _, _, first in SOURCES.values() for i in range(3)}
    assert [t.split(" on ")[0] for t in said if "account" in t] == ["New user account created: early", "New user account created: late"]


def test_lines_are_read_without_a_report_too(fleet, said, monkeypatch):
    change(fleet.hid, log_cursors={"ssh": time.time() + 3600, "web": 5.0})  # the server's clock was wrong for a while

    async def answer(p, cmd):
        if not cmd.endswith(" watch"):
            return p.exit(1)
        for line in ["S " + ssh("203.0.113.10", 2)] * 25 + ["W " + web("203.0.113.20", 2)] * 25:
            p.stdout.write(line + "\n")
        await p.stdout.drain()
        await asyncio.sleep(30)

    async def go():
        w = realtime.Watcher(fleet.hid)
        w.start()
        for _ in range(100):
            await asyncio.sleep(0.05)
            if len(counted()) == 2:
                break
        w.stop()
        await asyncio.wait({w.task, *engine._bg}, timeout=5)
    fleet.serve(answer, go)
    assert counted() == {"203.0.113.10": 25, "203.0.113.20": 25}


def test_blocks_are_sent_while_the_first_report_is_under_way(fleet, said, monkeypatch):
    async def unchanged(conn, host_id, **kw):
        return "unchanged"
    monkeypatch.setattr(engine, "sync_shield", unchanged)
    change(fleet.hid, shield_enabled=True, shield_status="active", shield_hash="x")
    asked, sent = [], asyncio.Event()

    async def slow(p):
        await asyncio.wait_for(sent.wait(), 10)
        p.stdout.write(report())
        p.exit(0)
    server = collector([slow])

    async def answer(p, cmd):
        asked.append(cmd)
        if " block " in cmd:
            sent.set()
        if not cmd.endswith(" watch"):
            return await server(p, cmd)
        await asyncio.sleep(30)

    async def go():
        w = realtime.Watcher(fleet.hid)
        monkeypatch.setitem(realtime._watchers, fleet.hid, w)
        w.start()
        for _ in range(100):
            await asyncio.sleep(0.05)
            if any(" collect " in c for c in asked):
                break
        realtime.broadcast_block(["203.0.113.77"])
        await asyncio.wait_for(sent.wait(), 5)
        w.stop()
        await asyncio.wait({w.task, *engine._bg}, timeout=5)
    fleet.serve(answer, go)
    assert gate.cmd("block", 3600, "203.0.113.77") in asked
