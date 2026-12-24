# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""NovaShield's internet address changes: the servers say so before a line of their live log is judged, and its own logins are no news."""
import asyncio
import time
from datetime import timedelta
from types import SimpleNamespace

import pytest

from novashield import engine, realtime, shield
from novashield.connectors import ssh as ssh_client
from novashield.db import session_scope
from novashield.models import Host, ThreatEvent, ThreatIP, utcnow
from scan_helpers import report
from test_protected_systems import SETTINGS, answer, connected, fleet  # noqa: F401  (the fixture)
from test_ssh_commands import ACCESS, collector, server

OLD, NEW = "203.0.113.98", "203.0.113.99"
STAMP = "{:%Y-%m-%dT%H:%M:%S}+00:00 web sshd[7]: "


def accepted(ip: str, user: str = "novashield", ago: float = 0) -> str:
    return STAMP.format(utcnow() - timedelta(seconds=ago)) + f"Accepted publickey for {user} from {ip} port 50000 ssh2: ED25519 SHA256:abc"


def failed(ip: str, n: int, ago: float = 0) -> list[str]:
    return [STAMP.format(utcnow() - timedelta(seconds=ago)) + f"Failed password for root from {ip} port {4000 + i} ssh2" for i in range(n)]


def threat(ip: str) -> tuple[str, float]:
    with session_scope() as db:
        t = shield.find_threat(db, ip, SETTINGS)
        return (t.status, t.score) if t else ("", 0)


def logins(host_id: int, *lines: str) -> None:
    """The live stream reads these lines."""
    realtime.Watcher(host_id)._process(["S " + l for l in lines])


@pytest.fixture()
def quiet(monkeypatch):
    monkeypatch.setattr(engine, "notify", lambda *a, **k: None)
    monkeypatch.setattr(engine, "_sem", None)


def test_a_new_address_is_known_before_the_live_log_is_judged(fleet, quiet, monkeypatch):
    web = fleet("web", address="192.0.2.51", username="novashield", options={"access": dict(ACCESS)}, observed_source_ip=OLD,
                observed_since=utcnow() - timedelta(days=1), observed_at=utcnow() - timedelta(minutes=2))
    asked, synced = [], []

    async def sync(conn, host_id, **kw):
        with session_scope() as db:
            synced.append(db.get(Host, host_id).observed_source_ip)
    monkeypatch.setattr(engine, "sync_shield", sync)
    waiting = report().replace("@@NS:meta\n", f"@@NS:meta\nssh_client={NEW} 50000 22\n") + "@@NS:ssh_log\n" + "\n".join(
        [accepted(NEW, ago=60), *failed(NEW, 30, 50), *failed("198.51.100.9", 30, 40), accepted(NEW, ago=30)]) + "\n"
    gate = collector([waiting])

    async def serve(p, cmd):
        asked.append(cmd.split()[1])
        if cmd.endswith(" watch"):
            for line in (accepted(NEW), *failed(NEW, 30), *failed("198.51.100.10", 30)):
                p.stdout.write(f"S {line}\n")
            await p.stdout.drain()
            await asyncio.sleep(30)
        else:
            await gate(p, cmd)

    async def follow():
        async with server(serve) as target:
            async def opener(host_id, purpose="scan"):
                return await ssh_client.connect(target)
            monkeypatch.setattr(engine, "open_host", opener)
            w = realtime.Watcher(web)
            w.start()
            for _ in range(200):
                await asyncio.sleep(0.05)
                if threat("198.51.100.10")[0] == "blocked" and synced:
                    break
            w.stop()
            await asyncio.wait({w.task, *engine._bg}, timeout=5)
    asyncio.run(asyncio.wait_for(follow(), 30))
    assert [c for c in asked if c != "version"] == ["watch", "collect", "collect"]
    assert synced == [NEW]  # the blocklist that is loaded next goes by the new address already
    # what was logged while nobody followed the log counts, but not the device behind NovaShield's own address
    assert threat("198.51.100.9")[0] == threat("198.51.100.10")[0] == "blocked" and threat(NEW) == ("observed", 0)
    assert not [t for t, _ in fleet.sent if "login" in t.lower() or NEW in t]


def test_the_first_report_waits_for_no_other_one(fleet, quiet, monkeypatch):
    web, asked, length = fleet("web", address="192.0.2.52", observed_source_ip=OLD), [], [0.0]
    text = report().replace("@@NS:meta\n", f"@@NS:meta\nssh_client={NEW} 50000 22\n") + "@@NS:ssh_log\n" + "\n".join(failed("198.51.100.9", 30, 40)) + "\n"

    async def slow(p):
        await asyncio.sleep(length[0])
        p.stdout.write(text)
        p.exit(0)
    gate = collector([slow])

    async def serve(p, cmd):
        asked.append(cmd.split()[1])
        await gate(p, cmd)

    async def probe(host_id, pushed=None):
        asked.append("complete probe")

    async def go():
        async with server(serve) as target:
            async def opener(host_id, purpose="scan"):
                return await ssh_client.connect(target)
            monkeypatch.setattr(engine, "open_host", opener)
            monkeypatch.setattr(engine, "probe_host", probe)
            monkeypatch.setitem(engine._running_scans, web, None)  # it takes minutes
            for seconds, limit in ((0.0, 5.0), (3.0, 0.5)):  # the live stream does not wait for a slow server
                length[0], t = seconds, time.monotonic()
                assert await engine.probe_first(web, limit) == "" and time.monotonic() - t < max(seconds, limit)
                await asyncio.sleep(0.01)
                assert asked == ["collect", "complete probe"]
                asked.clear()
                await asyncio.gather(*engine._bg)
            monkeypatch.setitem(shield.MAX_LINES, "ssh", 10)
            assert "20 log lines left out" in await engine.probe_first(web)  # the live stream keeps it for the server's page
            await asyncio.gather(*engine._bg)
    asyncio.run(asyncio.wait_for(go(), 30))
    with session_scope() as db:
        assert db.get(Host, web).observed_source_ip == NEW
        assert db.query(ThreatIP.events_total).filter(ThreatIP.ip == "198.51.100.9").scalar() == 30  # read three times, counted once

    async def down(host_id, purpose="scan"):
        raise OSError("no route to host")
    monkeypatch.setattr(engine, "open_host", down)
    assert asyncio.run(engine.probe_first(web)) == ""


def test_a_stream_that_breaks_right_away_is_not_probed_every_time(monkeypatch):
    calls, clock, stop, sleep = [], [0.0], asyncio.Event(), asyncio.sleep
    # what follows one after another: seconds the stream lasts, or "down" for a server that does not answer
    plan = [1, 1, 1, 60, 86400, "down", 1, 1, 61, 1]

    class Connection:
        """The server's answer to the command for the live stream: nothing, until it ends."""
        stdin = SimpleNamespace(write=lambda text: None, write_eof=lambda: None)

        def __init__(self):
            self.conn = self.stdout = self

        def wrap(self, script, privileged):
            return "sh", script

        async def create_process(self, *a, **k):
            return SimpleNamespace(stdin=self.stdin, stdout=self, close=lambda: None)

        async def read(self, n):
            calls.append(plan[0])
            clock[0] += plan.pop(0)
            if not plan:
                stop.set()
                await sleep(60)
            return ""

        async def close(self):
            pass

    async def opened(host_id, purpose="scan"):
        clock[0] += 5
        if plan[0] == "down":
            plan.pop(0)
            raise OSError("no route to host")
        return Connection()

    async def first(host_id):
        calls.append("probe")
        clock[0] += 45  # a slow one: that time does not count for the stream
        return ""
    monkeypatch.setattr(engine, "open_host", opened)
    monkeypatch.setattr(engine, "probe_first", first)
    monkeypatch.setattr(realtime.Watcher, "_report_lost", lambda self: None)
    monkeypatch.setattr(realtime, "time", SimpleNamespace(time=time.time, monotonic=lambda: clock[0]))
    monkeypatch.setattr(realtime.asyncio, "sleep", lambda s: sleep(0))

    async def go():
        w = realtime.Watcher(424243)
        w.start()
        await asyncio.wait_for(stop.wait(), 5)
        w.stop()
    asyncio.run(go())
    assert calls == ["probe", 1, 1, 1, 60, "probe", 86400, "probe", 1, 1, 61, "probe", 1]


def test_own_logins_are_no_news(fleet):
    a, b, c = (fleet(n, address=f"192.0.2.{60 + i}", username="novashield") for i, n in enumerate("abc"))
    for h in (a, b):
        connected(h, NEW)
    connected(c, OLD)
    logins(a, *failed(NEW, 8))  # a device behind the same address has an old password
    logins(c, accepted(NEW))  # two servers know the address already
    connected(c, "2001:db8:5:6::10")
    logins(c, accepted("2001:db8:5:6:aaaa::1"))  # another address of the same network
    assert [t for t, _ in fleet.sent if "login" in t.lower()] == []


def test_other_logins_are_news(fleet):
    a, b, c = (fleet(n, address=f"192.0.2.{60 + i}", username="novashield") for i, n in enumerate("abc"))
    connected(a, NEW)
    connected(b, OLD)
    logins(b, accepted(NEW))  # only one other server names this address
    assert [m.split(" (")[0] for t, m in fleet.sent] == [f"novashield logged in from {NEW}"]
    fleet.sent.clear()
    answer(NEW, True)  # an admin says that it is NovaShield's
    logins(c, accepted(NEW))
    assert fleet.sent == []
    logins(c, accepted(NEW, "admin"), *failed("2001:db8:5:6::2", 6), accepted("2001:db8:5:6::2"))
    assert sorted(t.rsplit(" on ")[0] for t, _ in fleet.sent) == ["SSH login from new address", "Successful SSH login after brute force"]
    fleet.sent.clear()
    agent = fleet("nas", address="192.0.2.63", username="novashield", options={"access": {"mode": "agent", "tier": "monitor"}}, host_key=None)
    logins(agent, accepted(NEW))  # NovaShield never logs in to a server with the push agent
    assert len(fleet.sent) == 1


def test_marks_that_others_set_meanwhile_stay(fleet, monkeypatch):
    web = fleet("web", address="192.0.2.53", log_cursors={"auto": {"reboot": 1.0}})
    parse = shield.parse_log_batch

    def slow(*a, **k):
        with session_scope() as db:  # a reboot starts while the lines are read
            shield.set_marks(db, db.get(Host, web), {"reboot_until": 7e9, "auto": {"reboot": 2.0}})
        return parse(*a, **k)
    monkeypatch.setattr(shield, "parse_log_batch", slow)
    raw = {"ssh_log": [accepted("198.51.100.20", "admin"), *failed("198.51.100.21", 3)], "web_log": [], "app_log": []}
    engine._read_logs(web, "linux", {}, raw, SETTINGS)

    def marks():
        with session_scope() as db:
            return dict(db.get(Host, web).log_cursors)
    m = marks()
    assert (m["reboot_until"], m["auto"], m["login_ips"]) == (7e9, {"reboot": 2.0}, ["198.51.100.20"]) and m["ssh"] > time.time() - 60
    # the same for the live stream, also without any attack in its lines
    seen = shield.parse_web_line

    def meanwhile(*a, **k):
        with session_scope() as db:
            shield.set_marks(db, db.get(Host, web), {"external": {"at": 3}})
        return seen(*a, **k)
    monkeypatch.setattr(shield, "parse_web_line", meanwhile)
    realtime.Watcher(web)._process([f'W 198.51.100.22 - - [{utcnow():%d/%b/%Y:%H:%M:%S} +0000] "GET / HTTP/1.1" 200 1 "-" "Mozilla/5.0"'])
    assert marks() == {**m, "external": {"at": 3}, "web": pytest.approx(time.time(), abs=60)}


def test_reading_positions_do_not_go_back(fleet):
    web = fleet("web", address="192.0.2.54", log_cursors={"ssh": 5e9})
    logins(web, *failed("198.51.100.21", 1))
    with session_scope() as db:
        assert db.get(Host, web).log_cursors == {"ssh": 5e9}
        assert db.query(ThreatEvent).count() == 1 and db.query(ThreatIP).count() == 1


def test_a_login_from_before_the_change_is_read_after_it(fleet):
    a = fleet("a", address="192.0.2.55", username="novashield")
    connected(a, OLD)
    logins(a, *failed(OLD, 8))
    late = [accepted(OLD), accepted(OLD, "admin")]  # also somebody behind the same router
    connected(a, "2001:db8:5:6::10")
    logins(a, *late)
    late = accepted("2001:db8:5:6:cccc::1")
    connected(a, NEW)
    connected(a, NEW)
    logins(a, late)
    assert fleet.sent == []
    with session_scope() as db:
        h = db.get(Host, a)
        assert (h.observed_source_ip, h.observed_before) == (NEW, "2001:db8:5:6::10")
        h.observed_since -= timedelta(minutes=10)
    logins(a, accepted("2001:db8:5:6::10"))  # this address may belong to somebody else by now
    logins(a, accepted(OLD))
    assert [t.split(" on ")[0] for t, _ in fleet.sent] == ["SSH login from new address", "Successful SSH login after brute force"]
