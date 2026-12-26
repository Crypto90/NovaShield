# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""NovaShield's internet address changes: the servers say so before a line of their live log is judged, and its own logins are no news."""
import asyncio
import time
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from novashield import engine, realtime, shield
from novashield.connectors import ssh as ssh_client
from novashield.db import session_scope
from novashield.models import AuditLog, Credential, Host, Job, ThreatEvent, ThreatIP, utcnow
from novashield.remediation import playbooks
from scan_helpers import Server, report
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
        t = shield.find_threat(db, ip)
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
    asked, synced, opened = [], [], []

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
                opened.append(purpose)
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
    assert opened == ["realtime", "probe"]  # the first report comes over the connection of the stream: no firewall refuses that
    assert synced == [NEW]  # the blocklist that is loaded next goes by the new address already
    # what was logged while nobody followed the log counts, but not the device behind NovaShield's own address
    assert threat("198.51.100.9")[0] == threat("198.51.100.10")[0] == "blocked" and threat(NEW) == ("observed", 0)
    assert not [t for t, _ in fleet.sent if "login" in t.lower() or NEW in t]


def test_own_logins_are_known_when_a_firewall_refuses_the_next_connection(fleet, quiet, monkeypatch):
    """After the address has changed a rate limit counts NovaShield's connections: only the one of the live stream gets through."""
    web = fleet("web", address="192.0.2.58", status="online", username="novashield", options={"access": dict(ACCESS)}, observed_source_ip=OLD,
                observed_since=utcnow() - timedelta(days=1), observed_at=utcnow() - timedelta(minutes=2))
    gate, opened = collector([report().replace("@@NS:meta\n", f"@@NS:meta\nssh_client={NEW} 50000 22\n")]), []

    async def serve(p, cmd):
        if not cmd.endswith(" watch"):
            return await gate(p, cmd)
        p.stdout.write(f"S {accepted(NEW)}\nS {accepted('198.51.100.77')}\n")
        await p.stdout.drain()
        await asyncio.sleep(30)

    async def follow():
        async with server(serve) as target:
            async def opener(host_id, purpose="scan"):
                opened.append(purpose)
                if len(opened) > 1:
                    raise ssh_client.SSHError("connection refused")
                return await ssh_client.connect(target)
            monkeypatch.setattr(engine, "open_host", opener)
            w = realtime.Watcher(web)
            w.start()
            for _ in range(200):
                await asyncio.sleep(0.05)
                if fleet.sent:
                    break
            w.stop()
            await asyncio.wait({w.task, *engine._bg}, timeout=5)
    asyncio.run(asyncio.wait_for(follow(), 30))
    assert [m.split(" (")[0] for t, m in fleet.sent] == ["novashield logged in from 198.51.100.77"]  # and this one is not NovaShield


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
        async with server(serve) as target, await ssh_client.connect(target) as conn:
            monkeypatch.setattr(engine, "probe_host", probe)
            monkeypatch.setitem(engine._running_scans, web, None)  # it takes minutes
            for seconds, limit in ((0.0, 5.0), (3.0, 0.5)):  # the live stream does not wait for a slow server
                length[0], t = seconds, time.monotonic()
                assert await engine.probe_first(web, conn, limit) == "" and time.monotonic() - t < max(seconds, limit)
                await asyncio.sleep(0.01)
                assert asked == ["collect", "complete probe"]
                asked.clear()
                await asyncio.gather(*engine._bg)
            monkeypatch.setitem(shield.MAX_LINES, "ssh", 10)
            assert "20 log lines left out" in await engine.probe_first(web, conn)  # the live stream keeps it for the server's page
            await asyncio.gather(*engine._bg)
    asyncio.run(asyncio.wait_for(go(), 30))
    with session_scope() as db:
        assert db.get(Host, web).observed_source_ip == NEW
        assert db.query(ThreatIP.events_total).filter(ThreatIP.ip == "198.51.100.9").scalar() == 30  # read three times, counted once

    async def broken():
        async with server(serve) as target:
            async with await ssh_client.connect(target) as conn:
                pass
            return await engine.probe_first(web, conn)
    assert asyncio.run(broken()) == ""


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

    async def first(host_id, conn):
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


# --------------------------------------------------------------------------- NovaShield's own key


@pytest.fixture()
def keyed(fleet, monkeypatch):
    """keyed(name, **columns of the key) adds a server that NovaShield logs in to with this key, last seen at OLD."""
    ids = []
    monkeypatch.setattr(shield, "notify", lambda event, sev, title, msg="", **k: fleet.sent.append((sev, title.split(" on ")[0], msg)))

    def add(name: str, columns: dict | None = None, **key) -> int:
        with session_scope() as db:
            c = Credential(**{"name": f"{name}-{time.time_ns()}", "kind": "ssh_key", "secret_enc": "x", "fingerprint": "SHA256:abc", "managed": True, **key})
            db.add(c)
            db.flush()
            ids.append(c.id)
        hid = fleet(name, **{"address": f"192.0.2.{70 + len(ids)}", "username": "novashield", "credential_id": ids[-1], **(columns or {})})
        connected(hid, OLD)
        return hid
    add.sent = fleet.sent
    yield add
    with session_scope() as db:
        for h in db.query(Host).filter(Host.credential_id.in_(ids)):
            h.credential_id = None
        db.flush()
        db.query(Credential).filter(Credential.id.in_(ids)).delete()


def cursors(hid: int, minutes: int = 0) -> dict:
    """What is remembered of a server. ``minutes``: what waits for a later report has waited for so much longer."""
    with session_scope() as db:
        h = db.get(Host, hid)
        cur = dict(h.log_cursors or {})
        back = timedelta(minutes=minutes)
        if minutes:
            h.observed_at -= back
            h.log_cursors = cur = {**cur, "own_key": {ip: [(datetime.fromisoformat(read) - back).isoformat(), *more] for ip, (read, *more) in cur["own_key"].items()}}
        return cur


def test_a_daily_change_of_the_address_is_no_news(keyed):
    """The live log has NovaShield's login from the new address before a report says that it is NovaShield's."""
    servers = [keyed(n) for n in "abc"]
    for day in range(7):
        for i, hid in enumerate(servers):
            logins(hid, accepted(f"198.51.100.{100 + day}"))
            assert list(cursors(hid)["own_key"]) == [f"198.51.100.{100 + day}"]
            cursors(hid, minutes=30)  # a server that does not answer for a while: nothing is said until it does
            logins(hid, *failed(f"192.0.2.{100 + 10 * day + i}", 1))
        for hid in servers:
            connected(hid, f"198.51.100.{100 + day}")
            engine._read_logs(hid, "linux", {}, {"ssh_log": [], "web_log": [], "app_log": []}, SETTINGS)
            assert (cursors(hid)["own_key"], cursors(hid)["login_ips"]) == ({}, [])
    assert keyed.sent == []


def test_novashields_key_in_other_hands_is_told_once(keyed):
    a, b = keyed("a"), keyed("b", managed=False)
    for hid in (a, b):
        logins(hid, accepted("198.51.100.77"))
        connected(hid, OLD)
        cursors(hid, minutes=10)
        logins(hid, accepted("198.51.100.77"), accepted(OLD))
        assert keyed.sent == [] and cursors(hid)["login_ips"] == []  # it may still be NovaShield's next address
        cursors(hid, minutes=10)
        connected(hid, OLD)
        for _ in range(2):
            engine._read_logs(hid, "linux", {}, {"ssh_log": [accepted("198.51.100.77")], "web_log": [], "app_log": []}, SETTINGS)
        (sev, title, msg), = keyed.sent
        assert (sev, title) == ("high", "NovaShield's own key was used from another address")
        assert "novashield logged in from 198.51.100.77" in msg and OLD in msg and ("imported" in msg) == (hid == b)
        assert (cursors(hid)["own_key"], cursors(hid)["login_ips"]) == ({}, ["198.51.100.77"])
        keyed.sent.clear()
    c = keyed("c")
    logins(c, accepted("198.51.100.77"))
    connected(c, OLD)
    with session_scope() as db:  # from now on it reports by itself: nothing to compare the address with
        h = db.get(Host, c)
        h.observed_source_ip, h.options = "", {"access": {"mode": "agent", "tier": "protect"}}
    cursors(c, minutes=30)
    logins(c, *failed("192.0.2.9", 1))
    assert keyed.sent == [] and cursors(c)["own_key"] == {}


def test_novashields_key_is_told_when_the_server_sends_no_more_reports(keyed, quiet):
    a, b, c = keyed("a"), keyed("b"), keyed("c")
    for hid in (a, b):
        logins(hid, accepted("198.51.100.77"))
        connected(hid, OLD)  # a report of the same minute says nothing yet
    for _ in range(2):
        cursors(a, minutes=25)
        engine._mark_offline(a, "authentication failed")
        assert keyed.sent == [] and list(cursors(a)["own_key"]) == ["198.51.100.77"]
    cursors(a, minutes=25)
    for _ in range(2):
        engine._mark_offline(a, "authentication failed")
    (sev, title, msg), = keyed.sent
    assert (sev, title) == ("high", "NovaShield's own key was used from another address")
    assert "novashield logged in from 198.51.100.77" in msg and "no reports come from this server" in msg
    assert (cursors(a)["own_key"], cursors(a)["login_ips"]) == ({}, ["198.51.100.77"])
    keyed.sent.clear()
    for hid in (a, c):  # it was NovaShield's new address: two others say so
        connected(hid, "198.51.100.77")
    cursors(b, minutes=75)
    engine._mark_offline(b, "timeout")
    assert keyed.sent == [] and (cursors(b)["own_key"], cursors(b)["login_ips"]) == ({}, [])


def test_logins_that_are_not_with_novashields_key_are_told_at_once(keyed):
    old = accepted("198.51.100.78").replace(" ssh2: ED25519 SHA256:abc", " ssh2: RSA 0a:1b:2c")  # an sshd without SHA256 fingerprints
    for hid, line in ((keyed("a"), old), (keyed("b"), accepted("198.51.100.78").replace("abc", "def")), (keyed("c"), accepted("198.51.100.78", "admin")),
                      (keyed("d", kind="password", fingerprint=None), accepted("198.51.100.78")), (keyed("e", fingerprint=None), accepted("198.51.100.78")),
                      (keyed("f", {"options": {"access": {"mode": "agent", "tier": "protect"}}}), accepted("198.51.100.78")),
                      (keyed("g"), accepted("198.51.100.78").replace("publickey", "password").split(": ED")[0])):
        with session_scope() as db:
            if engine.access_of(db.get(Host, hid)).get("mode") == "agent":
                db.get(Host, hid).observed_source_ip = ""
        logins(hid, line)
        assert [t for _, t, _ in keyed.sent] == ["SSH login from new address"] and cursors(hid)["login_ips"] == ["198.51.100.78"]
        assert "own_key" not in cursors(hid)
        keyed.sent.clear()
    a = keyed("h")
    logins(a, *failed("198.51.100.79", 6), accepted("198.51.100.79"))  # guessed before: that does not wait
    assert [(s, t) for s, t, _ in keyed.sent] == [("critical", "Successful SSH login after brute force")] and cursors(a)["login_ips"] == []


# --------------------------------------------------------------------------- a firewall that limits new connections (ufw)


@pytest.fixture()
def limited(fleet, monkeypatch):
    """A server that counts as online; its answers to a login come from a list: an error, or an open connection (its report)."""
    class Web:
        id = fleet("web", address="192.0.2.56", status="online", last_seen=utcnow(), last_scan_at=utcnow())
        answers, opened, notes, waits = [], [], [], []

        def host(self) -> Host:
            with session_scope() as db:
                h = db.get(Host, self.id)
                db.expunge(h)
                return h
    web = Web()

    async def opener(host_id, purpose="scan"):
        web.opened.append(purpose)
        a = web.answers.pop(0)
        if isinstance(a, Exception):
            raise a
        return a

    async def wait(seconds):
        web.waits.append(seconds)

    async def nothing(*a, **k):
        return "active"
    monkeypatch.setattr(engine, "open_host", opener)
    monkeypatch.setattr(engine, "sync_shield", nothing)
    monkeypatch.setattr(engine, "notify", lambda *a, **k: web.notes.append(a[2]))
    monkeypatch.setattr(engine, "_sem", None)
    monkeypatch.setattr(engine, "REACH_AGAIN_S", 35)
    monkeypatch.setattr(engine, "asyncio", SimpleNamespace(**{**vars(asyncio), "sleep": wait}))
    web.answers, web.opened, web.notes, web.waits = [], [], [], []
    return web


REFUSED = ssh_client.SSHError("connection to 192.0.2.56:22 failed: [Errno 111] Connect call failed")


def test_one_refused_connection_is_no_outage(limited):
    limited.answers = [REFUSED, Server()]
    asyncio.run(engine.probe_host(limited.id))
    assert limited.opened == ["probe"] * 2 and limited.waits == [35] and limited.waits[0] > 30  # the time ufw's limit looks back
    assert limited.host().status == "online" and limited.notes == []
    limited.answers = [REFUSED, REFUSED]
    asyncio.run(engine.probe_host(limited.id))
    assert limited.host().status == "offline" and [n.split()[-1] for n in limited.notes] == ["unreachable"]
    limited.waits.clear()
    limited.answers = [REFUSED]  # it is known to be away: one look is enough
    asyncio.run(engine.probe_host(limited.id))
    assert limited.waits == [] and [n.split()[-1] for n in limited.notes] == ["unreachable"]


def test_a_scan_that_is_refused_leaves_it_to_the_probe(limited):
    limited.answers = [REFUSED]
    asyncio.run(engine.scan_host(limited.id))
    h = limited.host()
    assert h.status == "online" and h.last_probe_at is None and limited.notes == []


def test_a_server_whose_live_stream_delivers_is_there(limited, monkeypatch):
    w = realtime.Watcher(limited.id)
    w.conn = object()
    monkeypatch.setitem(realtime._watchers, limited.id, w)
    w.metrics.append(realtime.parse_metrics("M 1 0.1 2 3 4 0|/dev/sda1 40 /"))
    limited.answers = [REFUSED, REFUSED]
    asyncio.run(engine.probe_host(limited.id))
    assert limited.host().status == "online" and "Connect call failed" in limited.host().status_detail and limited.notes == []
    w.metrics[-1].ts -= timedelta(seconds=40)  # nothing came any more
    limited.answers = [REFUSED, REFUSED]
    asyncio.run(engine.probe_host(limited.id))
    assert limited.host().status == "offline" and [n.split()[-1] for n in limited.notes] == ["unreachable"]


def test_the_rule_of_the_firewall_playbook_follows_the_address(fleet, monkeypatch):
    """Once per address, only where that playbook has run and NovaShield may run one."""
    web = fleet("web", address="192.0.2.57", observed_source_ip=OLD, options={"access": dict(ACCESS)})
    ran, answers = [], [75, 0, 10, 1, ssh_client.ConnectionLost(), 10]

    async def run(conn, access, script, timeout=0, what=""):
        ran.append(script)
        a = answers.pop(0)
        if isinstance(a, Exception):
            raise a
        return ssh_client.RunResult(a, "moved\n", "", 0.0)
    monkeypatch.setattr(engine, "run_root", run)

    def seen(ip: str | None = None, tier: str = "manage") -> int:
        with session_scope() as db:
            h = db.get(Host, web)
            h.observed_source_ip, h.options = ip or h.observed_source_ip, {"access": {**ACCESS, "tier": tier}}
        ran.clear()
        asyncio.run(engine._follow_address(None, web))
        return len(ran)
    assert seen(NEW) == 0  # the playbook has never run here
    with session_scope() as db:
        db.add(Job(host_id=web, playbook="firewall_policy", status="success", triggered_by="admin"))
    assert seen(tier="protect") == 0
    assert [seen(), seen(), seen()] == [1, 1, 0] and "NovaShield management" in playbooks.follow_address()  # a playbook was at work the first time
    assert [seen("2001:db8:5:6::10"), seen("2001:db8:5:6:aaaa::1")] == [1, 0]  # the same network
    assert [seen(OLD), seen()] == [1, 0]  # what fails is not tried again and again
    assert [seen(NEW), seen(), seen()] == [1, 1, 0]
    with session_scope() as db:
        assert [d for d, in db.query(AuditLog.detail).filter(AuditLog.action == "firewall.address")] == ["moved"] * 2
