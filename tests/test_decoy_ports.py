# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Decoy ports (honeypot.py): what a connection counts, limits, and how touches reach the database."""
import asyncio
import socket
import threading
import time
from collections import Counter
from datetime import timedelta

import pytest

from novashield import actions, honeypot, realtime, selfaddr, sensors, shield
from novashield.db import session_scope
from novashield.models import Host, ThreatEvent, ThreatIP, utcnow
from novashield.settings_store import set_settings

HTTP = b"GET /x HTTP/1.1\r\nHost: decoy.example:5900\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0\r\nReferer: http://forum.example/\r\n\r\n"
STUN = b"\x00\x01\x00\x50\x21\x12\xa4\x42" + bytes(92)
TLS = b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + bytes(range(64))


@pytest.fixture()
def protect(monkeypatch):
    """Protect mode, a server that is a sensor, and what was told and blocked."""
    told, pushed = [], []
    monkeypatch.setattr(honeypot, "notify", lambda *a, **k: told.append(a))
    monkeypatch.setattr(shield, "notify", lambda *a, **k: told.append(a))
    monkeypatch.setattr(realtime, "broadcast_block", lambda ips: pushed.extend(ips))
    monkeypatch.setattr(selfaddr, "in_scan_window", lambda ts: False)  # other tests leave scans of the last minutes behind
    for name in ("_waiting", "_written", "_over", "_hours", "_nets"):
        monkeypatch.setattr(honeypot, name, type(getattr(honeypot, name))())
    getattr(shield, "_single_host_blocks", {}).clear()
    with session_scope() as db:
        old = {k: shield_setting(db, k) for k in ("shield_mode", "shield_single_host_block_limit", "shield_threshold", "shield_ipv6_prefix")}
        set_settings(db, {"shield_mode": "protect"})
        h = Host(name=f"sensor-{time.time_ns()}", address="192.0.2.200", kind="linux", options={"honeypot_sensor": {"ssh": 0, "tcp": [5900]}})
        db.add(h)
        db.flush()
        hid = h.id
    yield type("Env", (), {"hid": hid, "told": told, "pushed": pushed})
    with session_scope() as db:
        set_settings(db, old)
        db.query(ThreatEvent).filter(ThreatEvent.kind.in_(("honeypot", "ssh_honeypot"))).delete()
        db.query(ThreatIP).filter(ThreatIP.ip.like("198.51.100.%") | ThreatIP.ip.like("203.0.113.%") | ThreatIP.ip.like("2001:db8:%")
                                  | ThreatIP.ip.like("fe80:%") | ThreatIP.ip.like("192.168.%")).delete(synchronize_session=False)
        db.delete(db.get(Host, hid))


def shield_setting(db, key):
    from novashield.settings_store import all_settings

    return all_settings(db)[key]


class Writer:
    """The other side of a connection a sensor passed on."""

    def __init__(self):
        self.sent, self.closed = b"", False

    def write(self, data):
        self.sent += data

    async def drain(self):
        pass

    def close(self):
        self.closed = True


async def touch(ip, port, data, sensor=None, leave=True):
    r, w = asyncio.StreamReader(), Writer()
    if data:
        r.feed_data(data)
    if leave:
        r.feed_eof()
    await honeypot._handle(r, w, port, ip, sensor)
    assert w.closed
    return w


def entry(ip):
    with session_scope() as db:
        t = db.query(ThreatIP).filter(ThreatIP.ip == ip).first()
        return t and (t.status, t.score, list(t.host_ids or []), dict(t.kinds))


def events(ip):
    with session_scope() as db:
        return [(e.count, e.sample, e.host_id) for e in db.query(ThreatEvent).filter(ThreatEvent.ip == ip).order_by(ThreatEvent.id)]


@pytest.mark.parametrize("data", [HTTP, TLS, HTTP.replace(b"GET", b"POST").replace(b"Mozilla/5.0", b"ExampleHooks/1.0"), b"GET /" + b"x" * 5000, b"\x00\x03\x00\x08\x21\x12\xa4\x42" + b"i" * 12,
                                  len(STUN).to_bytes(2, "big") + STUN, bytes.fromhex("804601030100 2d0000001001008003008007 00c0") + bytes(52)],
                         ids=["browser", "tls", "webhook", "long address", "webrtc relay", "webrtc over tcp", "webrtc in old tls"])
def test_web_requests_and_greetings_never_block_alone(protect, data):
    async def go():
        for port in (5900, 2323, 8080, 5901, 5902, 5903):
            await touch("198.51.100.7", port, data)
            await touch("198.51.100.7", port, data)
    asyncio.run(go())
    status, score, _, kinds = entry("198.51.100.7")
    assert status == "observed" and 0 < score <= 10 and kinds["honeypot"] >= 6 and not protect.pushed
    assert all(t[1] == "low" for t in protect.told)


def test_a_request_may_arrive_in_pieces(protect):
    async def go():
        r, w = asyncio.StreamReader(), Writer()
        task = asyncio.create_task(honeypot._handle(r, w, 8080, "198.51.100.9"))
        for part in (b"GE", b"T /x HTTP/1.1\r\nHo", b"st: decoy.example\r\n", b"\r\n"):
            r.feed_data(part)
            await asyncio.sleep(0.05)
        await asyncio.wait_for(task, 5)
        r, w = asyncio.StreamReader(), Writer()
        task = asyncio.create_task(honeypot._handle(r, w, 8081, "198.51.100.9"))
        for part in (b"\x00", b"\x64", STUN):
            r.feed_data(part)
            await asyncio.sleep(0.05)
        await asyncio.wait_for(task, 5)
    asyncio.run(go())
    assert entry("198.51.100.9")[:2] == ("observed", 10.0) and [x[1].split(": ")[1][:11] for x in events("198.51.100.9")] == ["web request", "WebRTC (STU"]


def test_a_connection_that_only_waits_counts_the_same(protect, monkeypatch):
    """A browser keeps connections open that it does not use (yet), however many a page asks for."""
    monkeypatch.setattr(honeypot, "READ_S", 0.05)
    asyncio.run(touch("198.51.100.8", 5900, b"", leave=False))
    assert entry("198.51.100.8")[:2] == ("observed", 5.0) and "waited" in events("198.51.100.8")[0][1]
    for port in (2323, 8080, 3389, 6379):
        asyncio.run(touch("198.51.100.8", port, b"", sensor=protect.hid, leave=False))
    assert entry("198.51.100.8")[:2] == ("observed", 10.0) and not protect.pushed


@pytest.mark.parametrize("port", [21, 22, 23, 25, 110, 587, 1723])
def test_waiting_on_a_port_that_no_browser_opens(protect, monkeypatch, port):
    """Who reads the greeting until nothing more comes, for example."""
    monkeypatch.setattr(honeypot, "READ_S", 0.05)
    asyncio.run(touch("203.0.113.9", port, b"", leave=False))
    assert entry("203.0.113.9")[0] == "blocked" and events("203.0.113.9")[0][1] == f"port {port}: connected and waited"
    asyncio.run(touch("203.0.113.8", port, HTTP))  # not every program that asks for a web page is a browser
    assert entry("203.0.113.8")[0] == "observed"


@pytest.mark.parametrize("port,login", [(21, "ftp"), (2121, "ftp"), (25, "smtp"), (587, "smtp"), (2525, "smtp")])
def test_a_login_where_the_server_speaks_first(protect, port, login):
    """The client gets the greeting it waits for, and answers it."""
    def client(p):
        import ftplib
        import smtplib

        try:
            if login == "ftp":
                with ftplib.FTP(timeout=3) as f:
                    f.connect("127.0.0.1", p)
                    f.login("admin", "admin")
            else:
                with smtplib.SMTP("127.0.0.1", p, timeout=3) as s:
                    s.login("admin", "admin")
        except (OSError, EOFError, smtplib.SMTPException):
            pass

    async def go():
        server = await asyncio.start_server(lambda r, w: honeypot._handle(r, w, port, "203.0.113.7"), "127.0.0.1", 0)
        await asyncio.wait_for(asyncio.to_thread(client, server.sockets[0].getsockname()[1]), 10)
        server.close()
        await honeypot.settle()
    asyncio.run(go())
    assert entry("203.0.113.7")[0] == "blocked" and events("203.0.113.7")[0][1].split(": ")[1].split()[0] in ("USER", "ehlo")


@pytest.mark.parametrize("port,data", [(2323, b"root\r\nxc3511\r\n"), (2323, b"\xff\xfb\x1f\xff\xfd\x01"), (5900, b"RFB 003.008\n"), (3389, b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00"),
                                       (6379, b"*1\r\n$4\r\nINFO\r\n"), (22, b"SSH-2.0-Go\r\n"), (8080, b"GET / HTTP/1.0\r\n\r\n"), (8080, b"CONNECT mail.example:25 HTTP/1.1\r\nHost: mail.example\r\n\r\n"),
                                       (8080, b"GET http://198.51.100.99/ HTTP/1.1\r\nHost: 198.51.100.99\r\n\r\n"), (8080, b"GET / HTTP/1.1\r\nHost: a\r\nUser-Agent: Mozilla/5.0 zgrab/0.x\r\n\r\n"),
                                       (23, b""), (8443, b"\x80\x2e\x01\x00\x02" + bytes(43)), (5900, b"\x00\x01\x00\x50\x21\x12" + bytes(20))],
                         ids=["login", "telnet", "vnc", "rdp", "redis", "ssh", "no host", "proxy", "other server", "scanner", "hangs up where no browser goes", "ssl 2", "no stun"])
def test_scanners_and_bots_are_blocked_at_once(protect, port, data):
    asyncio.run(touch("203.0.113.9", port, data))
    assert entry("203.0.113.9")[0] == "blocked" and protect.pushed == ["203.0.113.9"]


def test_hanging_up_on_any_number_of_decoys_is_no_reason_for_a_block(protect):
    """A browser opens connections it never uses, on several ports and servers. On a port that no browser opens it counts in full."""
    async def go():
        for port in (2323, 3389, 5900, 8080, 6379, 2323):
            for sensor in (None, protect.hid):
                await touch("203.0.113.12", port, b"", sensor=sensor)
        assert entry("203.0.113.12")[:2] == ("observed", 10.0) and not protect.pushed and all(t[1] == "low" for t in protect.told)
        assert events("203.0.113.12")[0][1] == "port 2323: connected and hung up"
        for port in (2323, 1723):  # what is suggested for a sensor
            await touch("203.0.113.13", port, b"", sensor=protect.hid)
        assert entry("203.0.113.13")[0] == "blocked" and protect.pushed == ["203.0.113.13"]
    asyncio.run(go())


def test_a_vnc_client_hears_the_version_first(protect):
    assert asyncio.run(touch("203.0.113.10", 5900, b"")).sent == b"RFB 003.008\n"


def test_other_evidence_still_adds_up(protect):
    now = utcnow()
    with session_scope() as db:
        db.add(ThreatIP(ip="203.0.113.11", score=18.0, kinds={"ssh_failed": 18}, host_ids=[], first_seen=now, last_seen=now))
    asyncio.run(touch("203.0.113.11", 5900, HTTP))
    assert entry("203.0.113.11")[0] == "observed" and 17.9 < entry("203.0.113.11")[1] <= 18  # nothing is taken away, nothing added
    asyncio.run(touch("203.0.113.11", 5900, b"RFB 003.008\n"))
    assert entry("203.0.113.11")[0] == "blocked"


def test_a_sensor_counts_as_the_server_it_runs_on(protect):
    """What one server reports blocks at most so many addresses an hour - through its logs or as a sensor."""
    with session_scope() as db:
        set_settings(db, {"shield_single_host_block_limit": 5})
    ips = [f"203.0.113.{n}" for n in range(20, 40)]
    for ip in ips[:10]:
        asyncio.run(touch(ip, 5900, b"RFB 003.008\n", sensor=protect.hid))
    honeypot.store([honeypot.Touch(ip, 2222, "ssh login 'root' / 'x'", kind="ssh_honeypot", host_id=protect.hid) for ip in ips[10:]])
    got = Counter(entry(ip)[0] for ip in ips)
    assert 3 < got["blocked"] <= 5 and got["observed"] == 20 - got["blocked"] and entry(ips[0])[2] == [protect.hid] and events(ips[0])[0][2] == protect.hid
    asyncio.run(touch("203.0.113.50", 5900, b"RFB 003.008\n"))  # NovaShield's own port: seen by NovaShield itself
    assert entry("203.0.113.50")[0] == "blocked" and entry("203.0.113.50")[2] == []
    asyncio.run(touch(ips[-1], 5900, b"RFB 003.008\n", sensor=999_999))  # a server that was removed meanwhile
    assert len(events(ips[-1])) == 1


def test_only_addresses_are_recorded(protect):
    async def go():
        for origin in ("not an address", "x" * 200_000, "2001:db8::1%eth0", "198.51.100.0/24"):
            assert not (await touch(origin, 5900, b"RFB 003.008\n", sensor=protect.hid)).sent
        await touch("::ffff:203.0.113.60", 5900, b"RFB 003.008\n")
        for n in range(3):
            await touch(f"2001:db8:0:7::{n + 1}", 5900, b"RFB 003.008\n")
    asyncio.run(go())
    with session_scope() as db:
        assert {e.ip for e in db.query(ThreatEvent).filter(ThreatEvent.kind == "honeypot")} == {"203.0.113.60", "2001:db8:0:7::1"}  # an IPv6 network is one source
    assert entry("2001:db8:0:7::")[0] == "blocked"


def test_our_own_port_scan_is_no_hit(protect, monkeypatch):
    """From NovaShield's own address, or from the one a server sees it at - while one of its scans runs."""
    monkeypatch.setattr(selfaddr, "own_networks", lambda: [(selfaddr.network_of("203.0.113.70"), "own")])
    monkeypatch.setitem(selfaddr._cache, "outbound", [])  # behind a router, wherever the tests run
    monkeypatch.setattr(selfaddr, "in_scan_window", lambda ts: True)
    with session_scope() as db:
        h = db.get(Host, protect.hid)
        h.observed_source_ip, h.host_key = "203.0.113.71", "key"
    for ip in ("203.0.113.70", "203.0.113.71"):
        for port in (5900, 2323, 8080, 3389, 23):
            asyncio.run(touch(ip, port, b"", sensor=protect.hid))
            asyncio.run(touch(ip, port, b"", sensor=protect.hid))
        assert entry(ip) is None and not events(ip)
    monkeypatch.setattr(selfaddr, "in_scan_window", lambda ts: ts < utcnow() - timedelta(minutes=2))
    for t in honeypot._waiting.values():
        t.at -= timedelta(minutes=3)  # the lines that still wait are from the time of the scan
    asyncio.run(honeypot.settle())
    for ip, sensors in (("203.0.113.70", (protect.hid, None)), ("203.0.113.71", (protect.hid, protect.hid))):
        assert entry(ip) is None and not events(ip)
        for sensor in sensors:
            asyncio.run(touch(ip, 5901, b"RFB 003.008\n", sensor=sensor))
            asyncio.run(touch(ip, 5901, b"RFB 003.008\n", sensor=sensor))
        assert entry(ip)[:2] == ("observed", 0.0) and entry(ip)[3] == {"honeypot": 4} and not protect.pushed  # recorded, but never blocked
        assert ("high", f"Device {ip} is probing your network") in [t[1:3] for t in protect.told]
    # what one server says about the address counts for its own decoys: at NovaShield's the touch has points, and the admin is asked
    asyncio.run(touch("203.0.113.71", 5901, b"RFB 003.008\n"))
    assert entry("203.0.113.71")[:2] == ("observed", 25.0) and not protect.pushed
    assert sum("is it your own address" in t[2] for t in protect.told) == 1


def test_a_source_that_comes_again_becomes_one_line_with_a_number(protect, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(honeypot.time, "monotonic", lambda: clock[0])

    async def go():
        for _ in range(40):
            await touch("203.0.113.80", 2323, b"root\r\n")
        assert [c for c, _, _ in events("203.0.113.80")] == [1]  # the first one at once
        clock[0] += 61
        await touch("203.0.113.80", 2323, b"admin\r\n")
        assert [c for c, _, _ in events("203.0.113.80")] == [1, 40]
        await touch("203.0.113.80", 5900, b"RFB 003.008\n")  # another port is news
        assert len(events("203.0.113.80")) == 3 and entry("203.0.113.80")[3]["honeypot"] == 42
    asyncio.run(go())


@pytest.mark.parametrize("threshold,needed", [(20, 1), (30, 2), (60, 3), (100, 4), (260, 11)])
def test_every_touch_is_scored_when_it_comes(protect, threshold, needed):
    """However high the threshold is: a source that comes in quick succession is blocked as soon as it reaches it."""
    with session_scope() as db:
        set_settings(db, {"shield_threshold": threshold})

    async def go():
        for n in range(needed):
            assert entry("203.0.113.81") is None or entry("203.0.113.81")[0] == "observed", n
            await touch("203.0.113.81", 2323, b"root\r\n")
        assert entry("203.0.113.81")[0] == "blocked" and len(events("203.0.113.81")) == 1
        for _ in range(200):
            honeypot.note("203.0.113.82", 2222, "ssh login 'root' / 'x'", kind="ssh_honeypot")
        await honeypot.settle()
    asyncio.run(go())
    assert entry("203.0.113.82")[0] == "blocked" and 499 < entry("203.0.113.82")[1] <= 500 and entry("203.0.113.82")[3] == {"ssh_honeypot": 200}


def test_a_lifted_block_stays_lifted(protect, monkeypatch):
    """What came before the administrator lifted it does not count again - a new connection does."""
    monkeypatch.setattr(honeypot, "SCORE_S", 0.3)

    async def go():
        ip = "203.0.113.83"
        for _ in range(5):
            await touch(ip, 2323, b"root\r\n")
        honeypot.note(ip, 2222, kind="ssh_honeypot")
        assert entry(ip)[0] == "blocked" and "unblocked" in await actions._execute("unblock_ip", {"ip": ip}, "admin")
        await asyncio.sleep(1)
        await honeypot.settle()
        assert entry(ip)[:2] == ("observed", 0.0) and sum(c for c, _, _ in events(ip)) == 6 and entry(ip)[3] == {"honeypot": 5, "ssh_honeypot": 1}
        await touch(ip, 2323, b"root\r\n")
        assert entry(ip)[0] == "blocked"
        for _ in range(4):
            await touch(ip, 2323, b"root\r\n")
        await asyncio.sleep(1)  # as long as it is blocked, more touches raise the score
        assert entry(ip)[1] > 100
    asyncio.run(go())


def test_a_block_that_is_lifted_while_touches_are_added_up(protect, monkeypatch):
    ip, real, threads = "203.0.113.84", shield.decayed, []
    honeypot.store([honeypot.Touch(ip, 2323, "root")])

    def meanwhile(*a):  # the entry was read and is not written yet
        if not threads:
            threads.append(threading.Thread(target=lambda: asyncio.run(actions._execute("unblock_ip", {"ip": ip}, "admin"))))
            threads[0].start()
            time.sleep(0.3)
        return real(*a)
    monkeypatch.setattr(shield, "decayed", meanwhile)
    honeypot.store([honeypot.Touch(ip, 2323, "root", new=0, held=4, count=0)])
    threads[0].join()
    assert entry(ip)[:2] == ("observed", 0.0)


def test_devices_of_the_own_network_are_told_apart(protect, monkeypatch):
    monkeypatch.setattr(selfaddr, "own_networks", lambda: [(selfaddr.network_of("2001:db8:0:9::1"), "own")])

    async def go():
        for ip in ("fe80::a:1", "fe80::b:2", "2001:db8:0:9::a", "2001:db8:0:9::b", "192.168.1.7", "2001:db8:0:8::a", "2001:db8:0:8::b"):
            await touch(ip, 2323, b"root\r\n")
            await touch(ip, 2323, b"root\r\n")
    asyncio.run(go())
    assert [t[2] for t in protect.told if "is probing your network" in t[2]] == [f"Device {ip} is probing your network" for ip in
                                                                                 ("fe80::a:1", "fe80::b:2", "2001:db8:0:9::a", "2001:db8:0:9::b", "192.168.1.7")]
    assert [bool(events(f"2001:db8:0:8::{x}")) for x in "ab"] == [True, False]  # elsewhere a /64 is one source
    assert protect.pushed == ["2001:db8:0:8::"]


def test_a_harmless_touch_from_the_own_network_is_told(protect):
    for ip, data in (("192.168.1.8", HTTP), ("192.168.1.9", TLS), ("fe80::c:3", b"")):
        asyncio.run(touch(ip, 8080, data))
    asyncio.run(touch("198.51.100.30", 8080, HTTP))
    assert [(t[1], t[2]) for t in protect.told] == [("medium", f"Device {ip} connected to decoy port 8080") for ip in ("192.168.1.8", "192.168.1.9", "fe80::c:3")] + [
        ("low", "198.51.100.30 connected to decoy port 8080 - not enough for a block")]


def test_addresses_count_alone_when_the_settings_say_so(protect):
    with session_scope() as db:
        set_settings(db, {"shield_ipv6_prefix": 128})

    async def go():
        for x in "aabcd":
            await touch(f"2001:db8:0:5::{x}", 2323, b"root\r\n")
    asyncio.run(go())
    assert all(entry(f"2001:db8:0:5::{x}")[0] == "blocked" for x in "abcd")


def test_the_number_of_lines_an_hour_is_limited(protect, monkeypatch):
    """Harmless touches are not recorded any more then, all others are still scored and blocked."""
    monkeypatch.setattr(honeypot, "LINES_PER_HOUR", 5)

    async def go():
        for n in range(12):
            await touch(f"203.0.113.{100 + n}", 5900, HTTP, sensor=protect.hid)
        await touch("203.0.113.120", 5900, HTTP)  # NovaShield's own ports have their own limit
        assert sum(entry(f"203.0.113.{100 + n}") is not None for n in range(12)) == 5 and entry("203.0.113.120")
        for n in [*range(12), *range(12)]:
            await touch(f"203.0.113.{130 + n}", 5900, b"RFB 003.008\n", sensor=protect.hid)
        assert all(entry(f"203.0.113.{130 + n}")[0] == "blocked" for n in range(12)) and sum(len(events(f"203.0.113.{130 + n}")) for n in range(12)) == 5
        await asyncio.wrap_future(honeypot.note("203.0.113.150", 2222, kind="ssh_honeypot", host_id=protect.hid))
        assert events("203.0.113.150") and entry("203.0.113.150")[0] == "blocked"  # the SSH honeypot too
        await honeypot.settle()
        assert sum(c for n in range(12) for c, _, _ in events(f"203.0.113.{130 + n}")) == 5 and not honeypot._waiting
    asyncio.run(go())
    told = [t for t in protect.told if "Unusually many" in t[2]]
    assert [t[1] for t in told] == ["low", "medium"] and "not recorded" in told[0][3] and "blocked as usual" in told[1][3] and all("decoy ports of sensor-" in t[2] for t in told)


def test_one_network_does_not_use_up_all_lines(protect, monkeypatch):
    monkeypatch.setattr(honeypot, "LINES_PER_HOUR", 8)
    monkeypatch.setattr(honeypot, "NET_LINES", 3)
    monkeypatch.setattr(honeypot, "NET_SOURCES", 6)

    async def go():
        for n in range(1, 10):
            await touch(f"2001:db8:7:{n}::1", 5900, b"RFB 003.008\n")
        await touch("2001:db8:8:1::1", 5900, b"RFB 003.008\n")
    asyncio.run(go())
    assert [bool(events(f"2001:db8:7:{n}::1")) for n in range(1, 10)] == [True] * 3 + [False] * 6
    assert [entry(f"2001:db8:7:{n}::") is not None for n in range(1, 10)] == [True] * 6 + [False] * 3
    assert "many addresses of 2001:db8:7::/48" in events("2001:db8:7:3::1")[0][1] and events("2001:db8:8:1::1") and entry("2001:db8:8:1::")[0] == "blocked"


def test_nothing_is_lost_when_there_is_no_place_to_collect(protect, monkeypatch):
    monkeypatch.setattr(honeypot, "WAITING_MAX", 10)

    async def go():
        for n in range(30):
            for _ in range(3):
                await touch(f"203.0.113.{160 + n}", 5900, b"RFB 003.008\n")
            assert len(honeypot._waiting) <= 11
        await honeypot.settle()
    asyncio.run(go())
    assert all(entry(f"203.0.113.{160 + n}")[0] == "blocked" and sum(c for c, _, _ in events(f"203.0.113.{160 + n}")) == 3 for n in range(30))


def _port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _open(port, n):
    got = []
    for _ in range(n):
        got.append(await asyncio.open_connection("127.0.0.1", port))
    await asyncio.sleep(0.2)
    return got


def test_places_are_limited_and_given_back(monkeypatch):
    monkeypatch.setattr(honeypot, "store", lambda batch: None)
    p = honeypot.Places(10, 3, 5)
    assert [p.take("198.51.100.1") for _ in range(4)] == [True, True, True, False]
    assert [p.take(f"2001:db8::{n}") for n in range(4)] == [True, True, True, False]  # one /64
    assert [p.take(f"203.0.113.{n}", sensor=7) for n in range(6)] == [True] * 4 + [False] * 2  # ten in all
    for n in range(3):
        p.give("198.51.100.1")
    assert [p.take(f"203.0.113.{n}", sensor=7) for n in range(10, 12)] == [True, False]  # five through one sensor
    assert p.take("198.51.100.2")

    async def go():
        port = _port()
        await honeypot.reconfigure([port])
        try:
            conns = await _open(port, 20)
            assert honeypot._places.open["all"] == honeypot.MAX_PER_SOURCE
            for _, w in conns:
                w.close()
            for _ in range(100):
                if not honeypot._places.open:
                    break
                await asyncio.sleep(0.05)
            assert not honeypot._places.open and not honeypot._open
        finally:
            await honeypot.reconfigure([])
    asyncio.run(go())


@pytest.mark.parametrize("sensor", [False, True], ids=["own ports", "a sensor"])
def test_a_new_connection_always_gets_a_place(protect, monkeypatch, sensor):
    """The one that ends for it is recorded like any other."""
    monkeypatch.setattr(honeypot, "READ_S", 2.0)
    via, limit = (protect.hid, honeypot.MAX_PER_SENSOR) if sensor else (None, honeypot.MAX_OPEN)

    async def keep(ip, data):
        r, w = asyncio.StreamReader(), Writer()
        w.close = lambda: (w.closed or r.feed_eof(), setattr(w, "closed", True))
        r.feed_data(data) if data else None
        await honeypot._handle(r, w, 5900, ip, via)
        assert w.closed

    async def go():
        kept = [asyncio.create_task(keep(f"203.0.113.{n}", b"GET / HTTP/1.1\r\nHost: x\r\n" if n % 2 else b"")) for _ in range(8) for n in range(1, 31)]
        await asyncio.sleep(0.1)
        assert honeypot._places.open["all"] == len(honeypot._open) == limit
        for n in range(1, 11):
            await touch(f"198.51.100.{n}", 5900, b"RFB 003.008\n", via)
        await touch("203.0.113.2", 5900, b"RFB 003.008\n", via)  # one of them says something else on its next connection
        assert honeypot._places.open["all"] <= limit
        await asyncio.gather(*kept)
        assert not honeypot._places.open and not honeypot._open
        await honeypot.settle()
    asyncio.run(go())
    assert all(entry(f"198.51.100.{n}")[0] == "blocked" for n in range(1, 11)) and entry("203.0.113.2")[0] == "blocked"
    for n in (1, 3, 4, 30):
        status, score, _, kinds = entry(f"203.0.113.{n}")
        assert status == "observed" and 0 < score <= 10 and kinds == {"honeypot": 8}
        assert all(("web request: GET / HTTP/1.1" if n % 2 else "connected and waited") in x[1] for x in events(f"203.0.113.{n}"))


def test_the_tarpit_reserves_its_places_at_once(monkeypatch):
    monkeypatch.setattr(honeypot, "store", lambda batch: None)
    monkeypatch.setattr(honeypot, "TARPIT_EVERY_S", 0.05)
    monkeypatch.setattr(honeypot, "READ_S", 0.5)
    monkeypatch.setattr(honeypot, "_held", honeypot.Places(3, 2, 3))

    async def go():
        port = _port()
        honeypot.set_tarpit(True)
        try:
            await honeypot.reconfigure([port])
            conns = await _open(port, 6)
            assert honeypot._tarpit["active"] == 2
            await asyncio.sleep(1.0)
            assert honeypot._tarpit["active"] == 2 and honeypot._places.open["all"] == 2  # the others are closed as usual
            for _, w in conns:
                w.close()
            for _ in range(100):
                if not honeypot._tarpit["active"]:
                    break
                await asyncio.sleep(0.05)
            assert honeypot._tarpit["active"] == 0
        finally:
            honeypot.set_tarpit(False)
            await honeypot.reconfigure([])
    asyncio.run(go())


def test_the_event_loop_does_not_wait_for_the_database(protect, monkeypatch):
    real = honeypot.store
    monkeypatch.setattr(honeypot, "store", lambda batch: (time.sleep(0.4), real(batch)))

    async def go():
        tasks = [asyncio.create_task(touch(f"203.0.113.{150 + n}", 5900, b"RFB 003.008\n")) for n in range(20)]
        worst, last = 0.0, time.monotonic()
        while not all(t.done() for t in tasks):
            await asyncio.sleep(0.01)
            worst, last = max(worst, time.monotonic() - last), time.monotonic()
        assert worst < 0.3
    t = time.monotonic()
    asyncio.run(go())
    assert time.monotonic() - t < 3  # twenty touches, two or three transactions
    assert all(entry(f"203.0.113.{150 + n}")[0] == "blocked" for n in range(20))


def test_a_sensor_refuses_what_is_no_address():
    import asyncssh

    s = sensors.Sensor(1)
    with pytest.raises(asyncssh.ChannelOpenError):
        s._visitor("nobody at home")
    assert s._visitor("198.51.100.77") == "198.51.100.77" and s.status["connections"] == 1
