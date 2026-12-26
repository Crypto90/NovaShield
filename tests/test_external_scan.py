# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The external scan: how long it takes, which websites it contacts and which log lines are its own requests."""
import asyncio
import socket
import threading
import time
from contextlib import contextmanager
from datetime import timedelta

import httpx
import pytest

from novashield import discovery, engine, netutil, selfaddr, shield
from novashield.db import session_scope
from novashield.models import Host, Scan, Setting, utcnow
from novashield.scanner import checks, external

UA = external.UA
SERVER, SERVER6, HOME, CDN, OTHER = "198.51.100.10", "2001:db8:10::5", "203.0.113.80", "203.0.113.200", "198.51.100.99"


@pytest.fixture(autouse=True)
def documentation_addresses_count_as_public(monkeypatch):
    """Python does not call the documentation ranges global; here they stand for public addresses."""
    import ipaddress

    nets = [ipaddress.ip_network(n) for n in ("198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
    for cls in (ipaddress.IPv4Address, ipaddress.IPv6Address):
        real = cls.is_global
        monkeypatch.setattr(cls, "is_global", property(
            lambda self, real=real: any(self.version == n.version and self in n for n in nets) or real.fget(self)))


@pytest.fixture()
def fleet(monkeypatch):
    """Names and what they resolve to; no other systems in the database; external scans are recorded, not run."""
    class Fleet:
        dns = {"www.own.example": [SERVER], "both.own.example": [OTHER, SERVER], "cdn.own.example": [CDN], "home.own.example": [HOME],
               "moved.example": [OTHER], "lan.example": ["192.168.1.7"]}
        scans: list = []

        def during(self):
            """Called while a scan runs."""

        def add(self, **kw):
            with session_scope() as db:
                h = Host(**{"name": f"x-{time.time_ns()}", "address": SERVER, "kind": "linux", "status": "online", **kw})
                db.add(h)
                db.flush()
                return h.id

    f = Fleet()
    f.dns, f.scans = dict(Fleet.dns), []

    async def resolve(name):
        a = netutil.ip_obj(name)
        return [a] if a else [netutil.ip_obj(x) for x in f.dns.get(name, [])]

    async def scan(address, extra, expected, targets, probe_files=True, pins=None, ua=UA):
        f.scans.append((address, targets, pins, ua))
        f.during()
        return {"address": address, "open_ports": [443], "expected_ports": expected, "tls": [], "http": [], "sensitive_files": []}
    monkeypatch.setattr(netutil, "resolve", resolve)
    monkeypatch.setattr(engine, "external_scan", scan)
    with session_scope() as db:
        db.query(Scan).delete()
        db.query(Host).delete()
        db.query(Setting).filter(Setting.key == "own_addresses").delete()
    selfaddr.invalidate()
    yield f
    with session_scope() as db:
        db.query(Scan).delete()
        db.query(Host).delete()
        db.query(Setting).filter(Setting.key == "own_addresses").delete()
    selfaddr.invalidate()


def look(hid, names=(), address=SERVER, web_urls=(), expected=()):
    return asyncio.run(engine._external(hid, address, {"websites": {"domains": list(names)}}, list(expected), list(web_urls)))


# --------------------------------------------------------------------------- which websites


def test_reported_domains_are_checked_where_the_server_is(fleet):
    hid = fleet.add()
    names = ["both.own.example", "cdn.own.example", "gone.example", "home.own.example", "lan.example", "moved.example", "www.own.example"]
    res = look(hid, names)
    (_, targets, pins, _), = fleet.scans
    assert targets == ["both.own.example", "www.own.example"]
    assert pins == {"both.own.example": [SERVER], "www.own.example": [SERVER]}  # never the other address of a name
    assert {d["name"]: d["why"] for d in res["not_checked"]} == {
        "cdn.own.example": f"points to {CDN}", "gone.example": "does not resolve", "home.own.example": f"points to {HOME}",
        "lan.example": "points to 192.168.1.7", "moved.example": f"points to {OTHER}"}


def test_websites_an_admin_entered_are_always_checked(fleet):
    look(fleet.add(), ["www.own.example"], web_urls=["https://cdn.own.example/shop"])
    assert fleet.scans[0][1:3] == (["https://cdn.own.example/shop"], {})


def test_servers_at_home_have_the_address_of_the_home_connection(fleet):
    lan = fleet.add(address="192.168.1.7", observed_source_ip="192.168.1.2")
    names = ["home.own.example", "lan.example", "cdn.own.example"]
    look(lan, names, address="192.168.1.7")
    assert fleet.scans[-1][1] == ["lan.example"]
    away = fleet.add(observed_source_ip=HOME)  # a server elsewhere sees NovaShield at the home address
    look(lan, names, address="192.168.1.7")
    assert fleet.scans[-1][1] == ["home.own.example", "lan.example"] and fleet.scans[-1][2]["home.own.example"] == [HOME]
    look(away, names)  # what a server says about NovaShield's address does not count for its own domains
    assert fleet.scans[-1][1] == []
    with session_scope() as db:
        db.get(Host, away).status = "offline"
    box = fleet.add(kind="fritzbox", address="192.168.1.1")
    with session_scope() as db:
        db.add(Scan(host_id=box, trigger="schedule", status="done", facts={"fritzbox": {"wan_ip": HOME}}))
    look(lan, names, address="192.168.1.7")
    assert "home.own.example" in fleet.scans[-1][1]


def test_devices_in_the_own_ipv6_network_have_addresses_of_their_own(fleet, monkeypatch):
    """At home every device has a public IPv6 address: a name in NovaShield's own /64 belongs to a server in that network."""
    monkeypatch.setattr(selfaddr, "interface_addresses", lambda: ["2001:db8:1:1:aaaa::5"])
    monkeypatch.setattr(discovery, "local_networks", lambda: ["192.168.1.0/24"])
    fleet.dns |= {"six.own.example": [HOME, "2001:db8:1:1::10"], "six.other.example": ["2001:db8:1:2::10"], "10.own.example": ["192.168.1.9"]}
    names = ["10.own.example", "six.other.example", "six.own.example"]
    lan, away, vpn = fleet.add(address="192.168.1.7"), fleet.add(), fleet.add(address="10.8.0.2")
    res = look(lan, names, address="192.168.1.7")
    assert fleet.scans[-1][1:3] == (["six.own.example"], {"six.own.example": ["2001:db8:1:1::10"]})
    assert [d["name"] for d in res["not_checked"]] == ["10.own.example", "six.other.example"]
    look(lan, names, address="2001:db8:1:1::7")
    assert fleet.scans[-1][1] == ["six.own.example"]
    for hid, address in ((away, SERVER), (vpn, "10.8.0.2")):
        look(hid, names, address=address)
        assert fleet.scans[-1][1] == []


def test_only_some_domains_are_checked_and_the_rest_is_named(fleet):
    names = [f"d{i:02}.example" for i in range(14)]
    fleet.dns |= {n: [SERVER] for n in names}
    res = look(fleet.add(), ["cdn.own.example", *names])
    assert fleet.scans[0][1] == names[:10] and [d["name"] for d in res["not_checked"]] == ["cdn.own.example", *names[10:]]


def test_a_fixed_address_is_used_whatever_the_name_resolves_to():
    """Name, port and TLS name stay those of the website, the connection goes to the checked address."""
    seen = []

    async def handle(reader, writer):
        seen.append((await reader.readuntil(b"\r\n\r\n")).decode().lower())
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        await writer.drain()
        writer.close()

    async def run():
        srv = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        async with netutil.Client() as c:
            url = f"http://no-such-name.example:{port}"
            r = await external.http_info(c, url, "127.0.0.1")
            await external.probe_sensitive(c, url, "127.0.0.1")
        srv.close()
        return url, port, r
    url, port, r = asyncio.run(run())
    assert r["status"] == 200 and r["url"] == url
    assert len(seen) == 1 + len(external.SENSITIVE_PATHS) and all(f"host: no-such-name.example:{port}\r\n" in s for s in seen)
    req = external._request("https://xn--bcher-kva.example/.env", SERVER6)
    assert str(req["url"]) == f"https://[{SERVER6}]/.env" and req["headers"]["Host"] == req["extensions"]["sni_hostname"] == "xn--bcher-kva.example"


def test_all_parts_of_the_scan_use_the_fixed_address(monkeypatch):
    calls = []

    async def ports(*a, **k):
        return [443], 0

    async def info(client, url, ip=None):
        calls.append(("http", url, ip))
        return {"url": url, "status": 200, "headers": {}, "cookies": []}

    async def files(client, url, ip=None):
        calls.append(("files", url, ip))
        return []

    async def tcp(ip, port, timeout=2.5):
        return ip == SERVER
    monkeypatch.setattr(external, "scan_ports", ports)
    monkeypatch.setattr(external, "http_info", info)
    monkeypatch.setattr(external, "probe_sensitive", files)
    monkeypatch.setattr(external, "tcp_open", tcp)
    monkeypatch.setattr(external, "tls_info", lambda h, p, s, t, st: calls.append(("tls", s, h)) or {"host": s, "port": p})
    asyncio.run(external.external_scan("srv.example", [], [], ["www.own.example"], pins={"www.own.example": [SERVER6, SERVER]}))
    # the first of the server's addresses that answers
    assert calls == [("http", "https://www.own.example", SERVER), ("http", "http://www.own.example", SERVER), ("tls", "www.own.example", SERVER),
                     ("files", "https://www.own.example", SERVER)]


# --------------------------------------------------------------------------- how often, how long


@pytest.fixture()
def quiet(monkeypatch):
    async def nothing(*a, **k):
        return None
    monkeypatch.setattr(engine.internetdb, "exposure", nothing)
    monkeypatch.setattr(engine, "notify", lambda *a, **k: None)
    monkeypatch.setattr(engine, "_sem", None)


def an_hour_later(hid):
    with session_scope() as db:
        h = db.get(Host, hid)
        cur = h.log_cursors
        h.log_cursors = {**cur, "external": {**cur["external"], "at": cur["external"]["at"] - 3700}}


def test_reports_of_an_agent_do_not_set_the_pace(fleet, quiet):
    hid = fleet.add(options={"access": {"mode": "agent", "tier": "monitor"}})
    report = "@@NS:meta\nuid=0\n@@NS:os_release\nID=debian\nVERSION_ID=\"13\"\n@@NS:websites\ndomain=www.own.example\n"

    def push():
        asyncio.run(engine.scan_host(hid, trigger="agent", pushed=report))
        with session_scope() as db:
            s = db.query(Scan).filter(Scan.host_id == hid).order_by(Scan.id.desc()).first()
            assert s.status == "done"
            return s.facts["external"]["open_ports"], len(fleet.scans)
    assert push() == ([443], 1)
    assert push() == ([443], 1)
    from novashield import realtime

    realtime.agent_watcher(hid)
    realtime.request_scan(hid)  # an admin pressed "Scan now"
    assert push() == ([443], 2) and push() == ([443], 2)
    with session_scope() as db:
        db.get(Host, hid).web_urls = ["https://cdn.own.example"]
    assert push() == ([443], 3) and push() == ([443], 3)
    an_hour_later(hid)
    assert push() == ([443], 4)
    with session_scope() as db:  # an older NovaShield stored no time
        h = db.get(Host, hid)
        h.log_cursors = {k: v for k, v in h.log_cursors.items() if k != "external"}
    assert push() == ([443], 5) and push() == ([443], 5)


def test_a_report_that_cannot_be_evaluated_does_not_start_more_scans(fleet, quiet, monkeypatch):
    hid = fleet.add(options={"access": {"mode": "agent", "tier": "monitor"}})
    report = "@@NS:meta\nuid=0\n@@NS:os_release\nID=debian\nVERSION_ID=\"13\"\n"

    def push():
        try:
            asyncio.run(engine.scan_host(hid, trigger="agent", pushed=report))
        except ValueError:
            pass
        with session_scope() as db:
            done = db.query(Scan).filter(Scan.host_id == hid, Scan.status == "done").order_by(Scan.id.desc()).first()
            return len(fleet.scans), (done.facts.get("external") or {}).get("open_ports") if done else None

    def fails(ctx):
        raise ValueError("a value that cannot be stored")
    with monkeypatch.context() as m:
        m.setattr(checks, "run_checks", fails)
        assert [push() for _ in range(3)] == [(1, None)] * 3
    assert push() == (1, None)  # evaluated, with nothing from outside yet
    an_hour_later(hid)
    assert push() == (2, [443])
    an_hour_later(hid)
    with monkeypatch.context() as m:
        m.setattr(checks, "run_checks", fails)
        assert push() == (3, [443])
    assert push() == (3, [443])  # the last result that was stored


@contextmanager
def talker(first: bytes, more: bytes, pause: float = 0.05):
    """A TCP server that sends ``first`` and then ``more`` again and again."""
    srv, stop = socket.create_server(("127.0.0.1", 0)), threading.Event()

    def talk(c):
        try:
            c.sendall(first)
            while not stop.wait(pause):
                c.sendall(more)
        except OSError:
            pass
        finally:
            c.close()

    def accept():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=talk, args=(c,), daemon=True).start()
    threading.Thread(target=accept, daemon=True).start()
    try:
        yield srv.getsockname()[1]
    finally:
        stop.set()
        srv.close()


@pytest.mark.parametrize("proto,first,more", [("smtp", b"220-hello\r\n", b"220-more\r\n"), ("smtp", b"", b"2"), ("imap", b"* OK", b"."),
                                              ("pop3", b"+OK", b".")])
def test_mail_servers_that_never_finish_a_reply(proto, first, more):
    with talker(first, more) as port:
        t = time.monotonic()
        info = external.tls_info("127.0.0.1", port, None, 0.4, proto)
        assert info["error"] and not info["valid"] and time.monotonic() - t < 4


def test_a_long_greeting_ends_early():
    with talker(b"220-hello\r\n" * 5000, b"", 10) as port:
        assert "does not end" in external.tls_info("127.0.0.1", port, None, 5, "smtp")["error"]


def test_smb_check_ends():
    with talker(b"\x00", b"\x00", 0.2) as port:
        t = time.monotonic()
        assert external.smb1_enabled("127.0.0.1", port, 1) is None and time.monotonic() - t < 3


def test_the_scan_ends_and_leaves_the_other_threads_alone(monkeypatch):
    monkeypatch.setattr(external, "SCAN_S", 2, raising=False)
    monkeypatch.setattr(external, "SCAN_PORTS", [])
    with talker(b"220-hello\r\n", b"2") as a, talker(b"", b"2") as b, talker(b"", b"2") as c, talker(b"", b"2") as d:
        ports = [a, b, c, d]
        monkeypatch.setattr(external, "TLS_PORTS", {p: "smtp" for p in ports})

        async def run():
            loop = asyncio.get_running_loop()
            t = time.monotonic()
            scans = [asyncio.create_task(external.external_scan("127.0.0.1", ports, [], [])) for _ in range(6)]
            await asyncio.sleep(1)
            await asyncio.wait_for(loop.run_in_executor(None, time.time), 0.5)  # e.g. a name lookup
            res = await asyncio.wait_for(asyncio.gather(*scans), 6)
            return res, time.monotonic() - t
        res, took = asyncio.run(run())
    assert took < 5
    for r in res:
        assert r["open_ports"] == sorted(ports) and "4 TLS checks" in r["incomplete"]


def test_ports_that_do_not_answer_in_time_are_counted(monkeypatch):
    async def never(host, port, timeout=2.5):
        if port == 443:
            return True
        await asyncio.sleep(60)
    monkeypatch.setattr(external, "tcp_open", never)
    assert asyncio.run(external.scan_ports(SERVER, [443, 1, 2, 3], time.monotonic() + 0.3)) == ([443], 3)


def test_a_scan_without_some_ports_says_so(monkeypatch):
    async def slow(host, port, timeout=2.5):
        await asyncio.sleep(60)
    monkeypatch.setattr(external, "tcp_open", slow)
    monkeypatch.setattr(external, "PORTS_S", 0.2)
    monkeypatch.setattr(external, "SCAN_PORTS", [1, 2])
    assert asyncio.run(external.external_scan(SERVER, [3], [], []))["incomplete"] == "ended without 3 ports: no answer in time"


def test_what_was_left_out_is_a_finding():
    def finding(ext):
        base = {"address": SERVER, "open_ports": [443], "tls": [], "http": []}
        return [r for r in checks.exposure(checks.Context(kind="linux", facts={}, external={**base, **ext})) if r.check_id == "EXP-012"]
    assert finding({}) == []
    (r,) = finding({"not_checked": [{"name": f"d{i}.example", "why": f"points to {CDN}"} for i in range(20)]})
    assert (r.status, r.severity) == ("info", "info") and f"d0.example (points to {CDN})" in r.evidence and r.evidence.endswith("and 5 more")
    assert "Websites to check" in r.remediation
    (r,) = finding({"incomplete": "ended without 3 websites: no answer in time"})
    assert "The scan ended without 3 websites: no answer in time." in r.detail


# --------------------------------------------------------------------------- its own requests in the servers' logs


def own(ua, path="/.env", when=None, ip=CDN, method="GET", host=None):
    return selfaddr.own_probe(ip, when or utcnow(), ua, path, method, host)


@contextmanager
def website():
    """A web server on this machine that has nothing. Yields its address and the request lines it got."""
    seen, stop = [], threading.Event()
    loop = asyncio.new_event_loop()

    async def handle(reader, writer):
        try:
            while True:
                head = (await reader.readuntil(b"\r\n\r\n")).decode()
                seen.append((head.split("\r\n")[0], next(l[12:] for l in head.split("\r\n") if l.startswith("User-Agent: "))))
                writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    async def main():
        srv = await asyncio.start_server(handle, "127.0.0.1", 0)
        port.append(srv.sockets[0].getsockname()[1])
        ready.set()
        while not stop.is_set():
            await asyncio.sleep(0.02)
        srv.close()
    port, ready = [], threading.Event()
    t = threading.Thread(target=lambda: loop.run_until_complete(main()), daemon=True)
    t.start()
    ready.wait(5)
    try:
        yield f"127.0.0.1:{port[0]}", seen
    finally:
        stop.set()
        t.join(5)
        loop.close()


@pytest.fixture()
def real_scan(fleet, monkeypatch):
    """External scans really run (their port scan does not)."""
    async def none(*a, **k):
        return [], 0
    monkeypatch.setattr(external, "scan_ports", none)
    monkeypatch.setattr(engine, "external_scan", external.external_scan)
    return fleet


PATHS = ["", "/", "/shop", "/shop/", "/my%20shop", "/my shop", "/straße", "/a/../b", "/~user", "?lang=de", "/?lang=de", "/shop?x=1&y=ä", "/#start",
         "/" + "long/" * 70]


@pytest.mark.parametrize("path", PATHS)
def test_every_request_of_a_scan_is_recognized_in_the_log(real_scan, path):
    """However the address of a website was entered, its requests are those in the log - from an address nobody knows."""
    hid = real_scan.add()
    with website() as (address, seen):
        look(hid, web_urls=[f"http://{address}{path}"])
    assert len(seen) == 1 + len(external.FILES) == len(set(seen))
    root = external._root(f"http://{address}{path}")[len(f"http://{address}"):]
    assert {f"GET {root}{f} HTTP/1.1" for f in external.FILES} <= {line for line, _ in seen}  # below the website, without its query
    now = utcnow().strftime("%d/%b/%Y:%H:%M:%S +0000")
    lines = [f'203.0.113.9 - - [{now}] "{line}" 404 9 "-" "{ua}"' for line, ua in seen]

    def events(lines, **kw):
        return shield.parse_log_batch([], lines, "+0000", utcnow() + timedelta(seconds=5), 0, 0, **kw)[0]
    assert len(events(lines)) > 10  # what the same lines count without the exception
    assert events(lines * selfaddr.LOG_COPIES, own_probe=selfaddr.own_probe) == []  # in every log of the server
    if len(path) < 250:  # and as a proxy may pass them on
        behind = [l.replace('"GET /', '"GET /app/') for l in lines]
        assert events(behind, own_probe=lambda *a: selfaddr.own_probe(*a, host=1)) == []


def test_only_the_requests_of_a_scan_are_its_own(real_scan):
    with website() as (address, seen):
        look(real_scan.add(), web_urls=[f"http://{address}/shop"])
    ua, n = seen[0][1], len(seen) * selfaddr.LOG_COPIES
    assert ua.startswith(UA[:-1] + "; ") and own(ua) and own(ua, "/shop") and own(ua, "/shop/.git/config")
    assert not any(own(ua, p) for p in ("/", "/login", "/.env?x=1", "/?x=/.env", "/shop/login", "/shopping", "/.env/"))
    assert all(own(ua, front + "/.env") for front in ("/app", "/example.com/my-app/v1.2", "/app/shop"))  # behind a proxy
    assert not any(own(ua, front + "/.env") for front in ("/a%20b", "/a/..", "/.%2e/a", "/a//b", "/a;b", "/a?b=c", "/a" * 5, "/cgi-bin/a.sh",
                                                          "/a=<b>", "/" + "a" * 2100))
    assert not own(ua, method="POST") and not own(ua, "/shop", method="POST")
    # exactly this user agent, and the one of a scan that ran
    assert not any(own(x) for x in (UA, external.user_agent("0123456789abcdef"), "curl/8 " + ua, ua + " x", ua[:-1]))
    assert own(ua, when=utcnow() + timedelta(minutes=1)) and not own(ua, when=utcnow() - timedelta(hours=1))
    assert not own(ua, when=utcnow() + timedelta(minutes=5))
    # from one address not more often than the scan has asked, on every server
    for host in (1, 2):
        assert [own(ua, "/shop", ip=OTHER, host=host) for _ in range(n + 50)] == [True] * n + [False] * 50
    assert own(ua, "/shop", ip="192.0.2.50", host=1)


def test_long_paths_are_compared_as_a_whole(real_scan):
    with website() as (address, seen):
        look(real_scan.add(), web_urls=[f"http://{address}/{'a' * 294}"])
    ua, now = seen[0][1], utcnow()
    path = f"/{'a' * 294}/.env"
    assert len(path) == 300 and own(ua, path)

    def kinds(ua, path):
        line = f'{CDN} - - [{now:%d/%b/%Y:%H:%M:%S} +0000] "GET {path} HTTP/1.1" 404 9 "-" "{ua}"'
        return [e.kind for e in shield.parse_log_batch([], [line], "+0000", now + timedelta(seconds=5), 0, 0, own_probe=selfaddr.own_probe)[0]]
    assert kinds(ua, path) == []
    for more in ("?file=../../notes.txt", "?" + "b" * 2000 + "/.env"):
        assert kinds(ua, path + more) == kinds("Mozilla/5.0", path + more) != []


def test_a_line_that_was_read_before_is_not_counted_again(real_scan):
    with website() as (address, seen):
        look(real_scan.add(), web_urls=[f"http://{address}"])
    now = utcnow().replace(microsecond=0)
    lines = [f'{CDN} - - [{now:%d/%b/%Y:%H:%M:%S} +0000] "{line}" 404 9 "-" "{ua}"' for line, ua in seen]
    asked = []

    def probe(*a):
        asked.append(a)
        return selfaddr.own_probe(*a)
    cursor = 0.0
    for _ in range(3):  # every probe reads the end of the log again
        events, _, cursor = shield.parse_log_batch([], lines, "+0000", now + timedelta(seconds=5), 0, cursor, own_probe=probe)
        assert events == [] and len(asked) == len(lines)


def test_a_scan_counts_for_a_few_minutes_only(fleet):
    ua = external.user_agent("abcdabcdabcdabcd")

    async def run():
        async with selfaddr.scan_window("abcdabcdabcdabcd"):
            for w in selfaddr._running.values():
                w[0] -= 1200
                w[3] = 1
            assert not own(ua) and own(ua, when=utcnow() - timedelta(minutes=19))
        assert not own(ua)
    asyncio.run(run())


def test_a_scan_that_ends_is_known_all_the_time(fleet, monkeypatch):
    ua = external.user_agent("abcdabcdabcdabcd")
    store = selfaddr._store

    def slowly(window, addrs):
        assert own(ua)
        store(window, addrs)
        assert own(ua)
    monkeypatch.setattr(selfaddr, "_store", slowly)

    async def run():
        async with selfaddr.scan_window("abcdabcdabcdabcd"):
            next(iter(selfaddr._running.values()))[3] = 5
        assert own(ua)
    asyncio.run(run())


def test_times_stored_by_an_older_version_still_count(fleet):
    now = time.time()
    with session_scope() as db:
        db.merge(Setting(key="own_addresses", value={"addrs": {}, "windows": [[now - 3600, now - 3500]]}))
    selfaddr.invalidate()
    then = utcnow() - timedelta(seconds=3550)
    assert own(UA, when=then) and own(UA, "/", when=then) and not own(UA)
    look(fleet.add())
    assert own(UA, when=then) and not own(UA)


def test_waf_log_lines_of_a_scan(real_scan):
    import json

    with website() as (address, seen):
        look(real_scan.add(), web_urls=[f"http://{address}"])
    now, ua = utcnow(), seen[0][1]

    def events(ua, path):
        waf = {"transaction": {"client_ip": CDN, "time_stamp": now.strftime("%a %b %d %H:%M:%S %Y"),
                               "request": {"method": "GET", "uri": path, "headers": {"User-Agent": ua}}, "response": {"http_code": 403},
                               "messages": [{"message": "Restricted file", "details": {"ruleId": "930130"}}]}}
        return [e.kind for e in shield.parse_log_batch([], [json.dumps(waf)], "+0000", now, 0, 0, own_probe=selfaddr.own_probe)[0]]
    assert events(ua, "/.git/config") == [] and events(UA, "/.git/config") == events(ua, "/.git/configs") == ["waf_block"]


# --------------------------------------------------------------------------- what a website answers


def test_the_patterns_for_files_take_no_time():
    """64 KB of anything is looked at in a moment: the search runs between everything else NovaShield does."""
    n = external.PROBE_BYTES
    parts = [b"\n", b" ", b"\t", b"\r\n", b" \n", b"A", b"AAA ", b"1", b"1\n", b"[2024-01-01 ", b"[2024-01-01 a] ", b"[2024-01-01 ] a", b"services:",
             b"services: ", b"services:\n\n", b"<title>PHP ", b"ref: refs", b"a:$6", b"PRIVATE", b"_", b"CREATE TABL", b"dir ", b"\x00", b"A=\x0b"]
    for path, validator in external.SENSITIVE_PATHS:
        for a in parts:
            for body in ((a * n)[:n], (a * n)[:n // 2] + (b" " * n)[:n // 2 - 1] + b"x", (a * n)[:n // 2] + (b"\n" * n)[:n // 2 - 1] + b"x"):
                t = time.perf_counter()
                validator.search(body)
                assert time.perf_counter() - t < 0.25, (path, a)


@pytest.mark.parametrize("path,body,found", [
    ("/.env", b"APP_KEY=x", True), ("/.env", b"# settings\n\n  DB_HOST = db\n", True), ("/.env", b"\r\nDB_HOST=db", True), ("/.env", b"<p>A=1</p>", False),
    ("/storage/logs/laravel.log", b"\n[2024-01-01 10:00:00] production.ERROR: no", True), ("/storage/logs/laravel.log", b"[2024-01-01 10:00:00.123456] local.INFO: x", True),
    ("/storage/logs/laravel.log", b"[2024-01-01 10:00:00] nothing", False)])
def test_files_are_recognized(path, body, found):
    assert bool(dict(external.SENSITIVE_PATHS)[path].search(body)) is found


def test_titles_of_devices_take_no_time():
    from novashield.discovery import TITLE_BYTES, _http_title

    def title(body):
        async def run():
            import httpx

            async with netutil.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=body))) as c:
                return await _http_title(c, "192.0.2.1", 80)
        return asyncio.run(run())
    t = time.perf_counter()
    assert title((b"<title " * TITLE_BYTES)[:TITLE_BYTES]) == "" and time.perf_counter() - t < 0.5
    assert title(b"<html><TITLE lang='en'>Printer</title>") == "Printer"


# --------------------------------------------------------------------------- IPv6 addresses and errors


@pytest.fixture()
def seen(monkeypatch):
    """What a scan asks for: (URLs, (address, port, name for the certificate)). Nothing is sent."""
    urls, tls = [], []

    async def ports(host, wanted, end, concurrency=64):
        urls.append(host)
        return [22, 80, 443, 8443], 0

    async def info(client, url, ip=None):
        try:
            external._request(url, ip)
        except httpx.InvalidURL as exc:
            return {"url": url, "error": str(exc)}
        urls.append(url)
        return {"url": url, "status": 200, "headers": {}, "cookies": []}

    async def files(client, base, ip=None):
        external._request(external._root(base) + "/.env", ip)
        return []

    def cert(host, port, sni, timeout=8, starttls=None):
        tls.append((host, port, sni))
        return {"host": sni or host, "port": port, "hostname_checked": bool(sni), "valid": True}
    monkeypatch.setattr(external, "scan_ports", ports)
    monkeypatch.setattr(external, "http_info", info)
    monkeypatch.setattr(external, "probe_sensitive", files)
    monkeypatch.setattr(external, "tls_info", cert)
    return urls, tls


@pytest.mark.parametrize("address,targets,sites,certs", [
    ("2001:db8::10", [], ["https://[2001:db8::10]", "http://[2001:db8::10]"], [("2001:db8::10", 443, None), ("2001:db8::10", 8443, None)]),
    ("[2001:db8::a]", [], ["https://[2001:db8::a]", "http://[2001:db8::a]"], [("2001:db8::a", 443, None), ("2001:db8::a", 8443, None)]),
    ("fe80::1%eth0", [], ["https://[fe80::1%eth0]", "http://[fe80::1%eth0]"], [("fe80::1%eth0", 443, None), ("fe80::1%eth0", 8443, None)]),
    ("192.0.2.1", ["https://[2001:db8::1]:9443/"], ["https://[2001:db8::1]:9443"], [("2001:db8::1", 9443, None), ("192.0.2.1", 8443, None)]),
    ("192.0.2.1", ["2001:db8::1"], ["https://[2001:db8::1]", "http://[2001:db8::1]"], [("2001:db8::1", 443, None), ("192.0.2.1", 8443, None)]),
    ("2001:db8::10", ["www.own.example", "own.example:9443"], ["https://www.own.example", "http://www.own.example", "https://own.example:9443", "http://own.example:9443"],
     [("www.own.example", 443, "www.own.example"), ("own.example", 9443, "own.example"), ("2001:db8::10", 8443, "www.own.example")]),
    ("nas.example", ["https://nas.example/x?a=[b]"], ["https://nas.example/x?a=[b]"], [("nas.example", 443, "nas.example"), ("nas.example", 8443, "nas.example")]),
    ("192.0.2.1", [], ["https://192.0.2.1", "http://192.0.2.1"], [("192.0.2.1", 443, None), ("192.0.2.1", 8443, None)]),
    ("192.0.2.1", ["https://own.example:port/", "https://user:pw@own.example/", "https://[::1"], None, [("192.0.2.1", 8443, None)]),
])
def test_addresses_of_every_kind(seen, address, targets, sites, certs):
    urls, tls = seen
    res = asyncio.run(external.external_scan(address, [], [], targets))
    assert res["open_ports"] == [22, 80, 443, 8443] and urls[0] == address.strip("[]")
    assert sites is None or urls[1:] == sites
    assert sorted(tls, key=str) == sorted(certs, key=str)


def test_a_website_with_an_ipv6_address_answers(monkeypatch):
    try:
        srv = socket.create_server(("::1", 0), family=socket.AF_INET6)
    except OSError:
        pytest.skip("no IPv6 here")
    port = srv.getsockname()[1]

    def answer():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            with c:
                c.recv(4096)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    threading.Thread(target=answer, daemon=True).start()

    async def ports(host, wanted, end, concurrency=64):
        return [p for p in (port,) if await external.tcp_open(host, p)], 0
    monkeypatch.setattr(external, "scan_ports", ports)
    try:
        res = asyncio.run(external.external_scan("::1", [port], [], [f"http://[::1]:{port}/"]))
    finally:
        srv.close()
    assert res["open_ports"] == [port] and [(h["url"], h["status"]) for h in res["http"]] == [(f"http://[::1]:{port}", 200)]


@pytest.mark.parametrize("before", ["online", "unknown"])
def test_an_error_of_the_scan_says_nothing_about_the_device(monkeypatch, before):
    from novashield.models import Finding, Scan
    from scan_helpers import NO_NETWORK, add_host, host, notes

    async def broken(*a, **k):
        raise ValueError("something unexpected")
    sent, real = notes(monkeypatch), engine.all_settings
    monkeypatch.setattr(engine, "external_scan", broken)
    monkeypatch.setattr(engine, "all_settings", lambda db: {**real(db), **NO_NETWORK, "external_scan_enabled": True})
    hid = add_host("camera", kind="endpoint", status=before)
    sid = asyncio.run(engine.scan_host(hid))
    assert host(hid).status == before and sent == []
    with session_scope() as db:
        f = db.query(Finding).filter(Finding.scan_id == sid, Finding.category == "exposure").one()
        assert (f.check_id, f.status) == ("EXP-012", "na") and "something unexpected" in f.evidence
        scan = db.get(Scan, sid)
        assert (scan.status, scan.score, scan.grade, host(hid).score, host(hid).grade) == ("done", None, None, None, None) and scan.summary["categories"] == {}
