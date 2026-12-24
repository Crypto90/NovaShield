# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Answers of websites, devices and feeds are read up to a fixed size and for a limited time."""
import asyncio
import gzip
import json
import time
import tracemalloc
import zlib
from contextlib import asynccontextmanager
from datetime import timedelta

import httpx
import pytest

from novashield import ai, discovery, engine, geo, integrations, monitors, netutil, scheduler, shield
from novashield.db import session_scope
from novashield.models import BlockFeed, Host, Monitor, Scan, utcnow
from novashield.scanner import external

HTML = b"<html><head><title>Living room camera</title></head><body>welcome</body></html>"


def packed(mb: int) -> bytes:
    c = zlib.compressobj(9, zlib.DEFLATED, 31)
    return b"".join(c.compress(bytes(1 << 20)) for _ in range(mb)) + c.flush()


def answer(body: bytes, *headers: str, status: str = "200 OK") -> bytes:
    return "\r\n".join([f"HTTP/1.1 {status}", f"Content-Length: {len(body)}", "Connection: close", *headers, "", ""]).encode() + body


@asynccontextmanager
async def web(routes):
    """A web server: path -> the bytes to send, or an async function(writer). Yields its base URL; .seen has the requests."""
    seen = []

    async def handle(reader, writer):
        try:
            head = (await reader.readuntil(b"\r\n\r\n")).decode()
            seen.append(head)
            what = routes.get(head.split(" ")[1], routes.get("*", answer(b"", status="404 Not Found")))
            if callable(what):
                await what(writer)
            else:
                writer.write(what)
                await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    try:
        yield f"http://127.0.0.1:{srv.sockets[0].getsockname()[1]}", seen
    finally:
        srv.close()


def slow(ctype: str = "text/html", first: bytes = b""):
    async def send(writer):
        writer.write(f"HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\n\r\n".encode() + first)
        while True:
            await writer.drain()
            await asyncio.sleep(0.2)
            writer.write(b".")
    return send


async def endless(writer):
    writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + HTML)
    while True:
        writer.write(b"x" * 65536)
        await writer.drain()


# --------------------------------------------------------------------------- the client


def test_small_answers_arrive_unchanged():
    text = b"hello " * 500
    raw = zlib.compressobj(9, zlib.DEFLATED, -15)
    routes = {"/plain": answer(text), "/gzip": answer(gzip.compress(text), "Content-Encoding: gzip"),
              "/deflate": answer(zlib.compress(text), "Content-Encoding: deflate"),
              "/raw": answer(raw.compress(text) + raw.flush(), "Content-Encoding: deflate"),
              "/other": answer(text, "Content-Encoding: x-unknown"), "/exact": answer(b"y" * 4000),
              "/moved": answer(b"see /plain", "Location: /plain", status="302 Found")}

    async def run():
        async with web(routes) as (url, seen), netutil.Client(limit=4000, base_url=url, follow_redirects=True) as c:
            for p in ("/plain", "/gzip", "/deflate", "/raw", "/other", "/moved"):
                assert (await c.get(p)).content == text, p
            assert len((await c.get("/exact")).content) == 4000
            return seen
    seen = asyncio.run(run())
    assert "accept-encoding: identity" in seen[0].lower()


@pytest.mark.parametrize("cut", [False, True])
def test_long_answers_end_at_the_limit(cut):
    big = packed(120)
    routes = {"/gzip": answer(big, "Content-Encoding: gzip"), "/endless": endless, "/moved": answer(big, "Content-Encoding: gzip",
              "Location: /small", status="302 Found"), "/small": answer(b"ok"),
              "/login": answer(big, "Content-Encoding: gzip", 'WWW-Authenticate: Digest realm="box", nonce="1"', status="401 Unauthorized")}

    async def run():
        async with web(routes) as (url, _), netutil.Client(limit=100_000, cut=cut, base_url=url, follow_redirects=True) as c:
            tracemalloc.start()
            try:
                for p in ("/gzip", "/endless"):
                    if cut:
                        assert len((await c.get(p)).content) == 100_000
                    else:
                        with pytest.raises(netutil.AnswerTooLarge):
                            await c.get(p)
                if cut:  # the pages of a redirect and of a login request are read as well
                    assert (await c.get("/moved")).content == b"ok"
                    assert (await c.get("/login", auth=httpx.DigestAuth("user", "secret"))).status_code == 401
                assert tracemalloc.get_traced_memory()[1] < 10_000_000
            finally:
                tracemalloc.stop()
    asyncio.run(run())


def test_answers_packed_twice_are_refused():
    async def run():
        async with web({"*": answer(gzip.compress(packed(20)), "Content-Encoding: gzip, gzip")}) as (url, _), netutil.Client(cut=True) as c:
            with pytest.raises(httpx.DecodingError):
                await c.get(url)
    asyncio.run(run())


def test_a_packed_answer_ends_with_its_packed_data():
    text = b"[1, 2, 3]"

    async def more(writer):  # single bytes behind the end, each a chunk of its own
        head = gzip.compress(text)
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n" % (len(head), head))
        for i in range(400):
            writer.write(b"10000\r\n" + b"x" * 65536 + b"\r\n" if i < 150 else b"1\r\na\r\n" * 5000)
            await writer.drain()

    async def run():
        async with web({"/more": more, "/gzip": answer(gzip.compress(text) + b"rest", "Content-Encoding: gzip")}) as (url, _), \
                netutil.Client(total=30, base_url=url) as c:
            assert (await c.get("/gzip")).content == text
            cpu = time.process_time()
            assert (await c.get("/more")).content == text
            assert time.process_time() - cpu < 2
    asyncio.run(run())


def test_a_connection_is_used_again_after_a_packed_answer():
    async def run():
        connections = []

        async def handle(reader, writer):
            connections.append(1)
            try:
                while await reader.readuntil(b"\r\n\r\n"):
                    body = gzip.compress(b"{}")
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n" % (len(body), body))
                    await writer.drain()
            except (OSError, asyncio.IncompleteReadError):
                writer.close()
        srv = await asyncio.start_server(handle, "127.0.0.1", 0)
        async with netutil.Client(base_url=f"http://127.0.0.1:{srv.sockets[0].getsockname()[1]}") as c:
            for _ in range(5):
                assert (await c.get("/")).json() == {}
        srv.close()
        assert len(connections) == 1
    asyncio.run(run())


def test_only_a_few_cookies_are_kept():
    many = [f"Set-Cookie: c{i}=1; Path=/" for i in range(2000)]
    routes = {"/login": answer(b"", "Set-Cookie: session=abc; Path=/", "Location: /start", status="302 Found"), "/start": answer(b"welcome"),
              "/many": answer(b"", *many), "/more": answer(b"", *(f"Set-Cookie: d{i}=1; Path=/" for i in range(49)))}

    async def run(**kw):
        async with web(routes) as (url, seen), netutil.Client(base_url=url, follow_redirects=True, **kw) as c:
            for p in ("/login", "/many", "/start", "/more", "/many", "/start"):
                await c.get(p)
            return [next((l for l in head.split("\r\n") if l.lower().startswith("cookie:")), "") for head in seen if "GET /start " in head]
    first, second, third = asyncio.run(run())
    assert first == second == "Cookie: session=abc" and third.count("=") == 50  # an answer with too many sets none
    assert asyncio.run(run(cookies=0)) == ["", "", ""]


def test_a_request_ends_after_its_total_time():
    async def head_only(writer):
        while True:
            writer.write(b"H")
            await writer.drain()
            await asyncio.sleep(0.2)

    async def run():
        async with web({"/body": slow(), "/head": head_only}) as (url, _), netutil.Client(total=1, timeout=5, base_url=url) as c:
            for p in ("/body", "/head"):
                t = time.monotonic()
                with pytest.raises(httpx.ReadTimeout):
                    await c.get(p)
                assert time.monotonic() - t < 3
            t = time.monotonic()
            with pytest.raises(httpx.ReadTimeout):
                async with c.stream("GET", "/body") as r:
                    await r.aread()
            assert time.monotonic() - t < 3
    asyncio.run(run())


def test_names_that_are_no_host_names_do_not_resolve():
    assert asyncio.run(netutil.resolve("a" * 70 + ".example.com")) == []


# --------------------------------------------------------------------------- uptime monitors


def test_monitor_counts_an_answer_that_does_not_end_as_failed(monkeypatch):
    monkeypatch.setattr(monitors, "GRACE_S", 0.5, raising=False)

    async def run():
        async with web({"*": slow()}) as (url, _):
            return await asyncio.wait_for(monitors.check_http(url, 1, True, "", ""), 6)
    assert asyncio.run(run()) == (False, None, None, "timeout")


def test_monitor_reads_only_the_beginning_of_a_page():
    async def big(writer):
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + HTML + b" " * 400_000 + b"the end")
        await writer.drain()

    async def run():
        async with web({"/big": big, "/endless": endless, "/events": slow("text/event-stream", b"data: 1\n\n"),
                        "/packed": answer(packed(150), "Content-Encoding: gzip")}) as (url, _):
            tracemalloc.start()
            try:
                assert (await monitors.check_http(url + "/big", 3, True, "", "Living room"))[0] is True
                ok, _, code, err = await monitors.check_http(url + "/big", 3, True, "", "the end")
                assert (ok, code, err) == (False, 200, "keyword 'the end' not found in the first 200 KB")
                for p in ("/endless", "/events", "/packed"):  # up: status and headers are there
                    ok, _, code, err = await asyncio.wait_for(monitors.check_http(url + p, 3, True, "", ""), 5)
                    assert (ok, code, err) == (True, 200, ""), p
                assert tracemalloc.get_traced_memory()[1] < 20_000_000
            finally:
                tracemalloc.stop()
    asyncio.run(run())


@pytest.mark.parametrize("charset,known", [("utf-8", True), ("ISO-8859-15", True), ("windows-1252", True), ("Shift_JIS", True), ("utf-16", True),
                                           ("euc-kr", True), ("gb18030", True), ("koi8-r", True), ("punycode", False), ("bz2", False),
                                           ("zlib", False), ("idna", False), ("unicode_escape", False), ("no-such-set", False)])
def test_pages_are_read_in_the_character_set_of_a_web_page(charset, known):
    word = "Grüße" if charset in ("utf-8", "ISO-8859-15", "windows-1252") else "ready"
    page = (word + " " + "a" * 190_000).encode(charset if known else "utf-8")

    async def run():
        async with web({"*": answer(page, f"Content-Type: text/html; charset={charset}")}) as (url, _):
            t = time.monotonic()
            tracemalloc.start()
            try:
                assert (await monitors.check_http(url, 5, True, "", word))[0] is True
                assert (await monitors.check_http(url, 5, True, "", "missing"))[3].startswith("keyword 'missing' not found")
                assert time.monotonic() - t < 2 and tracemalloc.get_traced_memory()[1] < 10_000_000
            finally:
                tracemalloc.stop()
            async with netutil.Client() as c:
                r = await c.get(url)
                assert r.text.startswith(word) and (known or r.encoding == "utf-8")
    asyncio.run(run())


def test_monitor_records_every_kind_of_failure(monkeypatch):
    monkeypatch.setattr(monitors, "notify", lambda *a, **k: None)
    long_name = "http://" + "b" * 70 + ".example.com/"
    with session_scope() as db:
        m = Monitor(name="moved", kind="http", target="http://moved.example.com/", timeout_s=2, status="up")
        db.add(m)
        db.flush()
        mid = m.id
    monkeypatch.setattr(monitors, "TRANSPORT", httpx.MockTransport(lambda r: httpx.Response(302, headers={"Location": long_name})))
    for _ in range(2):
        assert asyncio.run(monitors.run_check(mid))["ok"] is False
    with session_scope() as db:
        assert db.get(Monitor, mid).status == "down"

    def broken(request):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(monitors, "TRANSPORT", httpx.MockTransport(broken))
    assert asyncio.run(monitors.check_http("http://192.0.2.1/", 2, True, "", "")) == (False, None, None, "RuntimeError: unexpected")


def test_monitor_notes_the_check_before_it_starts(monkeypatch):
    with session_scope() as db:
        m = Monitor(name="starts", kind="tcp", target="192.0.2.1:80")
        db.add(m)
        db.flush()
        mid = m.id

    async def stopped(*_):
        with session_scope() as db:
            assert db.get(Monitor, mid).last_check is not None
        raise KeyboardInterrupt
    monkeypatch.setattr(monitors, "check_tcp", stopped)
    with pytest.raises(KeyboardInterrupt):
        asyncio.run(monitors.run_check(mid))


# --------------------------------------------------------------------------- network discovery


def discover(monkeypatch, route, **kw):
    """run_discovery over one address whose web page is ``route``."""
    monkeypatch.setattr(discovery, "arp_table", lambda: {})
    monkeypatch.setattr(discovery, "local_networks", lambda: [])
    monkeypatch.setattr(discovery, "PROBE_PORTS", [8080])
    monkeypatch.setattr(discovery, "DETAIL_PORTS", [])
    monkeypatch.setattr(discovery, "_oui", {})

    async def run():
        async with web({"*": route}) as (url, _):
            port = int(url.rsplit(":", 1)[1])

            async def tcp(ip, p, timeout):
                return True, ""
            real = discovery._http_title

            async def title(client, ip, p):
                return await real(client, ip, port)
            monkeypatch.setattr(discovery, "_tcp", tcp)
            monkeypatch.setattr(discovery, "_http_title", title)
            res = await asyncio.wait_for(discovery.run_discovery(["127.0.0.1/32"], notify_new=False), 15)
            assert not discovery.is_running()
            return res
    return asyncio.run(run())


def test_discovery_reads_the_title_and_goes_on(monkeypatch):
    monkeypatch.setattr(discovery, "TITLE_S", 1, raising=False)
    from novashield.models import DiscoveredDevice

    for route, title in ((endless, "Living room camera"), (slow(first=HTML), ""), (answer(packed(100), "Content-Encoding: gzip"), "")):
        assert discover(monkeypatch, route)["devices"] == 1
        with session_scope() as db:
            row = db.query(DiscoveredDevice).filter(DiscoveredDevice.ip == "127.0.0.1").one()
            assert row.services == ({"8080": title} if title else {})
            db.delete(row)


def test_discovery_always_ends(monkeypatch):
    monkeypatch.setattr(discovery, "NETWORK_S", 0.3, raising=False)

    async def never(*a, **k):
        await asyncio.sleep(3600)
    monkeypatch.setattr(discovery, "scan_network", never)
    res = asyncio.run(asyncio.wait_for(discovery.run_discovery(["192.0.2.0/24"]), 5))
    assert "192.0.2.0/24: not finished" in res["errors"][0] and not discovery.is_running()


# --------------------------------------------------------------------------- devices with an API


def test_device_answers_are_limited():
    big = answer(packed(100), "Content-Encoding: gzip", "Content-Type: application/json")

    async def run():
        async with web({"*": big}) as (url, _):
            port = int(url.rsplit(":", 1)[1])
            tracemalloc.start()
            try:
                for kind, mb in (("portainer", 64), ("opnsense", 20), ("fritzbox", 20), ("mikrotik", 20)):
                    api = integrations.ApiTarget("127.0.0.1", port, "user", "secret", scheme="http")
                    with pytest.raises(integrations.ApiError, match=f"more than {mb} MB"):
                        await integrations.collect(kind, api)
                assert tracemalloc.get_traced_memory()[1] < 220_000_000
            finally:
                tracemalloc.stop()
    asyncio.run(run())


def device(kind, answers, **kw):
    """Scan a device with these answers: function(path, action) -> bytes, or None for "not found"."""
    class Body(httpx.AsyncByteStream):
        def __init__(self, data):
            self.data = data

        async def __aiter__(self):
            for i in range(0, len(self.data), 65536):
                yield self.data[i:i + 65536]

    def reply(request):
        body = answers(request.url.path, request.headers.get("soapaction", "").strip('"').partition("#")[2])
        return httpx.Response(404 if body is None else 200, stream=Body(body or b""))
    api = integrations.ApiTarget("192.0.2.1", 443, "user", "secret", verify_tls=False, transport=httpx.MockTransport(reply), **kw)
    tracemalloc.start()
    try:
        return asyncio.run(integrations.collect(kind, api))
    finally:
        assert tracemalloc.get_traced_memory()[1] < 400_000_000
        tracemalloc.stop()


SERVICES = b"<root>" + b"".join(f"<service><serviceType>urn:example-org:service:{s}</serviceType><controlURL>/{s}</controlURL></service>".encode()
                                for s in ("DeviceInfo:1", "WANIPConnection:1", "Hosts:1")) + b"</root>"


def fritzbox(description=b"games", devices=1, desc=SERVICES):
    def answers(path, action):
        inner = {"GetPortMappingNumberOfEntries": b"<NewPortMappingNumberOfEntries>200</NewPortMappingNumberOfEntries>",
                 "GetGenericPortMappingEntry": b"<NewExternalPort>1</NewExternalPort><NewPortMappingDescription>" + description + b"</NewPortMappingDescription>",
                 "X_AVM-DE_GetHostListPath": b"<NewX_AVM-DE_HostListPath>/devices</NewX_AVM-DE_HostListPath>"}.get(action, b"")
        if path == "/devices":
            return b"<List>" + b"<Item><IPAddress>192.0.2.9</IPAddress></Item>" * devices + b"</List>"
        return desc if path == "/tr64desc.xml" else b"<e><" + action.encode() + b"Response>" + inner + b"</" + action.encode() + b"Response></e>"
    return answers


def test_all_answers_of_a_device_together_are_limited():
    facts = device("fritzbox", fritzbox())
    assert len(facts["fritzbox"]["port_mappings"]) == 200 and "_warning" not in facts["meta"]
    with pytest.raises(integrations.ApiError, match="more than 20 MB"):
        device("fritzbox", fritzbox(b"d" * 1_000_000))
    small = b"[" + b"{}," * 400_000 + b"{}]"  # little text, many objects
    with pytest.raises(integrations.ApiError, match="1,310,720 values"):
        device("mikrotik", lambda path, _: b'{"version": "7"}' if path.endswith("/resource") else small)

    def docker(path, _):
        if path.endswith("/endpoints"):
            return b"[" + b",".join(b'{"Id":%d,"Type":1,"Status":1}' % i for i in range(30)) + b"]"
        return b'[{"Mounts":[' + b'{"Source":"/a"},' * 200_000 + b"{}]}]" if path.endswith("/containers/json") else b"[]" if path[-1] != "s" else b"{}"
    with pytest.raises(integrations.ApiError, match="4,194,304 values"):
        device("portainer", lambda path, action: b"[]" if path.endswith("/stacks") else docker(path, action))


def test_long_lists_and_texts_of_a_device_are_cut_and_named():
    note = "very long texts or lists"
    facts = device("fritzbox", fritzbox(b"d" * 5000, devices=7000))
    box = facts["fritzbox"]
    assert len(box["hosts"]) == 5000 and {len(m["description"]) for m in box["port_mappings"]} == {2003} and note in facts["meta"]["_warning"]
    rules = b"[" + b'{"chain":"input"},' * 6000 + b"{}]"
    facts = device("mikrotik", lambda path, _: b'{"version": "7"}' if path.endswith("/resource") else rules if path.endswith("/filter") else b"[]")
    assert len(facts["mikrotik"]["input_rules"]) == 5000 and note in facts["meta"]["_warning"]
    with session_scope() as db:
        h = Host(name="router", address="192.0.2.1", kind="mikrotik")
        db.add(h)
        engine._mark_online(db, h, facts)
        assert note in h.status_detail  # the status line of the system
        db.rollback()


def test_a_device_that_sends_too_much_is_not_asked_again_at_once(monkeypatch):
    with session_scope() as db:
        h = Host(name="router", address="192.0.2.1", kind="mikrotik")
        db.add(h)
        db.flush()
        hid = h.id

    async def nothing(*a, **k):
        return None

    async def collect(api):
        raise netutil.TooMuchData("the answers together have more than 20 MB")
    monkeypatch.setattr(engine, "pin_on_first_use", nothing)
    monkeypatch.setattr(engine, "notify", lambda *a, **k: None)
    monkeypatch.setattr(engine, "_sem", None)
    monkeypatch.setattr(integrations.mikrotik, "collect", collect)
    asyncio.run(engine.scan_host(hid))
    with session_scope() as db:
        h = db.get(Host, hid)
        assert h.status == "error" and "more than 20 MB" in h.status_detail and not engine.scan_due(h, utcnow(), timedelta(hours=6))
        db.query(Scan).filter(Scan.host_id == hid).delete()
        db.delete(h)


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_device_xml_has_no_document_type(encoding):
    text = f'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "{"y" * 1000}">]><a>{"&x;" * 1000}</a>'.encode(encoding)
    with pytest.raises(integrations.fritzbox.ET.ParseError, match="document type"):
        integrations.base.parse_xml(text)
    with pytest.raises(integrations.fritzbox.ET.ParseError):
        device("fritzbox", fritzbox(desc=text))
    assert integrations.base.parse_xml("<a>&amp;<b>ä</b></a>".encode())[0].text == "ä"


def test_a_device_scan_ends_after_its_total_time(monkeypatch):
    monkeypatch.setattr(integrations, "COLLECT_S", 0.3, raising=False)

    async def never(api):
        await asyncio.sleep(3600)
    monkeypatch.setattr(integrations.portainer, "collect", never)
    with pytest.raises(integrations.ApiError, match="not finished"):
        asyncio.run(asyncio.wait_for(integrations.collect("portainer", integrations.ApiTarget("192.0.2.1", 443)), 5))


# --------------------------------------------------------------------------- feeds and data sets


def test_a_slow_dataset_does_not_hold_up_the_scheduler(monkeypatch):
    from novashield import intel

    async def quiet(*a, **k):
        return 0
    monkeypatch.setattr(intel, "auto_lookups", quiet)
    monkeypatch.setattr(intel, "flush_reports", quiet)
    monkeypatch.setitem(scheduler._state, "geo", 0.0)
    started = []

    async def refresh(force=False):
        started.append(1)
        await asyncio.sleep(3600)
    monkeypatch.setattr(geo, "refresh", refresh)

    async def run():
        scheduler.intel_tick()
        await asyncio.sleep(0.05)
    asyncio.run(run())
    assert started == [1]


def test_dataset_download_is_limited_and_cleans_up(monkeypatch, tmp_path):
    monkeypatch.setattr(geo, "path", lambda: tmp_path / "geo" / "data.tsv.gz")
    monkeypatch.setattr(geo, "_lock", asyncio.Lock())
    monkeypatch.setattr(geo, "DOWNLOAD_S", 1, raising=False)
    monkeypatch.setattr(geo, "MAX_FILE", 1_000_000, raising=False)

    async def run():
        async with web({"/slow": slow(), "/endless": endless}) as (url, _):
            for p, error in (("/slow", httpx.ReadTimeout), ("/endless", netutil.AnswerTooLarge)):
                monkeypatch.setattr(geo, "URL", url + p)
                with pytest.raises(error):
                    await asyncio.wait_for(geo.refresh(), 8)
                assert list((tmp_path / "geo").iterdir()) == []
    asyncio.run(run())


def test_a_feed_that_is_too_long_keeps_the_previous_list(monkeypatch):
    with session_scope() as db:
        for f in db.query(BlockFeed).all():
            f.enabled = False
        db.add(BlockFeed(name="long", url="https://feeds.example.com/long.txt", enabled=True, entries=["198.51.100.7/32"]))

    class Endless(httpx.AsyncByteStream):
        async def __aiter__(self):
            while True:
                yield b"203.0.113.9\n" * 5000
    real = netutil.Client
    monkeypatch.setattr(netutil, "Client", lambda **kw: real(transport=httpx.MockTransport(lambda r: httpx.Response(200, stream=Endless())), **kw))
    asyncio.run(asyncio.wait_for(scheduler.refresh_feeds(), 20))
    with session_scope() as db:
        f = db.query(BlockFeed).filter(BlockFeed.name == "long").one()
        assert f.entries == ["198.51.100.7/32"] and "larger than 20 MB" in f.last_error
        db.delete(f)


@pytest.fixture()
def feed(monkeypatch):
    """A subscribed feed: feed(body, old) downloads this answer. Returns (entries, what the page says about it, longest wait of the event loop)."""
    with session_scope() as db:
        for f in db.query(BlockFeed).all():
            f.enabled = False
        f = BlockFeed(name="feed", url="https://feeds.example.com/list.txt", enabled=True, entries=[])
        db.add(f)
        db.flush()
        fid = f.id
    real, body = netutil.Client, [b""]
    monkeypatch.setattr(netutil, "Client", lambda **kw: real(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, content=gzip.compress(body[0], 1), headers={"Content-Encoding": "gzip"})), **kw))

    def run(text: str, old=()):
        body[0] = text.encode()
        with session_scope() as db:
            db.get(BlockFeed, fid).entries = list(old)

        async def both():
            waits, done = [0.0], asyncio.create_task(scheduler.refresh_feeds())
            while not done.done():
                t = time.monotonic()
                await asyncio.sleep(0.02)
                waits.append(time.monotonic() - t)
            await done
            return max(waits)
        longest = asyncio.run(asyncio.wait_for(both(), 60))
        with session_scope() as db:
            f = db.get(BlockFeed, fid)
            return f.entries, f.last_error, longest
    yield run
    with session_scope() as db:
        db.delete(db.get(BlockFeed, fid))


def test_a_feed_is_read_beside_everything_else(feed):
    entries, said, longest = feed("203.0.113.9\n" + "x\n" * 9_000_000 + "198.51.100.7\n")
    assert entries == ["203.0.113.9/32"] and "first 500,000 lines" in said and longest < 2


def test_a_feed_with_more_entries_than_are_used_says_so(feed, monkeypatch):
    monkeypatch.setattr(shield, "FEED_ENTRIES", 3)
    rows = "".join(f"203.0.113.{i} ; a\r\n" for i in range(1, 5))
    entries, said, _ = feed("# a list\n" + rows)
    assert entries == [f"203.0.113.{i}/32" for i in range(1, 4)] and "first 3 entries" in said
    assert feed(rows.split("203.0.113.4")[0])[:2] == (entries, "")
    entries, said, _ = feed('{"cidr": "198.51.100.0/24"}\n{"cidr": 5}\n{"other": 1}\n{broken\n')
    assert (entries, said) == (["198.51.100.0/24"], "")
    entries, said, _ = feed("5.0.0.0/12\n6.0.0.0/12\n", old=["203.0.113.9/32"])  # refused, the list stays
    assert entries == ["203.0.113.9/32"] and "grew from" in said


# --------------------------------------------------------------------------- websites of the servers


def test_website_checks_read_headers_and_the_beginning_of_files():
    env = b"APP_KEY=abc\n"

    async def run():
        cookies = [f"Set-Cookie: c{i}=1; Path=/" for i in range(30)]
        routes = {"/": endless, "/.env": answer(gzip.compress(env), "Content-Encoding: gzip", *cookies), "/.git/HEAD": answer(b"", *cookies),
                  "/backup.sql": answer(packed(150), "Content-Encoding: gzip"), "/dump.sql": endless,
                  "/db.sql": answer(b"CREATE TABLE a;" + b" " * 300_000)}
        ua = external.user_agent("0011223344556677")
        async with web(routes) as (url, seen):
            tracemalloc.start()
            try:
                res = await asyncio.wait_for(external.external_scan("127.0.0.1", [], [], [url], ua=ua), 60)
                assert tracemalloc.get_traced_memory()[1] < 40_000_000
            finally:
                tracemalloc.stop()
            assert len(seen) == 1 + len(external.SENSITIVE_PATHS) and all(f"User-Agent: {ua}\r\n" in s for s in seen)
            assert not any("\r\ncookie:" in s.lower() for s in seen)
            return url, res
    url, res = asyncio.run(run())
    assert res["http"][0]["status"] == 200 and "incomplete" not in res
    assert sorted(f["url"][len(url):] for f in res["sensitive_files"]) == ["/.env", "/db.sql"]


@pytest.mark.parametrize("run,body", [
    (ai._run_anthropic, {"id": "m", "type": "message", "role": "assistant", "model": "m", "stop_reason": "end_turn",
                            "content": [{"type": "text", "text": "All is well."}], "usage": {"input_tokens": 1, "output_tokens": 1}}),
    (ai._run_openai, {"model": "m", "choices": [{"message": {"content": "All is well."}}]})])
def test_an_answer_of_a_model_has_a_limit(monkeypatch, run, body):
    monkeypatch.setattr(ai, "_api_key", lambda cfg: "unit-test")
    monkeypatch.setattr(ai, "ANSWER_MAX", netutil.MIB)

    async def ask(what):
        async with web({"*": what}) as (base, _):
            try:
                return await run({"model": "m", "base_url": base + ("/v1" if run is ai._run_openai else "")}, "", [{"role": "user", "content": "?"}], None, [])
            except ai.AIError as exc:
                return f"error: {exc}"

    ok = answer(json.dumps(body).encode(), "Content-Type: application/json")
    assert asyncio.run(ask(ok)) == "All is well."
    assert "answer" in (said := asyncio.run(ask(endless))) and said.startswith("error: cannot reach") and "larger than 1 MB" in said
    refused = answer(b'{"type": "error", "error": {"type": "invalid_request_error", "message": "no such field"}}', "Content-Type: application/json", status="400 Bad Request")
    assert "no such field" in asyncio.run(ask(refused))
