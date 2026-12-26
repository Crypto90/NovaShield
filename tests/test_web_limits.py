# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The web server's limits: places per client and in total, and time limits for slow connections."""
import gc
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from novashield import config, main, webserver
from novashield.__main__ import ensure_certificate
from novashield.main import create_app
from novashield.webserver import Places, Protocol
from ports import free_port
from web_helpers import add_user, browser, drop_user, http_server, token_of


@pytest.fixture()
def places(monkeypatch):
    def use(**kw) -> Places:
        p = Places(**kw)
        monkeypatch.setattr(webserver, "connections", p)
        return p

    return use


@pytest.fixture()
def proxy(monkeypatch):
    monkeypatch.setenv("NOVASHIELD_TRUSTED_PROXIES", "127.0.0.1,192.0.2.200")
    config.reset_settings()
    yield
    monkeypatch.undo()
    config.reset_settings()


def test_places_per_client_and_in_total(proxy):
    p = Places(total=40, per_client=10, per_proxy=30, extra=2)
    mine = [p.take("198.51.100.7") for _ in range(15)]
    assert sum(map(bool, mine)) == 10 and p.held("198.51.100.7") == 10
    assert p.refused["count"] == 5 and p.refused["client"] == "198.51.100.7"
    # one IPv6 /64 is one client, a /48 counts double
    assert sum(bool(p.take(f"2001:db8:1:1::{i:x}")) for i in range(15)) == 10
    assert sum(bool(p.take(f"2001:db8:1:{i:x}::1")) for i in range(2, 30)) == 10
    # a trusted proxy gets more, the total holds, this machine still gets in
    assert sum(bool(p.take("192.0.2.200")) for _ in range(10)) == 10 and p.held() == 40
    assert not p.take("203.0.113.1")
    assert p.take("127.0.0.1") and p.take("::1") and not p.take("127.0.0.1")
    for place in mine * 2:  # given back once, whatever happens
        p.give_back(place)
    assert p.held("198.51.100.7") == 0 and p.held() == 32 and p.take("203.0.113.1")


class Conn:
    """What Places needs from a connection."""

    all: list = []  # they live as long as the test

    def __init__(self, waiting: bool = True) -> None:
        Conn.all.append(self)
        self.since, self.ended = len(Conn.all) if waiting else None, False

    def waiting_since(self):
        return self.since

    def end(self) -> None:
        self.ended = True


def _fill(p: Places, ip: str, n: int, **kw) -> list[Conn]:
    conns = [Conn(**kw) for _ in range(n)]
    assert all(p.take(ip, c) for c in conns)
    return conns


@pytest.fixture()
def signed_in(monkeypatch):
    from novashield import auth

    monkeypatch.setattr(auth, "_signed_in", {})
    return lambda ip, who=1: auth.note_signed_in("session", who, ip)


def test_a_new_client_gets_the_place_of_a_waiting_one(signed_in):
    p = Places(total=40, per_client=20, extra=2)
    much, some, busy = _fill(p, "198.51.100.1", 18), _fill(p, "198.51.100.2", 12), _fill(p, "198.51.100.3", 10, waiting=False)
    new = Conn()
    assert p.take("203.0.113.1", new) and p.held() == 40
    # of those who hold most, the one that has been waiting longest
    assert [c.ended for c in much] == [True] + [False] * 17 and not any(c.ended for c in some + busy) and not new.ended
    assert p.refused["client"] == "198.51.100.1"
    # who holds less is never ended for somebody who holds more, whoever waits
    q = Places(total=30, per_client=20, extra=2)
    _fill(q, "198.51.100.1", 19, waiting=False)
    few = _fill(q, "203.0.113.1", 3) + _fill(q, "203.0.113.2", 8)
    assert not q.take("198.51.100.1", Conn()) and not any(c.ended for c in few)
    # signed-in addresses last, and a few places more for them when nobody waits
    signed_in("203.0.113.1")
    assert q.take("203.0.113.3", Conn()) and [c.ended for c in few] == [False] * 3 + [True] + [False] * 7
    r = Places(total=10, per_client=10, extra=2)
    _fill(r, "198.51.100.1", 10, waiting=False)
    assert not r.take("203.0.113.3", Conn()) and r.take("203.0.113.1", Conn())


def test_devices_of_one_network_do_not_shut_each_other_out(signed_in):
    p = Places(total=100, per_client=20)
    one = _fill(p, "2001:db8:1:1::66", 20)
    assert p.take("2001:db8:1:1::10", Conn()) and one[0].ended and p.held("2001:db8:1:1::/64") == 20
    # also when it uses many addresses: the place of a signed-in one stays
    p = Places(total=100, per_client=20)
    signed_in("2001:db8:1:1::10")
    mine = _fill(p, "2001:db8:1:1::10", 6)
    others = [_fill(p, f"2001:db8:1:1::1:{i:x}", 1)[0] for i in range(14)]
    for i in range(30):
        assert p.take(f"2001:db8:1:1::2:{i:x}", Conn())
    assert not any(c.ended for c in mine) and all(c.ended for c in others)


def test_the_last_address_of_each_sign_in_is_known(signed_in):
    from novashield.auth import signed_in_addresses

    signed_in("192.0.2.1")
    signed_in("192.0.2.2", who=2)
    signed_in("192.0.2.3")
    assert signed_in_addresses() == {"192.0.2.2", "192.0.2.3"}


def _get(addr, path="/healthz") -> int:
    return httpx.get(f"http://{addr[0]}:{addr[1]}{path}", trust_env=False, timeout=10, headers={"connection": "close"}).status_code


def _closed(s: socket.socket, wait: float = 10) -> bool:
    """Did the server close the connection (without an answer)?"""
    s.settimeout(wait)
    try:
        return s.recv(100) == b""
    except ConnectionResetError:
        return True
    except TimeoutError:
        return False


def _until(what) -> bool:
    for _ in range(200):
        if what():
            return True
        time.sleep(0.05)
    return False


def test_one_client_cannot_take_all_connections(places):
    p = places(total=100, per_client=12)
    with http_server() as addr:
        held = [socket.create_connection(addr) for _ in range(12)]
        assert _until(lambda: p.held() == 12)
        extra = socket.create_connection(addr)  # takes the place of the first one, which never sent anything
        assert _closed(held[0]) and not _closed(extra, 0.2)
        other = socket.socket()
        other.bind(("127.0.0.2", 0))  # another client
        other.connect(addr)
        other.send(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        assert b"200 OK" in other.recv(1000)
        for s in (*held, extra, other):
            s.close()
        assert _until(lambda: p.held() == 0) and _get(addr) == 200  # the places come back
        gc.collect()
        assert p.held() in (0, 1)
    assert p.refused["count"] == 1


def test_places_count_before_the_tls_handshake(places, tmp_path, monkeypatch):
    p = places(total=100, per_client=5)
    cert, key = ensure_certificate(tmp_path)
    with http_server(ssl_certfile=str(cert), ssl_keyfile=str(key)) as addr:
        silent = [socket.create_connection(addr) for _ in range(5)]  # never start TLS
        assert _until(lambda: p.held() == 5)
        with httpx.Client(base_url=f"https://127.0.0.1:{addr[1]}", verify=ssl._create_unverified_context(), trust_env=False) as c:
            assert c.get("/healthz").json() == {"ok": True} and p.held() == 5 and _closed(silent[0])
        for s in silent:
            s.close()
        assert _until(lambda: p.held() == 0)
        monkeypatch.setattr(Protocol, "HEADER_S", 0.3)  # the time for the header includes TLS
        assert _closed(socket.create_connection(addr), 3) and _until(lambda: p.held() == 0)
        monkeypatch.setattr(Protocol, "HEADER_S", 1.5)
        monkeypatch.setattr(Protocol, "CHECK_S", 0.1)
        t0, late = time.monotonic(), socket.create_connection(addr)
        time.sleep(1)
        with ssl._create_unverified_context().wrap_socket(late) as tls:
            assert _closed(tls, 5) and 1.4 < time.monotonic() - t0 < 2.4


def test_stopping_beside_a_client_that_went_silent_logs_no_error(places, tmp_path, monkeypatch, caplog):
    p = places()
    monkeypatch.setattr(Protocol, "CHECK_S", 0.05)
    cert, key = ensure_certificate(tmp_path)
    with http_server(ssl_certfile=str(cert), ssl_keyfile=str(key), timeout_keep_alive=0.1) as addr:
        tls = ssl._create_unverified_context().wrap_socket(socket.create_connection(addr))
        tls.send(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
        assert b"200 OK" in tls.recv(1000)
        place, = p._places["127.0.0.1"]
        assert _until(lambda: place._connection().protocol.transport.is_closing())  # the client does not answer that
    tls.close()
    assert [r for r in caplog.records if r.name == "asyncio"] == []


def test_a_request_that_is_worked_on_keeps_its_place(places):
    p = places(total=100, per_client=3)
    app = create_app()
    go = threading.Event()

    @app.get("/wait")
    def wait():
        go.wait(10)
        return {"done": True}

    with http_server(app) as addr:
        busy = [socket.create_connection(addr) for _ in range(2)]
        for s in busy:
            s.send(b"GET /wait HTTP/1.1\r\nHost: x\r\n\r\n")
        body = socket.create_connection(addr)
        body.send(b"POST /api/auth/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 60\r\n\r\n{")
        assert _until(lambda: p.held() == 3)
        time.sleep(0.3)  # and the requests are being worked on
        assert _get(addr) == 200 and _closed(body)
        go.set()
        for s in busy:
            s.settimeout(10)
            answer = b""
            while b'{"done":true}' not in answer and (part := s.recv(4000)):
                answer += part
            assert answer.endswith(b'{"done":true}')


def test_slow_headers_bodies_and_readers_are_ended(monkeypatch, places):
    places()
    monkeypatch.setattr(Protocol, "CHECK_S", 0.1)
    monkeypatch.setattr(Protocol, "HEADER_S", 0.8)
    monkeypatch.setattr(Protocol, "BODY_S", 0.8)
    monkeypatch.setattr(Protocol, "ANSWER_S", 0.8)
    with http_server() as addr:
        silent = socket.create_connection(addr)
        header = socket.create_connection(addr)
        body = socket.create_connection(addr)
        body.send(b"POST /api/auth/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 60\r\n\r\n{")
        t0 = time.monotonic()
        for _ in range(4):  # one more header line now and then does not help
            header.send(b"GET / HTTP/1.1\r\nHost: x\r\n" if _ == 0 else b"X-More: 1\r\n")
            time.sleep(0.15)
        assert _closed(silent) and _closed(header) and _closed(body)
        assert time.monotonic() - t0 < 5

        reader = socket.socket()
        reader.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
        reader.connect(addr)
        reader.setblocking(False)
        try:
            reader.send(b"GET /assets/world.json HTTP/1.1\r\nHost: x\r\n\r\n" * 200)
        except BlockingIOError:
            pass
        assert _until(lambda: webserver.connections.held() == 0)  # never read anything: gone

        # a client that keeps its connection and pauses between requests is not affected
        with httpx.Client(base_url=f"http://{addr[0]}:{addr[1]}", trust_env=False) as c:
            for _ in range(4):
                assert c.get("/healthz").status_code == 200
                time.sleep(0.5)
            assert webserver.connections.held() == 1


def _slow_read(addr, path: str, rate: int) -> bytes:
    """Read an answer steadily at `rate` bytes a second."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s.settimeout(10)
    s.connect(addr)
    s.send(f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
    out, t0 = b"", time.monotonic()
    while part := s.recv(4096):
        out += part
        time.sleep(max(0.0, t0 + len(out) / rate - time.monotonic()))
    return out.split(b"\r\n\r\n", 1)[1]


@pytest.mark.parametrize("piece", [main.InPieces.PIECE, 10_000_000])
def test_a_slow_but_steady_reader_gets_the_whole_answer(monkeypatch, places, piece):
    from fastapi import Response

    places()
    monkeypatch.setattr(Protocol, "CHECK_S", 0.05)
    monkeypatch.setattr(Protocol, "ANSWER_S", 0.5)
    monkeypatch.setattr(main.InPieces, "PIECE", piece)
    data = bytes(range(256)) * 12_000
    app = create_app()

    @app.get("/file")
    def file():
        return Response(data, media_type="application/octet-stream")

    sent = []
    pieces = main.InPieces.__call__

    async def spy(self, scope, receive, send):
        async def count(msg):
            sent.append(len(msg.get("body", b"")))
            await send(msg)

        await pieces(self, scope, receive, count)

    monkeypatch.setattr(main.InPieces, "__call__", spy)
    with http_server(app, sndbuf=65536) as addr:
        assert _slow_read(addr, "/file", 1_500_000) == data
        assert max(sent) == min(piece, len(data)) and sum(sent) == len(data)


def test_header_lines_are_limited(places):
    places()
    with http_server() as addr:
        for n, answer in ((150, b"HTTP/1.1 200"), (250, b"HTTP/1.1 400"), (20_000, b"HTTP/1.1 400")):
            s = socket.create_connection(addr)
            s.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\n" + b"x-a: 1\r\n" * n + b"\r\n")
            assert s.recv(12) == answer
            s.close()


def test_large_bodies_need_a_sign_in():
    uid = add_user("boss")
    app = create_app()
    try:
        c = TestClient(app, base_url="https://testserver")
        json_type = {"Content-Type": "application/json"}

        def chunks():
            yield from (b" " * 10_000 for _ in range(5))
            yield b"{}"

        for path in ("/api/auth/login", "/api/setup", "/api/act/x"):
            for body in (b" " * 20_000 + b"{}", chunks()):
                assert c.post(path, content=body, headers=json_type).status_code == 413 or path == "/api/act/x"
        for body in (b" " * 20_000 + b"{}", chunks()):
            assert c.put("/api/settings", content=body, headers=json_type).status_code == 401
        boss = browser(app, uid)
        for client in (boss, TestClient(app, base_url="https://testserver", headers=token_of(uid))):
            for body in (b" " * 20_000 + b"{}", chunks()):
                r = client.put("/api/settings", content=body, headers=json_type)
                assert r.status_code == 200, r.text
        assert boss.put("/api/settings", content=b" " * 1_100_000, headers=json_type).status_code == 413
        assert TestClient(app, base_url="https://testserver", headers=token_of(uid, read_only=True)).put(
            "/api/settings", content=b" " * 20_000 + b"{}", headers=json_type).status_code == 403
    finally:
        drop_user("boss")


def test_a_refused_body_is_not_repeated():
    c = TestClient(create_app(), base_url="https://testserver")
    r = c.post("/api/auth/login", json={"username": ["My-Typed-Secret"], "password": "x"})
    assert r.status_code == 422 and "Secret" not in r.text
    assert r.json()["detail"][0]["loc"] == ["body", "username"] and r.json()["detail"][0]["msg"]


def test_a_long_running_request_is_not_cut_off(monkeypatch, places):
    import asyncio

    places()
    for k in ("HEADER_S", "BODY_S", "ANSWER_S"):
        monkeypatch.setattr(Protocol, k, 0.3)
    monkeypatch.setattr(Protocol, "CHECK_S", 0.05)
    app = create_app()

    @app.post("/slow")
    async def slow(n: int = 0):
        await asyncio.sleep(1.2)
        return {"n": n}

    with http_server(app) as addr:
        r = httpx.post(f"http://{addr[0]}:{addr[1]}/slow?n=3", content=b"x" * 1000, trust_env=False, timeout=10)
        assert r.json() == {"n": 3}


def test_many_tabs_and_agents_at_once(places):
    """Fifty agents behind one address, each with a report and a stream, plus a few browsers."""
    places()
    with http_server() as addr:
        codes = []

        def client():
            with httpx.Client(base_url=f"http://{addr[0]}:{addr[1]}", trust_env=False, timeout=30) as c:
                for _ in range(3):
                    codes.append(c.get("/api/status").status_code)

        threads = [threading.Thread(target=client) for _ in range(120)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        assert codes == [200] * 360 and webserver.connections.refused["count"] == 0


def test_requests_behind_a_proxy_are_counted_per_client(proxy, monkeypatch):
    app = create_app()
    from starlette.middleware import Middleware

    from novashield.main import ClientLimit

    assert any(isinstance(m, Middleware) and m.cls is ClientLimit for m in app.user_middleware)
    done = threading.Event()

    @app.get("/wait")
    def wait():
        done.wait(10)
        return {}

    monkeypatch.setattr(webserver, "requests", Places("requests", total=1000, per_client=3))
    with http_server(app) as addr:
        base = f"http://{addr[0]}:{addr[1]}"
        codes = []

        def one(ip):
            codes.append(httpx.get(base + "/wait", trust_env=False, timeout=20, headers={"X-Forwarded-For": ip}).status_code)

        threads = [threading.Thread(target=one, args=("203.0.113.9",)) for _ in range(5)]
        for t in threads:
            t.start()
        for _ in range(100):
            if len(codes) == 2:
                break
            time.sleep(0.05)
        assert codes == [429, 429]
        assert httpx.get(base + "/healthz", trust_env=False, headers={"X-Forwarded-For": "203.0.113.10"}).status_code == 200
        done.set()
        for t in threads:
            t.join(20)
        assert sorted(codes) == [200] * 3 + [429] * 2
        # those that only wait for the rest of a request give way
        slow = [socket.create_connection(addr) for _ in range(3)]
        for s in slow:
            s.send(b"POST /api/auth/login HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.9\r\nContent-Type: application/json\r\n"
                   b"Content-Length: 60\r\n\r\n{")
        assert _until(lambda: webserver.requests.held("203.0.113.9") == 3)
        time.sleep(0.3)  # until the server waits for the bodies
        one("203.0.113.9")
        assert codes[-1] == 200 and _closed(slow[0]) and not _closed(slow[2], 0.2)


def test_health_check_needs_no_database(monkeypatch):
    monkeypatch.setattr(main, "admin_nets", lambda: pytest.fail("reads the database"))
    c = TestClient(create_app(), base_url="https://testserver")
    assert c.get("/healthz").json() == {"ok": True}
    import inspect

    route = next(r for r in create_app().routes if getattr(r, "path", "") == "/healthz")
    assert inspect.iscoroutinefunction(route.endpoint)


def test_listening_addresses():
    a, = webserver.listen_on("127.0.0.1", 0)
    port = a.getsockname()[1]
    with pytest.raises(OSError):
        a.listen()
        webserver.listen_on("127.0.0.1", port)
    a.close()
    if socket.has_ipv6:
        try:
            b, = webserver.listen_on("::", 0)
        except OSError:
            return
        assert b.family == socket.AF_INET6 and b.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY) == 1
        b.close()


def test_the_owner_sees_that_connections_were_refused(places):
    p = places(per_client=0)
    app = create_app()
    boss = browser(app, add_user("boss"))
    try:
        assert "NS-WEB-connections" not in {i["id"] for i in boss.get("/api/system/posture").json()["items"]}
        assert not p.take("198.51.100.7")
        item = next(i for i in boss.get("/api/system/posture").json()["items"] if i["id"] == "NS-WEB-connections")
        assert "1 connections refused" in item["detail"] and "198.51.100.7" in item["detail"]
    finally:
        drop_user("boss")


# The whole process, like the first one of a container: a signal nobody handles does not end it.
PROCESS = '''
import asyncio, signal, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
from novashield import webserver

async def app(scope, receive, send):
    if scope["type"] == "lifespan":
        await receive()
        await send({"type": "lifespan.startup.complete"})
        await receive()
        print("messages sent", flush=True)
        await send({"type": "lifespan.shutdown.complete"})
    else:
        asyncio.get_running_loop().run_in_executor(None, time.sleep, 60)  # a name server that does not answer
        await receive()
        await asyncio.sleep(1 if scope["path"] == "/soon" else 60)
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"4")]})
        await send({"type": "http.response.body", "body": b"done"})
webserver.serve(app, "127.0.0.1", int(sys.argv[1]))
print("ended", flush=True)
'''


def test_open_requests_do_not_keep_novashield_from_stopping():
    port = free_port()
    p = subprocess.Popen([sys.executable, "-c", PROCESS, str(port)], stdout=subprocess.PIPE, text=True, cwd=Path(webserver.__file__).parents[1])
    try:
        def client(text: bytes) -> socket.socket:
            for _ in range(100):
                try:
                    s = socket.create_connection(("127.0.0.1", port), 5)
                    s.sendall(text)
                    return s
                except OSError:
                    time.sleep(0.1)
            pytest.fail("the server does not start")
        busy = [client(b"GET /forever HTTP/1.1\r\nHost: x\r\n\r\n"), client(b"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\n{"), client(b"GET /x HT"), client(b"")]
        soon = client(b"GET /soon HTTP/1.1\r\nHost: x\r\n\r\n")
        time.sleep(0.3)
        t0 = time.monotonic()
        p.terminate()
        assert soon.recv(1000).startswith(b"HTTP/1.1 200")  # what is ready within three seconds is still answered
        out, _ = p.communicate(timeout=20)
        assert 2.9 < time.monotonic() - t0 < 7 and p.returncode == 0 and out.startswith("messages sent\n")
        del busy
    finally:
        p.kill()
        p.wait()
