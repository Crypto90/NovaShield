# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""An answer is sent after its changes are saved, and no client keeps a database connection."""
import asyncio
import json
import socket
import sqlite3
import time

import httpx

from novashield import db as dbm
from novashield.auth import throttle
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import ApiToken, AuditLog
from web_helpers import H, PASSWORD, add_user, drop_user, http_server, session_of, token_of


def _checked_out() -> int:
    return dbm.get_engine().pool.checkedout()


def test_the_session_exists_when_the_sign_in_is_answered():
    throttle.clear()
    add_user("boss")
    try:
        with http_server() as (host, port):
            missing = 0
            for _ in range(25):
                with httpx.Client(base_url=f"http://{host}:{port}", trust_env=False) as c:
                    r = c.post("/api/auth/login", json={"username": "boss", "password": PASSWORD})
                    assert r.status_code == 200
                    cookie = r.headers["set-cookie"].split(";")[0]
                    missing += c.get("/api/auth/me", headers={"cookie": cookie}).status_code != 200
            assert missing == 0
    finally:
        drop_user("boss")


def test_a_change_that_cannot_be_saved_is_an_error(monkeypatch):
    monkeypatch.setattr(dbm, "THREAD_BUSY_MS", 300)
    uid = add_user("boss")
    token_of(uid)
    cookie = {"cookie": f"ns_session={session_of(uid)}", **H}
    with session_scope() as db:
        tid = db.query(ApiToken.id).filter(ApiToken.user_id == uid).scalar()
    try:
        with http_server() as (host, port), httpx.Client(base_url=f"http://{host}:{port}", trust_env=False, timeout=20,
                                                         headers={"connection": "close"}) as c:
            holder = sqlite3.connect(str(dbm.get_engine().url.database), isolation_level=None, timeout=5)
            holder.execute("BEGIN IMMEDIATE")
            try:
                r = c.delete(f"/api/tokens/{tid}", headers=cookie)
            finally:
                holder.execute("ROLLBACK")
                holder.close()
            assert r.status_code == 500
            assert [t["id"] for t in c.get("/api/tokens", headers=cookie).json()] == [tid]
            assert c.delete(f"/api/tokens/{tid}", headers=cookie).json() == {"ok": True}
            assert c.get("/api/tokens", headers=cookie).json() == []
    finally:
        drop_user("boss")


def test_clients_that_do_not_read_hold_no_connection():
    get = f"GET /api/openapi.json HTTP/1.1\r\nHost: x\r\nCookie: ns_session={session_of(add_user('boss'))}\r\n\r\n".encode()  # a large answer
    with http_server() as (host, port), httpx.Client(base_url=f"http://{host}:{port}", trust_env=False, timeout=5) as c:
        clients = []
        try:
            for _ in range(20):
                s = socket.socket()
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
                s.connect((host, port))
                s.setblocking(False)
                try:
                    s.send(get * 100)
                except BlockingIOError:
                    pass
                clients.append(s)
            quiet, deadline = 0, time.monotonic() + 40
            while quiet < 20 and time.monotonic() < deadline:  # until all answer buffers are full: nothing is worked on any more
                time.sleep(0.05)
                quiet = quiet + 1 if _checked_out() == 0 else 0
            assert quiet == 20
            assert c.get("/healthz").json() == {"ok": True}
            assert c.get("/api/status").status_code == 200
        finally:
            for s in clients:
                s.close()
            drop_user("boss")


def test_background_work_never_waits_for_requests():
    """More sessions at once than any pool keeps open: the next one is there immediately."""
    held = [dbm._SessionLocal() for _ in range(70)]
    try:
        for s in held:
            s.query(AuditLog.id).first()
        assert _checked_out() >= 70

        async def loop_side() -> float:
            t = time.monotonic()
            with session_scope() as db:
                db.query(AuditLog.id).first()
            return time.monotonic() - t

        assert asyncio.run(loop_side()) < 1
    finally:
        for s in held:
            s.close()


def test_every_route_uses_the_same_kind_of_session():
    """One session per request, closed before the answer: no route brings back a session of its own, and each one ends its
    transaction together with the endpoint."""
    seen = []

    def walk(dep, path):
        for d in dep.dependencies:
            if d.call is dbm._request_session:
                seen.append(path)
                assert d.scope == "function", path
            walk(d, path)
        return len(seen)

    app = create_app()
    todo = [app.router]
    from fastapi.routing import APIRoute

    while todo:
        router = todo.pop()
        for r in getattr(router, "routes", []):
            if isinstance(r, APIRoute):
                before = len(seen)
                if walk(r.dependant, r.path) > before and r.path != "/api/openapi.json":  # (that one only looks who asks)
                    assert isinstance(r, dbm.DbRoute), r.path
            for attr in ("router", "original_router", "app", "included_router"):
                sub = getattr(r, attr, None)
                if sub is not None and hasattr(sub, "routes"):
                    todo.append(sub)
    assert len(seen) > 100, len(seen)


def test_answers_stay_json():
    with http_server() as (host, port):
        r = httpx.get(f"http://{host}:{port}/api/status", trust_env=False)
        assert json.loads(r.content)["name"] == "NovaShield" and r.headers["content-type"] == "application/json"
