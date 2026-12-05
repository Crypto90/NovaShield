# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression tests for 0.3.1: API-token requests must never hold SQLite's write lock across an await.

Before 0.3.1 authenticating with an API token wrote `last_used` on the request's session, so the request
held the write lock while e.g. /hosts/{id}/test waited for SSH - and the engine's own writes (and every
other request) waited for that lock on the blocked event loop until "database is locked".
"""
import ast
import asyncio
import pathlib
import sqlite3
import time

import httpx
import pytest

from novashield import db as dbm
from novashield import engine
from novashield.connectors.ssh import RunResult
from novashield.crypto import new_token, token_hash
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import ApiToken, AuditLog, Host, User


class SlowLegacyConn:
    """A legacy server (sudo for everything, no gate) that answers slowly."""

    async def run(self, command, input=None, timeout=120):
        await asyncio.sleep(0.4)
        if command.startswith("novashield-gate"):
            return RunResult(127, "", "sh: 1: novashield-gate: not found", 0.4)
        return RunResult(0, "Linux legacy 6.8.0 x86_64\nnovashield\n", "", 0.4)

    async def run_script(self, script, privileged=True, timeout=300, env=None):
        await asyncio.sleep(0.4)
        return RunResult(0, "0\n", "", 0.4)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None

    async def close(self):
        return None


def _admin_token() -> str:
    tok = new_token()
    with session_scope() as db:
        u = User(username=f"locktest-{time.time_ns()}", password_hash="x", role="admin")
        db.add(u)
        db.flush()
        db.add(ApiToken(user_id=u.id, name="ci", token_hash=token_hash(tok), prefix=tok[:8]))
    return tok


def test_api_token_request_does_not_hold_the_write_lock(monkeypatch):
    tok = _admin_token()
    with session_scope() as db:
        h = Host(name=f"legacy-lock-{time.time_ns()}", address="192.0.2.90", kind="linux", username="novashield")
        db.add(h)
        db.flush()
        hid = h.id

    async def fake_open(host_id, purpose="scan"):
        return SlowLegacyConn()

    monkeypatch.setattr(engine, "open_host", fake_open)

    async def scenario():
        app = create_app()
        stop = asyncio.Event()
        writes = {"ok": 0, "failed": 0}

        async def background_writer():  # e.g. monitors, the scheduler, realtime streams
            while not stop.is_set():
                try:
                    with session_scope() as db:
                        db.add(AuditLog(actor="bg", action="tick", target="", detail=""))
                    writes["ok"] += 1
                except Exception:  # noqa: BLE001
                    writes["failed"] += 1
                await asyncio.sleep(0.05)

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://testserver", timeout=60) as c:
            auth = {"Authorization": f"Bearer {tok}", "X-NovaShield": "1"}
            bg = asyncio.create_task(background_writer())

            async def status_latency():
                await asyncio.sleep(0.3)  # while /test waits for the (slow) server
                t = time.monotonic()
                r = await c.get("/api/status")
                return r.status_code, time.monotonic() - t

            t0 = time.monotonic()
            test_resp, (st_code, st_latency) = await asyncio.gather(c.post(f"/api/hosts/{hid}/test", headers=auth),
                                                                    status_latency())
            took = time.monotonic() - t0
            second = await c.post(f"/api/hosts/{hid}/test", headers=auth)  # the call that used to hang for minutes
            stop.set()
            await bg
        return test_resp, second, st_code, st_latency, took, writes

    test_resp, second, st_code, st_latency, took, writes = asyncio.run(scenario())
    assert test_resp.status_code == 200, test_resp.text
    body = test_resp.json()
    assert body["ok"] and body["root"] and body["access"]["mode"] == "legacy"
    assert second.status_code == 200
    assert took < 5, f"/test took {took:.1f}s"
    assert st_code == 200 and st_latency < 2, f"/api/status took {st_latency:.1f}s"
    assert writes["ok"] > 5 and writes["failed"] == 0
    with session_scope() as db:
        assert db.query(ApiToken).filter(ApiToken.token_hash == token_hash(tok)).one().last_used is not None
        assert (db.get(Host, hid).options or {}).get("access", {}).get("mode") == "legacy"


def test_lock_waits_on_the_event_loop_are_short(monkeypatch, tmp_path):
    """Defence in depth: a statement on the event loop gives up quickly instead of freezing the service."""
    monkeypatch.setattr(dbm, "LOOP_BUSY_MS", 300)
    url = str(dbm.get_engine().url.database)
    holder = sqlite3.connect(url, isolation_level=None, timeout=1)
    holder.execute("BEGIN IMMEDIATE")  # someone else holds the write lock
    try:
        async def loop_write():
            t = time.monotonic()
            with pytest.raises(Exception, match="locked"):
                with session_scope() as db:
                    db.add(AuditLog(actor="loop", action="x", target="", detail=""))
            return time.monotonic() - t

        assert asyncio.run(loop_write()) < 3
    finally:
        holder.execute("ROLLBACK")
        holder.close()


def test_no_await_while_a_session_is_open():
    """Static guard: no `await` inside `with session_scope()` - a session must not wait across an await."""
    offenders = []
    for f in sorted(pathlib.Path(dbm.__file__).parent.rglob("*.py")):
        for node in ast.walk(ast.parse(f.read_text())):
            if isinstance(node, (ast.With, ast.AsyncWith)) and any(
                    isinstance(i.context_expr, ast.Call) and getattr(i.context_expr.func, "id", "") == "session_scope"
                    for i in node.items):
                offenders += [f"{f.name}:{a.lineno}" for a in ast.walk(node) if isinstance(a, ast.Await)]
    assert offenders == []


def test_watchdog_restarts_a_blocked_event_loop():
    from novashield.watchdog import EXIT_CODE, Watchdog

    exits = []
    dog = Watchdog(limit=0.4, check_every=0.05, exit_fn=exits.append)

    async def scenario():
        dog.start()
        await asyncio.sleep(0.2)
        assert exits == []  # a healthy loop is left alone
        time.sleep(1.0)  # block the event loop
        await asyncio.sleep(0)
        dog.stop()

    asyncio.run(scenario())
    assert exits == [EXIT_CODE] and dog.fired
