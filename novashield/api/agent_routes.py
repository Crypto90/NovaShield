# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Push agents: servers that report to NovaShield instead of letting NovaShield log in.

Every request carries the server's own token (``Authorization: Bearer``), stored here only as a SHA-256
hash. A token identifies exactly one server and only allows these endpoints: report, stream, fetch the
blocklist data and report how it was applied. There is no endpoint that sends commands to a server.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import re
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse

from .. import engine, gate, realtime
from ..audit import audit
from ..auth import client_ip, note_signed_in
from ..db import session_scope
from ..models import Host, utcnow
from ..notify import notify
from ..settings_store import all_settings

log = logging.getLogger("novashield.agent")
router = APIRouter(prefix="/api/agent/v1", include_in_schema=False)
MAX_REPORT = 32 * 1024 * 1024
MAX_STREAM = 8 * 1024 * 1024
# What one server may send within so many seconds (counted in realtime.Watcher). An agent introduces itself at its start, when
# asked and after a failed update, and sends a probe a minute at most. Of the scans, which are all stored, only those count that
# come early: not the ones at the interval in the settings, nor one somebody asked for on the server's page
LIMITS = {"hello": (6, 60), "probe": (20, 600), "scan": (6, 86400)}
_tasks: set[asyncio.Task] = set()
_busy: set[tuple[int, str]] = set()  # (host, endpoint) requests in progress - one at a time per server
_pushed: dict[int, asyncio.Task] = {}  # the collector report being evaluated for each server


def new_token() -> tuple[str, str]:
    """(token for the server, hash NovaShield keeps)."""
    tok = secrets.token_urlsafe(32)
    return tok, token_hash(tok)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def agent_host(request: Request) -> int:
    auth = request.headers.get("authorization", "")
    token = auth[7:].strip() if auth[:7].lower() == "bearer " else ""
    if not gate.AGENT_TOKEN_RE.match(token):
        raise HTTPException(401, "agent token required")
    h = token_hash(token)
    with session_scope() as db:
        for host in db.query(Host).filter(Host.kind == "linux").all():
            stored = (host.options or {}).get("agent_token_hash") or ""
            if stored and hmac.compare_digest(stored, h):
                if not host.enabled:
                    raise HTTPException(403, "monitoring of this server is paused")
                note_signed_in("agent", host.id, client_ip(request))
                return host.id
    raise HTTPException(401, "unknown agent token")


async def _body(request: Request, limit: int) -> str:
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise HTTPException(413, "too large")
        chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", "replace")


class _One:
    """One request per server and endpoint at a time - a token holder cannot pile up work."""

    def __init__(self, hid: int, what: str):
        self.key = (hid, what)

    def __enter__(self):
        if self.key in _busy:
            raise HTTPException(429, "busy - try again")
        _busy.add(self.key)

    def __exit__(self, *exc):
        _busy.discard(self.key)


def _too_many(w: realtime.Watcher, what: str) -> bool:
    most, seconds = LIMITS[what]
    return len(w.sent[what]) >= most and time.monotonic() - w.sent[what][-most] < seconds


def _kv(d: dict) -> PlainTextResponse:
    return PlainTextResponse("".join(f"{k}={v}\n" for k, v in d.items()))


def _spawn(coro) -> asyncio.Task:
    t = asyncio.get_running_loop().create_task(coro)
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)
    return t


@router.post("/hello")
async def hello(request: Request, hid: int = Depends(agent_host)):
    """The agent introduces itself with `novashield-gate version` (gate version, tier, file hashes)."""
    with _One(hid, "hello"):
        w = realtime.agent_watcher(hid)
        if _too_many(w, "hello"):
            raise HTTPException(429, "too many introductions - try again in a minute")
        w.sent["hello"].append(time.monotonic())
        w.overlap.begin()  # it may have been started again: its next report has what was logged meanwhile
        _introduce(hid, await _body(request, 64 * 1024))
    return _kv({"ok": 1})


def _introduce(hid: int, text: str) -> None:
    info = gate.parse_version(text)
    rec = {"mode": "agent", "tier": "monitor", "checked": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")}
    if info:
        rec.update(tier=info["tier"] if info["tier"] in gate.TIERS else "monitor", version=info["version"],
                   state=gate.state_of(info), shield_disabled=info.get("shield_disabled", False),
                   cover=info.get("cover") or list(gate.DEFAULT_COVER), pg=info.get("pg") or [], shield_gate=info.get("shield_gate"),
                   release=info.get("release", ""), seq=info.get("seq", 0), updates=info.get("updates", ""), removes=info.get("removes", False))
    failed = re.search(r"^NOVASHIELD-UPDATE-FAILED (.{1,300})$", text, re.M)
    if failed:
        prev = engine.access_of_id(hid)
        rec.update(update_error=failed.group(1).strip(), update_error_at=rec["checked"])
        if prev.get("update_error") != rec["update_error"]:  # once per new reason, not at every hourly attempt
            with session_scope() as db:
                host = db.get(Host, hid)
                name, noted = host.name, engine.agent_note(db, host, "gate.update_failed", rec["update_error"])
            if noted:
                notify("gate", "medium", f"Gate update failed on {name}",
                       f"The push agent could not install the signed gate release: {rec['update_error']}. "
                       "The server keeps its current gate; its page shows how to update it by hand.", host=name)
    engine._store_access(hid, rec)


@router.post("/stream")
async def stream(request: Request, hid: int = Depends(agent_host)):
    with _One(hid, "stream"):
        text = await _body(request, MAX_STREAM)
        realtime.agent_watcher(hid)  # created (and an old SSH stream stopped) on the event loop
        return _kv(await asyncio.to_thread(realtime.agent_push, hid, text))  # parsing and scoring off the loop


@router.post("/report")
async def report(request: Request, mode: str = "probe", hid: int = Depends(agent_host)):
    if mode not in ("scan", "probe"):
        raise HTTPException(400, "mode")
    from ..scanner.parse import has_meta

    with _One(hid, "report"):
        running = _pushed.get(hid)
        if running is not None and not running.done():
            raise HTTPException(503, "the previous report is still being evaluated")  # (a scan refused with 429 is not made again)
        w, now, counts = realtime.agent_watcher(hid), time.monotonic(), True
        if mode == "scan":
            with session_scope() as db:
                usual = realtime.scan_minutes(all_settings(db)) * 60
            punctual = now - w.scanned >= usual
            counts = not punctual and not realtime.scan_asked(hid)
        if counts and _too_many(w, mode):
            most, seconds = LIMITS[mode]
            realtime.report_refused(hid, f"{mode}s", f"{most} in 24 hours besides the usual ones" if mode == "scan" else
                                    f"{most} in {seconds // 60} minutes")
            raise HTTPException(429, "too many reports - try again later")
        text = await _body(request, MAX_REPORT)
        if not await asyncio.to_thread(has_meta, text):
            raise HTTPException(400, "not collector output")
        if counts:
            w.sent[mode].append(time.monotonic())
        if mode == "scan":
            w.scan_ordered = 0.0
            if punctual:  # counted on from the time it was due: one scan may take much longer than the next
                w.scanned = max(w.scanned + usual, now - usual)
        task = _spawn(engine.scan_host(hid, trigger="agent", pushed=text) if mode == "scan" else
                      engine.probe_host(hid, pushed=text))
        _pushed[hid] = task
    with session_scope() as db:
        cur = dict(db.get(Host, hid).log_cursors or {})
    return _kv({"cursors": f"{int(float(cur.get('ssh', 0) or 0))} {int(float(cur.get('web', 0) or 0))}"})


@router.get("/bundle")
async def gate_bundle(hid: int = Depends(agent_host)):
    """The signed gate release - the agent's gate installs it only if the signature matches its pinned key."""
    from .. import release

    b = release.bundle()
    if b is None:
        raise HTTPException(404, "no signed gate release")
    return PlainTextResponse(b)


@router.get("/shield")
async def shield_data(hid: int = Depends(agent_host)):
    with _One(hid, "shield"):
        h, data = await asyncio.to_thread(engine.agent_shield, hid)
        if not h:  # the rules cannot be prepared right now - the agent keeps the ones it has
            raise HTTPException(503, "no firewall rules available")
        return PlainTextResponse(data, headers={"X-Shield-Hash": h})


@router.post("/shield")
async def shield_applied(request: Request, hash: str = "", status: str = "", hid: int = Depends(agent_host)):
    out = (await _body(request, 256 * 1024)).strip()
    hash = "".join(c for c in hash if c.isalnum())
    with session_scope() as db:
        h = db.get(Host, hid)
        h.shield_last_sync = utcnow()
        if status == "loaded":
            h.shield_status, h.shield_hash = "active", hash[:64]
        else:
            h.shield_status = f"error: {out[-400:] or 'the agent could not load the rules'}"
    return _kv({"ok": 1})


def regenerate(hid: int, actor: str) -> str:
    """New token for a server (the old one stops working at once)."""
    tok, th = new_token()
    with session_scope() as db:
        h = db.get(Host, hid)
        h.options = {**(h.options or {}), "agent_token_hash": th}
        audit(db, actor, "agent.token", h.name, "new agent token")
    return tok
