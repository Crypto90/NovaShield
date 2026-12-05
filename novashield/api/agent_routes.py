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
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse

from .. import engine, gate, realtime
from ..audit import audit
from ..db import session_scope
from ..models import Host, utcnow

log = logging.getLogger("novashield.agent")
router = APIRouter(prefix="/api/agent/v1", include_in_schema=False)
MAX_REPORT = 32 * 1024 * 1024
MAX_STREAM = 8 * 1024 * 1024
_tasks: set[asyncio.Task] = set()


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
                return host.id
    raise HTTPException(401, "unknown agent token")


async def _body(request: Request, limit: int) -> str:
    data = b""
    async for chunk in request.stream():
        data += chunk
        if len(data) > limit:
            raise HTTPException(413, "too large")
    return data.decode("utf-8", "replace")


def _kv(d: dict) -> PlainTextResponse:
    return PlainTextResponse("".join(f"{k}={v}\n" for k, v in d.items()))


def _spawn(coro) -> None:
    t = asyncio.get_running_loop().create_task(coro)
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)


@router.post("/hello")
async def hello(request: Request, hid: int = Depends(agent_host)):
    """The agent introduces itself with `novashield-gate version` (gate version, tier, file hashes)."""
    text = await _body(request, 64 * 1024)
    info = gate.parse_version(text)
    rec = {"mode": "agent", "tier": "monitor", "checked": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")}
    if info:
        rec.update(tier=info["tier"] if info["tier"] in gate.TIERS else "monitor", version=info["version"],
                   state=gate.state_of(info), shield_disabled=info.get("shield_disabled", False))
    engine._store_access(hid, rec)
    return _kv({"ok": 1})


@router.post("/stream")
async def stream(request: Request, hid: int = Depends(agent_host)):
    text = await _body(request, MAX_STREAM)
    return _kv(realtime.agent_push(hid, text))


@router.post("/report")
async def report(request: Request, mode: str = "probe", hid: int = Depends(agent_host)):
    if mode not in ("scan", "probe"):
        raise HTTPException(400, "mode")
    text = await _body(request, MAX_REPORT)
    from ..scanner.parse import has_meta

    if not has_meta(text):
        raise HTTPException(400, "not collector output")
    if mode == "scan":
        _spawn(engine.scan_host(hid, trigger="agent", pushed=text))
    else:
        _spawn(engine.probe_host(hid, pushed=text))
    with session_scope() as db:
        cur = dict(db.get(Host, hid).log_cursors or {})
    return _kv({"cursors": f"{int(float(cur.get('ssh', 0) or 0))} {int(float(cur.get('web', 0) or 0))}"})


@router.get("/shield")
async def shield_data(hid: int = Depends(agent_host)):
    h, data = engine.agent_shield(hid)
    return PlainTextResponse(data, headers={"X-Shield-Hash": h})


@router.post("/shield")
async def shield_applied(request: Request, hash: str = "", status: str = "", hid: int = Depends(agent_host)):
    out = (await _body(request, 256 * 1024)).strip()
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
