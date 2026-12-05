# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""One-tap actions from notifications (block an attacker, approve an AI proposal, isolate a host ...).

Each action is a single-use random token (only its hash is stored) that expires. Opening the link
never executes anything - link previews and mail scanners fetch URLs - it shows a confirmation page
and only a POST executes. High-risk actions additionally require a signed-in NovaShield session.
Telegram buttons use callback data and are only accepted from the chat the channel is configured for.
"""
from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from .audit import audit
from .crypto import new_token, token_hash
from .db import session_scope
from .models import ActionToken, utcnow

log = logging.getLogger("novashield.actions")

# action -> (risk, needs login, description)
ACTIONS: dict[str, tuple[str, bool, str]] = {
    "block_ip": ("low", False, "Block the address on every shielded system"),
    "unblock_ip": ("low", False, "Lift the block of the address"),
    "ai_approve": ("medium", False, "Run the action the AI Autopilot proposed"),
    "ai_reject": ("low", False, "Reject the AI Autopilot proposal"),
    "isolate_host": ("high", True, "Cut the server off the network except for NovaShield (incident response)"),
}


def create(db: Session, action: str, params: dict[str, Any], label: str, title: str, hours: float = 24) -> str:
    if action not in ACTIONS:
        raise ValueError(f"unknown action {action}")
    token = new_token(24)
    db.add(ActionToken(token_hash=token_hash(token), action=action, params=params, label=label[:64], title=title[:255],
                       expires_at=utcnow() + timedelta(hours=hours)))
    return token


def find(db: Session, token: str) -> ActionToken | None:
    if not token or len(token) > 128:
        return None
    return db.query(ActionToken).filter(ActionToken.token_hash == token_hash(token)).first()


def describe(a: ActionToken) -> dict[str, Any]:
    risk, login, desc = ACTIONS.get(a.action, ("high", True, a.action))
    if a.action == "ai_approve" and a.params.get("risk") == "high":
        risk, login = "high", True
    state = "used" if a.used_at else "expired" if a.expires_at < utcnow() else "open"
    return {"action": a.action, "label": a.label, "title": a.title, "description": desc, "risk": risk, "requires_login": login,
            "params": {k: v for k, v in a.params.items() if k in ("ip", "hours", "host", "proposal")},
            "state": state, "expires_at": a.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"), "result": a.result, "used_by": a.used_by}


class ActionError(Exception):
    pass


async def run(token: str, actor: str, logged_in_role: str | None = None) -> str:
    """Validate and execute an action token exactly once."""
    from . import ai

    with session_scope() as db:
        a = find(db, token)
        if a is None:
            raise ActionError("unknown or invalid link")
        info = describe(a)
        if info["state"] == "used":
            raise ActionError(f"already done: {a.result} ({a.used_by})")
        if info["state"] == "expired":
            raise ActionError("this link has expired - act in NovaShield instead")
        if info["requires_login"] and logged_in_role not in ("operator", "admin"):
            raise ActionError("sign in to NovaShield (operator or admin) to confirm this action")
        # claim it before executing so a double tap cannot run it twice
        a.used_at, a.used_by, a.result = utcnow(), actor[:128], "running"
        action, params, aid = a.action, dict(a.params), a.id
    try:
        result = await _execute(action, params, actor)
    except Exception as exc:  # noqa: BLE001
        result = f"failed: {exc}"
    with session_scope() as db:
        a = db.get(ActionToken, aid)
        a.result = result[:500]
        audit(db, actor, f"action.{action}", str(params.get("ip") or params.get("host") or params.get("proposal") or ""), result[:500])
    return result


async def _execute(action: str, params: dict[str, Any], actor: str) -> str:
    from . import ai, realtime
    from .models import AIPendingAction, ThreatIP

    if action == "block_ip":
        return await ai.execute_action("block_ip", {"ip": params["ip"], "hours": float(params.get("hours", 24))}, actor,
                                       reason="from a notification")
    if action == "unblock_ip":
        with session_scope() as db:
            t = db.query(ThreatIP).filter(ThreatIP.ip == params["ip"]).first()
            if t is None or t.status != "blocked":
                return f"{params['ip']} is not blocked"
            t.status, t.score, t.blocked_until, t.note = "observed", 0.0, None, f"unblocked by {actor}"
        realtime.broadcast_block([])
        return f"{params['ip']} unblocked"
    if action in ("ai_approve", "ai_reject"):
        aid = int(params["proposal"])
        with session_scope() as db:
            pa = db.get(AIPendingAction, aid)
            if pa is None or pa.status != "pending":
                return f"proposal #{aid} was already decided"
            if action == "ai_reject":
                pa.status, pa.decided_by, pa.decided_at = "rejected", actor, utcnow()
                return f"proposal #{aid} rejected"
            pa.status, pa.decided_by, pa.decided_at = "approving", actor, utcnow()
            name, p, reason = pa.action, dict(pa.params), pa.reason
        result = await ai.execute_action(name, p, actor=f"{actor} (approved AI proposal #{aid})", reason=reason)
        with session_scope() as db:
            pa = db.get(AIPendingAction, aid)
            pa.status, pa.result = ("failed" if result.startswith("refused") else "executed"), result
        return result
    if action == "isolate_host":
        return await ai.execute_action("run_playbook", {"host_id": int(params["host_id"]), "playbook": "isolate_host", "params": {}},
                                       actor=actor, reason="from a notification")
    raise ActionError(f"unknown action {action}")


def attach(db: Session, specs: list[dict[str, Any]], title: str, public_url: str, hours: float) -> list[dict[str, Any]]:
    """Create tokens for a notification. Each spec: {action, params, label}."""
    out = []
    for sp in specs[:3]:
        token = create(db, sp["action"], sp.get("params") or {}, sp["label"], title, hours)
        risk, login, _ = ACTIONS[sp["action"]]
        if sp["action"] == "ai_approve" and (sp.get("params") or {}).get("risk") == "high":
            risk, login = "high", True
        out.append({"label": sp["label"], "token": token, "risk": risk, "login": login,
                    "url": f"{public_url}/act/{token}" if public_url else "",
                    "post": f"{public_url}/api/act/{token}" if public_url else ""})
    return out


def cleanup() -> None:
    with session_scope() as db:
        db.query(ActionToken).filter(ActionToken.expires_at < utcnow() - timedelta(days=30)).delete()
