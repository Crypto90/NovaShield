# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""One-tap actions from notifications (block an attacker, approve an AI proposal, isolate a host ...).

Each action is a single-use random token (only its hash is stored) that expires. Opening the link
never executes anything - link previews and mail scanners fetch URLs - it shows a confirmation page
and only a POST executes. Whoever reads a notification channel may only do what cannot weaken the
protection (block the reported attacker, reject an AI proposal): lifting a block, approving an AI proposal
and isolating a host need a signed-in NovaShield session with the same role the web interface asks for.
An approval link is bound to the exact proposal (action, server, parameters) it was created for.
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
    "unblock_ip": ("medium", True, "Lift the block of the address"),
    "ai_approve": ("medium", True, "Run the action the AI Autopilot proposed"),
    "ai_reject": ("low", False, "Reject the AI Autopilot proposal"),
    "isolate_host": ("high", True, "Cut the server off the network except for NovaShield (incident response)"),
    "unblock_scraper": ("medium", True, "Remove NovaShield's scraper rule from the web server (configtest, graceful reload)"),
    "block_scraper": ("medium", True, "Answer the distributed scraper's requests with 403 at the web server "
                      "(its User-Agent, no Referer, no application cookie; configtest, graceful reload, restore on error)"),
}


def proposal_hash(action: str, params: dict[str, Any]) -> str:
    import hashlib
    import json

    return hashlib.sha256(json.dumps([action, params], sort_keys=True, default=str).encode()).hexdigest()[:32]


def _proposal(db: Session, pid: Any):
    from .models import AIPendingAction

    try:
        return db.get(AIPendingAction, int(pid))
    except (TypeError, ValueError):
        return None


def create(db: Session, action: str, params: dict[str, Any], label: str, title: str, hours: float = 24) -> str:
    if action not in ACTIONS:
        raise ValueError(f"unknown action {action}")
    if action == "ai_approve":  # bound to what the proposal says right now
        pa = _proposal(db, params.get("proposal"))
        if pa is None:
            raise ValueError("unknown proposal")
        params = {**params, "phash": proposal_hash(pa.action, pa.params or {})}
    token = new_token(24)
    db.add(ActionToken(token_hash=token_hash(token), action=action, params=params, label=label[:64], title=title[:255],
                       expires_at=utcnow() + timedelta(hours=hours)))
    return token


def find(db: Session, token: str) -> ActionToken | None:
    if not token or len(token) > 128:
        return None
    return db.query(ActionToken).filter(ActionToken.token_hash == token_hash(token)).first()


def describe(a: ActionToken, db: Session | None = None) -> dict[str, Any]:
    risk, login, desc = ACTIONS.get(a.action, ("high", True, a.action))
    if a.action == "ai_approve" and a.params.get("risk") == "high":
        risk, login = "high", True
    state = "used" if a.used_at else "expired" if a.expires_at < utcnow() else "open"
    out = {"action": a.action, "label": a.label, "title": a.title, "description": desc, "risk": risk, "requires_login": login,
           "requires_role": "admin" if risk == "high" else "operator" if login else None,
           "params": {k: v for k, v in a.params.items() if k in ("ip", "hours", "host", "proposal", "user_agents", "cookie")},
           "state": state, "expires_at": a.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"), "result": a.result, "used_by": a.used_by}
    if a.action in ("block_scraper", "unblock_scraper") and db is not None:  # which server's web server changes
        from .models import Host

        h = db.get(Host, int(a.params.get("host_id") or 0))
        out["params"]["host"] = h.name if h else f"#{a.params.get('host_id')}"
    if a.action in ("ai_approve", "ai_reject") and db is not None:  # everything the approver needs to see
        pa = _proposal(db, a.params.get("proposal"))
        if pa is not None:
            from .models import Host

            hid = (pa.params or {}).get("host_id")
            h = db.get(Host, int(hid)) if hid else None
            out["proposal"] = {"action": pa.action, "host": h.name if h else None, "params": pa.params, "reason": pa.reason,
                               "status": pa.status,
                               "changed": a.action == "ai_approve" and
                               a.params.get("phash") != proposal_hash(pa.action, pa.params or {})}
    return out


class ActionError(Exception):
    pass


async def run(token: str, actor: str, logged_in_role: str | None = None) -> str:
    """Validate and execute an action token exactly once."""
    from . import ai

    with session_scope() as db:
        a = find(db, token)
        if a is None:
            raise ActionError("unknown or invalid link")
        info = describe(a, db)
        if info["state"] == "used":
            raise ActionError(f"already done: {a.result} ({a.used_by})")
        if info["state"] == "expired":
            raise ActionError("this link has expired - act in NovaShield instead")
        if info["requires_role"] == "admin" and logged_in_role != "admin":
            raise ActionError("sign in to NovaShield as an admin to confirm this high-risk action")
        if info["requires_login"] and logged_in_role not in ("operator", "admin"):
            raise ActionError("sign in to NovaShield (operator or admin) to confirm this action")
        if (info.get("proposal") or {}).get("changed"):
            raise ActionError("the proposal changed after this link was sent - decide in NovaShield instead")
        # claim it before executing so a double tap cannot run it twice
        a.used_at, a.used_by, a.result = utcnow(), actor[:128], "running"
        action, params, aid = a.action, dict(a.params), a.id
    try:
        result = await _execute(action, params, actor, logged_in_role)
    except Exception as exc:  # noqa: BLE001
        result = f"failed: {exc}"
    with session_scope() as db:
        a = db.get(ActionToken, aid)
        a.result = result[:500]
        audit(db, actor, f"action.{action}", str(params.get("ip") or params.get("host") or params.get("host_id") or params.get("proposal") or ""), result[:500])
    return result


async def _execute(action: str, params: dict[str, Any], actor: str, role: str | None = None) -> str:
    from . import ai, realtime, shield
    from .models import AIPendingAction
    from .settings_store import all_settings

    if action == "block_ip":
        return await ai.execute_action("block_ip", {"ip": params["ip"], "hours": float(params.get("hours", 24))}, actor,
                                       reason="from a notification")
    if action == "unblock_ip":
        with session_scope() as db:
            lifted = shield.unblock(db, params["ip"], actor)
        if not lifted:
            return f"{params['ip']} is not blocked"
        realtime.broadcast_block([])
        return f"{' and '.join(lifted)} unblocked"
    if action in ("ai_approve", "ai_reject"):
        aid = int(params["proposal"])
        with session_scope() as db:
            pa = db.get(AIPendingAction, aid)
            if pa is None or pa.status != "pending":
                return f"proposal #{aid} was already decided"
            if action == "ai_reject":
                pa.status, pa.decided_by, pa.decided_at = "rejected", actor, utcnow()
                return f"proposal #{aid} rejected"
            err = ai.approval_refused(db, pa.action, pa.params or {}, role or "")  # the same checks as the web interface
            if err:
                return f"refused: {err}"
            pa.status, pa.decided_by, pa.decided_at = "approving", actor, utcnow()
            name, p, reason = pa.action, dict(pa.params), pa.reason
        result = await ai.execute_action(name, p, actor=f"{actor} (approved AI proposal #{aid})", reason=reason)
        with session_scope() as db:
            pa = db.get(AIPendingAction, aid)
            pa.status, pa.result = ("failed" if result.startswith("refused") else "executed"), result
        return result
    if action == "block_scraper":
        from . import botnet
        from .models import Host
        from .remediation import playbooks as pbs
        from .remediation import runner

        with session_scope() as db:
            h = db.get(Host, int(params["host_id"]))
            if h is None:
                return "unknown server"
            settings, today = all_settings(db), utcnow().date()
            why_not = {ua: botnet.spared(ua, settings, today) for ua in params.get("user_agents") or []}
            uas = [ua for ua, why in why_not.items() if not why]  # a message from before 0.6.4 may name a current browser as well
            p, why = botnet.extended_rule(db, h, uas, params.get("cookie") or "") if uas else (None, next(iter(why_not.values()), "no User-Agent"))
        if p is None:
            return f"refused: {why}"
        try:
            jid = runner.start_job(int(params["host_id"]), "web_scraper_block", p, actor)
        except pbs.PlaybookError as exc:
            return f"refused: {exc}"
        return f"job #{jid} started (web_scraper_block on host {params['host_id']})"
    if action == "unblock_scraper":
        from . import botnet
        from .models import Host

        hid = int(params["host_id"])
        with session_scope() as db:
            h = db.get(Host, hid)
            if h is None:
                return "unknown server"
            name, p = h.name, botnet.without_automatic(db, h)
            if p is None:
                return f"nothing of the automatic block is left in the scraper rule on {name} - somebody has changed or removed it since"
            botnet._set_block(h, state="removing", removed_by=actor)
        botnet._spawn(botnet._run_block_job(hid, name, p, "remove", f"undone by {actor}", actor=actor))
        return f"removing the scraper rule on {name} - the result follows as a notification"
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
