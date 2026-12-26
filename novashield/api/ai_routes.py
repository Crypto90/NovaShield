# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""AI assistant, Autopilot incidents and human approval of AI-proposed actions."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .. import ai
from ..audit import audit
from ..auth import Principal, current_principal, require, session_principal
from ..db import DbRoute, get_db
from ..models import AIConversation, AIIncident, AIPendingAction, Host, utcnow
from ..remediation import playbooks as pbs
from .common import iso, model_dict

router = APIRouter(prefix="/api/ai", route_class=DbRoute)

PROVIDERS = {
    "anthropic": {"label": "Anthropic Claude (cloud API)", "default_model": "claude-opus-5-5", "base_url": "",
                  "models": ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2"],
                  "note": "Get an API key in the Claude Console (platform.claude.com)."},
    "openai_compatible": {"label": "Self-hosted / OpenAI-compatible (Ollama, vLLM, LM Studio, llama.cpp, OpenRouter ...)",
                          "default_model": "qwen2.5:32b", "base_url": "http://ollama:11434/v1", "models": [],
                          "note": "Data never leaves your network with a local model. Pick a model with tool/function calling support."},
}


@router.get("/config")
def get_config(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    return {"config": ai.public_config(ai.get_config(db)), "providers": PROVIDERS, "actions": ai.ACTIONS,
            "autopilot_playbooks": sorted(ai.AUTOPILOT_PLAYBOOKS)}


@router.put("/config")
def put_config(values: dict[str, Any], p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    try:
        cfg = ai.save_config(db, values)
    except (KeyError, ValueError, TypeError) as exc:
        raise HTTPException(400, f"invalid AI setting: {exc}") from exc
    audit(db, p.username, "ai.config", cfg["provider"], f"model={cfg['model']} autopilot={cfg['autopilot']} actions={cfg['allowed_actions']}", ip=p.ip)
    return {"config": ai.public_config(cfg)}


@router.post("/test")
async def test(p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    cfg = ai.get_config(db)
    try:
        return await ai.test_provider(cfg)
    except ai.AIError as exc:
        return {"ok": False, "error": str(exc)[:120]}  # short: the test must not read arbitrary endpoints


class ChatIn(BaseModel):
    message: str = Field(min_length=1, max_length=8000)
    conversation_id: int | None = None


@router.post("/chat", dependencies=[Depends(session_principal)])
async def chat(body: ChatIn, p: Principal = Depends(require("operator"))):
    try:
        return await ai.chat(p.user_id, p.username, body.message, body.conversation_id)
    except ai.AIError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/analyze/host/{hid}", dependencies=[Depends(session_principal)])  # its answer begins a chat
async def analyze_host(hid: int, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    h = db.get(Host, hid)
    if not h:
        raise HTTPException(404, "not found")
    prompt = (f"Analyze host '{h.name}' (id {h.id}). Give: 1) a 2-sentence verdict on its security and health, "
              "2) the prioritized top risks with why they matter here, 3) a concrete action plan using NovaShield playbooks "
              "(say which are safe to run now), 4) anything suspicious in recent attacks or changes.")
    try:
        return await ai.chat(p.user_id, p.username, prompt)
    except ai.AIError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.get("/conversations")
def conversations(p: Principal = Depends(session_principal), db: Session = Depends(get_db)):
    rows = (db.query(AIConversation).filter(AIConversation.user_id == p.user_id)
            .order_by(AIConversation.updated_at.desc()).limit(100).all())
    return [{"id": c.id, "title": c.title, "provider": c.provider, "updated_at": iso(c.updated_at),
             "messages": len(c.transcript or [])} for c in rows]


@router.get("/conversations/{cid}")
def conversation(cid: int, p: Principal = Depends(session_principal), db: Session = Depends(get_db)):
    c = db.get(AIConversation, cid)
    if not c or c.user_id != p.user_id:
        raise HTTPException(404, "not found")
    return {"id": c.id, "title": c.title, "provider": c.provider, "transcript": c.transcript or []}


@router.delete("/conversations/{cid}")
def delete_conversation(cid: int, p: Principal = Depends(session_principal), db: Session = Depends(get_db)):
    c = db.get(AIConversation, cid)
    if not c or c.user_id != p.user_id:
        raise HTTPException(404, "not found")
    db.delete(c)
    return {"ok": True}


INC_FIELDS = ["id", "created_at", "finished_at", "event", "severity", "title", "message", "host_id", "status", "mode",
              "report", "actions", "proposed"]


@router.get("/incidents")
def incidents(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    names = {h.id: h.name for h in db.query(Host).all()}
    return [{**model_dict(i, INC_FIELDS), "host_name": names.get(i.host_id, "")}
            for i in db.query(AIIncident).order_by(AIIncident.id.desc()).limit(200).all()]


@router.get("/incidents/{iid}")
def incident(iid: int, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    i = db.get(AIIncident, iid)
    if not i:
        raise HTTPException(404, "not found")
    return {**model_dict(i, INC_FIELDS + ["trace"])}


class TestIncidentIn(BaseModel):
    host_id: int | None = None


@router.post("/incidents/test")
async def test_incident(body: TestIncidentIn, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    cfg = ai.get_config(db)
    if not cfg["enabled"]:
        raise HTTPException(400, "AI is disabled")
    h = db.get(Host, body.host_id) if body.host_id else db.query(Host).first()
    test_cfg = {**cfg, "autopilot": "advise" if cfg["autopilot"] == "off" else cfg["autopilot"]}
    iid = await ai.triage("attack_detected", "high", "TEST: suspicious activity drill",
                          "This is a drill started by an administrator. Review the host's current attack data and posture "
                          "and write the incident report as you would for a real incident.",
                          h.name if h else "", test_cfg)
    return {"incident_id": iid}


ACTION_FIELDS = ["id", "created_at", "source", "action", "params", "reason", "status", "result", "decided_by",
                 "decided_at", "conversation_id", "incident_id"]


@router.get("/actions")
def actions(status: str = "pending", p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    q = db.query(AIPendingAction)
    if status != "all":
        q = q.filter(AIPendingAction.status == status)
    names = {h.id: h.name for h in db.query(Host).all()}
    out = []
    for a in q.order_by(AIPendingAction.id.desc()).limit(200).all():
        d = model_dict(a, ACTION_FIELDS)
        if a.action == "run_playbook":
            d["host_name"] = names.get((a.params or {}).get("host_id"), "?")
            pb = pbs.PLAYBOOKS.get((a.params or {}).get("playbook", ""))
            d["risk"] = pb.risk if pb else "high"
            d["title"] = pb.title if pb else a.params.get("playbook")
        else:
            d["risk"] = "low"
            d["title"] = f"Block {a.params.get('network') or a.params.get('ip')} for {a.params.get('hours', 24):g}h"
        out.append(d)
    return out


@router.post("/actions/{aid}/approve")
async def approve(aid: int, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    a = db.get(AIPendingAction, aid)
    if not a or a.status != "pending":
        raise HTTPException(404, "no pending action with this id")
    err = ai.approval_refused(db, a.action, a.params or {}, p.role)  # the same check as for action links
    if err:
        raise HTTPException(403 if "admin" in err else 400, err)
    a.status, a.decided_by, a.decided_at = "approving", p.username, utcnow()
    db.commit()
    try:
        result = await ai.execute_action(a.action, a.params, actor=f"{p.username} (approved AI proposal #{aid})", reason=a.reason)
        status = "failed" if result.startswith("refused") else "executed"
    except pbs.PlaybookError as exc:
        result, status = f"refused: {exc}", "failed"
    a = db.get(AIPendingAction, aid)
    a.status, a.result = status, result
    audit(db, p.username, "ai.action_approved", a.action, f"#{aid} {a.params} -> {result}", ip=p.ip)
    return {"status": status, "result": result}


@router.post("/actions/{aid}/reject")
def reject(aid: int, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    a = db.get(AIPendingAction, aid)
    if not a or a.status != "pending":
        raise HTTPException(404, "no pending action with this id")
    a.status, a.decided_by, a.decided_at = "rejected", p.username, utcnow()
    audit(db, p.username, "ai.action_rejected", a.action, f"#{aid} {a.params}", ip=p.ip)
    return {"ok": True}
