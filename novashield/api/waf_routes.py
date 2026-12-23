# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""One WAF policy for every web server.

Instead of tuning ModSecurity on each server, NovaShield keeps one policy (mode, paranoia level, anomaly
threshold, application exclusions and rule exclusions), shows which servers follow it, turns a false
positive into a fleet-wide exclusion with one click and rolls the policy out where the server allows it.
"""
from __future__ import annotations

import asyncio
import re
from collections import defaultdict
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .. import engine, gate
from ..audit import audit
from ..auth import Principal, require
from ..db import DbRoute, get_db, session_scope
from ..models import Host, Job, Scan, ThreatEvent, utcnow
from ..remediation import playbooks as pbs
from ..remediation import runner
from ..settings_store import get_setting, set_settings
from .common import iso

router = APIRouter(prefix="/api/waf", route_class=DbRoute)
SAMPLE_RE = re.compile(r"^(\S+) (\S+) -> (\d+) \[([^\]]*)\]")
RULE_RE = re.compile(r"[0-9]{1,9}")


def _servers(db: Session, want: str) -> list[dict[str, Any]]:
    out = []
    for h in db.query(Host).filter(Host.kind == "linux").order_by(Host.name).all():
        scan = db.query(Scan).filter(Scan.host_id == h.id, Scan.status == "done").order_by(Scan.id.desc()).first()
        w = ((scan.facts if scan else {}) or {}).get("websites") or {}
        web = [x.split("|")[0] for x in w.get("servers", []) if x.split("|")[0] in ("nginx", "apache2", "httpd")]
        if not web:
            continue
        access = engine.access_of(h)
        out.append({"host_id": h.id, "name": h.name, "web": web, "waf": w.get("waf") or [], "mode": w.get("waf_mode") or "",
                    "policy": w.get("waf_policy") or "", "in_sync": bool(w.get("waf")) and w.get("waf_policy") == want,
                    "can_run": gate.allows(access, "run"), "access": access.get("mode"), "tier": access.get("tier", "")})
    return out


def _hits(db: Session, days: int = 7) -> list[dict[str, Any]]:
    """WAF events grouped by rule and path - the place to spot false positives."""
    since = utcnow() - timedelta(days=days)
    groups: dict[tuple[str, str], dict[str, Any]] = defaultdict(lambda: {"count": 0, "ips": set(), "hosts": set(), "blocked": 0})
    names = {h.id: h.name for h in db.query(Host).all()}
    for ev in db.query(ThreatEvent).filter(ThreatEvent.kind.in_(["waf_block", "waf_alert"]), ThreatEvent.ts >= since) \
            .order_by(ThreatEvent.ts.desc()).limit(5000).all():
        m = SAMPLE_RE.match(ev.sample or "")
        if not m:
            continue
        path = m.group(2).split("?")[0][:120]
        for rid in [r.strip() for r in m.group(4).split(",") if RULE_RE.fullmatch(r.strip())][:3]:
            g = groups[(rid, path)]
            g["count"] += ev.count or 1
            g["ips"].add(ev.ip)
            g["hosts"].add(names.get(ev.host_id, "?"))
            g["blocked"] += 1 if ev.kind == "waf_block" else 0
            g.setdefault("last", iso(ev.ts))
            g.setdefault("sample", (ev.sample or "")[:240])
    rows = [{"rule": int(rid), "path": path, "count": g["count"], "ips": len(g["ips"]), "hosts": sorted(g["hosts"])[:6],
             "blocked": g["blocked"], "last": g.get("last"), "sample": g.get("sample", "")} for (rid, path), g in groups.items()]
    return sorted(rows, key=lambda r: -r["count"])[:60]


@router.get("")
def overview(p: Principal = Depends(require("viewer")), db: Session = Depends(get_db)):
    policy = pbs.waf_policy_clean(get_setting(db, "waf_policy") or {})
    want = pbs.waf_policy_hash(policy)
    return {"policy": policy, "hash": want, "servers": _servers(db, want), "hits": _hits(db),
            "known_exclusions": sorted(pbs.WAF_EXCLUSIONS)}


class PolicyIn(BaseModel):
    mode: str = Field(pattern="^(detect|block)$")
    paranoia: int = Field(ge=1, le=4)
    threshold: int = Field(ge=2, le=100)
    exclusions: str = Field(default="", max_length=400)
    rules: list[dict[str, Any]] = []


@router.put("/policy")
def save_policy(body: PolicyIn, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    try:
        policy = pbs.waf_policy_clean(body.model_dump())
    except pbs.PlaybookError as exc:
        raise HTTPException(400, str(exc)) from exc
    set_settings(db, {"waf_policy": policy})
    audit(db, p.username, "waf.policy", pbs.waf_policy_hash(policy),
          f"{policy['mode']} PL{policy['paranoia']} threshold {policy['threshold']}, {len(policy['rules'])} rule exclusions", ip=p.ip)
    return {"ok": True, "hash": pbs.waf_policy_hash(policy), "policy": policy}


class ExclusionIn(BaseModel):
    id: int
    path: str = Field(default="", max_length=200)
    note: str = Field(default="", max_length=200)


@router.post("/exclusions")
def add_exclusion(body: ExclusionIn, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    """A false positive becomes an exclusion for every server (applied at the next roll-out)."""
    policy = pbs.waf_policy_clean(get_setting(db, "waf_policy") or {})
    rule = {"id": body.id, "path": body.path.strip(), "note": body.note.strip() or f"added by {p.username}",
            "added": utcnow().strftime("%Y-%m-%d")}
    if any(r["id"] == rule["id"] and r["path"] in ("", rule["path"]) for r in policy["rules"]):
        raise HTTPException(409, "this rule is already excluded" + (" for this path" if rule["path"] else ""))
    try:
        policy = pbs.waf_policy_clean({**policy, "rules": policy["rules"] + [rule]})
    except pbs.PlaybookError as exc:
        raise HTTPException(400, str(exc)) from exc
    set_settings(db, {"waf_policy": policy})
    audit(db, p.username, "waf.exclusion", str(body.id), rule["path"] or "all paths", ip=p.ip)
    return {"ok": True, "hash": pbs.waf_policy_hash(policy), "policy": policy}


class RolloutIn(BaseModel):
    host_ids: list[int] | None = None
    install: bool = False  # also install the WAF where a web server runs without one


@router.post("/rollout")
async def rollout(body: RolloutIn, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    """Apply the policy to every server with a WAF (or the chosen ones), staged: one server first (canary); the
    others follow only when it succeeded and its web server still answers. Servers that do not let NovaShield run
    scripts are listed with the reason - the playbook preview there shows the script to run by hand."""
    want = pbs.waf_policy_hash(get_setting(db, "waf_policy") or {})
    servers = _servers(db, want)
    if body.host_ids is not None:
        servers = [s for s in servers if s["host_id"] in set(body.host_ids)]
    elif not body.install:
        servers = [s for s in servers if s["waf"]]
    db.commit()
    runnable, manual = [], []
    for s in servers:
        if not s["can_run"]:
            manual.append({"host_id": s["host_id"], "name": s["name"],
                           "reason": "push agent" if s["access"] == "agent" else f"tier '{s['tier']}'"})
        else:
            runnable.append(s)
    started, queued = [], []
    while runnable and not started:  # the canary: the first server whose job can start
        s = runnable.pop(0)
        try:
            started.append({"host_id": s["host_id"], "name": s["name"], "job_id": _start(s, p.username)})
        except pbs.PlaybookError as exc:
            manual.append({"host_id": s["host_id"], "name": s["name"], "reason": str(exc)[:200]})
    if started and runnable:
        queued = [{"host_id": s["host_id"], "name": s["name"]} for s in runnable]
        t = asyncio.get_running_loop().create_task(_after_canary(started[0], runnable, p.username))
        _tasks.add(t)
        t.add_done_callback(_tasks.discard)
    audit(db, p.username, "waf.rollout", want, f"canary {started[0]['name'] if started else '-'}, then {len(queued)} more")
    return {"hash": want, "started": started, "queued": queued, "manual": manual}


_tasks: set[asyncio.Task] = set()


def _start(s: dict, actor: str) -> int:
    return runner.start_job(s["host_id"], "waf_modsecurity", {"action": "install", "use_policy": True, "server": "auto"}, actor)


async def _after_canary(canary: dict, rest: list[dict], actor: str, batch: int = 5) -> None:
    """Wait for the canary job; continue in small batches only if every job so far succeeded."""
    from ..notify import notify

    pending = [canary["job_id"]]
    while rest or pending:
        for _ in range(240):  # up to 20 minutes per batch
            with session_scope() as db:
                states = {j: (db.get(Job, j).status if db.get(Job, j) else "failed") for j in pending}
            if all(st not in ("queued", "running") for st in states.values()):
                break
            await asyncio.sleep(5)
        bad = [j for j, st in states.items() if st not in ("success", "not_applicable")]
        if bad:
            notify("job", "high", "WAF roll-out stopped",
                   f"Job(s) {', '.join('#' + str(j) for j in bad)} did not succeed, so the WAF policy was not rolled out to "
                   f"{len(rest)} more server(s). Check the job output, fix the policy, then roll out again.",
                   dedup_key=f"waf-rollout:{bad[0]}", link_path=f"/#/jobs/{bad[0]}")
            return
        pending = []
        while rest and len(pending) < batch:
            s = rest.pop(0)
            try:
                pending.append(_start(s, actor))
            except pbs.PlaybookError:
                continue
