# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Traps: which server carries fake secrets, who touched them, and the switches."""
from __future__ import annotations

import re
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from .. import engine, gate, ssh_honeypot, traps
from ..audit import audit
from ..auth import Principal, require
from ..db import DbRoute, get_db
from ..models import HoneypotSession, Host, Job, TrapBait, TrapHit
from ..remediation import playbooks as pbs
from ..remediation import runner
from .common import iso, model_dict

router = APIRouter(prefix="/api/shield/traps", tags=["traps"], route_class=DbRoute)


def clean_settings(values: dict[str, Any]) -> None:
    """Checks for the trap settings (they end up in configuration files of other servers)."""
    if "traps_ssh_target" in values:
        t = str(values["traps_ssh_target"] or "").strip()
        m = re.fullmatch(r"([A-Za-z0-9.-]{1,253})(?::(\d{1,5}))?", t)
        if t and (not m or (m.group(2) and not 0 < int(m.group(2)) < 65536)):
            raise HTTPException(400, "the target of the fake notes must be host or host:port")
        values["traps_ssh_target"] = t
    if "traps_aws_key_id" in values:
        values["traps_aws_key_id"] = str(values["traps_aws_key_id"] or "").strip()
        if not re.fullmatch(r"[A-Z0-9]{0,128}", values["traps_aws_key_id"]):
            raise HTTPException(400, "AWS key ID: capital letters and digits only")
    if "traps_aws_secret" in values:
        values["traps_aws_secret"] = str(values["traps_aws_secret"] or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9/+=]{0,128}", values["traps_aws_secret"]):
            raise HTTPException(400, "AWS secret: letters, digits, / + = only")
    if "traps_ai_stop_text" in values:
        values["traps_ai_stop_text"] = traps.clean_stop_text(values["traps_ai_stop_text"])


@router.get("")
def overview(p: Principal = Depends(require("viewer")), db: Session = Depends(get_db)):
    names = {h.id: h.name for h in db.query(Host).all()}
    baits = {b.id: b for b in db.query(TrapBait).all()}
    web = {b.host_id: b for b in baits.values() if b.place == "web" and b.host_id}
    hosts = []
    for h in db.query(Host).filter(Host.kind == "linux").order_by(Host.name).all():
        acc = engine.access_of(h)
        st = traps.state(h)
        kinds = {str(s).split("|")[0] for s in (h.facts or {}).get("web_servers") or []}
        last = {j.playbook: j for j in db.query(Job).filter(Job.host_id == h.id, Job.playbook.in_(list(traps.PLAYBOOKS))).order_by(Job.id).all()}
        hosts.append({"id": h.id, "name": h.name, "web": st.get("web"), "files": st.get("files"), "can_run": gate.allows(acc, "run"),
                      "access": acc.get("tier") if acc.get("mode") == "gate" else acc.get("mode"), "web_server": bool(kinds & {"nginx", "apache2", "httpd"}),
                      "gate_current": acc.get("mode") != "gate" or acc.get("version") == gate.version(),
                      "jobs": {traps.PLAYBOOKS[k]: {"id": j.id, "status": j.status} for k, j in last.items()},
                      "crawl": traps.crawl_snippet(traps._bait(web[h.id])) if st.get("web") and h.id in web else None})
    hits = []
    for r in db.query(TrapHit).filter(TrapHit.kind != "fetch").order_by(TrapHit.last_at.desc(), TrapHit.id.desc()).limit(100).all():
        b = baits.get(r.bait_id)
        hits.append({**model_dict(r, ["id", "ts", "last_at", "kind", "ip", "level", "detail", "count"]), "host": names.get(r.host_id, ""),
                     "place": b.place if b else "", "from": (names.get(b.host_id) or b.host_name) if b else ""})
    fetches = [{**model_dict(r, ["id", "ts", "ip", "detail"]), "host": names.get(r.host_id, "")}
               for r in db.query(TrapHit).filter(TrapHit.kind == "fetch").order_by(TrapHit.ts.desc()).limit(50).all()]
    ai = [{"ts": iso(s.started_at), "ip": s.ip, "verdict": s.verdict, "answers": s.answers or {}}
          for s in db.query(HoneypotSession).filter(HoneypotSession.verdict != "").order_by(HoneypotSession.id.desc()).limit(50).all()]
    return {"totals": traps.overview(db), "hosts": hosts, "hits": hits, "fetches": fetches, "ai": ai, "honeypot": ssh_honeypot.status()}


class SwitchIn(BaseModel):
    place: Literal["web", "files"]
    on: bool


@router.post("/{host_id}")
async def switch(host_id: int, body: SwitchIn, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    """Place (or renew) the traps of a server, or take them away - as a job of the playbook."""
    host = db.get(Host, host_id)
    if host is None:
        raise HTTPException(404, "unknown server")
    playbook = next(k for k, v in traps.PLAYBOOKS.items() if v == body.place)
    audit(db, p.username, f"traps.{body.place}.{'on' if body.on else 'off'}", host.name, ip=p.ip)
    db.commit()  # the job opens its own session
    try:
        jid = runner.start_job(host_id, playbook, {"action": "install" if body.on else "remove"}, p.username)
    except pbs.PlaybookError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"job": jid}
