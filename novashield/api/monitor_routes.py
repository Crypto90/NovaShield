# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Uptime monitors, the public status page and the weekly report."""
from __future__ import annotations

import re
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .. import monitors, report
from ..audit import audit
from ..auth import Principal, current_principal, require
from ..db import DbRoute, get_db
from ..models import Host, Monitor, utcnow
from ..settings_store import all_settings
from .common import iso, model_dict
from .host_routes import spawn

router = APIRouter(prefix="/api", route_class=DbRoute)

FIELDS = ["id", "name", "kind", "target", "interval_s", "timeout_s", "expect_status", "expect_text", "verify_tls", "enabled",
          "public", "host_id", "created_at", "status", "last_check", "last_change", "last_latency_ms", "last_error",
          "cert_days_left"]
HOSTPORT_RE = re.compile(r"^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]{1,253}):(\d{1,5})$")


class MonitorIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    kind: str = Field(default="http", pattern="^(http|tcp)$")
    target: str = Field(min_length=3, max_length=512)
    interval_s: int = Field(default=60, ge=30, le=86400)
    timeout_s: int = Field(default=10, ge=1, le=60)
    expect_status: str = Field(default="200-399", pattern=r"^[0-9,\- ]{3,32}$")
    expect_text: str = Field(default="", max_length=256)
    verify_tls: bool = True
    enabled: bool = True
    public: bool = False
    host_id: int | None = None


class MonitorPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    target: str | None = Field(default=None, min_length=3, max_length=512)
    interval_s: int | None = Field(default=None, ge=30, le=86400)
    timeout_s: int | None = Field(default=None, ge=1, le=60)
    expect_status: str | None = Field(default=None, pattern=r"^[0-9,\- ]{3,32}$")
    expect_text: str | None = Field(default=None, max_length=256)
    verify_tls: bool | None = None
    enabled: bool | None = None
    public: bool | None = None
    host_id: int | None = None


def _validate_target(kind: str, target: str) -> str:
    target = target.strip()
    if kind == "http":
        u = urlsplit(target)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise HTTPException(400, "HTTP monitors need a full URL (https://...)")
    else:
        m = HOSTPORT_RE.match(target)
        if not m or not 0 < int(m.group(2)) < 65536:
            raise HTTPException(400, "TCP monitors need host:port (e.g. db.example.com:5432)")
    return target


def monitor_out(db: Session, m: Monitor, detail: bool = False) -> dict[str, Any]:
    now = utcnow()
    d = model_dict(m, FIELDS)
    d["uptime_24h"] = monitors.uptime(db, m.id, now - timedelta(hours=24))
    d["uptime_7d"] = monitors.uptime(db, m.id, now - timedelta(days=7))
    d["uptime_30d"] = monitors.uptime(db, m.id, now - timedelta(days=30))
    d["bars"] = monitors.daily_bars(db, m.id, 30)
    if detail:
        d["latency"] = monitors.latency_series(db, m.id, 24)
        d["incidents"] = monitors.incidents(db, m.id)
        d["bars90"] = monitors.daily_bars(db, m.id, 90)
    return d


@router.get("/monitors")
def list_monitors(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    rows = db.query(Monitor).order_by(Monitor.name).all()
    have = {m.target.rstrip("/") for m in rows}
    suggestions = []
    for h in db.query(Host).order_by(Host.name).all():
        urls = list(h.web_urls or [])
        sites = (h.facts or {}).get("websites") or []
        for dom in (sites.get("domains", []) if isinstance(sites, dict) else sites)[:10]:
            urls.append(f"https://{dom}")
        for u in urls:
            u = u if u.startswith(("http://", "https://")) else f"https://{u}"
            if u.rstrip("/") not in have and len(suggestions) < 30:
                try:
                    name = urlsplit(u).hostname
                except ValueError:  # a stored name that is no address
                    continue
                suggestions.append({"name": name or u, "target": u, "host_id": h.id, "host": h.name})
                have.add(u.rstrip("/"))
    settings = all_settings(db)
    return {"monitors": [monitor_out(db, m) for m in rows], "suggestions": suggestions,
            "status_page": {"enabled": settings.get("status_page_enabled", False), "title": settings.get("status_page_title", "")}}


@router.get("/monitors/{mid}")
def get_monitor(mid: int, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    m = db.get(Monitor, mid)
    if not m:
        raise HTTPException(404, "not found")
    return monitor_out(db, m, detail=True)


@router.post("/monitors")
async def create_monitor(body: MonitorIn, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    if body.host_id is not None and not db.get(Host, body.host_id):
        raise HTTPException(400, "host not found")
    m = Monitor(**{**body.model_dump(), "target": _validate_target(body.kind, body.target)})
    db.add(m)
    db.flush()
    audit(db, p.username, "monitor.created", m.name, m.target, ip=p.ip)
    db.commit()
    from ..config import get_settings

    if not get_settings().demo_mode:
        spawn(monitors.run_check(m.id))
    return monitor_out(db, m)


@router.patch("/monitors/{mid}")
def update_monitor(mid: int, body: MonitorPatch, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    m = db.get(Monitor, mid)
    if not m:
        raise HTTPException(404, "not found")
    data = body.model_dump(exclude_unset=True)
    if "target" in data and data["target"] is not None:
        data["target"] = _validate_target(m.kind, data["target"])
    for k, v in data.items():
        if v is not None or k == "host_id":
            setattr(m, k, v)
    audit(db, p.username, "monitor.updated", m.name, ", ".join(data), ip=p.ip)
    return monitor_out(db, m)


@router.delete("/monitors/{mid}")
def delete_monitor(mid: int, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    m = db.get(Monitor, mid)
    if not m:
        raise HTTPException(404, "not found")
    db.delete(m)
    audit(db, p.username, "monitor.deleted", m.name, ip=p.ip)
    return {"ok": True}


@router.post("/monitors/{mid}/check")
async def check_now(mid: int, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    from ..config import get_settings

    if get_settings().demo_mode:
        raise HTTPException(400, "demo mode - checks are disabled")
    if not db.get(Monitor, mid):
        raise HTTPException(404, "not found")
    db.commit()
    return await monitors.run_check(mid)


# ------------------------------------------------------------------ public status page (no login)

@router.get("/public/status")
def public_status(db: Session = Depends(get_db)):
    settings = all_settings(db)
    if not settings.get("status_page_enabled"):
        raise HTTPException(404, "status page disabled")
    now = utcnow()
    out = []
    for m in db.query(Monitor).filter(Monitor.public.is_(True), Monitor.enabled.is_(True)).order_by(Monitor.name).all():
        # only names and availability - never targets, addresses or errors
        out.append({"name": m.name, "status": m.status, "since": iso(m.last_change),
                    "uptime_30d": monitors.uptime(db, m.id, now - timedelta(days=30)),
                    "uptime_90d": monitors.uptime(db, m.id, now - timedelta(days=90)),
                    "bars": monitors.daily_bars(db, m.id, 90)})
    down = sum(1 for x in out if x["status"] == "down")
    return {"title": settings.get("status_page_title") or "Service status", "updated": iso(now), "monitors": out,
            "overall": "down" if down == len(out) and out else "degraded" if down else "up"}


# ------------------------------------------------------------------ weekly report

@router.get("/report")
def get_report(days: int = 7, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    return report.build(db, max(1, min(days, 90)))


@router.post("/report/send")
def send_report(p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    r = report.send(db)
    audit(db, p.username, "report.sent", "weekly report", report.summary_line(r)[:300], ip=p.ip)
    return {"ok": True, "summary": report.summary_line(r)}
