# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Dashboard, Active Shield, discovery, notifications, settings and audit log."""
from __future__ import annotations

import asyncio
import ipaddress
import json
from collections import Counter, defaultdict
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import Principal, current_principal, require
from ..db import get_db
from ..models import (AuditLog, BlockFeed, DiscoveredDevice, Finding, Host, Job, NotificationChannel, Scan, ThreatEvent,
                      ThreatIP, utcnow)
from ..notify import CHANNEL_KINDS, EVENTS, SECRET_FIELDS, deliver_test, encrypt_config, _decrypt_config
from ..settings_store import DEFAULTS, all_settings, set_settings
from .. import discovery, honeypot, realtime, shield
from .common import iso, model_dict
from .host_routes import spawn

router = APIRouter(prefix="/api")


# =========================================================================== dashboard


@router.get("/dashboard")
def dashboard(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    return build_dashboard(db)


def build_dashboard(db: Session) -> dict[str, Any]:
    now = utcnow()
    hosts = db.query(Host).all()
    latest: dict[int, Scan] = {}
    for h in hosts:
        s = db.query(Scan).filter(Scan.host_id == h.id, Scan.status == "done").order_by(Scan.id.desc()).first()
        if s:
            latest[h.id] = s
    scored = [h for h in hosts if h.score is not None]
    grades = Counter(h.grade for h in scored)
    failing: Counter = Counter()
    titles: dict[str, tuple[str, str]] = {}
    sev_counts = Counter()
    for hid, s in latest.items():
        for f in db.query(Finding).filter(Finding.scan_id == s.id, Finding.status == "fail", Finding.accepted.is_(False)).all():
            if f.category == "health":
                continue
            failing[f.check_id] += 1
            titles[f.check_id] = (f.title, f.severity)
            sev_counts[f.severity] += 1
    events = db.query(ThreatEvent).filter(ThreatEvent.ts >= now - timedelta(hours=24)).all()
    by_kind: Counter = Counter()
    timeline: dict[int, int] = defaultdict(int)
    for e in events:
        by_kind[e.kind] += e.count
        timeline[int((now - e.ts).total_seconds() // 3600)] += e.count
    certs = []
    for hid, s in latest.items():
        for t in (s.facts or {}).get("external", {}).get("tls", []) or []:
            if t.get("days_left") is not None and t["days_left"] < 30:
                certs.append({"host_id": hid, "host": t.get("host"), "days_left": t["days_left"]})
    name = {h.id: h.name for h in hosts}
    return {
        "hosts": {"total": len(hosts), "online": sum(1 for h in hosts if h.status == "online"),
                  "offline": sum(1 for h in hosts if h.status in ("offline", "error")),
                  "hostkey_mismatch": sum(1 for h in hosts if h.status == "hostkey_mismatch"),
                  "linux": sum(1 for h in hosts if h.kind == "linux"), "endpoint": sum(1 for h in hosts if h.kind == "endpoint"),
                  "shielded": sum(1 for h in hosts if h.shield_enabled)},
        "fleet_score": round(sum(h.score for h in scored) / len(scored)) if scored else None,
        "fleet_health": round(sum(h.health_score for h in hosts if h.health_score is not None) /
                              max(1, sum(1 for h in hosts if h.health_score is not None))) if any(h.health_score is not None for h in hosts) else None,
        "grades": dict(grades),
        "severity_counts": dict(sev_counts),
        "ranking": [{"id": h.id, "name": h.name, "score": h.score, "grade": h.grade, "health_score": h.health_score,
                     "health_status": h.health_status, "status": h.status, "kind": h.kind, "os": h.os_name,
                     "critical": (latest[h.id].summary or {}).get("counts", {}).get("critical", 0) if h.id in latest else 0,
                     "high": (latest[h.id].summary or {}).get("counts", {}).get("high", 0) if h.id in latest else 0}
                    for h in sorted(hosts, key=lambda h: (h.score if h.score is not None else 999))],
        "top_risks": [{"check_id": cid, "title": titles[cid][0], "severity": titles[cid][1], "hosts": n}
                      for cid, n in failing.most_common(10)],
        "attacks": {"total_24h": sum(by_kind.values()), "by_kind": dict(by_kind),
                    "timeline": [timeline.get(23 - i, 0) for i in range(24)],
                    "unique_ips_24h": len({e.ip for e in events}),
                    "blocked_now": db.query(ThreatIP).filter(ThreatIP.status == "blocked").count()},
        "updates": {"security": sum((s.summary or {}).get("security_updates", 0) for s in latest.values()),
                    "total": sum((s.summary or {}).get("pending_updates", 0) for s in latest.values()),
                    "critical_cves": sum((s.summary or {}).get("vuln_counts", {}).get("critical", 0) for s in latest.values()),
                    "high_cves": sum((s.summary or {}).get("vuln_counts", {}).get("high", 0) for s in latest.values())},
        "health": {"healthy": sum(1 for h in hosts if h.health_status == "healthy"),
                   "degraded": sum(1 for h in hosts if h.health_status == "degraded"),
                   "critical": sum(1 for h in hosts if h.health_status == "critical")},
        "certs_expiring": certs,
        "shield_mode": all_settings(db).get("shield_mode"),
        "jobs_running": db.query(Job).filter(Job.status.in_(["queued", "running"])).count(),
        "recent": [{"ts": iso(a.ts), "actor": a.actor, "action": a.action, "target": a.target, "detail": a.detail[:200]}
                   for a in db.query(AuditLog).order_by(AuditLog.id.desc()).limit(12).all()],
        "recent_attacks": [{"ts": iso(e.ts), "ip": e.ip, "kind": e.kind, "count": e.count,
                            "host": name.get(e.host_id, "NovaShield"), "sample": e.sample[:160]}
                           for e in db.query(ThreatEvent).order_by(ThreatEvent.id.desc()).limit(12).all()],
        "new_devices": db.query(DiscoveredDevice).filter(DiscoveredDevice.status == "new").count(),
    }


# =========================================================================== Active Shield

THREAT_FIELDS = ["id", "ip", "score", "status", "source", "first_seen", "last_seen", "events_total", "kinds",
                 "host_ids", "blocked_until", "block_count", "note"]


@router.get("/shield/overview")
def shield_overview(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    settings = all_settings(db)
    now = utcnow()
    hosts = db.query(Host).filter(Host.kind == "linux").all()
    rt = realtime.status()
    events = db.query(ThreatEvent).filter(ThreatEvent.ts >= now - timedelta(hours=24)).all()
    kinds: Counter = Counter()
    for e in events:
        kinds[e.kind] += e.count
    nets = shield.protected_networks(db, settings)
    top = db.query(ThreatIP).order_by(ThreatIP.last_seen.desc()).limit(500).all()
    half = float(settings.get("shield_score_decay_hours", 24))
    return {
        "mode": settings["shield_mode"], "threshold": settings["shield_threshold"],
        "counts": {"blocked": db.query(ThreatIP).filter(ThreatIP.status == "blocked").count(),
                   "observed": db.query(ThreatIP).filter(ThreatIP.status == "observed").count(),
                   "events_24h": sum(kinds.values()), "by_kind": dict(kinds)},
        "hosts": [{"id": h.id, "name": h.name, "shield_enabled": h.shield_enabled, "shield_status": h.shield_status,
                   "shield_last_sync": iso(h.shield_last_sync), "nft": (h.facts or {}).get("nft"),
                   "realtime": rt.get(h.id)} for h in hosts],
        "honeypot_ports": honeypot.status(),
        "feeds": [{"id": f.id, "name": f.name, "url": f.url, "enabled": f.enabled, "entries": len(f.entries or []),
                   "last_fetch": iso(f.last_fetch), "last_error": f.last_error} for f in db.query(BlockFeed).all()],
        "top": [{**model_dict(t, THREAT_FIELDS), "current_score": round(shield.decayed(t.score, t.last_seen, now, half), 1),
                 "protected": shield.is_protected(t.ip, nets)}
                for t in sorted(top, key=lambda t: -shield.decayed(t.score, t.last_seen, now, half))[:200]],
    }


@router.get("/shield/ips/{ip}")
def shield_ip(ip: str, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    t = db.query(ThreatIP).filter(ThreatIP.ip == ip).first()
    names = {h.id: h.name for h in db.query(Host).all()}
    ev = db.query(ThreatEvent).filter(ThreatEvent.ip == ip).order_by(ThreatEvent.ts.desc()).limit(200).all()
    return {"ip": model_dict(t, THREAT_FIELDS) if t else None,
            "events": [{**model_dict(e, ["ts", "kind", "count", "sample"]), "host": names.get(e.host_id, "NovaShield")} for e in ev]}


class BlockIn(BaseModel):
    ip: str = Field(max_length=64)
    hours: float = Field(default=24, gt=0, le=24 * 365)
    note: str = Field(default="", max_length=500)


def _valid_ip(v: str) -> str:
    try:
        return str(ipaddress.ip_address(v.strip()))
    except ValueError as exc:
        raise HTTPException(400, "invalid IP address") from exc


@router.post("/shield/block")
async def manual_block(body: BlockIn, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    ip = _valid_ip(body.ip)
    settings = all_settings(db)
    if shield.is_protected(ip, shield.protected_networks(db, settings)):
        raise HTTPException(400, "this address is protected (allowlist, private range, admin or NovaShield address)")
    t = db.query(ThreatIP).filter(ThreatIP.ip == ip).first()
    if t is None:
        t = ThreatIP(ip=ip, score=0, kinds={}, host_ids=[])
        db.add(t)
    t.status, t.source, t.note = "blocked", "manual", body.note or f"blocked by {p.username}"
    t.blocked_until = utcnow() + timedelta(hours=body.hours)
    t.block_count = (t.block_count or 0) + 1
    audit(db, p.username, "shield.block", ip, f"{body.hours}h {body.note}", ip=p.ip)
    db.commit()
    realtime.broadcast_block([ip], int(body.hours * 3600))
    return {"ok": True}


class IpIn(BaseModel):
    ip: str = Field(max_length=64)


@router.post("/shield/unblock")
def unblock(body: IpIn, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    t = db.query(ThreatIP).filter(ThreatIP.ip == body.ip.strip()).first()
    if not t:
        raise HTTPException(404, "not found")
    t.status, t.score, t.blocked_until, t.note = "observed", 0.0, None, f"unblocked by {p.username}"
    audit(db, p.username, "shield.unblock", t.ip, ip=p.ip)
    realtime.broadcast_block([])
    return {"ok": True}


class AllowIn(BaseModel):
    cidr: str = Field(max_length=64)


@router.post("/shield/allow")
def allow(body: AllowIn, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    try:
        net = str(ipaddress.ip_network(body.cidr.strip(), strict=False))
    except ValueError as exc:
        raise HTTPException(400, "invalid IP/CIDR") from exc
    cur = list(all_settings(db).get("shield_allowlist") or [])
    if net not in cur:
        cur.append(net)
    set_settings(db, {"shield_allowlist": cur})
    for t in db.query(ThreatIP).filter(ThreatIP.status == "blocked").all():
        if shield.is_protected(t.ip, shield._nets([net])):
            t.status, t.blocked_until = "observed", None
    audit(db, p.username, "shield.allowlist_add", net, ip=p.ip)
    realtime.broadcast_block([])
    return {"ok": True, "allowlist": cur}


@router.get("/shield/events")
def shield_events(limit: int = 300, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    names = {h.id: h.name for h in db.query(Host).all()}
    rows = db.query(ThreatEvent).order_by(ThreatEvent.id.desc()).limit(max(1, min(limit, 2000))).all()
    return [{**model_dict(e, ["id", "ip", "kind", "count", "ts", "sample"]), "host": names.get(e.host_id, "NovaShield")} for e in rows]


class FeedIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    url: str = Field(pattern=r"^https://", max_length=512)
    enabled: bool = True


@router.post("/shield/feeds")
async def add_feed(body: FeedIn, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    if db.query(BlockFeed).filter(BlockFeed.url == body.url).first():
        raise HTTPException(409, "feed exists")
    db.add(BlockFeed(name=body.name, url=body.url, enabled=body.enabled))
    audit(db, p.username, "shield.feed_added", body.url, ip=p.ip)
    db.commit()
    from ..scheduler import refresh_feeds

    spawn(refresh_feeds())
    return {"ok": True}


@router.delete("/shield/feeds/{fid}")
def delete_feed(fid: int, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    f = db.get(BlockFeed, fid)
    if not f:
        raise HTTPException(404, "not found")
    db.delete(f)
    audit(db, p.username, "shield.feed_deleted", f.url, ip=p.ip)
    realtime.broadcast_block([])
    return {"ok": True}


@router.post("/shield/sync")
def shield_sync(p: Principal = Depends(require("operator"))):
    realtime.broadcast_block([])
    return {"ok": True, "note": "all protected hosts will sync within ~20 seconds"}


# =========================================================================== discovery


@router.get("/discovery")
def discovery_list(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    settings = all_settings(db)
    rows = db.query(DiscoveredDevice).order_by(DiscoveredDevice.last_seen.desc()).all()
    return {"running": discovery.is_running(), "local_networks": discovery.local_networks(),
            "configured_networks": settings.get("discovery_networks") or [],
            "devices": [model_dict(d, ["id", "ip", "mac", "vendor", "hostname", "network", "open_ports", "services", "guess",
                                       "suggested_kind", "status", "host_id", "first_seen", "last_seen", "online"]) for d in rows]}


class DiscoverIn(BaseModel):
    networks: list[str] = []


@router.post("/discovery/scan")
async def discovery_scan(body: DiscoverIn, p: Principal = Depends(require("operator"))):
    nets = []
    for n in body.networks:
        try:
            net = ipaddress.ip_network(n.strip(), strict=False)
        except ValueError as exc:
            raise HTTPException(400, f"invalid network {n!r}") from exc
        if net.num_addresses > 4096:
            raise HTTPException(400, f"{n} is too large (max /20)")
        nets.append(str(net))
    if discovery.is_running():
        return {"status": "already running"}
    spawn(discovery.run_discovery(nets or None))
    return {"status": "started", "networks": nets or discovery.local_networks()}


class DevicePatch(BaseModel):
    status: str = Field(pattern="^(new|known|ignored)$")


@router.patch("/discovery/{did}")
def discovery_update(did: int, body: DevicePatch, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    d = db.get(DiscoveredDevice, did)
    if not d:
        raise HTTPException(404, "not found")
    d.status = body.status
    return {"ok": True}


@router.delete("/discovery/{did}")
def discovery_delete(did: int, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    d = db.get(DiscoveredDevice, did)
    if d:
        db.delete(d)
    return {"ok": True}


# =========================================================================== notifications


class ChannelIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    kind: str
    config: dict[str, Any]
    min_severity: str = Field(default="medium", pattern="^(info|low|medium|high|critical)$")
    events: list[str] = ["*"]
    enabled: bool = True


class ChannelPatch(BaseModel):
    name: str | None = Field(default=None, max_length=128)
    config: dict[str, Any] | None = None
    min_severity: str | None = Field(default=None, pattern="^(info|low|medium|high|critical)$")
    events: list[str] | None = None
    enabled: bool | None = None


def _clean_config(kind: str, cfg: dict[str, Any], old: dict[str, Any] | None = None) -> dict[str, Any]:
    if kind not in CHANNEL_KINDS:
        raise HTTPException(400, "unknown channel kind")
    spec = CHANNEL_KINDS[kind]
    out = dict(spec.get("defaults", {}))
    for f in spec["fields"]:
        v = cfg.get(f)
        if (v is None or v == "" or v == "********") and old and f in old:
            v = old[f]  # keep existing secret when the UI sends the mask back
        if v not in (None, ""):
            out[f] = str(v).strip()[:2000]
    for f in spec["fields"]:
        if f.endswith("url") and out.get(f) and not str(out[f]).startswith(("https://", "http://")):
            raise HTTPException(400, f"{f} must be an http(s) URL")
    required = {"ntfy": ["topic"], "gotify": ["server", "token"], "pushover": ["user_key", "app_token"],
                "telegram": ["bot_token", "chat_id"], "discord": ["webhook_url"], "slack": ["webhook_url"],
                "webhook": ["url"], "email": ["smtp_host", "from_addr", "to_addrs"]}[kind]
    missing = [f for f in required if not out.get(f)]
    if missing:
        raise HTTPException(400, "missing: " + ", ".join(missing))
    return out


def _mask(cfg: dict[str, Any]) -> dict[str, Any]:
    return {k: ("********" if k in SECRET_FIELDS and v else v) for k, v in cfg.items()}


def _channel_out(c: NotificationChannel) -> dict[str, Any]:
    d = model_dict(c, ["id", "name", "kind", "min_severity", "events", "enabled", "last_status", "last_sent", "created_at"])
    try:
        d["config"] = _mask(_decrypt_config(c))
    except Exception:  # noqa: BLE001
        d["config"] = {}
    return d


@router.get("/notifications")
def list_channels(p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    return {"channels": [_channel_out(c) for c in db.query(NotificationChannel).all()],
            "kinds": CHANNEL_KINDS, "events": EVENTS}


@router.post("/notifications")
def create_channel(body: ChannelIn, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    cfg = _clean_config(body.kind, body.config)
    c = NotificationChannel(name=body.name, kind=body.kind, config_enc=encrypt_config(body.kind, cfg),
                            min_severity=body.min_severity, events=[e for e in body.events if e == "*" or e in EVENTS] or ["*"],
                            enabled=body.enabled)
    db.add(c)
    db.flush()
    audit(db, p.username, "notify.channel_created", c.name, c.kind, ip=p.ip)
    return _channel_out(c)


@router.patch("/notifications/{cid}")
def update_channel(cid: int, body: ChannelPatch, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    c = db.get(NotificationChannel, cid)
    if not c:
        raise HTTPException(404, "not found")
    if body.config is not None:
        c.config_enc = encrypt_config(c.kind, _clean_config(c.kind, body.config, _decrypt_config(c)))
    for f in ("name", "min_severity", "enabled"):
        v = getattr(body, f)
        if v is not None:
            setattr(c, f, v)
    if body.events is not None:
        c.events = [e for e in body.events if e == "*" or e in EVENTS] or ["*"]
    audit(db, p.username, "notify.channel_updated", c.name, ip=p.ip)
    return _channel_out(c)


@router.delete("/notifications/{cid}")
def delete_channel(cid: int, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    c = db.get(NotificationChannel, cid)
    if not c:
        raise HTTPException(404, "not found")
    db.delete(c)
    audit(db, p.username, "notify.channel_deleted", c.name, ip=p.ip)
    return {"ok": True}


@router.post("/notifications/{cid}/test")
async def test_channel(cid: int, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    c = db.get(NotificationChannel, cid)
    if not c:
        raise HTTPException(404, "not found")
    err = await deliver_test(c.kind, _decrypt_config(c))
    c.last_status = "ok (test)" if err is None else f"error: {err}"[:500]
    c.last_sent = utcnow()
    return {"ok": err is None, "error": err}


# =========================================================================== settings & audit


@router.get("/settings")
def get_settings_api(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    return {"values": all_settings(db), "defaults": DEFAULTS, "realtime": realtime.status(),
            "honeypot_ports": honeypot.status()}


@router.put("/settings")
async def put_settings(values: dict[str, Any], p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    if values.get("shield_mode") not in (None, "off", "monitor", "protect"):
        raise HTTPException(400, "shield_mode must be off, monitor or protect")
    if "shield_allowlist" in values:
        try:
            values["shield_allowlist"] = [str(ipaddress.ip_network(str(x).strip(), strict=False)) for x in values["shield_allowlist"] if str(x).strip()]
        except ValueError as exc:
            raise HTTPException(400, f"invalid allowlist entry: {exc}") from exc
    if "discovery_networks" in values:
        try:
            values["discovery_networks"] = [str(ipaddress.ip_network(str(x).strip(), strict=False)) for x in values["discovery_networks"] if str(x).strip()]
        except ValueError as exc:
            raise HTTPException(400, f"invalid network: {exc}") from exc
    if "honeypot_ports" in values:
        try:
            values["honeypot_ports"] = sorted({int(x) for x in values["honeypot_ports"] if 0 < int(x) < 65536})
        except (TypeError, ValueError) as exc:
            raise HTTPException(400, "honeypot ports must be numbers") from exc
    if "shield_ban_hours" in values:
        try:
            values["shield_ban_hours"] = [float(x) for x in values["shield_ban_hours"] if float(x) > 0][:6] or [24]
        except (TypeError, ValueError) as exc:
            raise HTTPException(400, "ban hours must be numbers") from exc
    try:
        before = all_settings(db)
        out = set_settings(db, values)
    except KeyError as exc:
        raise HTTPException(400, f"unknown setting {exc}") from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    changed = {k: v for k, v in values.items() if before.get(k) != out.get(k)}
    audit(db, p.username, "settings.updated", ", ".join(changed), json.dumps(changed)[:2000], ip=p.ip)
    db.commit()
    if "honeypot_ports" in changed:
        await honeypot.reconfigure(out["honeypot_ports"])
    if "realtime_enabled" in changed:
        realtime.reconcile()
    if any(k.startswith("shield_") for k in changed):
        realtime.broadcast_block([])
    return {"values": out}


@router.get("/audit")
def audit_log(limit: int = 300, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    rows = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(max(1, min(limit, 5000))).all()
    return [model_dict(a, ["id", "ts", "actor", "action", "target", "detail", "ip"]) for a in rows]


# =========================================================================== backups & updates


class BackupIn(BaseModel):
    passphrase: str = Field(min_length=12, max_length=512)
    include_key: bool = True


@router.get("/backup")
def backup_info(p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    from .. import backup as bk

    s = all_settings(db)
    return {"auto": s.get("backup_auto"), "keep": s.get("backup_keep"), "snapshots": bk.list_backups()}


@router.post("/backup/create")
def backup_create(body: BackupIn, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    from .. import backup as bk
    import time as _t

    try:
        blob = bk.create_backup(body.passphrase, body.include_key)
    except bk.BackupError as exc:
        raise HTTPException(400, str(exc)) from exc
    audit(db, p.username, "backup.created", f"{len(blob)} bytes", f"include_key={body.include_key}", ip=p.ip)
    name = f"novashield-{_t.strftime('%Y%m%d-%H%M%S')}.nsbackup"
    return Response(blob, media_type="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/backup/snapshots/{name}")
def backup_snapshot(name: str, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    import re as _re

    from ..config import get_settings as _gs

    if not _re.match(r"^[A-Za-z0-9._-]+\.db$", name):
        raise HTTPException(400, "invalid name")
    path = _gs().data_dir / "backups" / name
    if not path.is_file():
        raise HTTPException(404, "not found")
    audit(db, p.username, "backup.downloaded", name, ip=p.ip)
    return FileResponse(path, media_type="application/octet-stream", filename=name)


@router.post("/backup/restore")
async def backup_restore(request: Request, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    from .. import backup as bk

    passphrase = request.headers.get("x-backup-passphrase", "")
    blob = await request.body()
    if len(blob) > 512 * 1024 * 1024:
        raise HTTPException(413, "backup too large")
    try:
        manifest = bk.stage_restore(blob, passphrase)
    except bk.BackupError as exc:
        raise HTTPException(400, str(exc)) from exc
    audit(db, p.username, "backup.restore_staged", manifest.get("created", ""), str(manifest), ip=p.ip)
    db.commit()
    import asyncio as _a
    import os as _os

    _a.get_running_loop().call_later(1.5, _os._exit, 3)  # the container restart policy brings NovaShield back
    return {"ok": True, "manifest": manifest, "note": "Restore staged - NovaShield restarts now and comes back with the restored data."}


@router.post("/updates/check")
async def updates_check(p: Principal = Depends(require("admin"))):
    from .. import updates

    return await updates.check()
