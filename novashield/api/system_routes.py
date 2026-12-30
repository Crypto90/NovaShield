# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Dashboard, Active Shield, discovery, notifications, settings and audit log."""
from __future__ import annotations

import asyncio
import ipaddress
import json
import sqlite3
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import unquote

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import PlainTextResponse, FileResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import and_, func
from sqlalchemy.orm import Session
from starlette.background import BackgroundTask

from ..audit import REFUSED, audit
from ..auth import Principal, current_principal, require, step_up
from ..db import DbRoute, get_db
from ..models import (AuditLog, BlockFeed, DiscoveredDevice, Finding, HoneypotSession, Host, Job, NotificationChannel, Scan,
                      Setting, ThreatEvent, ThreatIP, utcnow)
from ..notify import CHANNEL_KINDS, EVENTS, SECRET_FIELDS, deliver_test, encrypt_config, _decrypt_config
from ..scheduler import window_opens
from ..settings_store import DEFAULTS, all_settings, set_settings
from ..netutil import clean_ip, net_obj
from .. import alarms, crawlers, discovery, geo, honeypot, honeyworld, intel, realtime, selfaddr, service_alarms, shield, ssh_honeypot, vitals
from .common import iso, model_dict
from .host_routes import spawn

router = APIRouter(prefix="/api", route_class=DbRoute)


# =========================================================================== dashboard


@router.get("/dashboard")
def dashboard(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    return build_dashboard(db)


def _audit_detail(a: AuditLog) -> str:
    """An AI chat belongs to its user: what was asked in it (earlier versions kept it here as well) is not shown."""
    return "" if a.action == "ai.chat" else a.detail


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
    last_day = and_(ThreatEvent.ts >= now - timedelta(hours=24), shield.ATTACKS)
    by_kind = Counter(dict(db.query(ThreatEvent.kind, func.sum(ThreatEvent.count)).filter(last_day).group_by(ThreatEvent.kind).all()))
    timeline: dict[int, int] = defaultdict(int)
    sources = set()  # counted here: for a count of different addresses SQLite goes through the index of all events ever stored
    for ts, n, ip in db.query(ThreatEvent.ts, ThreatEvent.count, ThreatEvent.ip).filter(last_day):
        timeline[int((now - ts).total_seconds() // 3600)] += n
        sources.add(ip)
    certs = []
    for hid, s in latest.items():
        for t in (s.facts or {}).get("external", {}).get("tls", []) or []:
            if t.get("days_left") is not None and t["days_left"] < 30:
                certs.append({"host_id": hid, "host": t.get("host"), "days_left": t["days_left"]})
    name = {h.id: h.name for h in hosts}
    exposure = []
    for hid, s in latest.items():
        for v in (s.facts or {}).get("internet_view") or []:
            if v.get("known") and (v.get("ports") or v.get("vulns") or v.get("tags")):
                exposure.append({"host_id": hid, "host": name.get(hid, "?"), "ip": v["ip"], "ports": v.get("ports", [])[:20],
                                 "vulns": len(v.get("vulns", [])), "tags": v.get("tags", [])[:6]})
    return {
        "self": vitals.problems(),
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
                     "health_status": alarms.known_health(h), "status": h.status, "kind": h.kind, "os": h.os_name,
                     "critical": (latest[h.id].summary or {}).get("counts", {}).get("critical", 0) if h.id in latest else 0,
                     "high": (latest[h.id].summary or {}).get("counts", {}).get("high", 0) if h.id in latest else 0}
                    for h in sorted(hosts, key=lambda h: (h.score if h.score is not None else 999))],
        "top_risks": [{"check_id": cid, "title": titles[cid][0], "severity": titles[cid][1], "hosts": n}
                      for cid, n in failing.most_common(10)],
        "attacks": {"total_24h": sum(by_kind.values()), "by_kind": dict(by_kind),
                    "timeline": [timeline.get(23 - i, 0) for i in range(24)],
                    "unique_ips_24h": len(sources),
                    "blocked_now": db.query(ThreatIP).filter(ThreatIP.status == "blocked").count()},
        "updates": {"security": sum((s.summary or {}).get("security_updates", 0) for s in latest.values()),
                    "total": sum((s.summary or {}).get("pending_updates", 0) for s in latest.values()),
                    "critical_cves": sum((s.summary or {}).get("vuln_counts", {}).get("critical", 0) for s in latest.values()),
                    "high_cves": sum((s.summary or {}).get("vuln_counts", {}).get("high", 0) for s in latest.values())},
        "health": {"healthy": sum(1 for h in hosts if alarms.known_health(h) == "healthy"),
                   "degraded": sum(1 for h in hosts if alarms.known_health(h) == "degraded"),
                   "critical": sum(1 for h in hosts if alarms.known_health(h) == "critical")},
        "certs_expiring": certs,
        "internet_exposure": exposure,
        "alarms": sorted([{"host_id": h.id, "host": h.name, **{f: x for f, x in v.items() if f not in service_alarms.MEMORY}} for h in hosts for k, v in (h.alarm_state or {}).items()
                          if isinstance(v, dict) and v.get("level") in ("warn", "crit")],
                         key=lambda a: (a["level"] != "crit", a["host"])),
        "shield_mode": all_settings(db).get("shield_mode"),
        "jobs_running": db.query(Job).filter(Job.status.in_(["queued", "running"])).count(),
        "recent": [{"ts": iso(a.ts), "actor": a.actor, "action": a.action, "target": a.target,
                    "detail": _audit_detail(a)[:200]}
                   # refused sign-ins are in the audit log only: anybody can cause them
                   for a in db.query(AuditLog).filter(AuditLog.action.notin_(REFUSED)).order_by(AuditLog.id.desc()).limit(12).all()],
        "recent_attacks": [{"ts": iso(e.ts), "ip": e.ip, "kind": e.kind, "count": e.count,
                            "host": name.get(e.host_id, "NovaShield"), "sample": e.sample[:160]}
                           for e in db.query(ThreatEvent).filter(shield.ATTACKS).order_by(ThreatEvent.id.desc()).limit(12).all()],
        "new_devices": db.query(DiscoveredDevice).filter(DiscoveredDevice.status == "new").count(),
    }


# =========================================================================== Active Shield

THREAT_FIELDS = ["id", "ip", "score", "status", "source", "first_seen", "last_seen", "events_total", "kinds",
                 "host_ids", "blocked_until", "block_count", "note", "asn", "as_name", "country", "rep_verdict", "rep_checked",
                 "reported_at"]


@router.get("/shield/overview")
def shield_overview(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    settings = all_settings(db)
    now = utcnow()
    hosts = db.query(Host).filter(Host.kind == "linux").all()
    rt = realtime.status()
    kinds = Counter(dict(db.query(ThreatEvent.kind, func.sum(ThreatEvent.count)).filter(
        ThreatEvent.ts >= now - timedelta(hours=24), shield.ATTACKS).group_by(ThreatEvent.kind).all()))
    prot = shield.protected_entries(db, settings)
    never = shield.NetSet(n for n, _ in prot)
    asked = [x for x in selfaddr.unconfirmed(db) if x.ask and not never.touches(x.net)]
    sets = shield.fleet_sets(settings) if asked else {}
    on_list = shield.NetSet(shield._nets(sets.get("block4", []) + sets.get("block6", [])))
    if any(x.system for x in asked):  # what the DNS names for a system: only asked when it would be blocked
        held = shield.NetSet(shield._nets(shield.target(t) for t in db.query(ThreatIP.ip, ThreatIP.prefix_len).filter(ThreatIP.note == shield.OWN_NOTE)))
        asked = [x for x in asked if not x.system or on_list.touches(x.net) or held.touches(x.net)]
    # what somebody blocked by hand has no score: it is listed first, not behind hundreds of attackers
    by_hand = db.query(ThreatIP).filter(ThreatIP.status == "blocked", ThreatIP.source == "manual").order_by(ThreatIP.blocked_until.desc()).limit(200).all()
    top = [t for t in db.query(ThreatIP).filter(ThreatIP.id.notin_([t.id for t in by_hand])).order_by(ThreatIP.last_seen.desc()).limit(500).all()
           if not shield.no_attacker(t)]
    half = float(settings.get("shield_score_decay_hours", 24))
    left_out = shield.left_out(db, never)
    return {
        "mode": settings["shield_mode"], "threshold": settings["shield_threshold"],
        "counts": {"blocked": db.query(ThreatIP).filter(ThreatIP.status == "blocked").count(),
                   "observed": db.query(ThreatIP).filter(ThreatIP.status == "observed").count(),
                   "events_24h": sum(kinds.values()), "by_kind": dict(kinds)},
        "hosts": [{"id": h.id, "name": h.name, "shield_enabled": h.shield_enabled, "shield_status": h.shield_status,
                   "shield_last_sync": iso(h.shield_last_sync), "nft": (h.facts or {}).get("nft"),
                   "realtime": rt.get(h.id)} for h in hosts],
        "honeypot_ports": honeypot.status(),
        "own_address": [{"network": str(n), "address": str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n), "host": h.name,
                         "name": h.address if system else "", "blocked": on_list.touches(n)} for n, h, _, system in asked],
        "feeds": [{"id": f.id, "name": f.name, "url": f.url, "enabled": f.enabled, "entries": len(f.entries or []),
                   "own_out": left_out.get(f.id, ([], 0))[0], "around": left_out.get(f.id, ([], 0))[1],
                   "last_fetch": iso(f.last_fetch), "last_error": f.last_error} for f in db.query(BlockFeed).all()],
        "top": [{**model_dict(t, THREAT_FIELDS), "current_score": round(shield.decayed(t.score, t.last_seen, now, half), 1),
                 "protected": bool(why), "protected_reason": why, "target": shield.target(t), "prefix_len": t.prefix_len or 0}
                for t in by_hand + sorted(top, key=lambda t: -shield.decayed(t.score, t.last_seen, now, half))[:200]
                for why in [shield.protected_reason(shield.target(t), prot)]],
    }


@router.get("/shield/ips/{ip}")
def shield_ip(ip: str, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    """An address, or the IPv6 network it is counted with: events and honeypot sessions keep the full address."""
    ip = clean_ip(ip) or ip
    settings = all_settings(db)
    t = shield.find_threat(db, ip)
    what = shield.target(t) if t else ip
    names = {h.id: h.name for h in db.query(Host).all()}
    ev = shield.rows_of(db.query(ThreatEvent).order_by(ThreatEvent.ts.desc()), ThreatEvent.ip, what, 200)
    hp = shield.rows_of(db.query(HoneypotSession).order_by(HoneypotSession.id.desc()), HoneypotSession.ip, what, 20)
    info = {**model_dict(t, THREAT_FIELDS + ["rep"]), "target": what, "prefix_len": t.prefix_len or 0} if t else None
    if info is not None and info.get("asn") is None:
        g = geo.lookup(ip) or {}
        info.update(asn=g.get("asn"), as_name=g.get("as_name", ""), country=g.get("country", ""))
    cfg = intel.get_config(db)
    why = shield.protected_reason(what, shield.protected_entries(db, settings))
    return {"ip": info, "geo": geo.lookup(ip), "reputation_configured": intel.configured(cfg), "protected_reason": why,
            "honeypot": [model_dict(x, ["ip", "started_at", "attempts", "logged_in", "commands", "urls", "client"])
                         for x in hp],
            "events": [{**model_dict(e, ["ip", "ts", "kind", "count", "sample"]), "host": names.get(e.host_id, "NovaShield")} for e in ev]}


class BlockIn(BaseModel):
    ip: str = Field(max_length=64)
    hours: float = Field(default=24, gt=0, le=24 * 365)
    note: str = Field(default="", max_length=500)


def _valid_ip(v: str) -> str:
    ip = clean_ip(v)
    if ip is None:
        raise HTTPException(400, "invalid IP address")
    return ip


def _clean_nets(values, what: str, min4: int = 0, min6: int = 0) -> list[str]:
    from ..netutil import clean_net

    out = []
    for x in values or []:
        if not str(x).strip():
            continue
        n = clean_net(x, min4, min6)
        if n is None:
            raise HTTPException(400, f"invalid {what}: {str(x)[:60]!r}")
        out.append(n)
    return out


@router.post("/shield/block")
async def manual_block(body: BlockIn, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    ip = _valid_ip(body.ip)
    settings = all_settings(db)
    what = shield.block_target(db, ip, settings)
    why = shield.protected_reason(what, shield.protected_entries(db, settings))
    if why:
        raise HTTPException(400, f"this address is protected: {why}")
    why = selfaddr.open_question(db, what, p.has("admin"))
    if why:
        raise HTTPException(400, why)
    longer = shield.block(db, what, body.hours, body.note or f"blocked by {p.username}")
    audit(db, p.username, "shield.block", what, longer or f"{body.hours:g}h {body.note}", ip=p.ip)
    db.commit()
    realtime.broadcast_block([] if longer else [ip], int(body.hours * 3600))
    return {"ok": True, "blocked": what, "longer": longer}


class IpIn(BaseModel):
    ip: str = Field(max_length=64)


@router.post("/shield/unblock")
def unblock(body: IpIn, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    """Afterwards nothing blocks this address any more: neither its own entry nor one of its IPv6 networks."""
    lifted = shield.unblock(db, body.ip, p.username)
    if not lifted:
        raise HTTPException(404, "this address is not blocked")
    for what in lifted:
        audit(db, p.username, "shield.unblock", what, ip=p.ip)
    realtime.broadcast_block([])
    return {"ok": True, "unblocked": lifted}


class OwnAddressIn(BaseModel):
    network: str = Field(max_length=64)
    own: bool


@router.post("/shield/own-address")
def own_address(body: OwnAddressIn, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    """The answer about an address that only one server names as NovaShield's, or only the DNS as a system's. It counts as long as they do."""
    named = next((x for x in selfaddr.unconfirmed(db) if str(x.net) == body.network), None)
    if named is None:
        raise HTTPException(404, "no server names this address any more, or it is answered already")
    selfaddr.answer(db, named.net, body.own)
    audit(db, p.username, "shield.own_address", str(named.net),
          ("" if body.own else "not ") + (f"an address of {named.host.name}" if named.system else "NovaShield's own"), ip=p.ip)
    db.flush()
    shield.release_own(db, force=True)
    db.commit()
    realtime.broadcast_block([])
    return {"ok": True}


class AllowIn(BaseModel):
    cidr: str = Field(max_length=64)


@router.post("/shield/allow")
async def allow(body: AllowIn, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    net = _clean_nets([body.cidr], "IP/CIDR")
    if not net:
        raise HTTPException(400, "invalid IP/CIDR")
    net = net[0]
    cur = list(all_settings(db).get("shield_allowlist") or [])
    if net not in cur:
        cur.append(net)
    set_settings(db, {"shield_allowlist": cur})
    for t in db.query(ThreatIP).filter(ThreatIP.status == "blocked").all():
        if shield.is_protected(shield.target(t), shield._nets([net])):
            t.status, t.blocked_until = "observed", None
    audit(db, p.username, "shield.allowlist_add", net, ip=p.ip)
    db.commit()
    realtime.broadcast_block([])
    from .. import allowsync

    synced = allowsync.reapply(p.username)
    return {"ok": True, "allowlist": cur, **synced}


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


@router.post("/shield/ips/{ip}/reputation")
async def shield_reputation(ip: str, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    ip = _valid_ip(ip)
    cfg = intel.get_config(db)
    if not intel.configured(cfg):
        raise HTTPException(400, "no reputation service configured (Settings > Threat intelligence)")
    if not intel.is_public(ip):
        raise HTTPException(400, "reputation services only know public IP addresses")
    rep = await intel.lookup(ip, cfg)
    t = shield.find_threat(db, ip)
    newly = []
    if t is not None:
        settings = all_settings(db)
        if intel.apply(db, t, rep, settings, cfg):
            db.flush()
            newly = [x.ip for x in shield.evaluate(db, settings, [t.ip])]
        db.commit()
    if newly:
        realtime.broadcast_block(newly)
    return {"rep": rep, "blocked": bool(newly)}


@router.get("/shield/geo")
def shield_geo(hours: int = 24, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    hours = max(1, min(hours, 24 * 30))
    since = utcnow() - timedelta(hours=hours)
    threats = {t.ip: t for t in db.query(ThreatIP).filter(ThreatIP.last_seen >= since).all() if not shield.no_attacker(t)}
    seen: Counter = Counter()
    for ip, cnt in db.query(ThreatEvent.ip, ThreatEvent.count).filter(ThreatEvent.ts >= since, shield.ATTACKS).all():
        seen[ip] += cnt or 1
    settings = all_settings(db)
    per_ip: Counter = Counter()  # IPv6 counts per network, like the threat entries
    for ip, cnt in seen.items():
        per_ip[shield.threat_key(ip, settings)[0]] += cnt
    countries: dict[str, dict[str, Any]] = defaultdict(lambda: {"ips": 0, "events": 0, "blocked": 0, "top": []})
    asns: dict[int, dict[str, Any]] = {}
    for ip in set(per_ip) | set(threats):
        t = threats.get(ip)
        if t is not None and t.asn is not None:
            cc, asn, name = t.country, t.asn, t.as_name
        else:
            g = geo.lookup(ip) or {}
            cc, asn, name = g.get("country", ""), g.get("asn", 0), g.get("as_name", "")
        cc = cc or "??"
        c = countries[cc]
        c["ips"] += 1
        c["events"] += per_ip.get(ip, 0)
        blocked = bool(t is not None and t.status == "blocked")
        c["blocked"] += blocked
        c["top"].append([ip, per_ip.get(ip, 0), "blocked" if blocked else (t.rep_verdict if t is not None else ""), shield.target(t) if t is not None else ip])
        if asn:
            a = asns.setdefault(asn, {"asn": asn, "name": name, "country": cc, "ips": 0, "events": 0, "blocked": 0})
            a["ips"] += 1
            a["events"] += per_ip.get(ip, 0)
            a["blocked"] += blocked
    blocked_nets = {f.url: f.id for f in db.query(BlockFeed).all() if not f.url.startswith("https://")}
    for c in countries.values():
        c["top"] = sorted(c["top"], key=lambda x: -x[1])[:8]
    top_asn = sorted(asns.values(), key=lambda a: (-a["events"], -a["ips"]))[:25]
    for a in top_asn:
        a["network_block"] = blocked_nets.get(f"asn:{a['asn']}")
    return {"hours": hours, "geo": geo.status(), "countries": dict(countries), "asns": top_asn,
            "blocked_countries": {u.split(":", 1)[1]: i for u, i in blocked_nets.items() if u.startswith("country:")}}


class NetBlockIn(BaseModel):
    asn: int | None = Field(default=None, ge=1, le=4294967295)
    country: str | None = Field(default=None, pattern=r"^[A-Za-z]{2}$")


@router.post("/shield/block-network")
async def block_network(body: NetBlockIn, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    """Block a whole autonomous system or country on all shielded servers (as a built-in block list)."""
    from ..scheduler import network_feed_entries

    if bool(body.asn) == bool(body.country):
        raise HTTPException(400, "give either asn or country")
    if body.asn:
        url, name = f"asn:{body.asn}", f"AS{body.asn} {(geo.get().as_name(body.asn) if geo.get() else '')}".strip()
    else:
        url, name = f"country:{body.country.upper()}", f"Country {body.country.upper()}"
    if db.query(BlockFeed).filter(BlockFeed.url == url).first():
        raise HTTPException(409, "this network is already blocked")
    try:
        entries = await asyncio.to_thread(network_feed_entries, url)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(400, str(exc)) from exc
    if not entries:
        raise HTTPException(400, "no address ranges found for this network")
    db.add(BlockFeed(name=name[:128], url=url, enabled=True, entries=entries, last_fetch=utcnow(), last_error=""))
    audit(db, p.username, "shield.network_blocked", name, f"{len(entries)} prefixes", ip=p.ip)
    db.commit()
    realtime.broadcast_block([])
    return {"ok": True, "prefixes": len(entries), "name": name}


class SensorIn(BaseModel):
    on: bool
    ssh_port: int = 2222
    tcp_ports: str = ""


def _sensors_view(db: Session) -> list[dict[str, Any]]:
    from .. import engine, gate, sensors

    live = sensors.status()
    out = []
    for h in db.query(Host).filter(Host.kind == "linux").order_by(Host.name).all():
        acc = engine.access_of(h)
        out.append({"id": h.id, "name": h.name, "address": h.address, "config": sensors.state(h), "status": live.get(h.id),
                    "can_run": gate.allows(acc, "run") and acc.get("mode") != "agent", "user": h.username or "",
                    "suitable": bool(h.username) and h.username != "root" and acc.get("mode") == "gate"})
    return out


@router.post("/shield/honeypot/sensors/{host_id}")
async def sensor_switch(host_id: int, body: SensorIn, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    """Make a server a honeypot sensor (or stop it) - as a job of the playbook honeypot_sensor."""
    from ..remediation import playbooks as pbs
    from ..remediation import runner

    h = db.get(Host, host_id)
    if h is None:
        raise HTTPException(404, "unknown server")
    params = {"action": "install" if body.on else "remove", "ssh_port": body.ssh_port, "tcp_ports": body.tcp_ports}
    audit(db, p.username, f"honeypot.sensor.{'on' if body.on else 'off'}", h.name,
          f"ssh {body.ssh_port}, tcp {body.tcp_ports}" if body.on else "", ip=p.ip)
    db.commit()
    try:
        jid = runner.start_job(host_id, "honeypot_sensor", params, p.username)
    except pbs.PlaybookError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"job": jid}


@router.get("/shield/honeypot")
def shield_honeypot(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    since = utcnow() - timedelta(days=30)
    rows = db.query(HoneypotSession).filter(HoneypotSession.started_at >= since).order_by(HoneypotSession.id.desc()).limit(2000).all()
    users: Counter = Counter()
    passwords: Counter = Counter()
    pairs: Counter = Counter()
    commands: Counter = Counter()
    urls: Counter = Counter()
    for r in rows:
        for u, pw in r.attempts or []:
            users[u] += 1
            if not pw.startswith("key "):
                passwords[pw] += 1
                pairs[f"{u} / {pw}"] += 1
        for c in r.commands or []:
            commands[c[:200]] += 1
        for u in r.urls or []:
            urls[u] += 1
    return {"ssh": ssh_honeypot.status(), "tcp_ports": honeypot.status(), "sensors": _sensors_view(db), "sessions_30d": len(rows),
            "ips_30d": len({r.ip for r in rows}), "logins_30d": sum(1 for r in rows if r.logged_in),
            "top_users": users.most_common(15), "top_passwords": passwords.most_common(15), "top_pairs": pairs.most_common(15),
            "top_commands": commands.most_common(20), "urls": urls.most_common(30),
            "sessions": [{**model_dict(r, ["id", "ip", "port", "started_at", "ended_at", "client", "attempts", "logged_in", "commands", "urls", "verdict", "answers"]),
                          "country": (geo.lookup(r.ip) or {}).get("country", "")} for r in rows[:150]]}


# =========================================================================== threat intelligence settings


@router.get("/intel")
def intel_get(p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    return {"config": intel.public_config(db), "geo": geo.status()}


@router.put("/intel")
def intel_put(values: dict[str, Any], p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    try:
        out = intel.set_config(db, values)
    except KeyError as exc:
        raise HTTPException(400, f"unknown setting {exc}") from exc
    except (TypeError, ValueError) as exc:
        raise HTTPException(400, str(exc)) from exc
    audit(db, p.username, "intel.updated", ", ".join(k for k in values if not k.endswith("_key")) or "keys",
          ", ".join(f"{k} {'set' if v else 'removed'}" for k, v in values.items() if k.endswith("_key")), ip=p.ip)
    db.commit()
    return {"config": out, "geo": geo.status()}


@router.post("/intel/geo/refresh")
async def intel_geo_refresh(p: Principal = Depends(require("admin"))):
    from ..config import get_settings as _cfg

    if _cfg().demo_mode:
        raise HTTPException(400, "demo mode")
    try:
        return await geo.refresh(force=True)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"download failed: {exc}") from exc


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
        net = net_obj(n)
        if net is None:
            raise HTTPException(400, f"invalid network {n[:60]!r}")
        if net.num_addresses > 4096:
            raise HTTPException(400, f"{n} is too large (max /20)")
        if not net.is_private and not p.has("admin"):  # scanning someone else's network is an admin decision
            raise HTTPException(403, f"{n} is not a private network - only admins can scan public networks")
        nets.append(str(net))
    if any(not net_obj(n).is_private for n in nets):
        from ..db import session_scope as _ss

        with _ss() as db:
            audit(db, p.username, "discovery.public", ", ".join(nets), ip=p.ip)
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


MASK = "********"
# where the messages go: a stored secret stays with the address it was entered for
DESTINATION = ("server", "url", "webhook_url", "smtp_host", "smtp_port", "security")


def _clean_config(kind: str, cfg: dict[str, Any], old: dict[str, Any] | None = None) -> dict[str, Any]:
    """The configuration to store. When a channel is edited, a field that is missing or comes back masked keeps its
    value, an empty one is removed. A new destination needs the secrets again."""
    if kind not in CHANNEL_KINDS:
        raise HTTPException(400, "unknown channel kind")
    spec = CHANNEL_KINDS[kind]
    out = dict(spec.get("defaults", {}))
    old = {**out, **(old or {})}
    kept = []
    for f in spec["fields"]:
        v = cfg.get(f)
        if v is None or v == MASK:
            v = old.get(f)
            if v and f in SECRET_FIELDS and f not in DESTINATION:
                kept.append(f)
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
    if kept and any(str(out.get(f, "")) != str(old.get(f, "")) for f in DESTINATION):
        raise HTTPException(400, f"the messages would go to another address - enter {', '.join(kept)} again (or empty the "
                                 "field): a stored secret is never sent to a new address")
    return out


def _mask(cfg: dict[str, Any]) -> dict[str, Any]:
    return {k: (MASK if k in SECRET_FIELDS and v else v) for k, v in cfg.items()}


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
    changed = [f for f in ("name", "min_severity", "events", "enabled") if getattr(body, f) not in (None, getattr(c, f))]
    if body.config is not None:
        old = _decrypt_config(c)
        new = _clean_config(c.kind, body.config, old)
        changed += [f for f in CHANNEL_KINDS[c.kind]["fields"] if new.get(f) != old.get(f)]
        c.config_enc = encrypt_config(c.kind, new)
    for f in ("name", "min_severity", "enabled"):
        v = getattr(body, f)
        if v is not None:
            setattr(c, f, v)
    if body.events is not None:
        c.events = [e for e in body.events if e == "*" or e in EVENTS] or ["*"]
    audit(db, p.username, "notify.channel_updated", c.name, "changed: " + (", ".join(changed) or "nothing"), ip=p.ip)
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
    values = all_settings(db)
    return {"values": values, "defaults": DEFAULTS, "realtime": realtime.status(), "window_opens": window_opens(values["maintenance_window"]),
            "honeypot_ports": honeypot.status(), "ssh_honeypot": ssh_honeypot.status(), "search_engines": crawlers.status(db)}


@router.get("/system/posture")
def system_posture(request: Request, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    """NovaShield's own security: who can reach it, how users sign in, where the key is, how much access it holds."""
    from .. import posture

    from ..auth import proxied_untrusted, request_scheme

    items = posture.evaluate(db, request_scheme(request), p.ip or "", proxied_untrusted(request))
    from .. import webserver

    for places in (webserver.connections, webserver.requests):  # the limits of the web server cut somebody off
        if (r := places.refused)["count"]:
            items.append({"id": f"NS-WEB-{places.what}", "title": f"A client had too many {places.what} at once", "status": "info", "link": "",
                          "detail": f"{r['count']} {places.what} refused or ended since NovaShield started, the last from {r['client']} at "
                                    f"{datetime.fromtimestamp(r['last'], timezone.utc):%Y-%m-%d %H:%M} UTC (one address may have "
                                    f"{places.per_client} at the same time).",
                          "fix": "If this is your reverse proxy, name it in NOVASHIELD_TRUSTED_PROXIES. Otherwise look for a program there "
                                 "that opens too many connections."})
    worst = "fail" if any(i["status"] == "fail" for i in items) else "warn" if any(i["status"] == "warn" for i in items) else "pass"
    return {"items": items, "status": worst, "your_ip": p.ip}


@router.get("/metrics")
def prometheus_metrics(p: Principal = Depends(require("viewer")), db: Session = Depends(get_db)):
    """Prometheus text format - scrape it with an API token (a read-only one is enough)."""
    from .. import metrics

    return PlainTextResponse(metrics.render(db), media_type="text/plain; version=0.0.4")


@router.put("/settings")
async def put_settings(values: dict[str, Any], request: Request, p: Principal = Depends(require("admin")),
                       db: Session = Depends(get_db)):
    if values.get("shield_mode") not in (None, "off", "monitor", "protect"):
        raise HTTPException(400, "shield_mode must be off, monitor or protect")
    if "admin_networks" in values:
        from ..main import admin_nets, ip_allowed

        nets = [net_obj(n) for n in _clean_nets(values["admin_networks"], "admin network", 8, 16)]
        from ..auth import is_local, proxied_untrusted

        if nets and not ip_allowed(p.ip or "", nets, local=is_local(request)):
            hint = (" NovaShield sees the address of a proxy whose headers it does not trust - set "
                    "NOVASHIELD_TRUSTED_PROXIES to the proxy's address." if proxied_untrusted(request) else "")
            raise HTTPException(400, f"your current address {p.ip} is not in these networks - saving would lock you out.{hint}")
        values["admin_networks"] = [str(n) for n in nets]
        admin_nets.__dict__["t"] = 0  # apply at once
    if "waf_policy" in values:
        from ..remediation import playbooks as pbs

        try:
            values["waf_policy"] = pbs.waf_policy_clean(values["waf_policy"] if isinstance(values["waf_policy"], dict) else {})
        except pbs.PlaybookError as exc:
            raise HTTPException(400, f"WAF policy: {exc}") from exc
    if "shield_allowlist" in values:
        values["shield_allowlist"] = _clean_nets(values["shield_allowlist"], "allowlist entry", 8, 16)
    if "discovery_networks" in values:
        values["discovery_networks"] = _clean_nets(values["discovery_networks"], "network")
    if "honeypot_ssh_port" in values:
        try:
            values["honeypot_ssh_port"] = int(values["honeypot_ssh_port"] or 0)
        except (TypeError, ValueError) as exc:
            raise HTTPException(400, "SSH honeypot port must be a number") from exc
        if not 0 <= values["honeypot_ssh_port"] < 65536:
            raise HTTPException(400, "SSH honeypot port must be 0-65535")
    if "honeypot_ports" in values:
        try:
            values["honeypot_ports"] = sorted({int(x) for x in values["honeypot_ports"] if 0 < int(x) < 65536})
        except (TypeError, ValueError) as exc:
            raise HTTPException(400, "honeypot ports must be numbers") from exc
    # the page sends all its fields: what an older version stored stays valid until it is changed
    if "maintenance_window" in values and values["maintenance_window"] != all_settings(db)["maintenance_window"]:
        if not window_opens(values["maintenance_window"]):
            raise HTTPException(400, "the maintenance window must be two different times like 02:00-05:00")
    password = values.pop("confirm_password", None)
    if "backup_keep" in values or "backup_auto" in values:
        now = all_settings(db)
        try:
            keep = int(values.get("backup_keep", now["backup_keep"]) or 0)
        except (TypeError, ValueError) as exc:
            raise HTTPException(400, "the number of snapshots to keep must be a number") from exc
        if "backup_keep" in values and not 1 <= keep <= 365:
            raise HTTPException(400, "keep between 1 and 365 snapshots")
        if keep < int(now["backup_keep"] or 0) or (now["backup_auto"] and not values.get("backup_auto", True)):
            await run_in_threadpool(step_up, db, request, p, password)  # older snapshots get deleted / no new ones
    if any(k.startswith("traps_") for k in values):
        from .trap_routes import clean_settings

        clean_settings(values)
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
    for what, name in (("disk", "disk"), ("cpu", "CPU"), ("mem", "memory"), ("swap", "swap"), ("load", "load")):
        pair = f"health_{what}_warn", f"health_{what}_crit"
        if changed.keys() & set(pair) and out[pair[1]] < out[pair[0]]:
            raise HTTPException(400, f"the critical level for {name} must not be below the warning level")
    if changed.get("public_url") and not out["public_url"].startswith(("https://", "http://")):
        raise HTTPException(400, "the public URL must begin with https:// or http://")
    audit(db, p.username, "settings.updated", ", ".join(changed), json.dumps(changed)[:2000], ip=p.ip)
    db.commit()
    if "honeypot_ports" in changed:
        await honeypot.reconfigure(out["honeypot_ports"])
    if "honeypot_tarpit" in changed:
        honeypot.set_tarpit(out["honeypot_tarpit"])
    if changed.keys() & {"honeypot_ssh_port", "honeypot_ssh_shell", "honeypot_ssh_ai", "honeypot_ssh_endless", "honeypot_ssh_typos",
                         "honeypot_ssh_slow", "honeypot_ssh_network", "honeypot_ssh_downloads"}:
        from ..config import get_settings as _cfg

        if not _cfg().demo_mode:
            await ssh_honeypot.reconfigure(out["honeypot_ssh_port"], out["honeypot_ssh_shell"], out["honeypot_ssh_ai"], honeyworld.options(out))
    if "realtime_enabled" in changed:
        realtime.reconcile()
    if any(k.startswith("shield_") for k in changed):
        realtime.broadcast_block([])
    synced = {}
    if "shield_allowlist" in changed:
        from .. import allowsync

        synced = allowsync.reapply(p.username)
    return {"values": out, **({"allowlist_sync": synced} if synced else {})}


@router.get("/audit")
def audit_log(limit: int = 300, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    rows = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(max(1, min(limit, 5000))).all()
    return [{**model_dict(a, ["id", "ts", "actor", "action", "target", "ip"]), "detail": _audit_detail(a)} for a in rows]


# =========================================================================== backups & updates


class BackupIn(BaseModel):
    passphrase: str = Field(min_length=12, max_length=512)
    include_key: bool = True
    password: str | None = Field(default=None, max_length=256)  # the admin's own password (needed with the vault key)


@router.get("/backup")
def backup_info(p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    from .. import backup as bk

    s = all_settings(db)
    return {"auto": s.get("backup_auto"), "keep": s.get("backup_keep"), "snapshots": bk.list_backups(), "error": bk.state(db, "backup_state").get("error", "")}


@router.post("/backup/create")
def backup_create(body: BackupIn, request: Request, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    from .. import backup as bk
    import time as _t

    if body.include_key:  # the vault key decrypts every stored secret: never with just a session or an API token
        step_up(db, request, p, body.password)

    try:
        f = bk.create_backup(body.passphrase, body.include_key)
    except bk.BackupError as exc:
        raise HTTPException(400, str(exc)) from exc
    except (OSError, sqlite3.Error) as exc:
        raise HTTPException(507, f"the backup could not be made ({getattr(exc, 'strerror', None) or exc}). It needs free space in the data directory "
                                 "for a copy of the database and for the backup itself.") from exc
    size = f.seek(0, 2)
    f.seek(0)
    audit(db, p.username, "backup.created", f"{size} bytes", f"include_key={body.include_key}", ip=p.ip)
    name = f"novashield-{_t.strftime('%Y%m%d-%H%M%S')}.nsbackup"
    return StreamingResponse(iter(lambda: f.read(bk.PIECE), b""), media_type="application/octet-stream", background=BackgroundTask(f.close),
                             headers={"Content-Disposition": f'attachment; filename="{name}"', "Content-Length": str(size)})


@router.get("/backup/snapshots/{name}")
def backup_snapshot(name: str, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    import re as _re

    from ..config import get_settings as _gs

    if not _re.match(r"^[A-Za-z0-9._-]+\.(nssnap|db)$", name) or name.startswith("."):
        raise HTTPException(400, "invalid name")
    path = _gs().data_dir / "backups" / name
    if not path.is_file():
        raise HTTPException(404, "not found")
    audit(db, p.username, "backup.downloaded", name, ip=p.ip)
    return FileResponse(path, media_type="application/octet-stream", filename=name)


class SnapshotRestoreIn(BaseModel):
    password: str | None = Field(default=None, max_length=256)


@router.post("/backup/snapshots/{name}/restore")
async def backup_snapshot_restore(name: str, body: SnapshotRestoreIn, request: Request, p: Principal = Depends(require("admin")),
                                  db: Session = Depends(get_db)):
    """Go back to a local snapshot (it replaces everything: the admin's password is needed)."""
    from .. import backup as bk

    await run_in_threadpool(step_up, db, request, p, body.password)
    try:
        info = await run_in_threadpool(bk.stage_snapshot, name, p.username, p.ip or "")
    except bk.BackupError as exc:
        raise HTTPException(400, str(exc)) from exc
    audit(db, p.username, "backup.restore_staged", name, "local snapshot", ip=p.ip)
    db.commit()
    import asyncio as _a
    import os as _os

    _a.get_running_loop().call_later(1.5, _os._exit, 3)  # the container restart policy brings NovaShield back
    return {"ok": True, **info, "note": "Restore staged - NovaShield restarts now and comes back with the snapshot's data. Then everybody signs in again, with the password of that time."}


@router.get("/backup/offsite")
def offsite_get(p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    from .. import offsite

    return offsite.public_config(offsite.get_config(db))


@router.put("/backup/offsite")
def offsite_put(values: dict[str, Any], request: Request, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    from .. import offsite
    from ..notify import notify

    password = values.pop("confirm_password", None)
    before = offsite.get_config(db)
    changed = offsite.target_changed(before, values)
    try:
        schedule = offsite.schedule_change(before, values)
        if changed or schedule:  # where a copy of everything goes and how many stay: never with just a session or an API token
            step_up(db, request, p, password)
        cfg = offsite.save_config(db, values)
    except (offsite.OffsiteError, ValueError, TypeError) as exc:
        raise HTTPException(400, str(exc)) from exc
    audit(db, p.username, "backup.offsite_config", cfg.get("endpoint", ""),
          f"bucket={cfg.get('bucket')} include_key={cfg.get('include_key')} enabled={cfg.get('enabled')} "
          f"keep={cfg.get('keep')} every={cfg.get('interval_hours')}h" + (f"; {schedule}" if schedule else ""), ip=p.ip)
    db.commit()
    if changed:
        notify("backup", "high", "Off-site backup target changed",
               f"{p.username} set the off-site backup to {cfg.get('endpoint')} / {cfg.get('bucket')}"
               f"{' (including the vault key)' if cfg.get('include_key') else ''}{'; ' + schedule if schedule else ''}. If this was not you, change it back and "
               "check who has admin access.", dedup_key=f"offsite-target:{cfg.get('endpoint')}:{cfg.get('bucket')}",
               link_path="/#/settings/backup")
    elif schedule:
        notify("backup", "medium", "Off-site backup schedule changed", f"{p.username}: {schedule}. If this was not you, change it "
               "back and check who has admin access.", dedup_key=f"offsite-schedule:{schedule}", link_path="/#/settings/backup")
    return offsite.public_config(cfg)


@router.post("/backup/offsite/test")
async def offsite_test(p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    from .. import offsite

    cfg = offsite.get_config(db)
    db.close()
    if not (cfg.get("endpoint") and cfg.get("bucket") and cfg.get("secret_access_key_enc")):
        raise HTTPException(400, "save endpoint, bucket and keys first")
    return await offsite.test(cfg)


class OffsiteRunIn(BaseModel):
    clean_up: bool = False
    confirm_password: str | None = Field(default=None, max_length=256)


@router.post("/backup/offsite/run")
async def offsite_run(request: Request, body: OffsiteRunIn | None = None, p: Principal = Depends(require("admin")),
                      db: Session = Depends(get_db)):
    """Upload a backup now. `clean_up` also deletes the outdated copies, as the automatic upload does (needs the password)."""
    from .. import offsite

    clean_up = body is not None and body.clean_up
    if clean_up:
        await run_in_threadpool(step_up, db, request, p, body.confirm_password)
    audit(db, p.username, "backup.offsite_run", "", "with deleting outdated copies" if clean_up else "", ip=p.ip)
    db.commit()
    db.close()
    try:
        return await offsite.upload(by_hand=True, clean_up=clean_up)
    except offsite.OffsiteError as exc:
        raise HTTPException(400, str(exc)) from exc


def _header(request: Request, name: str) -> str:
    """What somebody typed: a header holds only some characters, so the interface sends it percent-encoded as <name>-Enc."""
    return unquote(request.headers.get(f"{name}-enc", "")) or request.headers.get(name, "")


@router.post("/backup/restore")
async def backup_restore(request: Request, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    from .. import backup as bk
    from ..config import get_settings as _gs

    await run_in_threadpool(step_up, db, request, p, _header(request, "x-novashield-password") or None)  # replaces everything
    try:
        with tempfile.TemporaryFile(dir=_gs().data_dir) as f:
            async for piece in request.stream():  # (its size: main.BodyLimit)
                await run_in_threadpool(f.write, piece)
            f.seek(0)
            manifest = await run_in_threadpool(bk.stage_restore, f, _header(request, "x-backup-passphrase"), _header(request, "x-backup-vault-key"),
                                               p.username, p.ip or "")
    except bk.BackupError as exc:
        raise HTTPException(400, str(exc)) from exc
    except OSError as exc:
        raise HTTPException(507, f"the backup could not be stored ({exc.strerror or exc}) - nothing was changed") from exc
    audit(db, p.username, "backup.restore_staged", manifest.get("created", ""), str(manifest), ip=p.ip)
    db.commit()
    import asyncio as _a
    import os as _os

    _a.get_running_loop().call_later(1.5, _os._exit, 3)  # the container restart policy brings NovaShield back
    note = "Restore staged - NovaShield restarts now and comes back with the restored data. Then everybody signs in again, with the password of that time."
    if manifest.get("new_certificate"):
        note += " From then on NovaShield uses the certificate of the backup: reload this page in a minute and accept that certificate in your browser."
    return {"ok": True, "manifest": manifest, "note": note}


@router.post("/updates/check")
async def updates_check(p: Principal = Depends(require("admin"))):
    from .. import updates

    return await updates.check()
