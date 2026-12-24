# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""IP reputation (CrowdSec CTI, AbuseIPDB) and community reporting.

Lookups are cached on the threat entry and limited by a daily budget so free API plans are never
exhausted. A "malicious" verdict adds score to the attacker, so known-bad addresses are blocked
after fewer attempts. Reporting to AbuseIPDB (opt-in) sends only the attacker IP, attack
categories and a generic comment - never names or addresses of your own systems.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from collections import deque
from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy.orm import Session

from .crypto import get_vault
from .models import Setting, ThreatIP, utcnow
from .netutil import MIB, Client

log = logging.getLogger("novashield.intel")

DEFAULT_CONFIG: dict[str, Any] = {
    "abuseipdb_enabled": False,
    "abuseipdb_report": False,
    "crowdsec_enabled": False,
    "auto_lookup": True,  # look up attackers automatically once they reach 25 % of the block threshold
    "daily_budget": 200,  # total automatic lookups per day (manual lookups do not count)
    "boost": 0.5,  # malicious verdict adds boost x block threshold to the attacker score
    "geoip_enabled": True,
}
SECRETS = ("abuseipdb_key", "crowdsec_key")
ABUSE_URL = "https://api.abuseipdb.com/api/v2"
CROWDSEC_URL = "https://cti.api.crowdsec.net/v2/smoke"
# NovaShield event kind -> AbuseIPDB categories (https://www.abuseipdb.com/categories)
ABUSE_CATEGORIES = {
    "ssh_failed": [18, 22], "ssh_invalid_user": [18, 22], "ssh_preauth": [22, 14], "ssh_probe": [22, 14],
    "ssh_honeypot": [18, 22], "win_logon_failed": [18], "web_exploit": [21, 15], "web_injection": [21, 16],
    "web_scanner": [21, 19], "web_ai_crawler": [19], "web_404": [21], "web_flood": [4], "web_bruteforce": [18, 21],
    "honeypot": [14], "mail_auth": [18], "proxmox_auth": [18], "nextcloud_auth": [18, 21], "vaultwarden_auth": [18, 21],
    "homeassistant_auth": [18, 21],
    "trap_fetch": [21, 15], "trap_crawl": [19], "trap_use": [18, 15],
}
TRANSPORT: httpx.AsyncBaseTransport | None = None  # tests inject a mock transport
_budget = {"day": "", "used": 0}
_report_queue: deque[tuple[str, list[str], str]] = deque(maxlen=500)
_clear_queue: deque[str] = deque(maxlen=100)


# ------------------------------------------------------------------ configuration

def get_config(db: Session) -> dict[str, Any]:
    row = db.get(Setting, "intel")
    cfg = dict(DEFAULT_CONFIG)
    if row and isinstance(row.value, dict):
        cfg.update({k: v for k, v in row.value.items() if k in DEFAULT_CONFIG or k.endswith("_enc")})
    return cfg


def public_config(db: Session) -> dict[str, Any]:
    cfg = get_config(db)
    out = {k: v for k, v in cfg.items() if not k.endswith("_enc")}
    for s in SECRETS:
        out[f"{s}_set"] = bool(cfg.get(f"{s}_enc"))
    out["budget_used_today"] = _budget["used"] if _budget["day"] == time.strftime("%Y-%m-%d") else 0
    return out


def set_config(db: Session, values: dict[str, Any]) -> dict[str, Any]:
    cfg = get_config(db)
    for k, v in values.items():
        if k in SECRETS:
            if v:
                cfg[f"{k}_enc"] = get_vault().encrypt(str(v).strip(), f"intel:{k}")
            elif v == "":
                cfg.pop(f"{k}_enc", None)
        elif k in DEFAULT_CONFIG:
            default = DEFAULT_CONFIG[k]
            if isinstance(default, bool):
                cfg[k] = bool(v)
            elif isinstance(default, int):
                cfg[k] = max(0, min(100000, int(v)))
            elif isinstance(default, float):
                cfg[k] = max(0.0, min(5.0, float(v)))
        else:
            raise KeyError(k)
    row = db.get(Setting, "intel")
    if row is None:
        db.add(Setting(key="intel", value=cfg))
    else:
        row.value = cfg
    return public_config(db)


def _secret(cfg: dict[str, Any], name: str) -> str | None:
    enc = cfg.get(f"{name}_enc")
    return get_vault().decrypt(enc, f"intel:{name}") if enc else None


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# ------------------------------------------------------------------ providers

async def _abuseipdb(c: httpx.AsyncClient, key: str, ip: str) -> dict[str, Any]:
    r = await c.get(f"{ABUSE_URL}/check", params={"ipAddress": ip, "maxAgeInDays": 90},
                    headers={"Key": key, "Accept": "application/json"})
    if r.status_code == 429:
        raise RuntimeError("AbuseIPDB daily limit reached")
    if r.status_code in (401, 403):
        raise RuntimeError("AbuseIPDB rejected the API key")
    r.raise_for_status()
    d = r.json().get("data") or {}
    return {"score": int(d.get("abuseConfidenceScore") or 0), "reports": int(d.get("totalReports") or 0),
            "users": int(d.get("numDistinctUsers") or 0), "isp": d.get("isp") or "", "usage": d.get("usageType") or "",
            "domain": d.get("domain") or "", "tor": bool(d.get("isTor")), "country": d.get("countryCode") or "",
            "last_reported": d.get("lastReportedAt") or "", "whitelisted": bool(d.get("isWhitelisted"))}


async def _crowdsec(c: httpx.AsyncClient, key: str, ip: str) -> dict[str, Any]:
    r = await c.get(f"{CROWDSEC_URL}/{ip}", headers={"x-api-key": key, "Accept": "application/json"})
    if r.status_code == 404:
        return {"reputation": "unknown", "behaviors": [], "classifications": [], "score": 0, "noise": 0}
    if r.status_code == 429:
        raise RuntimeError("CrowdSec CTI quota reached")
    if r.status_code in (401, 403):
        raise RuntimeError("CrowdSec rejected the API key")
    r.raise_for_status()
    d = r.json()
    scores = ((d.get("scores") or {}).get("overall") or {})
    return {"reputation": d.get("reputation") or "unknown",
            "behaviors": [b.get("label") or b.get("name") for b in d.get("behaviors") or []][:8],
            "classifications": [x.get("label") or x.get("name") for x in ((d.get("classifications") or {}).get("classifications") or [])][:6],
            "score": scores.get("total", 0), "noise": d.get("background_noise_score") or 0,
            "as_name": d.get("as_name") or "", "country": ((d.get("location") or {}).get("country") or ""),
            "first_seen": ((d.get("history") or {}).get("first_seen") or ""), "last_seen": ((d.get("history") or {}).get("last_seen") or "")}


def verdict(rep: dict[str, Any]) -> str:
    a, cs = rep.get("abuseipdb") or {}, rep.get("crowdsec") or {}
    if a.get("whitelisted") or cs.get("reputation") in ("safe", "benign"):
        return "clean"
    if a.get("score", 0) >= 75 or cs.get("reputation") == "malicious":
        return "malicious"
    if a.get("score", 0) >= 25 or cs.get("reputation") in ("suspicious", "known"):
        return "suspicious"
    if a or cs.get("reputation") == "unknown":
        return "clean" if (a and a.get("reports", 0) == 0) else "unknown"
    return "unknown"


async def lookup(ip: str, cfg: dict[str, Any]) -> dict[str, Any]:
    """Query all configured providers. Errors are reported per provider, never raised."""
    out: dict[str, Any] = {"checked": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"), "errors": {}}
    jobs: dict[str, Any] = {}
    async with Client(limit=2 * MIB, total=30, timeout=15, transport=TRANSPORT, headers={"User-Agent": "NovaShield"}) as c:
        key = _secret(cfg, "abuseipdb_key")
        if cfg.get("abuseipdb_enabled") and key:
            jobs["abuseipdb"] = _abuseipdb(c, key, ip)
        key = _secret(cfg, "crowdsec_key")
        if cfg.get("crowdsec_enabled") and key:
            jobs["crowdsec"] = _crowdsec(c, key, ip)
        results = await asyncio.gather(*jobs.values(), return_exceptions=True)
    for name, res in zip(jobs, results):
        if isinstance(res, Exception):
            out["errors"][name] = str(res)[:200]
        else:
            out[name] = res
    out["verdict"] = verdict(out)
    return out


def configured(cfg: dict[str, Any]) -> bool:
    return bool((cfg.get("abuseipdb_enabled") and cfg.get("abuseipdb_key_enc")) or
                (cfg.get("crowdsec_enabled") and cfg.get("crowdsec_key_enc")))


def apply(db: Session, t: ThreatIP, rep: dict[str, Any], settings: dict[str, Any], cfg: dict[str, Any]) -> bool:
    """Store a lookup result on the threat entry; boost known-malicious attackers. Returns True if boosted."""
    from . import shield

    first = t.rep_verdict != "malicious"
    t.rep, t.rep_verdict, t.rep_checked = rep, rep.get("verdict", "unknown"), utcnow()
    if rep.get("verdict") == "malicious" and first and t.status == "observed":
        now = utcnow()
        half = float(settings.get("shield_score_decay_hours", 24) or 24)
        boost = float(cfg.get("boost", 0.5)) * float(settings.get("shield_threshold", 20) or 20)
        t.score = round(shield.decayed(t.score or 0, t.last_seen, now, half) + boost, 2)
        t.last_seen = now
        kinds = dict(t.kinds or {})
        kinds["bad_reputation"] = kinds.get("bad_reputation", 0) + 1
        t.kinds = kinds
        return True
    return False


def _take_budget(cfg: dict[str, Any]) -> bool:
    day = time.strftime("%Y-%m-%d")
    if _budget["day"] != day:
        _budget.update(day=day, used=0)
    if _budget["used"] >= int(cfg.get("daily_budget", 200)):
        return False
    _budget["used"] += 1
    return True


async def auto_lookups(max_per_run: int = 10) -> int:
    """Called by the scheduler: look up the most active unknown attackers within the daily budget."""
    from . import realtime, shield
    from .db import session_scope
    from .settings_store import all_settings

    with session_scope() as db:
        cfg = get_config(db)
        if not cfg.get("auto_lookup") or not configured(cfg):
            return 0
        settings = all_settings(db)
        threshold = float(settings.get("shield_threshold", 20) or 20)
        stale = utcnow() - timedelta(days=3)
        cands = [t.ip for t in db.query(ThreatIP).filter(ThreatIP.status == "observed", ThreatIP.score >= threshold * 0.25)
                 .order_by(ThreatIP.score.desc()).limit(200).all()
                 if is_public(t.ip) and (t.rep_checked is None or t.rep_checked < stale)][:max_per_run]
    done = 0
    for ip in cands:
        if not _take_budget(cfg):
            break
        rep = await lookup(ip, cfg)
        with session_scope() as db:
            settings = all_settings(db)
            t = db.query(ThreatIP).filter(ThreatIP.ip == ip).first()
            if t is None:
                continue
            boosted = apply(db, t, rep, settings, cfg)
            db.flush()
            newly = shield.evaluate(db, settings, [ip]) if boosted else []
        if newly:
            realtime.broadcast_block([x.ip for x in newly])
        done += 1
    return done


# ------------------------------------------------------------------ reporting (AbuseIPDB)

def queue_report(ip: str, kinds: dict[str, int], summary: str) -> None:
    if is_public(ip):
        _report_queue.append((ip, list(kinds), summary))


def queue_clear(ip: str) -> None:
    """Take back this NovaShield's reports of an address (it turned out to be NovaShield's own)."""
    if is_public(ip) and ip not in _clear_queue:
        _clear_queue.append(ip)


def report_categories(kinds: list[str]) -> list[int]:
    cats: list[int] = []
    for k in kinds:
        for c in ABUSE_CATEGORIES.get(k, []):
            if c not in cats:
                cats.append(c)
    return cats or [15]


async def flush_reports() -> int:
    from .db import session_scope

    if not _report_queue and not _clear_queue:
        return 0
    with session_scope() as db:
        cfg = get_config(db)
    key = _secret(cfg, "abuseipdb_key")
    if not (cfg.get("abuseipdb_enabled") and key):
        _report_queue.clear()
        _clear_queue.clear()
        return 0
    if not cfg.get("abuseipdb_report"):
        _report_queue.clear()
    sent = 0
    async with Client(limit=2 * MIB, total=30, timeout=15, transport=TRANSPORT, headers={"User-Agent": "NovaShield"}) as c:
        while _clear_queue:  # reports of addresses that turned out to be NovaShield's own
            ip = _clear_queue.popleft()
            try:
                r = await c.delete(f"{ABUSE_URL}/clear-address", params={"ipAddress": ip},
                                   headers={"Key": key, "Accept": "application/json"})
                log.info("AbuseIPDB: own reports of %s taken back (HTTP %s)", ip, r.status_code)
                if r.status_code < 300:
                    with session_scope() as db:
                        t = db.query(ThreatIP).filter(ThreatIP.ip == ip).first()
                        if t is not None:
                            t.reported_at = None
            except httpx.HTTPError as exc:
                log.warning("AbuseIPDB clear-address for %s failed: %s", ip, exc)
        while _report_queue:
            ip, kinds, summary = _report_queue.popleft()
            with session_scope() as db:
                t = db.query(ThreatIP).filter(ThreatIP.ip == ip).first()
                if t is not None and t.status != "blocked":
                    continue  # lifted in the meantime (false alarm, NovaShield's own address)
                if t is not None and t.reported_at and utcnow() - t.reported_at < timedelta(minutes=20):
                    continue
            try:
                r = await c.post(f"{ABUSE_URL}/report", headers={"Key": key, "Accept": "application/json"},
                                 data={"ip": ip, "categories": ",".join(map(str, report_categories(kinds))),
                                       "comment": f"NovaShield: {summary}"[:1000]})
            except httpx.HTTPError as exc:
                log.warning("AbuseIPDB report for %s failed: %s", ip, exc)
                continue
            if r.status_code == 429:
                log.info("AbuseIPDB report limit reached - retrying later")
                _report_queue.appendleft((ip, kinds, summary))
                break
            if r.status_code < 300:
                sent += 1
                with session_scope() as db:
                    t = db.query(ThreatIP).filter(ThreatIP.ip == ip).first()
                    if t is not None:
                        t.reported_at = utcnow()
    return sent
