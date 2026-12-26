# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""CVE matching of installed distro packages via the OSV.dev database."""
from __future__ import annotations

import asyncio
import logging
import math
import re
from datetime import timedelta
from typing import Any

import httpx

from ..db import session_scope
from ..models import VulnCache, utcnow
from ..netutil import MIB, Client

log = logging.getLogger("novashield.vulns")

OSV_API = "https://api.osv.dev/v1"
OSV_BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
CACHE_DAYS = 3
MAX_DETAILS = 1500


def ecosystem_for(os_facts: dict[str, str]) -> str | None:
    os_id = (os_facts.get("id") or "").lower()
    ver = os_facts.get("version_id") or ""
    if not ver:
        return None
    if os_id == "debian":
        return f"Debian:{ver.split('.')[0]}"
    if os_id == "ubuntu":
        major, _, minor = ver.partition(".")
        lts = minor == "04" and major.isdigit() and int(major) % 2 == 0
        return f"Ubuntu:{ver}:LTS" if lts else f"Ubuntu:{ver}"
    if os_id == "alpine":
        return "Alpine:v" + ".".join(ver.split(".")[:2])
    if os_id == "rocky":
        return f"Rocky Linux:{ver.split('.')[0]}"
    if os_id == "almalinux":
        return f"AlmaLinux:{ver.split('.')[0]}"
    return None


# --------------------------------------------------------------------------- CVSS v3 base score

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    try:
        parts = dict(p.split(":", 1) for p in vector.split("/")[1:])
        scope_changed = parts["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[parts["PR"]]
        iss = 1 - (1 - _CIA[parts["C"]]) * (1 - _CIA[parts["I"]]) * (1 - _CIA[parts["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
        expl = 8.22 * _AV[parts["AV"]] * _AC[parts["AC"]] * pr * _UI[parts["UI"]]
        if impact <= 0:
            return 0.0
        if scope_changed:
            return _roundup(min(1.08 * (impact + expl), 10))
        return _roundup(min(impact + expl, 10))
    except (KeyError, ValueError, IndexError):
        return None


def severity_from_score(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "unknown"


DISTRO_PRIORITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "negligible": "low",
                   "important": "high", "moderate": "medium", "unimportant": "ignore"}


def classify(record: dict[str, Any], affected: dict[str, Any] | None) -> tuple[str, float | None]:
    """Return (severity, cvss) for an OSV record, preferring distro-specific ratings."""
    cvss = None
    distro = None
    for s in record.get("severity", []) or []:
        t, val = s.get("type", ""), str(s.get("score", ""))
        if t == "CVSS_V3" and val.startswith("CVSS:3"):
            cvss = max(cvss or 0, cvss3_score(val) or 0) or cvss
        elif t.lower() == "ubuntu":
            distro = DISTRO_PRIORITY.get(val.lower())
    if affected:
        es = affected.get("ecosystem_specific") or {}
        urg = str(es.get("urgency", "")).lower().strip("*").strip()
        if urg in DISTRO_PRIORITY:
            distro = DISTRO_PRIORITY[urg]
        sev = str(es.get("severity", "") or (affected.get("database_specific") or {}).get("severity", "")).lower()
        if sev in DISTRO_PRIORITY:
            distro = DISTRO_PRIORITY[sev]
    if distro:
        return distro, cvss
    if cvss:
        return severity_from_score(cvss), cvss
    return "medium", None


CVE_LEVEL = re.compile(r"^(CVE-|DEBIAN-CVE-|UBUNTU-CVE-|ALPINE-CVE-)")


async def _fetch_detail(client: httpx.AsyncClient, vid: str, eco_base: str) -> dict[str, Any] | None:
    for url in (f"{OSV_API}/vulns/{vid}", f"{OSV_BUCKET}/{eco_base}/{vid}.json"):
        try:
            r = await client.get(url)
            if r.status_code == 200:
                return r.json()
        except (httpx.HTTPError, ValueError):
            continue
    return None


async def lookup(packages: dict[str, str], ecosystem: str, client: httpx.AsyncClient | None = None) -> list[dict[str, Any]]:
    """Return vulnerability matches for installed packages (deduplicated, noise filtered)."""
    own = client is None
    client = client or Client(limit=32 * MIB, timeout=30, headers={"User-Agent": "NovaShield", "Accept-Encoding": "gzip"})
    try:
        names = sorted(packages)
        ids_by_pkg: dict[str, list[str]] = {}
        for i in range(0, len(names), 500):
            chunk = names[i : i + 500]
            body = {"queries": [{"package": {"name": n, "ecosystem": ecosystem}, "version": packages[n]} for n in chunk]}
            r = await client.post(f"{OSV_API}/querybatch", json=body)
            r.raise_for_status()
            for name, res in zip(chunk, r.json().get("results", [])):
                vids = [v["id"] for v in (res or {}).get("vulns", []) or []]
                if vids:
                    # prefer CVE-level records over advisories bundling several CVEs
                    cve_level = [v for v in vids if CVE_LEVEL.match(v)]
                    ids_by_pkg[name] = cve_level or vids
        wanted = sorted({v for vs in ids_by_pkg.values() for v in vs})[:MAX_DETAILS]
        details: dict[str, dict[str, Any]] = {}
        older: dict[str, dict[str, Any]] = {}
        cutoff = utcnow() - timedelta(days=CACHE_DAYS)
        with session_scope() as db:
            for row in db.query(VulnCache).filter(VulnCache.vuln_id.in_(wanted)).all():
                (details if row.fetched_at >= cutoff else older)[row.vuln_id] = row.data
        missing = [v for v in wanted if v not in details]
        eco_base = ecosystem.split(":")[0]
        sem = asyncio.Semaphore(12)

        async def get(vid: str) -> None:
            async with sem:
                d = await _fetch_detail(client, vid, eco_base)
                if d:
                    details[vid] = d

        await asyncio.gather(*(get(v) for v in missing))
        if missing:
            with session_scope() as db:
                for vid in missing:
                    if vid in details:
                        db.merge(VulnCache(vuln_id=vid, data=details[vid], fetched_at=utcnow()))
        details = {**older, **details}  # a record that could not be fetched again: what is known of it, not nothing
        matches: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for pkg, vids in ids_by_pkg.items():
            for vid in vids:
                rec = details.get(vid)
                if not rec:
                    continue
                affected = next((a for a in rec.get("affected", []) if a.get("package", {}).get("ecosystem") == ecosystem
                                 and a.get("package", {}).get("name") == pkg), None)
                sev, cvss = classify(rec, affected)
                if sev == "ignore":
                    continue
                fixed = ""
                for rng in (affected or {}).get("ranges", []) or []:
                    for ev in rng.get("events", []):
                        if "fixed" in ev:
                            fixed = ev["fixed"]
                aliases = sorted({a for a in (rec.get("aliases") or []) + (rec.get("upstream") or []) if a.startswith("CVE-")})
                primary = aliases[0] if len(aliases) == 1 and CVE_LEVEL.match(vid) else vid
                key = (pkg, primary)
                if key in seen:
                    continue
                seen.add(key)
                matches.append({
                    "package": pkg, "installed_version": packages[pkg], "fixed_version": fixed, "vuln_id": primary,
                    "aliases": aliases, "severity": sev, "cvss": cvss,
                    "summary": (rec.get("summary") or rec.get("details") or "")[:500],
                })
        return matches
    finally:
        if own:
            await client.aclose()
