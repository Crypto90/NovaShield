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
MAX_FETCH = 1500  # records asked for in one scan; the next one goes on with the rest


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


YEAR = re.compile(r"(?<!\d)((?:19|20)\d\d)[-:](\d+)")


def _age(vid: str) -> tuple[int, int]:
    """To sort the ids of any database, the newest first."""
    m = YEAR.search(vid)
    return (-int(m[1]), -int(m[2])) if m else (0, 0)


def _short(rec: dict[str, Any]) -> dict[str, Any]:
    """What NovaShield reads of a record. One about a kernel names every version and binary package of every release: some hundred kilobytes."""
    part = lambda a, k, names: {n: v for n, v in (a.get(k) or {}).items() if n in names}  # noqa: E731
    return {**{k: rec[k] for k in ("id", "aliases", "upstream", "severity") if k in rec},
            "summary": str(rec.get("summary") or rec.get("details") or "")[:500],
            "affected": [{"package": a.get("package") or {}, "ranges": a.get("ranges") or [], "ecosystem_specific": part(a, "ecosystem_specific", ("urgency", "severity")),
                          "database_specific": part(a, "database_specific", ("severity",))} for a in rec.get("affected") or []]}


async def _fetch_detail(client: httpx.AsyncClient, vid: str, eco_base: str) -> dict[str, Any] | None:
    """None: no answer. {}: there is no such record (any more)."""
    gone = 0
    for url in (f"{OSV_API}/vulns/{vid}", f"{OSV_BUCKET}/{eco_base}/{vid}.json"):
        try:
            r = await client.get(url)
            if r.status_code == 200:
                return _short(r.json())
            gone += r.status_code == 404
        except (httpx.HTTPError, ValueError, AttributeError, TypeError):
            continue
    return {} if gone == 2 else None


async def _ask(client: httpx.AsyncClient, packages: dict[str, str], ecosystem: str) -> dict[str, list[str]]:
    """Package -> ids of what is known about its version. An answer with many of them comes in pages."""
    found: dict[str, list[str]] = {}
    queries = [{"package": {"name": n, "ecosystem": ecosystem}, "version": packages[n]} for n in sorted(packages)]
    pages = 0
    while queries:
        chunk, queries, pages = queries[:500], queries[500:], pages + 1
        if pages > 500:
            raise ValueError("the answer of OSV.dev does not end")
        r = await client.post(f"{OSV_API}/querybatch", json={"queries": chunk})
        r.raise_for_status()
        for q, res in zip(chunk, r.json().get("results", [])):
            res = res or {}
            found.setdefault(q["package"]["name"], []).extend(v["id"] for v in res.get("vulns") or [])
            token = res.get("next_page_token")
            if token and token != q.get("page_token"):
                queries.append({**q, "page_token": token})
    # prefer CVE-level records over advisories bundling several CVEs
    return {n: [v for v in vids if CVE_LEVEL.match(v)] or vids for n, vids in found.items() if vids}


async def lookup(packages: dict[str, str], ecosystem: str, client: httpx.AsyncClient | None = None) -> tuple[list[dict[str, Any]], int]:
    """Vulnerability matches for installed packages (deduplicated, noise filtered; what has a fix first, then the most severe and the
    newest), and how many records could not be read yet."""
    own = client is None
    client = client or Client(limit=32 * MIB, timeout=30, headers={"User-Agent": "NovaShield", "Accept-Encoding": "gzip"})
    try:
        ids_by_pkg = await _ask(client, packages, ecosystem)
        turn: dict[str, int] = {}  # the newest of every package first, then the second ...: thousands of a kernel do not push out the others
        for vids in ids_by_pkg.values():
            for i, vid in enumerate(sorted(vids, key=_age)):
                turn[vid] = min(i, turn.get(vid, i))
        wanted = sorted(turn, key=lambda v: (turn[v], _age(v), v))
        details: dict[str, dict[str, Any]] = {}
        older: set[str] = set()
        cutoff = utcnow() - timedelta(days=CACHE_DAYS)
        with session_scope() as db:
            for i in range(0, len(wanted), 500):
                for vid, data, at in db.query(VulnCache.vuln_id, VulnCache.data, VulnCache.fetched_at).filter(VulnCache.vuln_id.in_(wanted[i:i + 500])):
                    details[vid] = _short(data)
                    if at < cutoff:
                        older.add(vid)
        # what is not known at all comes before what is only not new any more
        missing = sorted((v for v in wanted if v not in details or v in older), key=lambda v: v in older)[:MAX_FETCH]
        eco_base = ecosystem.split(":")[0]
        sem = asyncio.Semaphore(12)
        fetched: dict[str, dict[str, Any] | None] = {}

        async def get(vid: str) -> None:
            async with sem:
                fetched[vid] = await _fetch_detail(client, vid, eco_base)

        await asyncio.gather(*(get(v) for v in missing))
        if missing:
            with session_scope() as db:
                for vid, rec in fetched.items():
                    if rec:
                        db.merge(VulnCache(vuln_id=vid, data=rec, fetched_at=utcnow()))
        details.update({vid: rec for vid, rec in fetched.items() if rec})  # one that could not be fetched again: what is known of it, not nothing
        unread = sum(1 for v in wanted if v not in details and fetched.get(v) != {})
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
                    "summary": rec["summary"],
                })
        level = ("critical", "high", "medium", "low")
        matches.sort(key=lambda m: (not m["fixed_version"], level.index(m["severity"]) if m["severity"] in level else 4, _age(m["vuln_id"])))
        return matches, unread
    finally:
        if own:
            await client.aclose()
