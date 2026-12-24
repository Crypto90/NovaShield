# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""IP -> country / autonomous system lookups from the free iptoasn.com dataset (public domain).

The dataset (~7 MB gzip) is downloaded into the data directory and refreshed weekly. It is held in
compact arrays (~10 MB RAM) and answers lookups with a binary search. Countries are the AS
registration country - good enough for "where do my attackers come from" and for network blocks,
not for street-level geolocation.
"""
from __future__ import annotations

import asyncio
import gzip
import ipaddress
import logging
import time
from array import array
from bisect import bisect_right
from itertools import islice
from pathlib import Path
from typing import Any, Iterable

from .config import get_settings
from .netutil import MIB, Client

log = logging.getLogger("novashield.geo")

URL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
MAX_AGE = 7 * 86400
MAX_FILE, MAX_LINES, MAX_LINE = 64 * MIB, 5_000_000, 4096  # far above the real dataset (about 7 MB)
DOWNLOAD_S = 900
_lock = asyncio.Lock()


class GeoDB:
    def __init__(self) -> None:
        self.v4s, self.v4e, self.v4i = array("I"), array("I"), array("I")
        self.v6s, self.v6e, self.v6i = array("Q"), array("Q"), array("I")
        self.meta: list[tuple[int, str, str]] = []  # (asn, country, name)
        self.loaded_at = 0.0
        self.source_mtime = 0.0

    def __len__(self) -> int:
        return len(self.v4s) + len(self.v6s)

    @classmethod
    def parse(cls, lines: Iterable[str]) -> "GeoDB":
        db = cls()
        index: dict[tuple[int, str, str], int] = {}
        for line in lines:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 5:
                continue
            try:
                asn = int(parts[2])
            except ValueError:
                continue
            if asn == 0:  # "Not routed"
                continue
            key = (asn, parts[3][:2].upper(), parts[4][:120])
            mi = index.get(key)
            if mi is None:
                mi = index[key] = len(db.meta)
                db.meta.append(key)
            try:
                a, b = ipaddress.ip_address(parts[0]), ipaddress.ip_address(parts[1])
            except ValueError:
                continue
            if a.version == 4:
                db.v4s.append(int(a)); db.v4e.append(int(b)); db.v4i.append(mi)
            else:
                db.v6s.append(int(a) >> 64); db.v6e.append(int(b) >> 64); db.v6i.append(mi)
        db._sort()
        db.loaded_at = time.time()
        return db

    def _sort(self) -> None:
        for s, e, i in ((self.v4s, self.v4e, self.v4i), (self.v6s, self.v6e, self.v6i)):
            if all(s[k] <= s[k + 1] for k in range(len(s) - 1)):
                continue
            order = sorted(range(len(s)), key=s.__getitem__)
            s[:], e[:], i[:] = (array(s.typecode, (s[k] for k in order)), array(e.typecode, (e[k] for k in order)),
                                array(i.typecode, (i[k] for k in order)))

    def lookup(self, ip: str) -> dict[str, Any] | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.version == 4:
            n, s, e, ix = int(addr), self.v4s, self.v4e, self.v4i
        else:
            if addr.ipv4_mapped:
                return self.lookup(str(addr.ipv4_mapped))
            n, s, e, ix = int(addr) >> 64, self.v6s, self.v6e, self.v6i
        k = bisect_right(s, n) - 1
        if k < 0 or n > e[k]:
            return None
        asn, cc, name = self.meta[ix[k]]
        return {"asn": asn, "country": cc if cc not in ("NONE", "") else "", "as_name": name}

    def prefixes(self, asn: int | None = None, country: str | None = None, limit: int = 60000) -> list[str]:
        """CIDRs announced by an AS or registered to a country (collapsed)."""
        country = (country or "").upper()
        want = {i for i, (a, cc, _) in enumerate(self.meta) if (asn is not None and a == asn) or (country and cc == country)}
        v4: list[ipaddress.IPv4Network] = []
        v6: list[ipaddress.IPv6Network] = []
        for k in range(len(self.v4s)):
            if self.v4i[k] in want:
                v4 += ipaddress.summarize_address_range(ipaddress.IPv4Address(self.v4s[k]), ipaddress.IPv4Address(self.v4e[k]))
        for k in range(len(self.v6s)):
            if self.v6i[k] in want:
                lo = ipaddress.IPv6Address(self.v6s[k] << 64)
                hi = ipaddress.IPv6Address((self.v6e[k] << 64) | (2**64 - 1))
                v6 += ipaddress.summarize_address_range(lo, hi)
        out = [str(n) for n in ipaddress.collapse_addresses(v4)] + [str(n) for n in ipaddress.collapse_addresses(v6)]
        return out[:limit]

    def as_name(self, asn: int) -> str:
        return next((n for a, _, n in self.meta if a == asn), "")


_db: GeoDB | None = None


def path() -> Path:
    return get_settings().data_dir / "geo" / "ip2asn-combined.tsv.gz"


def get() -> GeoDB | None:
    return _db


def lookup(ip: str) -> dict[str, Any] | None:
    return _db.lookup(ip) if _db else None


def status() -> dict[str, Any]:
    p = path()
    return {"loaded": bool(_db), "ranges": len(_db) if _db else 0,
            "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(p.stat().st_mtime)) if p.exists() else None}


def _load_file(p: Path) -> GeoDB:
    with gzip.open(p, "rt", encoding="utf-8", errors="replace") as fh:
        db = GeoDB.parse(islice(iter(lambda: fh.readline(MAX_LINE), ""), MAX_LINES))
    db.source_mtime = p.stat().st_mtime
    return db


def load_local() -> bool:
    global _db
    p = path()
    if not p.exists():
        return False
    try:
        _db = _load_file(p)
        log.info("GeoIP/ASN database loaded: %s ranges", len(_db))
        return True
    except Exception as exc:  # noqa: BLE001
        log.warning("GeoIP/ASN database unreadable (%s) - it will be downloaded again", exc)
        return False


async def refresh(force: bool = False) -> dict[str, Any]:
    """Download the dataset if missing or older than a week, then (re)load it."""
    global _db
    async with _lock:
        p = path()
        if not force and p.exists() and time.time() - p.stat().st_mtime < MAX_AGE:
            if _db is None or _db.source_mtime != p.stat().st_mtime:
                _db = await asyncio.to_thread(_load_file, p)
            return status()
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".part")
        try:
            async with Client(limit=MAX_FILE, total=DOWNLOAD_S, timeout=120, follow_redirects=True, headers={"User-Agent": "NovaShield"}) as c:
                async with c.stream("GET", URL) as r:
                    r.raise_for_status()
                    with tmp.open("wb") as fh:
                        async for chunk in r.aiter_bytes(1 << 16):
                            fh.write(chunk)
            new = await asyncio.to_thread(_load_file, tmp)
            if len(new) < 1000:
                raise RuntimeError("downloaded GeoIP/ASN dataset looks truncated")
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        tmp.replace(p)
        new.source_mtime = p.stat().st_mtime
        _db = new
        log.info("GeoIP/ASN database updated: %s ranges", len(_db))
        return status()


def enrich(db_session, limit: int = 5000) -> int:
    """Fill country/ASN on threat IPs that do not have it yet."""
    if not _db:
        return 0
    from .models import ThreatIP

    n = 0
    for t in db_session.query(ThreatIP).filter(ThreatIP.asn.is_(None)).limit(limit).all():
        info = _db.lookup(t.ip.split("/")[0])
        t.asn = info["asn"] if info else 0
        t.country = info["country"] if info else ""
        t.as_name = info["as_name"][:128] if info else ""
        n += 1
    return n
