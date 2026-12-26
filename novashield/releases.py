# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Operating system releases: which release is the newest, and until when is each one supported.

Live data comes from endoflife.date (free, community maintained) and is refreshed daily; a built-in
table is the fallback when NovaShield has no internet access. Ubuntu servers additionally ask their
own release upgrader (do-release-upgrade -c), which is authoritative for what the server is offered.
"""
from __future__ import annotations

import logging
import re
import time
from datetime import date
from typing import Any

import httpx

from .netutil import MIB, Client

log = logging.getLogger("novashield.releases")

URL = "https://endoflife.date/api/{product}.json"
TRANSPORT: httpx.AsyncBaseTransport | None = None
# os-release ID -> endoflife.date product
PRODUCTS = {"ubuntu": "ubuntu", "debian": "debian", "alpine": "alpine", "rocky": "rocky-linux", "almalinux": "almalinux",
            "rhel": "rhel", "centos-stream": "centos-stream", "amzn": "amazon-linux", "opensuse-leap": "opensuse",
            "fedora": "fedora", "proxmox-ve": "proxmox-ve"}
DEBIAN_CODENAMES = {"10": "buster", "11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky"}
# fallback: newest stable release per distribution (Ubuntu: newest LTS)
FALLBACK_LATEST = {"ubuntu": "26.04", "debian": "13", "alpine": "3.23", "rocky": "10", "almalinux": "10", "rhel": "10",
                   "centos-stream": "10", "amzn": "2023", "opensuse-leap": "16.0", "fedora": "43", "proxmox-ve": "9"}
_cache: dict[str, dict[str, Any]] = {}  # product -> {"fetched": epoch, "cycles": [...]}
CACHE_SECONDS = 24 * 3600


def _vkey(v: str) -> tuple[int, ...]:
    out = []
    for part in str(v).replace("-", ".").split("."):
        try:
            out.append(int(part))
        except ValueError:
            out.append(0)
    return tuple(out)


async def refresh(os_ids: list[str] | None = None) -> int:
    """Fetch release data for the given distributions (default: all known). Returns how many were updated."""
    wanted = {PRODUCTS[o] for o in (os_ids or PRODUCTS) if o in PRODUCTS}
    done = 0
    async with Client(limit=2 * MIB, total=40, timeout=20, transport=TRANSPORT, headers={"User-Agent": "NovaShield", "Accept": "application/json"}) as c:
        for product in sorted(wanted):
            hit = _cache.get(product)
            if hit and time.time() - hit["fetched"] < CACHE_SECONDS:
                continue
            try:
                r = await c.get(URL.format(product=product))
                if r.status_code == 200 and isinstance(r.json(), list):
                    _cache[product] = {"fetched": time.time(), "cycles": r.json()}
                    done += 1
            except (httpx.HTTPError, ValueError) as exc:
                log.debug("endoflife.date %s: %s", product, exc)
    return done


def _cycles(os_id: str) -> list[dict[str, Any]]:
    return (_cache.get(PRODUCTS.get(os_id, ""), {}) or {}).get("cycles") or []


def _released(c: dict[str, Any], today: date) -> bool:
    rd = c.get("releaseDate")
    try:
        return bool(rd) and date.fromisoformat(str(rd)) <= today
    except ValueError:
        return False


def latest(os_id: str, current: str, today: date | None = None) -> str | None:
    """Newest release a system on `current` should move to (Ubuntu LTS -> newest LTS). None if unknown."""
    today = today or date.today()
    cycles = [c for c in _cycles(os_id) if _released(c, today)]
    if os_id == "ubuntu":
        lts = bool(re.fullmatch(r"[0-9]?[02468]\.04", str(current)))  # 24.04, 26.04 ...
        if cycles:
            pool = [c for c in cycles if c.get("lts")] if lts else cycles
            # the upgrade path to a new LTS opens with its first point release (.1), roughly 3-4 months after release
            if lts:
                pool = [c for c in pool if str(c.get("latest", "")).count(".") >= 2 or (today - date.fromisoformat(str(c["releaseDate"]))).days > 120]
            return max((str(c["cycle"]) for c in pool), key=_vkey, default=None)
        return FALLBACK_LATEST.get("ubuntu") if lts else None
    if cycles:
        return max((str(c["cycle"]) for c in cycles), key=_vkey, default=None)
    return FALLBACK_LATEST.get(os_id)


def _eol(os_id: str, version: str) -> Any:
    for c in _cycles(os_id):
        cyc = str(c.get("cycle", ""))
        if cyc == version or cyc == version.split(".")[0] or (os_id in ("alpine", "opensuse-leap") and cyc == ".".join(version.split(".")[:2])):
            return c.get("eol")
    return None


def eol(os_id: str, version: str) -> date | None:
    """End of security support from endoflife.date (None if unknown there)."""
    val = _eol(os_id, version)
    try:
        return date.fromisoformat(val) if isinstance(val, str) else None
    except ValueError:
        return None


def no_end_yet(os_id: str, version: str) -> bool:
    """endoflife.date lists the release as supported, without a date."""
    return _eol(os_id, version) is False


def system(facts: dict[str, Any]) -> dict[str, Any]:
    """What decides how long a server gets updates: usually its os-release. Proxmox VE calls itself Debian there, but its kernel,
    QEMU, LXC and web interface come from Proxmox, for as long as Proxmox supports that version."""
    m = re.match(r"pve-manager/((\d+)[\d.]*)", str((facts.get("proxmox") or {}).get("version", "")))
    if m:
        return {"id": "proxmox-ve", "version_id": m.group(2), "name": "Proxmox VE", "pretty": f"Proxmox VE {m.group(1)}"}
    return facts.get("os") or {}


def newer_release(os_id: str, version: str, live: str = "", today: date | None = None) -> str | None:
    """The newer release available for this system, if any. `live` = what the server's own upgrader reports."""
    if live:
        return live
    target = latest(os_id, version, today)
    if not target or not version:
        return None
    cur = version if os_id in ("ubuntu", "alpine", "opensuse-leap", "fedora", "amzn") else version.split(".")[0]
    if os_id == "alpine":
        cur = ".".join(version.split(".")[:2])
    return target if _vkey(target) > _vkey(cur) else None
