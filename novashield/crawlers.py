# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Genuine search engine crawlers, which the Active Shield never blocks: a blocked Googlebot takes a website out of the search results.

A crawler can look like an attacker (many 404 after a relaunch, thousands of requests in minutes), and everybody can call himself
Googlebot. So the User-Agent counts for nothing here: an address is genuine when the operator itself lists it. Those lists are the
documented way to verify a crawler and are downloaded over HTTPS, so no address has to be looked up while events are scored.

  * Even a clear attack from such an address does not block it: a crawler follows every link, also one that somebody planted to have
    it send an injection - who could get Googlebot blocked that way could take any website out of the search. The events are listed
    as always, and a WAF still refuses the single request.
  * Only the crawlers of the search are listed. Google's user-triggered fetchers are left out: with them every customer of its cloud
    sends requests. AI crawlers have addresses and lists of their own and stay with "Block AI crawlers"; the one exception is
    Google-CloudVertexBot, which shares its addresses with Googlebot and has to be refused in robots.txt.
  * Without a list (no internet access, for example) nothing is exempt, and one that could not be renewed for MAX_AGE_S lapses."""
from __future__ import annotations

import asyncio
import functools
import json
import logging
import time
from typing import TYPE_CHECKING, Any

import httpx

from .models import Setting
from .netutil import IPNet, net_obj

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

log = logging.getLogger("novashield.crawlers")

SOURCES = {
    "Google": "https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
    "Bing": "https://www.bing.com/toolbox/bingbot.json",
    "Apple": "https://search.developer.apple.com/applebot.json",
    "DuckDuckGo": "https://duckduckgo.com/duckduckbot.json",
}
KEY = "search_engine_ranges"  # Setting: {operator: {"at": when downloaded, "nets": [...]}}
MAX_AGE_S = 30 * 86400
MAX_NETS = 2000
MIN_PREFIX = {4: 20, 6: 48}  # the widest network of all lists is a /22: a much wider one is a mistake and would exempt strangers


def parse(text: str) -> list[str]:
    """The networks of an operator's list ({"prefixes": [{"ipv4Prefix": ...}, {"ipv6Prefix": ...}]}). ValueError: not usable."""
    from .shield import PRIVATE

    data = json.loads(text)
    rows = data.get("prefixes") if isinstance(data, dict) else None
    if not isinstance(rows, list) or len(rows) > MAX_NETS:
        raise ValueError("not a list of crawler networks")
    out: list[str] = []
    for row in rows:
        net = net_obj((row.get("ipv4Prefix") or row.get("ipv6Prefix")) if isinstance(row, dict) else None)
        if net is None or net.prefixlen < MIN_PREFIX[net.version] or any(net.version == p.version and net.overlaps(p) for p in PRIVATE):
            log.warning("search engine list: entry %.80r ignored", row)
            continue
        out.append(str(net))
    if not out:
        raise ValueError("no usable network in the list")
    return sorted(set(out))


@functools.lru_cache(maxsize=16)
def _nets(nets: tuple[str, ...]) -> tuple[IPNet, ...]:
    return tuple(n for n in map(net_obj, nets) if n is not None)


def _stored(db: "Session") -> dict[str, dict[str, Any]]:
    row = db.get(Setting, KEY)
    return row.value if row is not None and isinstance(row.value, dict) else {}


def _valid(entry: dict[str, Any] | None, now: float) -> bool:
    return bool(entry) and now - entry["at"] < MAX_AGE_S


def entries(db: "Session", settings: dict[str, Any]) -> list[tuple[IPNet, str]]:
    """The networks of the crawlers with the reason shown in the UI (see shield.protected_entries)."""
    if not settings.get("shield_protect_search_engines", True):
        return []
    now = time.time()
    return [(n, f"search engine crawler ({name})") for name, e in _stored(db).items() if name in SOURCES and _valid(e, now) for n in _nets(tuple(e["nets"]))]


def status(db: "Session") -> list[dict[str, Any]]:
    """For the settings page: how many networks of each operator are exempt (0: its list could not be downloaded)."""
    stored, now = _stored(db), time.time()
    return [{"name": name, "networks": len(stored[name]["nets"]) if _valid(stored.get(name), now) else 0} for name in SOURCES]


async def refresh() -> None:
    """Download the lists. One that fails or makes no sense changes nothing: the previous one stays until it is too old."""
    from . import realtime
    from .db import session_scope
    from .netutil import Client, guard_request

    async def https_only(request: httpx.Request) -> None:
        if request.url.scheme != "https":
            raise httpx.RequestError(f"redirect to {request.url.scheme}:// refused", request=request)

    async with Client(total=60, timeout=20, limit=2 * 1024 * 1024, follow_redirects=True, headers={"User-Agent": "NovaShield"},
                      event_hooks={"request": [https_only, guard_request]}) as c:
        async def fetch(name: str, url: str) -> tuple[str, list[str] | None]:
            try:
                r = await c.get(url)
                r.raise_for_status()
                return name, await asyncio.to_thread(parse, r.text)
            except Exception as exc:  # noqa: BLE001 - whatever the other side answers
                log.warning("crawler list of %s not updated: %s", name, str(exc)[:300] or type(exc).__name__)
                return name, None
        got = {name: nets for name, nets in await asyncio.gather(*(fetch(*s) for s in SOURCES.items())) if nets}
    if not got:
        return
    with session_scope() as db:
        old = _stored(db)
        changed = any(old.get(name, {}).get("nets") != nets for name, nets in got.items())
        db.merge(Setting(key=KEY, value={**old, **{name: {"at": int(time.time()), "nets": nets} for name, nets in got.items()}}))
    if changed:
        realtime.broadcast_block([])  # the blocklists of the servers are written again without these networks
