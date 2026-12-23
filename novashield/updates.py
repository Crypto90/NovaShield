# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Checks GitHub for a newer NovaShield release (no data about your installation is sent)."""
from __future__ import annotations

import logging
import os
import re
import time

from . import __version__
from .config import get_settings
from .netutil import MIB, Client
from .notify import notify

log = logging.getLogger("novashield.updates")
state: dict = {"latest": None, "url": "", "checked": 0.0, "available": False, "error": ""}


def _ver(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3]) or (0,)


async def check() -> dict:
    if os.environ.get("NOVASHIELD_UPDATE_CHECK", "true").lower() in ("0", "false", "no", "off"):
        return state
    m = re.match(r"https://github\.com/([^/]+)/([^/#?]+)", get_settings().source_url)
    if not m:
        return state
    try:
        async with Client(limit=2 * MIB, total=30, timeout=15, headers={"User-Agent": "NovaShield", "Accept": "application/vnd.github+json"}) as c:
            r = await c.get(f"https://api.github.com/repos/{m.group(1)}/{m.group(2)}/releases/latest")
        state["checked"] = time.time()
        if r.status_code == 404:
            state.update(error="", latest=None, available=False)
            return state
        r.raise_for_status()
        data = r.json()
        tag = data.get("tag_name", "")
        newer = _ver(tag) > _ver(__version__)
        if newer and state.get("latest") != tag:
            notify("update", "low", f"NovaShield {tag} is available", f"You run {__version__}. Release notes: {data.get('html_url', '')}",
                   dedup_key=f"update:{tag}")
        state.update(latest=tag, url=data.get("html_url", ""), available=newer, error="")
    except Exception as exc:  # noqa: BLE001
        state["error"] = str(exc)[:200]
        log.debug("update check failed: %s", exc)
    return state
