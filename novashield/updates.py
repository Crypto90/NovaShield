# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Is there a newer NovaShield? Reads the version in the default branch of its public repository.

One request without a token, twice a day, and nothing about your installation is in it (NOVASHIELD_UPDATE_CHECK=false: none).
"""
from __future__ import annotations

import logging
import os
import re
import time

from . import __version__
from .config import get_settings
from .db import session_scope
from .models import Setting
from .netutil import MIB, Client
from .notify import notify

log = logging.getLogger("novashield.updates")
state: dict = {"latest": None, "url": "", "checked": 0.0, "available": False, "error": ""}
TRANSPORT = None  # tests
TOLD = "_update_told"  # the version the last message was about: a restart is no reason for another one


def _ver(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3]) or (0,)


async def check() -> dict:
    if os.environ.get("NOVASHIELD_UPDATE_CHECK", "true").lower() in ("0", "false", "no", "off"):
        state["error"] = "switched off (NOVASHIELD_UPDATE_CHECK)"
        return state
    m = re.match(r"https://github\.com/([^/]+/[^/#?]+)", get_settings().source_url)
    if not m:
        state["error"] = "the source code of this NovaShield is not on GitHub"
        return state
    try:
        async with Client(limit=MIB, total=30, timeout=15, transport=TRANSPORT, headers={"User-Agent": "NovaShield"}) as c:
            r = await c.get(f"https://raw.githubusercontent.com/{m.group(1)}/HEAD/novashield/__init__.py")
        r.raise_for_status()
        found = re.search(r'^__version__ = "(\d+(?:\.\d+)+)"', r.text, re.M)
        if not found:
            raise ValueError("no version in the answer of GitHub")
        latest, url = found.group(1), f"https://github.com/{m.group(1)}/commits"
        newer = _ver(latest) > _ver(__version__)
        state.update(latest=latest, url=url, available=newer, checked=time.time(), error="")
        if newer:
            with session_scope() as db:
                told = db.get(Setting, TOLD)
                if told is not None and told.value == latest:
                    return state
                db.merge(Setting(key=TOLD, value=latest))
            notify("update", "low", f"NovaShield {latest} is available",
                   f"You run {__version__}. What has changed: {url} - the image follows when all tests have passed, within the hour.",
                   dedup_key=f"update:{latest}")
    except Exception as exc:  # noqa: BLE001
        state["error"] = str(exc)[:200] or type(exc).__name__
        log.debug("update check failed: %s", exc)
    return state
