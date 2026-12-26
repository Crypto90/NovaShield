# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Does NovaShield itself still work?

Every part that runs in the background reports its successes and errors here, and a loop of its own tries once a minute whether the
database can still be written. What has not worked for a while is shown on the dashboard and told once - without a write to the
database, which may be the very thing that fails - and so is that it works again.

/healthz fails only when the core stands still: no scan or probe could be started, or nothing written, for CORE_LIMIT_S. That is far
longer than any of these steps takes, and Docker only shows it: ending the process is up to the watchdog.
"""
from __future__ import annotations

import asyncio
import logging
import shutil
import time

from .config import get_settings
from .db import session_scope
from .models import Setting
from .notify import notify

log = logging.getLogger("novashield.vitals")

EVERY_S = 60
CORE_LIMIT_S = 900
TELL_CORE_S, TELL_S = 600, 3600  # how long something does not work before it is told
CORE = {"_watch_hosts": "No scan or probe can be started", "database": "The database cannot be written"}
PARTS = {**CORE, "monitors": "Uptime monitors do not run", "blocks": "Attackers are not blocked automatically", "disk": "The disk with NovaShield's data is almost full",
         "reconcile": "Live monitoring is not kept up", "flush_summaries": "Summaries and messages that wait are not sent", "automation": "Automatic updates do not run",
         "_offsite_tick": "Off-site backups do not run", "retention": "Old data is not deleted", "renew": "Web rules of earlier versions are not replaced"}
MIN_FREE_MB = 200

_worked: dict[str, float] = {}  # part -> when it worked last (time.monotonic)
_failing: dict[str, tuple[float, str, int]] = {}  # part -> since when every attempt has failed, the last error, how many attempts
_told: set[str] = set()
_writing: asyncio.Task | None = None


def ok(part: str) -> None:
    _worked[part] = time.monotonic()
    _failing.pop(part, None)


def failed(part: str, exc: BaseException | str) -> None:
    since, _, n = _failing.get(part, (time.monotonic(), "", 0))
    _failing[part] = (since, str(exc).partition("\n")[0][:300] or type(exc).__name__, n + 1)


def fails(part: str) -> bool:
    return part in _failing


def _late(part: str) -> float:
    """For how many seconds a part has not worked. The core also counts as failing when it does not say anything."""
    now = time.monotonic()
    if part in CORE and part in _worked:
        return now - _worked[part]
    return now - _failing[part][0] if part in _failing else 0.0


def healthy() -> bool:
    return all(_late(part) < CORE_LIMIT_S for part in CORE)


def problems() -> list[dict]:
    """What has not worked for a while, the most important first."""
    out = []
    for part in [*CORE, *(p for p, (_, _, n) in _failing.items() if p not in CORE and (n > 1 or p == "disk"))]:
        late = _late(part)
        if late >= (0 if part == "disk" else TELL_CORE_S if part in CORE else TELL_S):
            out.append({"part": part, "core": part in CORE, "text": PARTS.get(part, f"A background task fails ({part})"), "minutes": int(late // 60),
                        "error": _failing.get(part, (0, ""))[1]})
    return out


def _write() -> None:
    with session_scope() as db:
        db.merge(Setting(key="_alive", value=int(time.time())))


async def _try_write() -> None:
    try:
        await asyncio.to_thread(_write)  # (waits up to 30 seconds for another writer)
        ok("database")
    except Exception as exc:  # noqa: BLE001
        failed("database", exc)


def _check_disk() -> None:
    try:
        free = shutil.disk_usage(get_settings().data_dir).free // 2**20
    except OSError as exc:
        return failed("disk", exc)
    if free < MIN_FREE_MB:
        failed("disk", f"{free} MB left")
    elif free > MIN_FREE_MB * 1.5:
        ok("disk")


def _tell() -> None:
    now = {p["part"]: p for p in problems()}
    new = [p for k, p in now.items() if k not in _told and (p["core"] or k == "disk" or "database" not in now)]  # (the rest follows from it)
    if new:
        text = "\n".join(f"- {p['text']}{' for ' + str(p['minutes']) + ' minutes' if p['minutes'] else ''}{': ' + p['error'] if p['error'] else ''}" for p in new)
        log.error("NovaShield does not work completely:\n%s", text)
        core = any(p["core"] for p in new)
        notify("host_down", "critical" if core else "medium", "NovaShield itself has a problem" + (": your systems are not monitored" if core else ""),
               text + "\nThe container's log says more (docker logs novashield). Check the disk of its data, then restart it.",
               dedup_key=f"vitals:{','.join(sorted(p['part'] for p in new))}:down", link_path="/#/")
    over = [k for k in _told if k not in now]
    if over:
        notify("host_up", "medium" if any(k in CORE for k in over) else "low", "NovaShield works again", "\n".join(f"- over: {PARTS.get(k, k)}" for k in sorted(over)),
               dedup_key=f"vitals:{','.join(sorted(over))}:up", link_path="/#/")
    _told.difference_update(over)
    _told.update(p["part"] for p in new)


def start() -> None:
    """The core gets its time from now on."""
    for part in CORE:
        ok(part)


def stop() -> None:
    if _writing is not None:
        _writing.cancel()  # it would report its success to the next one
    _worked.clear()
    _failing.clear()
    _told.clear()


async def loop() -> None:
    global _writing
    last = time.monotonic()
    while True:
        try:
            paused, last = time.monotonic() - last > 3 * EVERY_S, time.monotonic()
            if paused:  # the process or its machine stood still, and everything with it: that is no failure of a part
                for part in CORE.keys() - _told:
                    ok(part)
            if _writing is None or _writing.done():  # (one that hangs is not joined by more)
                _writing = asyncio.get_running_loop().create_task(_try_write())
            _check_disk()
            if not paused:
                _tell()
        except Exception:  # noqa: BLE001
            log.exception("self-check failed")
        await asyncio.sleep(EVERY_S)
