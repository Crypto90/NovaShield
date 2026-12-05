# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Event-loop watchdog.

Everything in NovaShield - the web UI, the realtime streams, the scheduler - runs on one asyncio event
loop. If something blocks that loop (a stuck lock, a blocking call), the container stays up but answers
nothing, and Docker does not restart "unhealthy" containers. A small thread watches a heartbeat the loop
updates every second; if it stops for longer than NOVASHIELD_WATCHDOG_SECONDS (default 120, 0 = off) the
watchdog writes the stack of every thread to the log and ends the process, so the restart policy
(restart: unless-stopped) brings NovaShield back.
"""
from __future__ import annotations

import asyncio
import faulthandler
import logging
import os
import sys
import threading
import time
from typing import Callable

log = logging.getLogger("novashield.watchdog")
EXIT_CODE = 70


def limit_from_env() -> float:
    try:
        return max(0.0, float(os.environ.get("NOVASHIELD_WATCHDOG_SECONDS", "120")))
    except ValueError:
        return 120.0


class Watchdog:
    def __init__(self, limit: float, check_every: float = 5.0, exit_fn: Callable[[int], None] = os._exit):
        self.limit = limit
        self.check_every = check_every
        self.exit_fn = exit_fn
        self.last = time.monotonic()
        self.fired = False
        self._stop = threading.Event()
        self._task: asyncio.Task | None = None
        self._thread: threading.Thread | None = None

    async def _beat(self) -> None:
        while True:
            self.last = time.monotonic()
            await asyncio.sleep(1)

    def _watch(self) -> None:
        while not self._stop.wait(self.check_every):
            stalled = time.monotonic() - self.last
            if stalled > self.limit:
                self.fired = True
                log.critical("event loop blocked for %.0f s - dumping all threads and restarting NovaShield", stalled)
                try:
                    faulthandler.dump_traceback(file=sys.stderr, all_threads=True)
                except Exception:  # noqa: BLE001
                    pass
                self.exit_fn(EXIT_CODE)
                return

    def start(self) -> None:
        if self.limit <= 0:
            return
        self.last = time.monotonic()
        self._task = asyncio.get_running_loop().create_task(self._beat())
        self._thread = threading.Thread(target=self._watch, name="novashield-watchdog", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._task:
            self._task.cancel()
