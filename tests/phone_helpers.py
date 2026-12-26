# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A phone that shows what arrives: one channel, the real way of a message up to the moment it is sent, a clock moved by hand."""
import asyncio
import time

import pytest

from novashield import engine, notify
from novashield.db import session_scope
from novashield.models import NotificationChannel


class Phone:
    def __init__(self, monkeypatch):
        self.now, self.got, self.refuse, self.loop = 1_800_000_000.0, [], None, asyncio.new_event_loop()
        for store in ("_recent", "_lastings", "_summary", "_summary_since", "_sent", "_held", "_held_next", "_held_unsure"):
            if hasattr(notify, store):
                monkeypatch.setattr(notify, store, {})
        clock = self

        class Clock:
            def __getattr__(self, name):
                return (lambda: clock.now) if name in ("time", "monotonic") else getattr(time, name)

        async def send(kind, cfg, n):
            if self.refuse:
                raise self.refuse
            self.got.append((cfg["user_key"], n))

        monkeypatch.setattr(notify, "time", Clock())
        monkeypatch.setattr(notify, "send", send)
        monkeypatch.setattr(notify, "_loop", self.loop)
        monkeypatch.setattr(engine, "_sem", None)  # belongs to the loop that used it first
        with session_scope() as db:
            for c in db.query(NotificationChannel):
                c.enabled = False
        self.id = self.channel("phone")

    @staticmethod
    def channel(name, severity="medium") -> int:
        with session_scope() as db:
            c = NotificationChannel(name=f"{name}-{time.time_ns()}", kind="pushover", min_severity=severity, events=["*"], enabled=True,
                                    config_enc=notify.encrypt_config("pushover", {"user_key": name, "app_token": "t"}))
            db.add(c)
            db.flush()
            return c.id

    def wants(self, severity):
        with session_scope() as db:
            db.get(NotificationChannel, self.id).min_severity = severity

    def close(self):
        self.loop.close()
        with session_scope() as db:
            for c in db.query(NotificationChannel):
                c.enabled = False

    def do(self, fn, *args, **kw):
        """Call something of NovaShield and let everything it sends arrive."""
        async def go():
            out = fn(*args, **kw)
            if asyncio.iscoroutine(out):
                out = await out
            for _ in range(200):
                await asyncio.sleep(0)
                if len(asyncio.all_tasks()) == 1:
                    break
            return out
        return self.loop.run_until_complete(go())

    def tell(self, event, severity, title, host="", key=None, **kw):
        self.do(notify.notify, event, severity, title, kw.pop("message", ""), host, key, **kw)

    def later(self, minutes, step=5):
        """Time passes; the scheduler looks every few minutes what is due."""
        end = self.now + minutes * 60
        while self.now < end:
            self.now = min(end, self.now + step * 60)
            self.do(notify.flush_summaries)

    def titles(self, clear=True) -> list[str]:
        out = [n.title for _, n in self.got]
        if clear:
            self.got.clear()
        return out


@pytest.fixture()
def phone(monkeypatch):
    p = Phone(monkeypatch)
    yield p
    p.close()
