# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Notifications: a busy or unreachable service is tried again, a lost alert is named in the log."""
import asyncio
import logging
import smtplib
import ssl
import time

import httpx
import pytest

from novashield import notify
from novashield.db import session_scope
from novashield.models import NotificationChannel

BUSY = httpx.Response(429, text="<html>\n<h1>Too Many Requests</h1>\n</html>")


@pytest.fixture()
def phone(monkeypatch, caplog):
    """One Pushover channel; answers come from a list, waits are recorded instead of slept."""
    caplog.set_level(logging.INFO, logger="novashield.notify")
    for store in (notify._sent, notify._held, notify._recent):
        store.clear()
    with session_scope() as db:
        before = [c.id for c in db.query(NotificationChannel).filter(NotificationChannel.enabled.is_(True))]
        for c in db.query(NotificationChannel):
            c.enabled = False
        ch = NotificationChannel(name=f"phone-{time.time_ns()}", kind="pushover", min_severity="info", events=["*"], enabled=True,
                                 config_enc=notify.encrypt_config("pushover", {"user_key": "u", "app_token": "old"}))
        db.add(ch)
        db.flush()
        cid = ch.id

    class Phone:
        id, answers, requests, waits, on_wait, clock = cid, [], [], [], None, 0.0

        def status(self):
            with session_scope() as db:
                return db.get(NotificationChannel, cid).last_status

        def deliver(self, title="Disk full", message="91% used", severity="high"):
            asyncio.run(notify._deliver(notify.Notification("health", severity, title, message), None, ""))

    p = Phone()
    p.answers, p.requests, p.waits = [], [], []

    def handler(request):
        p.requests.append(dict(httpx.QueryParams(request.content.decode())))
        answer = p.answers.pop(0) if p.answers else httpx.Response(200, json={"status": 1})
        if isinstance(answer, Exception):
            raise answer
        return httpx.Response(answer.status_code, content=answer.content, headers=answer.headers)

    async def fake_sleep(seconds):
        p.waits.append(seconds)
        p.clock += seconds
        if p.on_wait:
            p.on_wait()

    real = httpx.AsyncClient

    class Aio:  # only notify's own waits are skipped
        def __getattr__(self, name):
            return fake_sleep if name == "sleep" else getattr(asyncio, name)

    class Clock:
        def __getattr__(self, name):
            return (lambda: p.clock) if name == "monotonic" else getattr(time, name)

    monkeypatch.setattr(notify, "asyncio", Aio())
    monkeypatch.setattr(notify, "time", Clock())
    monkeypatch.setattr(notify.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    yield p
    with session_scope() as db:
        db.delete(db.get(NotificationChannel, cid))
        for c in db.query(NotificationChannel).filter(NotificationChannel.id.in_(before)):
            c.enabled = True


def test_a_busy_service_is_tried_again(phone, caplog):
    phone.answers = [BUSY]
    seen = []
    phone.on_wait = lambda: seen.append(phone.status())
    phone.deliver()
    assert len(phone.requests) == 2 and 5 <= phone.waits[0] <= 6.25
    assert phone.requests[0]["message"] == phone.requests[1]["message"]  # a short delay is not mentioned
    assert "HTTP 429" in seen[0] and "trying again" in seen[0] and phone.status() == "ok"
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_a_late_alert_says_so(phone):
    phone.answers = [httpx.ConnectError("no route"), httpx.ReadTimeout(""), httpx.Response(503)]
    phone.deliver()
    assert len(phone.requests) == 4 and phone.status() == "ok"
    assert "min late" in phone.requests[3]["message"] and "91% used" in phone.requests[3]["message"]
    assert "min late" not in phone.requests[1]["message"]


def test_gives_up_in_the_end_and_names_the_alert(phone, caplog):
    phone.answers = [BUSY] * 20
    phone.deliver("Disk full on web1\nforged log line")
    assert len(phone.requests) == 1 + len(notify.RETRY_DELAYS_S)
    assert phone.status().startswith("error: HTTP 429") and "trying again" not in phone.status()
    last = caplog.records[-1].getMessage()
    assert "not delivered after 5 attempts" in last and "Disk full on web1" in last and "Too Many Requests" in last
    assert "\n" not in last  # neither the service's answer nor a title can start a line of its own


def test_no_retry_when_it_cannot_help(phone, caplog):
    phone.answers = [httpx.Response(400, json={"errors": ["application token is invalid"]})]
    phone.deliver()
    assert len(phone.requests) == 1 and phone.waits == [] and "token is invalid" in phone.status()
    assert "not delivered after 1 attempt: 'Disk full'" in caplog.records[-1].getMessage()


def test_the_service_decides_how_long_to_wait(phone):
    phone.answers = [httpx.Response(429, headers={"Retry-After": "60"}),
                     httpx.Response(429, json={"ok": False, "parameters": {"retry_after": 200}}),
                     httpx.Response(429, headers={"Retry-After": "86400"}),
                     httpx.Response(429, headers={"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"})]
    phone.deliver()
    lows = [60, 200, notify.RETRY_AFTER_MAX_S, 600]
    assert len(phone.waits) == 4 and all(low <= w <= low * 1.25 for low, w in zip(lows, phone.waits))


def test_a_retry_uses_the_channel_as_it_is_now(phone, caplog):
    def new_token():
        with session_scope() as db:
            db.get(NotificationChannel, phone.id).config_enc = notify.encrypt_config("pushover", {"user_key": "u", "app_token": "new"})

    phone.answers, phone.on_wait = [BUSY], new_token
    phone.deliver()
    assert [r["token"] for r in phone.requests] == ["old", "new"]

    def switch_off():
        with session_scope() as db:
            db.get(NotificationChannel, phone.id).enabled = False

    phone.requests.clear()
    phone.answers, phone.on_wait = [BUSY], switch_off
    phone.deliver("Second")
    assert len(phone.requests) == 1 and "switched off" in caplog.records[-1].getMessage()


def test_a_channel_that_is_down_does_not_delay_the_others(phone, monkeypatch):
    with session_scope() as db:
        other = NotificationChannel(name=f"chat-{time.time_ns()}", kind="slack", min_severity="info", events=["*"], enabled=True,
                                    config_enc=notify.encrypt_config("slack", {"webhook_url": "https://slack.example/w"}))
        db.add(other)
        db.flush()
        oid = other.id
    order = []

    async def send(kind, cfg, n):
        order.append(kind)
        if kind == "pushover" and order.count(kind) < 3:
            raise notify.DeliveryError(503)

    monkeypatch.setattr(notify, "send", send)
    phone.deliver()
    with session_scope() as db:
        o = db.get(NotificationChannel, oid)
        assert o.last_status == "ok"
        db.delete(o)
    assert order.count("slack") == 1 and order.count("pushover") == 3 and phone.status() == "ok"


def test_stopping_novashield_names_what_was_still_waiting(phone, monkeypatch, caplog):
    phone.answers = [BUSY]
    monkeypatch.setattr(notify, "asyncio", asyncio)  # a real wait this time

    async def scenario():
        task = asyncio.create_task(notify._deliver(notify.Notification("health", "high", "Disk full", ""), None, ""))
        while "trying again" not in (phone.status() or ""):
            await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(asyncio.wait_for(scenario(), 10))
    assert "stopped before this was delivered: 'Disk full'" in caplog.records[-1].getMessage()


def test_which_errors_are_worth_another_try():
    again = [notify.DeliveryError(s) for s in (408, 429, 500, 502, 503)] + [
        httpx.ConnectTimeout(""), httpx.RemoteProtocolError(""), ConnectionRefusedError(), TimeoutError(),
        smtplib.SMTPServerDisconnected("x"), smtplib.SMTPConnectError(421, b"busy"),
        smtplib.SMTPRecipientsRefused({"a@example.org": (451, b"greylisted")})]
    final = [notify.DeliveryError(s) for s in (301, 400, 401, 403, 404, 413)] + [
        httpx.UnsupportedProtocol(""), httpx.InvalidURL(""), KeyError("topic"), ValueError("x"), ssl.SSLCertVerificationError(),
        smtplib.SMTPAuthenticationError(535, b"no"), smtplib.SMTPNotSupportedError("x"),
        smtplib.SMTPRecipientsRefused({"a@example.org": (550, b"unknown")})]
    assert all(notify._retry_wait(e) is not None for e in again)
    assert all(notify._retry_wait(e) is None for e in final)
