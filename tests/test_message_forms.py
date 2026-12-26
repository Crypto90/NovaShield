# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""How a message looks on the way to a service: buttons and links, its length, mail servers."""
import asyncio
import json

import httpx
import pytest

from novashield import engine, notify
from novashield.db import session_scope
from novashield.settings_store import set_settings
from phone_helpers import phone  # noqa: F401

SEND = notify.send


@pytest.fixture()
def service(monkeypatch):
    """Telegram and ntfy. Telegram refuses a whole message when the host in the address of a button has no dot."""
    class Service:
        seen, strict, refuse, refused = [], False, False, 0

    s = Service()
    s.seen = []

    def handler(req):
        body = json.loads(req.content)
        if s.refuse and s.refused < (2 if req.headers.get("authorization") else 9):
            s.refused += 1
            return httpx.Response(400, json={})
        urls = [b["url"] for row in body.get("reply_markup", {}).get("inline_keyboard", []) for b in row if b.get("url")]
        if s.strict and (urls or body.get("actions")) or any("." not in httpx.URL(u).host and ":" not in httpx.URL(u).host for u in urls):
            return httpx.Response(400, json={"ok": False, "description": "Bad Request: inline keyboard button URL is invalid: Wrong HTTP URL"})
        s.seen.append(body)
        return httpx.Response(200, json={"ok": True})

    real = notify.Client
    monkeypatch.setattr(notify, "Client", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    yield s
    with session_scope() as db:
        set_settings(db, {"public_url": ""})


CHANNEL = {"telegram": {"bot_token": "1:a", "chat_id": "42"}, "ntfy": {"server": "https://ntfy.example.com", "topic": "t"}}
HIGH = {"label": "Isolate server", "token": "tok1", "risk": "high", "login": True}
LOW = {"label": "Block 24h", "token": "tok2", "risk": "low", "login": False}


def _alert(url, message="Processes with names of known malware."):
    n = notify.Notification("finding", "critical", "1 new security issue(s) on web1", message, "web1", f"{url}/#/hosts/1")
    n.extra["actions"] = [{**a, "url": f"{url}/act/{a['token']}", "post": f"{url}/api/act/{a['token']}"} for a in (HIGH, LOW)]
    return n


@pytest.mark.parametrize("url,button", [("https://novashield:8443", False), ("https://localhost:8443", False), ("https://novashield.home.lan:8443", True),
                                        ("https://192.0.2.5:8443", True), ("https://[2001:db8::5]:8443", True)])
def test_telegram_gets_a_button_or_a_link(service, url, button):
    asyncio.run(notify.send("telegram", CHANNEL["telegram"], _alert(url)))
    (body,) = service.seen
    row = body["reply_markup"]["inline_keyboard"][0]
    assert [b.get("callback_data") for b in row if b.get("callback_data")] == ["ns:tok2"]  # works without the address
    assert [b["url"] for b in row if b.get("url")] == ([f"{url}/act/tok1"] if button else [])
    assert (f"Isolate server: {url}/act/tok1" in body["text"]) is not button


@pytest.mark.parametrize("kind", ["telegram", "ntfy"])
def test_a_refused_button_does_not_cost_the_message(service, kind):
    service.strict = True
    asyncio.run(notify.send(kind, CHANNEL[kind], _alert("https://novashield.example.com", "x" * 6000)))
    (body,) = service.seen
    text = body.get("text") or body["message"]
    assert "Isolate server: https://novashield.example.com/act/tok1" in text and "1 new security issue" in text and "actions" not in body
    assert ("reply_markup" in body) is (kind == "telegram")  # its own buttons stay


def test_a_topic_others_can_read_gets_no_links_that_act(service):
    """ntfy.sh without a token: neither at first nor when the message was refused."""
    public = {"server": "https://ntfy.sh", "topic": "t"}
    asyncio.run(notify.send("ntfy", public, _alert("https://novashield.example.com")))
    (body,) = service.seen
    assert "actions" not in body and "/act/" not in body["message"]
    service.refuse = True
    with pytest.raises(notify.DeliveryError):
        asyncio.run(notify.send("ntfy", public, _alert("https://novashield.example.com")))
    assert service.refused == 1
    asyncio.run(notify.send("ntfy", {**public, "token": "t"}, _alert("https://novashield.example.com")))
    assert service.refused == 2 and "/act/tok1" in service.seen[-1]["message"]


def test_other_errors_stay_errors(service, monkeypatch):
    calls = []

    async def refuse(kind, cfg, n):
        calls.append(n)
        raise notify.DeliveryError(401 if len(calls) < 2 else 400, "x")

    monkeypatch.setattr(notify, "_send", refuse)
    for n, tries in ((_alert("https://a.example.com"), 1), (_alert("https://a.example.com"), 2), (notify.Notification("job", "high", "x", ""), 1)):
        calls_before = len(calls)
        with pytest.raises(notify.DeliveryError):
            asyncio.run(notify.send("telegram", CHANNEL["telegram"], n))
        assert len(calls) - calls_before == tries


@pytest.mark.parametrize("url,where", [("https://novashield:8443", "text"), ("https://novashield.example.com", "button")])
def test_the_test_message_has_a_button_too(service, url, where):
    with session_scope() as db:
        set_settings(db, {"public_url": url})
    assert asyncio.run(notify.deliver_test("telegram", CHANNEL["telegram"])) is None
    (body,) = service.seen
    assert ("reply_markup" in body) is (where == "button") and (f"Open NovaShield: {url}/" in body["text"]) is (where == "text")
    assert asyncio.run(notify.deliver_test("ntfy", {**CHANNEL["ntfy"], "token": "t"})) is None and service.seen[-1]["actions"][0]["action"] == "view"


def test_long_messages_keep_their_links():
    n = _alert("https://novashield.example.com", "y" * 5000)
    for limit in (1024, 4000):
        t = n.text(limit=limit)
        assert len(t) == limit and t.endswith("Block 24h: https://novashield.example.com/act/tok2") and "https://novashield.example.com/#/hosts/1\n" in t
    assert "y" * 5000 in n.text()


def test_a_message_for_ntfy_is_short_enough(service):
    asyncio.run(notify.send("ntfy", CHANNEL["ntfy"], _alert("https://novashield.example.com", "ä€" * 4000)))
    assert len(service.seen[0]["message"].encode()) <= 3800


def test_a_title_is_one_line(phone):  # noqa: F811
    phone.tell("health", "high", "OOM killer terminated a\u2028b\nc\ud800 on web1", message="x\ud800")
    (_, n), = phone.got
    assert n.title == "OOM killer terminated a b c? on web1" and n.message == "x?"


def test_a_locked_database_costs_only_the_buttons(phone, monkeypatch):  # noqa: F811
    from novashield import actions

    monkeypatch.setattr(actions, "attach", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("database is locked")))
    phone.tell("finding", "critical", "1 new security issue(s) on web1", actions=[{"action": "isolate_host", "params": {"host_id": 1}, "label": "Isolate"}])
    assert phone.titles() == ["1 new security issue(s) on web1"]


@pytest.mark.parametrize("stored,port,way", [("starttls", 587, "starttls"), ("STARTTLS", 587, "starttls"), ("tls", 587, "starttls"), ("tls", 465, "ssl"),
                                             ("SSL", 465, "ssl"), ("", 587, "starttls"), (None, 587, "starttls"), ("none", 25, "plain"), ("None", 25, "plain")])
def test_mail_is_encrypted_unless_switched_off(monkeypatch, stored, port, way):
    seen = []

    class Server:
        def __init__(self, *a, **kw):
            seen.append("ssl" if "context" in kw else "plain")

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return None

        def starttls(self, context):
            seen[-1] = "starttls"

        def send_message(self, msg):
            pass

    monkeypatch.setattr(notify.smtplib, "SMTP", Server)
    monkeypatch.setattr(notify.smtplib, "SMTP_SSL", Server)
    notify._send_email({"smtp_host": "mail.example.com", "smtp_port": port, "security": stored, "from_addr": "a@example.com", "to_addrs": "b@example.com"},
                       notify.Notification("job", "high", "x", "y"))
    assert seen == [way]


def test_a_new_finding_reaches_telegram_with_a_short_name(service, phone, monkeypatch):  # noqa: F811
    from novashield.models import NotificationChannel

    monkeypatch.setattr(notify, "send", SEND)
    with session_scope() as db:
        set_settings(db, {"public_url": "https://novashield:8443"})
        c = db.get(NotificationChannel, phone.id)
        c.kind, c.config_enc = "telegram", notify.encrypt_config("telegram", CHANNEL["telegram"])
    f = {"check_id": "INT-001", "title": "Known malware / cryptominer processes", "status": "fail", "severity": "critical", "category": "integrity",
         "accepted": False, "detail": "x", "evidence": "xmrig", "items": ["xmrig"]}
    phone.do(engine._scan_notifications, 1, "web1", [f], {}, 40, 40, [], True)
    assert len(service.seen) == 1 and "/act/" in service.seen[0]["text"]
