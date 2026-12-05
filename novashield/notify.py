# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Alert delivery to phones and chat tools.

Supported channels: ntfy, Gotify, Pushover, Telegram, Discord, Slack, generic
webhook (HMAC signed) and e-mail (SMTP). Channel configs (tokens, URLs) are
encrypted in the vault. Identical alerts are suppressed for a cooldown period so
an attack wave does not flood your phone.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import re
import smtplib
import ssl
import time
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any

import httpx

from .crypto import get_vault
from .db import session_scope
from .models import NotificationChannel, utcnow

log = logging.getLogger("novashield.notify")

SEVERITY_LEVEL = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

EVENTS: dict[str, str] = {
    "host_down": "Host unreachable",
    "host_up": "Host recovered",
    "hostkey_mismatch": "SSH host key changed (possible MITM)",
    "finding": "New high/critical security finding",
    "score_drop": "Security score dropped",
    "vulnerability": "New critical vulnerabilities",
    "health": "Health problem (disk, memory, load, failed services ...)",
    "attack_detected": "Attack detected",
    "attack_blocked": "Attacker blocked by Active Shield",
    "job": "Automation / remediation job result",
    "login": "SSH logins (root, new source address, after brute force)",
    "account": "User / group / sudo changes",
    "change": "System changes (new SSH keys, ports, services, SUID files)",
    "new_device": "New device on the local network",
    "honeypot": "Honeypot port touched",
    "ai": "AI Autopilot incident reports",
    "ai_briefing": "AI daily security briefing",
    "update": "New NovaShield version available",
    "monitor": "Uptime monitors (site down / recovered)",
    "integration": "Integration findings (router, Portainer, firewall ...)",
    "gate": "Server access & firewall safety (gate tier changes, tampering, shield rollbacks)",
    "report": "Weekly security report",
    "test": "Test notification",
}

CHANNEL_KINDS: dict[str, dict[str, Any]] = {
    "ntfy": {"label": "ntfy (phone push)", "fields": ["server", "topic", "token"],
             "defaults": {"server": "https://ntfy.sh"}},
    "gotify": {"label": "Gotify (self-hosted push)", "fields": ["server", "token"]},
    "pushover": {"label": "Pushover", "fields": ["user_key", "app_token"]},
    "telegram": {"label": "Telegram bot", "fields": ["bot_token", "chat_id"]},
    "discord": {"label": "Discord webhook", "fields": ["webhook_url"]},
    "slack": {"label": "Slack webhook", "fields": ["webhook_url"]},
    "webhook": {"label": "Generic webhook (JSON, HMAC signed)", "fields": ["url", "secret"]},
    "email": {"label": "E-mail (SMTP)",
              "fields": ["smtp_host", "smtp_port", "security", "username", "password", "from_addr", "to_addrs"],
              "defaults": {"smtp_port": "587", "security": "starttls"}},
}
# never shown again after saving - including what lets someone subscribe to the channel (ntfy topic, chat id, URLs)
SECRET_FIELDS = {"token", "app_token", "bot_token", "secret", "password", "webhook_url", "user_key", "topic", "url", "chat_id",
                 "server"}


@dataclass
class Notification:
    event: str
    severity: str
    title: str
    message: str
    host: str = ""
    link: str = ""
    extra: dict = field(default_factory=dict)

    def text(self, with_actions: bool = True) -> str:
        parts = [f"[{self.severity.upper()}] {self.title}"]
        if self.host:
            parts.append(f"Host: {self.host}")
        if self.message:
            parts.append(self.message)
        if self.link:
            parts.append(self.link)
        acts = [a for a in self.extra.get("actions", []) if a.get("url")]
        if with_actions and acts:
            parts.append("Actions (confirm on the page that opens):\n" + "\n".join(f"- {a['label']}: {a['url']}" for a in acts))
        return "\n".join(parts)


_loop: asyncio.AbstractEventLoop | None = None
_recent: dict[str, float] = {}


def set_loop(loop: asyncio.AbstractEventLoop) -> None:
    global _loop
    _loop = loop


def notify(event: str, severity: str, title: str, message: str = "", host: str = "",
           dedup_key: str | None = None, link_path: str = "", html_body: str = "",
           actions: list[dict[str, Any]] | None = None) -> None:
    """Fire-and-forget alert. Safe to call from sync or async code."""
    if _loop is None or _loop.is_closed():
        log.debug("notify skipped (no running loop): %s", title)
        return
    if event not in ("ai", "ai_briefing", "test", "report"):
        try:
            from . import ai

            ai.on_event(event, severity, title, message, host, dedup_key)
        except Exception:  # noqa: BLE001
            log.exception("AI hook failed")
    n = Notification(event, severity, title, message, host)
    if html_body:
        n.extra["html"] = html_body
    if actions:
        n.extra["action_specs"] = actions
    coro = _deliver(n, dedup_key, link_path)
    try:
        running = asyncio.get_running_loop()
    except RuntimeError:
        running = None
    if running is _loop:
        _loop.create_task(coro)
    else:
        asyncio.run_coroutine_threadsafe(coro, _loop)


def _cooldown_ok(key: str, cooldown_s: float) -> bool:
    now = time.time()
    for k, t in list(_recent.items()):
        if now - t > 86400:
            _recent.pop(k, None)
    last = _recent.get(key)
    if last is not None and now - last < cooldown_s:
        return False
    _recent[key] = now
    return True


def _decrypt_config(ch: NotificationChannel) -> dict:
    return json.loads(get_vault().decrypt(ch.config_enc, f"notify:{ch.kind}"))


def encrypt_config(kind: str, config: dict) -> str:
    return get_vault().encrypt(json.dumps(config), f"notify:{kind}")


async def _deliver(n: Notification, dedup_key: str | None, link_path: str) -> None:
    from .settings_store import get_setting

    try:
        with session_scope() as db:
            cooldown = float(get_setting(db, "notify_cooldown_minutes") or 0) * 60
            public_url = (get_setting(db, "public_url") or "").rstrip("/")
            channels = [
                (c.id, c.kind, c.name, _decrypt_config(c))
                for c in db.query(NotificationChannel).filter(NotificationChannel.enabled.is_(True)).all()
                if (n.event == "test" or "*" in (c.events or []) or n.event in (c.events or []))
                and (n.event == "report" or SEVERITY_LEVEL.get(n.severity, 0) >= SEVERITY_LEVEL.get(c.min_severity, 0))
            ]
        if not channels:
            return
        if n.event != "test" and cooldown > 0:
            key = f"{n.event}:{dedup_key or n.title}"
            if not _cooldown_ok(key, cooldown):
                log.debug("notification suppressed by cooldown: %s", key)
                return
        if public_url and link_path:
            n.link = public_url + link_path
        if n.extra.get("action_specs"):
            from . import actions as act

            with session_scope() as db:
                settings = {k: get_setting(db, k) for k in ("notify_actions", "notify_action_hours")}
                if settings["notify_actions"] is not False:
                    n.extra["actions"] = act.attach(db, n.extra["action_specs"], n.title, public_url,
                                                    float(settings["notify_action_hours"] or 24))
        results = await asyncio.gather(*(send(kind, cfg, n) for _, kind, _, cfg in channels), return_exceptions=True)
        with session_scope() as db:
            for (cid, _kind, name, _cfg), res in zip(channels, results):
                ch = db.get(NotificationChannel, cid)
                if ch is None:
                    continue
                ch.last_sent = utcnow()
                ch.last_status = "ok" if res is None else f"error: {res}"[:500]
                if res is not None:
                    log.warning("notification channel %s failed: %s", name, res)
    except Exception:  # never let alerting break the caller
        log.exception("notification delivery failed")


async def deliver_test(kind: str, cfg: dict) -> str | None:
    n = Notification("test", "info", "NovaShield test notification",
                     "If you can read this, the channel works.")
    try:
        await send(kind, cfg, n)
        return None
    except Exception as exc:  # noqa: BLE001
        return str(exc)


_URL = re.compile(r"https?://\S+")


def _md_escape(text: str) -> str:
    return re.sub(r"([\\*_~`|>\[\]()#-])", r"\\\1", text).replace("@", "@\u200b")


def _discord_safe(text: str) -> str:
    """Markdown and mention syntax shown literally (attacker samples, AI text); URLs stay intact but plain."""
    out, pos = [], 0
    for m in _URL.finditer(text):
        out += [_md_escape(text[pos:m.start()]), "<" + m.group(0).replace(">", "%3E") + ">"]
        pos = m.end()
    return "".join(out) + _md_escape(text[pos:])


def _slack_safe(text: str) -> str:
    """Slack's control characters escaped: no <!channel>, no <url|disguised links>."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _prio5(sev: str) -> int:
    return {"critical": 5, "high": 4, "medium": 3, "low": 2}.get(sev, 1)


async def send(kind: str, cfg: dict, n: Notification) -> None:
    async with httpx.AsyncClient(timeout=15, follow_redirects=False) as client:
        if kind == "ntfy":
            server = (cfg.get("server") or "https://ntfy.sh").rstrip("/")
            headers = {"Authorization": f"Bearer {cfg['token']}"} if cfg.get("token") else {}
            body = {"topic": cfg["topic"], "title": n.title, "message": n.text(with_actions=False),
                    "priority": _prio5(n.severity), "tags": ["shield", n.severity]}
            if n.link:
                body["click"] = n.link
            acts = [a for a in n.extra.get("actions", []) if a.get("url")]
            if "ntfy.sh" in server and not cfg.get("token"):
                acts = []  # a public ntfy.sh topic without a token: anyone who guesses it reads along - no action buttons
            if acts:  # one tap for low-risk actions, confirmation page for the rest
                body["actions"] = [{"action": "http", "label": a["label"], "url": a["post"], "method": "POST",
                                    "headers": {"X-NovaShield": "1"}, "clear": True}
                                   if a["risk"] == "low" and not a["login"] else
                                   {"action": "view", "label": a["label"], "url": a["url"]} for a in acts]
            r = await client.post(server + "/", json=body, headers=headers)
        elif kind == "gotify":
            r = await client.post(cfg["server"].rstrip("/") + "/message",
                                  headers={"X-Gotify-Key": cfg["token"]},
                                  json={"title": n.title, "message": n.text(), "priority": _prio5(n.severity) * 2})
        elif kind == "pushover":
            data = {"token": cfg["app_token"], "user": cfg["user_key"], "title": n.title[:250],
                    "message": n.text()[:1024], "priority": 1 if n.severity in ("high", "critical") else 0}
            if n.link:
                data["url"] = n.link
            r = await client.post("https://api.pushover.net/1/messages.json", data=data)
        elif kind == "telegram":
            payload: dict[str, Any] = {"chat_id": cfg["chat_id"], "text": n.text(with_actions=False)[:4000],
                                       "disable_web_page_preview": True}
            buttons = []
            for a in n.extra.get("actions", []):
                if a["risk"] != "high" and not a["login"]:
                    buttons.append({"text": a["label"], "callback_data": f"ns:{a['token']}"})
                elif a.get("url"):
                    buttons.append({"text": f"{a['label']} ↗", "url": a["url"]})
            if buttons:
                payload["reply_markup"] = {"inline_keyboard": [buttons]}
            r = await client.post(f"https://api.telegram.org/bot{cfg['bot_token']}/sendMessage", json=payload)
        elif kind == "discord":  # no pings, no link previews, attacker text cannot become markdown links
            r = await client.post(cfg["webhook_url"], json={"username": "NovaShield", "content": _discord_safe(n.text())[:1990],
                                                            "allowed_mentions": {"parse": []}, "flags": 4})
        elif kind == "slack":
            r = await client.post(cfg["webhook_url"], json={"text": _slack_safe(n.text()), "unfurl_links": False,
                                                            "unfurl_media": False})
        elif kind == "webhook":
            payload = json.dumps({"event": n.event, "severity": n.severity, "title": n.title,
                                  "message": n.message, "host": n.host, "link": n.link,
                                  "ts": utcnow().isoformat() + "Z"}).encode()
            headers = {"Content-Type": "application/json", "User-Agent": "NovaShield"}
            if cfg.get("secret"):
                sig = hmac.new(cfg["secret"].encode(), payload, hashlib.sha256).hexdigest()
                headers["X-NovaShield-Signature"] = f"sha256={sig}"
            r = await client.post(cfg["url"], content=payload, headers=headers)
        elif kind == "email":
            await asyncio.to_thread(_send_email, cfg, n)
            return
        else:
            raise ValueError(f"unknown channel kind {kind}")
    if r.status_code >= 300:
        raise RuntimeError(f"HTTP {r.status_code}: {r.text[:200]}")


def _send_email(cfg: dict, n: Notification) -> None:
    msg = EmailMessage()
    msg["Subject"] = f"[NovaShield] {n.title}"
    msg["From"] = cfg["from_addr"]
    to = cfg.get("to_addrs") or ""
    msg["To"] = ", ".join(a.strip() for a in to.replace(";", ",").split(",") if a.strip())
    msg.set_content(n.text())
    if n.extra.get("html"):
        msg.add_alternative(n.extra["html"], subtype="html")
    port = int(cfg.get("smtp_port") or 587)
    security = cfg.get("security", "starttls")
    ctx = ssl.create_default_context()
    if security == "ssl":
        server: smtplib.SMTP = smtplib.SMTP_SSL(cfg["smtp_host"], port, context=ctx, timeout=20)
    else:
        server = smtplib.SMTP(cfg["smtp_host"], port, timeout=20)
    with server:
        if security == "starttls":
            server.starttls(context=ctx)
        if cfg.get("username"):
            server.login(cfg["username"], cfg.get("password", ""))
        server.send_message(msg)
