# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Handles taps on Telegram inline buttons ("Block 24h", "Approve", ...).

NovaShield long-polls getUpdates for every Telegram channel - no public URL or webhook needed.
A button is only honoured when it is pressed in the chat that channel is configured for.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any

import httpx

from .db import session_scope
from .models import NotificationChannel
from .netutil import MIB, Client

log = logging.getLogger("novashield.telegram")
API = "https://api.telegram.org/bot{token}/{method}"
TRANSPORT: httpx.AsyncBaseTransport | None = None
_offsets: dict[str, int] = {}


def _bots() -> list[tuple[str, str]]:
    from .notify import _decrypt_config

    out = []
    with session_scope() as db:
        for c in db.query(NotificationChannel).filter(NotificationChannel.kind == "telegram", NotificationChannel.enabled.is_(True)).all():
            try:
                cfg = _decrypt_config(c)
            except Exception:  # noqa: BLE001
                continue
            if cfg.get("bot_token") and cfg.get("chat_id"):
                out.append((cfg["bot_token"], str(cfg["chat_id"])))
    return list(dict.fromkeys(out))


async def handle_update(client: httpx.AsyncClient, token: str, chats: set[str], upd: dict[str, Any]) -> str | None:
    from . import actions

    cq = upd.get("callback_query")
    if not cq or not str(cq.get("data", "")).startswith("ns:"):
        return None
    msg = cq.get("message") or {}
    chat = str((msg.get("chat") or {}).get("id", ""))
    who = cq.get("from") or {}
    actor = f"telegram:{who.get('username') or who.get('id')}"
    if chat not in chats:
        result = "Not allowed from this chat."
        log.warning("Telegram action from unexpected chat %s by %s ignored", chat, actor)
    else:
        try:
            result = await actions.run(cq["data"][3:], actor)
        except actions.ActionError as exc:
            result = str(exc)
    await client.post(API.format(token=token, method="answerCallbackQuery"),
                      json={"callback_query_id": cq.get("id"), "text": result[:190], "show_alert": False})
    if chat in chats and msg.get("message_id"):
        text = (msg.get("text") or "")[:3500] + f"\n\n→ {result[:300]} ({actor})"
        await client.post(API.format(token=token, method="editMessageText"),
                          json={"chat_id": msg["chat"]["id"], "message_id": msg["message_id"], "text": text,
                                "disable_web_page_preview": True})
    return result


async def poll_once(client: httpx.AsyncClient, timeout: int = 20) -> int:
    bots = _bots()
    by_token: dict[str, set[str]] = {}
    for token, chat in bots:
        by_token.setdefault(token, set()).add(chat)
    handled = 0
    for token, chats in by_token.items():
        try:
            r = await client.post(API.format(token=token, method="getUpdates"),
                                  json={"offset": _offsets.get(token, 0), "timeout": timeout, "allowed_updates": ["callback_query"]},
                                  timeout=timeout + 10)
            data = r.json()
        except (httpx.HTTPError, ValueError) as exc:
            log.debug("telegram poll failed: %s", exc)
            continue
        for upd in data.get("result") or []:
            _offsets[token] = max(_offsets.get(token, 0), int(upd.get("update_id", 0)) + 1)
            if await handle_update(client, token, chats, upd) is not None:
                handled += 1
    return handled


async def loop() -> None:
    await asyncio.sleep(10)
    async with Client(limit=8 * MIB, total=60, transport=TRANSPORT, headers={"User-Agent": "NovaShield"}) as client:
        while True:
            try:
                if _bots():
                    await poll_once(client)
                else:
                    await asyncio.sleep(60)
            except Exception:  # noqa: BLE001
                log.exception("telegram loop failed")
                await asyncio.sleep(30)
            await asyncio.sleep(1)
