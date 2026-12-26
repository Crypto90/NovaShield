# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Alert delivery to phones and chat tools.

Supported channels: ntfy, Gotify, Pushover, Telegram, Discord, Slack, generic
webhook (HMAC signed) and e-mail (SMTP). Channel configs (tokens, URLs) are
encrypted in the vault.

What keeps the phone quiet, in this order:
- something that lasts (a server that is down, a full disk; _lasting) is told when it begins and when it is over. When it
  begins again after that, it is news. What keeps coming and going is said once, and then when it has settled;
- identical alerts are suppressed for a cooldown period;
- attackers are collected into one summary per window;
- every channel has an hourly limit, and every server a share of it (_room). What is over it is not lost: it follows
  within minutes (important things) or an hour as one message, the most important first (_send_held).

A service that is busy or unreachable is tried again for a while. An alert that still cannot be delivered is named in
the log and comes with that collected message once the channel works again.
"""
from __future__ import annotations

import asyncio
import copy
import hashlib
import hmac
import json
import logging
import math
import random
import re
import smtplib
import ssl
import time
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any, Coroutine
from urllib.parse import urlsplit

import httpx

from .crypto import get_vault
from .db import session_scope
from .models import NotificationChannel, utcnow
from .netutil import MIB, Client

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
    "account": "User / group / sudo changes on servers, changes of NovaShield accounts",
    "change": "System changes (new SSH keys, ports, services, SUID files)",
    "new_device": "New device on the local network",
    "honeypot": "Honeypot port touched",
    "trap": "Traps (a fake secret was read or used)",
    "ai": "AI Autopilot incident reports",
    "ai_briefing": "AI daily security briefing",
    "update": "New NovaShield version available",
    "monitor": "Uptime monitors (site down / recovered)",
    "integration": "Integration findings (router, Portainer, firewall ...)",
    "gate": "Server access & firewall safety (gate tier changes, tampering, shield rollbacks)",
    "report": "Weekly security report",
    "backup": "Backups (daily snapshot or off-site upload failed, off-site target or schedule changes)",
    "token": "API tokens (expiring soon, lifetime limited)",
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
    at: float = 0.0  # when it happened

    def text(self, with_actions: bool = True, limit: int = 0) -> str:
        """``limit``: at most so many characters. The message is shortened then, not the links below it."""
        head = [f"[{self.severity.upper()}] {self.title}"] + ([f"Host: {self.host}"] if self.host else [])
        tail = [self.link] if self.link else []
        acts = [a for a in self.extra.get("actions", []) if a.get("url")]
        if with_actions and acts:
            tail.append("Actions (confirm on the page that opens):\n" + "\n".join(f"- {a['label']}: {a['url']}" for a in acts))
        message = self.message
        if limit and message and (room := limit - len("\n".join(head + tail)) - 1) < len(message):
            message = message[:max(0, room - 4)] + " ..."
        out = "\n".join(head + ([message] if message else []) + tail)
        return out[:limit] if limit else out


_loop: asyncio.AbstractEventLoop | None = None
_recent: dict[str, tuple[float, int]] = {}  # key -> when it was sent, how many times in a row
# What is found again and again while it goes on (floods, disk errors, a device that keeps probing, rules a server refuses): repeated
# after 1, 4, 16 and then every 24 hours with a cooldown of 60 minutes
GOES_ON = ("kern:", "skipped:", "held:", "hp:", "hp-many:", "cover:", "shield-rb:")
# Frequent, individually unimportant events - one per attacker - are collected and sent as one summary per window, up to this
# severity. What is above it is about your own systems (a device of the own network, a flood, blocks held back).
SUMMARY_EVENTS = {"attack_blocked": "high", "attack_detected": "medium", "honeypot": "medium"}
MAX_WAITING = 2000  # alerts that wait for a summary or a collected message; beyond that the least important ones are only counted


class Waiting(list):
    """Alerts that are sent together later."""

    more = 0  # how many are not in the list any more

    def put(self, item: Any) -> None:
        self.append(item)
        if len(self) > MAX_WAITING:
            self.remove(min(self, key=lambda x: _level(x.n if isinstance(x, Held) else x)))
            self.more += 1


@dataclass(eq=False)
class Held:
    n: Notification
    refused: bool = False  # the service does not want it as it is


_summary: dict[str, Waiting] = {}
_summary_since: dict[str, float] = {}
_sent: dict[int, list[tuple[float, int, str]]] = {}  # channel -> (time, severity, source) of the messages of the last hour
_held: dict[int, Waiting] = {}  # channel -> what the limit held back or the service did not take
_trying: list[tuple[int, str | None]] = []  # (channel, what it is about) of the messages that wait for their next attempt
_held_next: dict[int, float] = {}  # channel -> not before this time the next collected message
_held_unsure: dict[int, int] = {}  # channel -> how often in a row nobody can say whether the service has the collected message
HELD_WAIT_S = (3600, 300)  # how long something waits for it: medium and below, high and critical
HELD_EVERY_S = 1800
SERVER_SHARE = 4  # one server (or one kind of event without a server) gets a quarter of a channel's hourly limit
_tasks: set[asyncio.Task] = set()
RETRY_DELAYS_S = (5, 30, 120, 600)  # waits before the 2nd, 3rd ... attempt on one channel
RETRY_AFTER_MAX_S = 900  # a longer wait asked for by the service is cut to this
LATE_S = 60  # an alert delivered later than this says so


class DeliveryError(RuntimeError):
    """The service answered, but did not take the message."""

    def __init__(self, status: int, detail: str = "", retry_after: float = 0) -> None:
        super().__init__(f"HTTP {status}: {detail}" if detail else f"HTTP {status}")
        self.status = status
        self.retry_after = retry_after


def set_loop(loop: asyncio.AbstractEventLoop) -> None:
    global _loop
    _loop = loop


def notify(event: str, severity: str, title: str, message: str = "", host: str = "",
           dedup_key: str | None = None, link_path: str = "", html_body: str = "",
           actions: list[dict[str, Any]] | None = None, collect: str = "", heard: str = "") -> None:
    """Fire-and-forget alert. Safe to call from sync or async code.

    ``dedup_key``: the same key again within the cooldown is not sent. For something that lasts it also says whether it
    begins or is over (_about). ``collect``: the name of a summary (SUMMARIES) - the first one goes out at once, the others
    of its window together. ``heard``: the severity of the message this one ends - who got that one gets this one too."""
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
    if collect:
        n.extra["collect"] = collect
    if heard:
        n.extra["for"] = SEVERITY_LEVEL[heard]
    _start(_deliver(n, dedup_key, link_path))


def _start(coro: Coroutine) -> None:
    if _loop is None or _loop.is_closed():
        coro.close()
        return
    try:
        running = asyncio.get_running_loop()
    except RuntimeError:
        running = None
    if running is _loop:
        t = _loop.create_task(coro)
        _tasks.add(t)
        t.add_done_callback(_tasks.discard)
    else:
        _loop.call_soon_threadsafe(_start, coro)  # stop() waits for it as well


def _level(n: Notification) -> int:
    return SEVERITY_LEVEL.get(n.severity, 0)


def _cooldown_ok(key: str, cooldown_s: float) -> bool:
    now = time.time()
    for k, (t, _) in list(_recent.items()):
        if now - t > 2 * 86400:
            _recent.pop(k, None)
    last, times = _recent.get(key, (0.0, 0))
    if times and now - last < (min(cooldown_s * 4 ** (times - 1), max(cooldown_s, 86400)) if key.partition(":")[2].startswith(GOES_ON) else cooldown_s):
        return False
    _recent[key] = (now, min(times + 1, 9))
    return True


# --------------------------------------------------------------------------- things that last

_BEGINS, _ENDS = {"down", "warn", "crit", "fail"}, {"up", "ok"}
FLAPS_HOUR, FLAPS_DAY = 3, 6  # what begins this often within an hour or a day keeps changing
FLAP_QUIET_S = (1800, 7200)  # it has settled when it stays the same for ten minutes per time of the day, within these limits
STREAM_WAIT_S = 360  # a lost live stream waits for the next probe, which tells whether the server is gone altogether


@dataclass
class Lasting:
    """A server that is down, a disk that is too full, a website that does not answer ..."""

    open: bool = False
    began: list[float] = field(default_factory=list)  # the last 24 hours
    told: int = -1  # the highest severity told since it began
    told_at: float = 0.0
    keys: set[str] = field(default_factory=set)  # its keys in the cooldown
    flapping: bool = False
    flap_told: float = 0.0
    promised: bool = False  # it was told that one more message follows when it has settled
    last: tuple[Notification, str | None, str] | None = None  # its newest message that was not sent
    due: float = 0.0  # when that is looked at again


_lastings: dict[str, Lasting] = {}


def _about(key: str | None) -> tuple[str, bool] | None:
    """(what it is, True: it begins / False: it is over) when a message is about something that lasts. Its key says so:
    mon:7:down - mon:7:up, alarm:3:disk:/:crit - alarm:3:disk:/:ok, down:3 - up:3, stream-lost:3 - stream-back:3:..."""
    head, _, rest = (key or "").partition(":")
    if head in ("down", "up"):
        return f"down:{rest}", head == "down"
    if head in ("stream-lost", "stream-back"):
        return f"stream:{rest.partition(':')[0]}", head == "stream-lost"
    body, _, last = (key or "").rpartition(":")
    return (body, last in _BEGINS) if last in _BEGINS | _ENDS else None


def _lasting(n: Notification, key: str | None, link_path: str) -> bool:
    """Is this to be told now? Called for every message before anything else, whatever the channels want to hear."""
    about = _about(key)
    if about is None:
        return True
    name, begins = about
    now, x = n.at, _lastings.setdefault(name, Lasting())
    if begins:
        n.extra["begins"] = name
    if x.open != begins:  # the cooldown is for repetitions: what begins again after its end is none
        for k in x.keys:
            _recent.pop(k, None)
        x.keys.clear()
        x.open = begins
        stream = _lastings.get(f"stream:{name[5:]}") if name.startswith("down:") and not begins else None
        if stream is not None and stream.due and not stream.flapping:
            stream.due = now + STREAM_WAIT_S  # the server is back: its live stream gets the time to follow
        if begins:
            x.began = [t for t in x.began if now - t < 86400] + [now]
            if not x.flapping:
                x.told = -1
            hour = sum(now - t < 3600 for t in x.began)
            if not x.flapping and (hour >= FLAPS_HOUR or len(x.began) >= FLAPS_DAY):
                x.flapping = True
                if now - x.flap_told > 86400:
                    x.flap_told, x.promised, x.told, x.last = now, True, _level(n), (copy.copy(n), key, link_path)
                    x.due = now + _quiet(x)
                    n.title += " - this keeps changing"
                    n.message = (f"It began {hour if hour >= FLAPS_HOUR else len(x.began)} times within {'an hour' if hour >= FLAPS_HOUR else 'a day'}. "
                                 "Nothing more is sent about it until it has settled." + (f"\n{n.message}" if n.message else ""))
                    return True
    if x.flapping:
        x.due = now + _quiet(x)
        if begins and _level(n) > x.told:  # worse than everything said so far
            x.told, x.last = _level(n), None
            return True
        x.last = (n, key, link_path)
        return False
    if name.startswith("stream:"):
        told, x.last = x.last is None, None
        x.due = 0.0
        if begins:
            x.last, x.due = (n, key, link_path), now + STREAM_WAIT_S
            return False
        return told  # over before anybody heard of it
    if begins:
        if _level(n) < x.told and now - x.told_at < 86400:
            return False  # known, and less severe than it was
        x.told, x.told_at = max(x.told, _level(n)), now
    return True


def forget(name: str) -> None:
    """Something that lasts is over and nobody is told (its alarm was switched off or got other limits): the next time is news."""
    if x := _lastings.get(name):
        x.open, x.last = False, None


def _over(n: Notification) -> str:
    """For a message that arrives late: has what it says ended since?"""
    x = _lastings.get(name) if (name := n.extra.get("begins")) else Lasting(open=True)
    return "over by now" if x is None or not x.flapping and (not x.open or x.began and x.began[-1] > n.at) else ""


def _quiet(x: Lasting) -> float:
    return min(max(600.0 * len(x.began), FLAP_QUIET_S[0]), FLAP_QUIET_S[1])


def _settle(force: bool = False) -> None:
    """What was not told while it kept changing, or while it waited for something bigger, once that is over."""
    now = time.time()
    for name, x in list(_lastings.items()):
        if x.due and (force or now >= x.due):
            server = _lastings.get(f"down:{name[7:]}") if name.startswith("stream:") else None
            if server is not None and server.open:  # known: the whole server is down
                x.due = now + STREAM_WAIT_S
                continue
            quiet, x.due = _quiet(x) if x.flapping else 0, 0.0
            x.flapping, last, x.last = False, x.last, None
            promised, x.promised = x.promised, False
            if last is None or (force and not x.open and not promised):
                continue
            n = last[0]
            n.at = now
            if promised:  # a good end as well, for everybody who heard that it keeps changing
                n.extra["for"] = x.told
            if quiet and not force:
                n.message = f"It has been like this for {quiet / 60:.0f} minutes now." + (f"\n{n.message}" if n.message else "")
            _start(_deliver(*last, again=False))
        elif not x.open and not x.due and all(now - t > 86400 for t in x.began):
            del _lastings[name]
    while len(_lastings) > 20000:  # a server can report file systems with ever new names
        del _lastings[next(iter(_lastings))]


# --------------------------------------------------------------------------- summaries


def _decrypt_config(ch: NotificationChannel) -> dict:
    return json.loads(get_vault().decrypt(ch.config_enc, f"notify:{ch.kind}"))


def encrypt_config(kind: str, config: dict) -> str:
    return get_vault().encrypt(json.dumps(config), f"notify:{kind}")


def _num(value, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


SUMMARIES = {  # name -> (event, title, page)
    "attack_blocked": ("attack_blocked", "Active Shield: {n} attackers blocked", "/#/shield"),
    "attack_detected": ("attack_detected", "Active Shield: {n} attackers crossed the block threshold", "/#/shield"),
    "honeypot": ("honeypot", "Active Shield: {n} honeypot hits", "/#/shield"),
    "bait": ("trap", "Traps: fake logins used {n} more times", "/#/shield/traps"),
}
SUMMARY_LINES = 8


def flush_summaries(force: bool = False) -> None:
    """Send what waits once its time has come (called by the scheduler): attackers as one message per window, what the
    hourly limit held back, and what has settled."""
    from .settings_store import get_setting

    with session_scope() as db:
        window = _num(get_setting(db, "notify_summary_minutes"), 60) * 60
    now = time.time()
    for name in list(_summary):
        items = _summary.get(name) or []
        if not items or (not force and now - _summary_since.get(name, now) < window):
            continue
        _summary[name], _summary_since[name] = Waiting(), now
        notify_summary(name, items, window)
    _settle(force)
    _send_held(force)


def _by_weight(items: list[Notification]) -> list[Notification]:
    """The most severe first; of the same severity the one that waits longest."""
    return sorted(items, key=lambda x: -_level(x))


def notify_summary(name: str, items: list[Notification], window: float) -> None:
    event, title, page = SUMMARIES[name]
    items, total = _by_weight(items), len(items) + getattr(items, "more", 0)
    lines = [f"- {x.title}" + (f" ({x.host})" if x.host and x.host not in x.title else "") for x in items[:SUMMARY_LINES]]
    if total > len(lines):
        lines.append(f"... and {total - len(lines)} more - all of them in NovaShield")
    n = Notification(event, items[0].severity, f"{title.format(n=total)} in the last {max(1, round(window / 60))} min", "\n".join(lines))
    n.extra["summary"] = True
    _start(_deliver(n, None, page))


# --------------------------------------------------------------------------- the hourly limit


def _source(n: Notification) -> str:
    """Whose share of the limit a message uses. What the AI says about a server does not use up the server's own."""
    return n.host if n.host and n.event != "ai" else f"({n.event})"


def _room(cid: int, per_hour: int, n: Notification) -> bool:
    """May this go out now? Critical alerts are not limited by what others have sent, only by those of the same server. The
    others count against each other when they are at least as severe: a disk that is full comes through although many less
    important messages have used up the hour."""
    now, level, source = time.time(), _level(n), _source(n)
    sent = _sent[cid] = [x for x in _sent.get(cid, []) if now - x[0] < 3600]
    if per_hour > 0 and not n.extra.get("summary"):
        share = max(1, math.ceil(per_hour / SERVER_SHARE))
        alike = [src for _, lv, src in sent if lv >= level and (lv < 4 or level == 4)]
        if level == 4 and alike.count(source) >= max(5, share) or level < 4 and (len(alike) >= per_hour or alike.count(source) >= share):
            return False
    sent.append((now, level, source))
    return True


def _hold(cid: int, n: Notification) -> None:
    n.at = n.at or time.time()
    _held.setdefault(cid, Waiting()).put(Held(n))


def _send_held(force: bool = False) -> None:
    now = time.time()
    for cid, items in list(_held.items()):
        if items and (force or now >= _held_next.get(cid, 0) and any(now - h.n.at >= HELD_WAIT_S[_level(h.n) >= 3] for h in items)):
            _held_next[cid] = now + HELD_EVERY_S
            _start(_deliver_held(cid))


def _kind(h: Held) -> tuple:
    """What counts as "more like it": the same event of the same server with a title that begins the same way."""
    words = [w for w in h.n.title.split() if not re.search(r"\d", w)]
    return -_level(h.n), _source(h.n), h.n.event, *words[:3]


def _together(items: Waiting) -> Notification:
    """One message for all that wait: the most severe first, of the same severity what still goes on, then the one that waits longest.
    The title names the first that goes on, otherwise what is over by now: not a summary of attackers or that something is fine again."""
    kinds: dict[tuple, list[Held]] = {}
    order = sorted(items, key=lambda h: (-_level(h.n), bool(_over(h.n)), h.n.at))
    for h in order:
        kinds.setdefault(_kind(h), []).append(h)
    total, lines, room = len(items) + items.more, [], 600  # a Pushover message holds 1024 characters, with the title and the link
    for i, alike in enumerate(kinds.values()):
        n = alike[0].n
        line = f"- [{n.severity}] {n.title[:160]}" + (f" ({n.host})" if n.host and n.host not in n.title else "") \
            + (f" +{len(alike) - 1} more like it" if len(alike) > 1 else "") + (" - over by now" if all(_over(h.n) for h in alike) else "")
        if len(line) > room:
            rest = [x[0] for x in list(kinds.values())[i:]]
            servers = list(dict.fromkeys(_source(h.n).strip("()") for h in rest))
            lines.append(f"... and {len(rest)} other kinds: {', '.join(servers[:8])[:150]}")
            break
        lines.append(line)
        room -= len(line) + 1
    if items.more:
        lines.append(f"... and {items.more} less important ones")
    routine = lambda n: _level(n) < SEVERITY_LEVEL["medium"] or n.extra.get("summary") and n.event in SUMMARY_EVENTS  # noqa: E731
    first = min(order, key=lambda h: 1 if _over(h.n) else 2 if routine(h.n) else 0).n
    over = _over(first)
    title = first.title if total == 1 else f"{total} more alerts, all over by now" if not items.more and all(_over(h.n) for h in items) else \
        f"{total} more alerts, first: {first.title[:110 if over else 150]}" + (f" - {over}" if over else "")
    return Notification("collected", "medium" if over and _level(first) > SEVERITY_LEVEL["medium"] else first.severity, title[:150], "\n".join(lines))


def _unanswered(exc: BaseException) -> bool:
    """The message went out, and no answer came in time: the service may have it all the same. (Nobody there: that is another error.)"""
    return isinstance(exc, httpx.ReadTimeout) or isinstance(exc, smtplib.SMTPServerDisconnected) and "timed out" in str(exc)


async def _deliver_held(cid: int) -> None:
    """What waits for a channel, as one message. When the service does not take it, all of it waits for the next time."""
    with session_scope() as db:
        ch = db.get(NotificationChannel, cid)
        chan = (ch.kind, ch.name, _decrypt_config(ch)) if ch is not None and ch.enabled else None
    items = _held.pop(cid, None)
    if not items:
        return
    if chan is None:
        log.warning("notification channel %s was switched off or deleted - not delivered: %s", cid, "; ".join(repr(h.n.title) for h in items[:50]))
        return
    kind, name, cfg = chan
    if len(items) == 1 and not items.more and not items[0].refused:
        n = copy.copy(items[0].n)
        n.extra = dict(n.extra)
        n.message = f"({', '.join(filter(None, (_over(n), f'sent {max(1, round((time.time() - n.at) / 60))} min late')))})" + (f"\n{n.message}" if n.message else "")
        path = n.extra.get("path", "")
    else:
        n, path = _together(items), "/#/"
    try:
        _finish(n, path)
        await send(kind, cfg, n)
    except BaseException as exc:
        wait = _retry_wait(exc)
        items[0].refused = wait is None
        unsure = _held_unsure[cid] = _held_unsure.get(cid, 0) + 1 if _unanswered(exc) else 0
        if unsure:  # not the same message again and again
            _held_next[cid] = time.time() + HELD_EVERY_S * 2 ** min(unsure - 1, 3)
        elif wait is not None and getattr(exc, "status", 0) != 429 and not isinstance(exc, (httpx.ReadError, httpx.RemoteProtocolError, smtplib.SMTPServerDisconnected)):
            # the service or the line is away: told within minutes when it is back
            _held_next[cid] = time.time() + max(HELD_WAIT_S[1], wait)
        waiting = _held.setdefault(cid, Waiting())
        waiting[:0], waiting.more = items, waiting.more + items.more
        _set_status(cid, f"error: {str(exc) or type(exc).__name__} - {len(waiting)} alerts wait")
        log.warning("notification channel %s: %s - %d alerts wait: %s", name, str(exc) or type(exc).__name__, len(waiting),
                    "; ".join(repr(h.n.title) for h in waiting[:20]))
        if not isinstance(exc, Exception):
            raise
        return
    _held_unsure.pop(cid, None)
    _set_status(cid, "ok")
    _sent.setdefault(cid, []).append((time.time(), 0, "(collected)"))


async def stop(limit_s: float = 5) -> None:
    """NovaShield stops: what waits goes out now instead of being forgotten."""
    end = time.monotonic() + limit_s
    try:
        for flush in (flush_summaries, _send_held):  # then what the hourly limit held back of that
            flush(True)
            if _tasks:
                await asyncio.wait(_tasks, timeout=max(0, end - time.monotonic()))
            await asyncio.sleep(0)
    except Exception:  # noqa: BLE001
        log.exception("waiting notifications not sent")


# --------------------------------------------------------------------------- delivery


def _finish(n: Notification, link_path: str) -> None:
    """The link and the buttons of a message that is about to be sent. Without a database to write to it goes without buttons."""
    from .settings_store import get_setting

    with session_scope() as db:
        s = {k: get_setting(db, k) for k in ("public_url", "notify_actions", "notify_action_hours")}
    public_url = (s["public_url"] or "").rstrip("/")
    if public_url and link_path:
        n.link = public_url + link_path
    if n.extra.get("action_specs") and s["notify_actions"] is not False:
        from . import actions as act

        try:
            with session_scope() as db:
                n.extra["actions"] = act.attach(db, n.extra["action_specs"], n.title, public_url, float(s["notify_action_hours"] or 24))
        except Exception:  # noqa: BLE001
            log.exception("no buttons for %r", n.title)


async def _deliver(n: Notification, dedup_key: str | None, link_path: str, again: bool = True) -> None:
    """``again``: False for a message that has been through the rules about repetitions before."""
    from .settings_store import get_setting

    try:
        n.title = " ".join(n.title.encode("utf-8", "replace").decode().split())  # one line: it is the subject of an e-mail
        n.message = n.message.encode("utf-8", "replace").decode()
        n.at = n.at or time.time()
        if again and not _lasting(n, dedup_key, link_path):
            return
        with session_scope() as db:
            cooldown = float(get_setting(db, "notify_cooldown_minutes") or 0) * 60
            window = _num(get_setting(db, "notify_summary_minutes"), 60) * 60
            per_hour = int(_num(get_setting(db, "notify_max_per_hour"), 20))
            channels = [
                (c.id, c.kind, c.name, _decrypt_config(c))
                for c in db.query(NotificationChannel).filter(NotificationChannel.enabled.is_(True)).all()
                if (n.event == "test" or "*" in (c.events or []) or n.event in (c.events or []))
                and (n.event == "report" or max(_level(n), n.extra.get("for", 0)) >= SEVERITY_LEVEL.get(c.min_severity, 0))
            ]
        if not channels:
            return
        summary, about = n.extra.get("summary"), _about(dedup_key)
        if again and n.event != "test" and cooldown > 0 and not summary:
            key = f"{n.event}:{dedup_key or n.title}"
            if not _cooldown_ok(key, cooldown):
                log.debug("notification suppressed by cooldown: %s", key)
                return
            if about:
                _lastings[about[0]].keys.add(key)
        group = n.extra.get("collect") or (n.event if n.event in SUMMARY_EVENTS and _level(n) <= SEVERITY_LEVEL[SUMMARY_EVENTS[n.event]] else "")
        if group and window > 0 and not summary:
            now, items, first = time.time(), _summary.setdefault(group, Waiting()), False
            if not items and (group in SUMMARY_EVENTS or now - _summary_since.get(group, 0) >= window):  # a new window
                _summary_since[group], first = now, group not in SUMMARY_EVENTS
            if not first:
                items.put(n)
                return  # goes out with the next summary
        if about and not about[1]:  # nobody hears "is back" before "is gone": the message that comes late says both
            channels = [ch for ch in channels if (ch[0], about[0]) not in _trying and not any(h.n.extra.get("begins") == about[0] for h in _held.get(ch[0], ()))]
        allowed = []
        n.extra["path"] = link_path
        for ch in channels:
            if n.event in ("test", "report") or _room(ch[0], per_hour, n):
                allowed.append(ch)
            else:
                _hold(ch[0], n)
        if not allowed:
            log.info("notification waits, the hourly limit is reached: %s", n.title)
            return
        channels = allowed
        n = copy.copy(n)
        n.extra = dict(n.extra)
        _finish(n, link_path)
        # each channel on its own: one that is down does not delay the others
        results = await asyncio.gather(*(_deliver_channel(cid, kind, name, cfg, n) for cid, kind, name, cfg in channels), return_exceptions=True)
        for (cid, _kind, name, _cfg), res in zip(channels, results):
            if isinstance(res, Exception):
                log.error("notification channel %s: delivery of %r failed", name, n.title, exc_info=res)
            if res is not True and n.event != "test":  # it comes with the next collected message
                _hold(cid, n)
    except Exception:  # never let alerting break the caller
        log.exception("notification delivery failed")


def _retry_wait(exc: BaseException) -> float | None:
    """None: trying again cannot help (wrong token, bad address ...). Otherwise the least number of seconds to wait."""
    if isinstance(exc, DeliveryError):
        if exc.status in (408, 425, 429) or exc.status >= 500:
            return min(exc.retry_after, RETRY_AFTER_MAX_S)
        return None
    if isinstance(exc, httpx.TransportError):
        return None if isinstance(exc, httpx.UnsupportedProtocol) else 0.0
    # e-mail; SMTPException is an OSError too, so it comes first. 4xx means "try again later" (greylisting), 5xx is final
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return 0.0 if all(400 <= code < 500 for code, _ in exc.recipients.values()) else None
    if isinstance(exc, smtplib.SMTPResponseException):
        return 0.0 if exc.smtp_code < 500 else None
    if isinstance(exc, smtplib.SMTPException):
        return 0.0 if isinstance(exc, smtplib.SMTPServerDisconnected) else None
    if isinstance(exc, ssl.SSLCertVerificationError):
        return None
    return 0.0 if isinstance(exc, OSError) else None


def _retry_after(r: httpx.Response) -> float:
    """Seconds the service asks us to wait: the Retry-After header, or Telegram's and Discord's JSON field."""
    values: list[Any] = [r.headers.get("retry-after")]
    try:
        body = r.json()
        if isinstance(body, dict):
            params = body.get("parameters")
            values += [body.get("retry_after"), params.get("retry_after") if isinstance(params, dict) else None]
    except ValueError:
        pass
    waits = [_num(v, 0) for v in values]
    return max([w for w in waits if math.isfinite(w)] + [0.0])


def _set_status(cid: int, status: str) -> None:
    try:
        with session_scope() as db:
            ch = db.get(NotificationChannel, cid)
            if ch is not None:
                ch.last_sent = utcnow()
                ch.last_status = status[:500]
    except Exception:  # only the status shown in the settings - never a reason to drop or repeat an alert
        log.exception("notification channel status not saved")


async def _deliver_channel(cid: int, kind: str, name: str, cfg: dict, n: Notification) -> bool:
    """Send to one channel, again after a wait while the service is busy or unreachable. False: it did not arrive."""
    started = time.monotonic()
    attempt = 0
    while True:
        attempt += 1
        late = time.monotonic() - started
        msg = n
        remarks = [x for x in (_over(n), f"delivered {round(late / 60)} min late" if late >= LATE_S else "") if x] if attempt > 1 else []
        if remarks:
            msg = copy.copy(n)
            msg.message = f"({', '.join(remarks)} - the first attempt failed)" + ("\n" + n.message if n.message else "")
        try:
            await send(kind, cfg, msg)
        except Exception as exc:  # noqa: BLE001
            error = str(exc) or type(exc).__name__
            wait = _retry_wait(exc)
        else:
            _set_status(cid, "ok")
            if attempt > 1:
                log.info("notification channel %s: delivered at attempt %d: %r", name, attempt, n.title)
            return True
        if wait is None or attempt > len(RETRY_DELAYS_S):
            _set_status(cid, f"error: {error}")
            log.warning("notification channel %s failed: %s - not delivered after %d attempt%s: %r",
                        name, error, attempt, "" if attempt == 1 else "s", n.title)
            return False
        # a little random, so alerts refused together do not come back together
        wait = max(wait, RETRY_DELAYS_S[attempt - 1]) * random.uniform(1, 1.25)
        _set_status(cid, f"error: {error} - trying again")
        log.info("notification channel %s: %s - trying again in %.0f s: %r", name, error, wait, n.title)
        waiting = cid, n.extra.get("begins")
        _trying.append(waiting)  # only while it waits: what is on its way cannot say any more that it is over
        try:
            await asyncio.sleep(wait)
        except asyncio.CancelledError:
            log.warning("notification channel %s: NovaShield stopped before this was delivered: %r", name, n.title)
            raise
        finally:
            _trying.remove(waiting)
        with session_scope() as db:  # changed, switched off or deleted in the meantime?
            ch = db.get(NotificationChannel, cid)
            current = _decrypt_config(ch) if ch is not None and ch.enabled and ch.kind == kind else None
        if current is None:
            log.warning("notification channel %s was switched off or deleted - not delivered: %r", name, n.title)
            return True  # nothing waits for a channel nobody wants any more
        cfg = current


async def deliver_test(kind: str, cfg: dict) -> str | None:
    n = Notification("test", "info", "NovaShield test notification",
                     "If you can read this, the channel works.")
    try:
        if kind in ("telegram", "ntfy"):  # with a button like those of real alerts
            _finish(n, "/#/")
            if n.link:
                n.extra["actions"] = [{"label": "Open NovaShield", "token": "", "risk": "high", "login": True, "url": n.link, "post": ""}]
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


def _linkable(url: str) -> bool:
    """Telegram refuses a message with a button to a name without a dot (https://nas:8443)."""
    host = urlsplit(url).hostname or ""
    return "." in host or ":" in host


def _cut(text: str, size: int) -> str:
    raw = text.encode("utf-8", "replace")
    return raw.decode() if len(raw) <= size else raw[:size - 4].decode("utf-8", "ignore") + " ..."


def _read_by_others(cfg: dict) -> bool:
    """A topic on ntfy.sh without a token: anyone who guesses its name reads along. It gets no buttons and no links that act."""
    return "ntfy.sh" in (cfg.get("server") or "https://ntfy.sh") and not cfg.get("token")


async def send(kind: str, cfg: dict, n: Notification) -> None:
    try:
        await _send(kind, cfg, n)
    except DeliveryError as exc:
        if (kind not in ("telegram", "ntfy") or exc.status not in (400, 413) or not any(a.get("url") for a in n.extra.get("actions", []))
                or kind == "ntfy" and _read_by_others(cfg)):
            raise
        m = copy.copy(n)  # perhaps only a button was refused: the same message, with links in the text
        m.extra = {**n.extra, "links": True}
        await _send(kind, cfg, m)


async def _send(kind: str, cfg: dict, n: Notification) -> None:
    links = bool(n.extra.get("links"))
    async with Client(limit=MIB // 4, cut=True, total=60, timeout=15, cookies=0, follow_redirects=False) as client:
        if kind == "ntfy":
            server = (cfg.get("server") or "https://ntfy.sh").rstrip("/")
            headers = {"Authorization": f"Bearer {cfg['token']}"} if cfg.get("token") else {}
            body = {"topic": cfg["topic"], "title": n.title[:250], "message": _cut(n.text(with_actions=links, limit=3800), 3800),
                    "priority": _prio5(n.severity), "tags": ["shield", n.severity]}
            if n.link:
                body["click"] = n.link
            acts = [] if links or _read_by_others(cfg) else [a for a in n.extra.get("actions", []) if a.get("url")]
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
                    "message": n.text(limit=1024), "priority": 1 if n.severity in ("high", "critical") else 0}
            if n.link:
                data["url"] = n.link
            r = await client.post("https://api.pushover.net/1/messages.json", data=data)
        elif kind == "telegram":
            buttons, plain = [], []
            for a in n.extra.get("actions", []):
                if a["risk"] != "high" and not a["login"]:
                    buttons.append({"text": a["label"], "callback_data": f"ns:{a['token']}"})
                elif a.get("url") and _linkable(a["url"]) and not links:
                    buttons.append({"text": f"{a['label']} ↗", "url": a["url"]})
                else:
                    plain.append(a)
            m = copy.copy(n)
            m.extra = {**n.extra, "actions": plain}  # what cannot be a button is a link in the text
            payload: dict[str, Any] = {"chat_id": cfg["chat_id"], "text": m.text(limit=4000), "disable_web_page_preview": True}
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
        raise DeliveryError(r.status_code, " ".join(r.text.split())[:200], _retry_after(r))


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
    security = str(cfg.get("security") or "starttls").strip().lower()
    if security not in ("ssl", "starttls", "none", "no", "off", "plain"):  # "tls", "SSL/TLS" ...: encrypted, the way the port expects it
        security = "ssl" if port == 465 else "starttls"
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
