# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Decoy TCP ports on the NovaShield machine. Nothing legitimate connects to them,
so every touch is a scanner or a compromised device probing your network."""
from __future__ import annotations

import asyncio
import ipaddress
from typing import Any
import logging

from .db import session_scope
from .models import ThreatEvent, ThreatIP, utcnow
from .notify import notify
from .settings_store import all_settings
from . import shield

log = logging.getLogger("novashield.honeypot")

BANNERS = {21: b"220 FTP server ready\r\n", 22: b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n", 23: b"\r\nlogin: ",
           2323: b"\r\nlogin: ", 25: b"220 mail ESMTP\r\n", 3306: b"\x4a\x00\x00\x00\x0a5.7.33\x00"}  # only if the machine is unknown
BANNERS[2222] = BANNERS[22]  # the SSH honeypot's usual port, when it is a plain decoy instead
_servers: dict[int, asyncio.base_events.Server] = {}
# tarpit (opt-in): instead of closing, keep the connection open and send a line now and then - a bot waits for minutes
_tarpit = {"on": False, "active": 0}
TARPIT_MAX, TARPIT_S, TARPIT_EVERY_S = 128, 3600, 10.0


def set_tarpit(on: bool) -> None:
    _tarpit["on"] = bool(on)


async def _hold(writer: asyncio.StreamWriter, port: int) -> None:
    """Endless, harmless lines until the other side gives up (or an hour is over). Costs us a sleeping coroutine."""
    import secrets

    end = asyncio.get_running_loop().time() + TARPIT_S
    while asyncio.get_running_loop().time() < end:
        await asyncio.sleep(TARPIT_EVERY_S)
        line = secrets.token_hex(secrets.randbelow(24) + 4)  # SSH clients wait for a line that starts with "SSH-"
        writer.write((("Please wait, " if port not in (22, 2222) else "") + line + "\r\n").encode())
        await asyncio.wait_for(writer.drain(), 30)


def banner(port: int, sensor: int | None = None) -> bytes | None:
    """The first words of a decoy port: from the invented machine of this installation (or sensor), like the SSH honeypot."""
    if port not in BANNERS:
        return None
    try:
        from . import ssh_honeypot

        return ssh_honeypot.identity(sensor).banner(port) or BANNERS[port]
    except Exception:  # noqa: BLE001 - no data directory: the generic words
        return BANNERS[port]


async def _handle(reader: Any, writer: Any, port: int, origin: str = "", sensor: int | None = None) -> None:
    """One connection to a decoy port - NovaShield's own, or one a sensor server passed on (origin = attacker)."""
    peer = (origin, 0) if origin else (writer.get_extra_info("peername") or ("?", 0))
    ip = shield.valid_ip(str(peer[0])) or str(peer[0])
    sample = b""
    hold = _tarpit["on"] and _tarpit["active"] < TARPIT_MAX
    try:
        first = banner(port, sensor)
        if first and not (hold and port in (22, 2222)):
            writer.write(first)
            await writer.drain()
        sample = await asyncio.wait_for(reader.read(256), 4)
    except Exception:  # noqa: BLE001
        pass
    if not hold:
        writer.close()
    record(ip, port, sample.decode(errors="replace").strip()[:200], host_id=sensor)
    if hold:
        _tarpit["active"] += 1
        try:
            await _hold(writer, port)
        except Exception:  # noqa: BLE001 - the other side gave up
            pass
        finally:
            _tarpit["active"] -= 1
            writer.close()


def record(ip: str, port: int, sample: str, kind: str = "honeypot", host_id: int | None = None) -> None:
    try:
        internal = ipaddress.ip_address(ip).is_private
    except ValueError:
        internal = False
    with session_scope() as db:
        settings = all_settings(db)
        db.add(ThreatEvent(ip=ip, host_id=host_id, kind=kind, count=1, ts=utcnow(), sample=f"port {port}: {sample}"))
        key, prefix = shield.threat_key(ip, settings)  # IPv6 adds up per /64
        t = db.query(ThreatIP).filter(ThreatIP.ip == key).first()
        if t is None:
            t = ThreatIP(ip=key, prefix_len=prefix, score=0.0, kinds={}, host_ids=[], first_seen=utcnow(), last_seen=utcnow())
            db.add(t)
        now = utcnow()
        t.score = round(shield.decayed(t.score or 0, t.last_seen, now, float(settings.get("shield_score_decay_hours", 24))) + shield.WEIGHTS[kind], 2)
        kinds = dict(t.kinds or {})
        kinds[kind] = kinds.get(kind, 0) + 1
        t.kinds, t.last_seen, t.events_total = kinds, now, (t.events_total or 0) + 1
        db.flush()
        newly = shield.evaluate(db, settings, [key])
    what = "the SSH honeypot" if kind == "ssh_honeypot" else f"decoy port {port}"
    if internal:
        notify("honeypot", "high", f"Device {ip} is probing your network",
               f"It connected to {what}. Nothing legitimate does this - the device may be compromised. Payload: {sample[:120]}",
               dedup_key=f"hp:{ip}", link_path="/#/shield")
    else:
        notify("honeypot", "medium", f"Internet scanner {ip} hit {what}", sample[:150],
               dedup_key=f"hp:{ip}", link_path="/#/shield")
    if newly:
        from . import realtime

        realtime.broadcast_block([x.ip for x in newly])


async def reconfigure(ports: list[int]) -> dict[int, str]:
    wanted = {int(p) for p in ports if 0 < int(p) < 65536}
    status = {}
    for p in list(_servers):
        if p not in wanted:
            _servers.pop(p).close()
    for p in wanted:
        if p in _servers:
            status[p] = "listening"
            continue
        try:
            _servers[p] = await asyncio.start_server(lambda r, w, port=p: _handle(r, w, port), host=None, port=p)
            status[p] = "listening"
        except OSError as exc:
            status[p] = f"error: {exc.strerror or exc}"
            log.warning("honeypot port %s: %s", p, exc)
    return status


def status() -> list[int]:
    return sorted(_servers)
