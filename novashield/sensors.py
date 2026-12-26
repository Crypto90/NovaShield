# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Honeypot sensors: the honeypot answers on a server's ports, without running anything there.

A server chosen as a sensor lets its own sshd listen on a few ports for NovaShield (remote port forwarding). Every
connection an attacker opens there is passed back over NovaShield's outgoing SSH connection - with the attacker's
address - into the SSH honeypot and the decoy ports, which run inside NovaShield. Nothing is opened in the network
NovaShield lives in, and no honeypot code runs on the server.

The connection uses its own key. The server accepts it for exactly this (authorized_keys: restrict,port-forwarding,
permitlisten for the chosen ports, command="/bin/false"): it can neither run a command nor start the gate, and it
can listen on no other port. The playbook honeypot_sensor (tier manage) sets the server up and takes it down.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Any

import asyncssh

from .crypto import get_vault
from .db import session_scope
from .models import Host, Setting, utcnow

log = logging.getLogger("novashield.sensors")

KEY_SETTING = "honeypot_sensor_key"
KEY_COMMENT = "novashield-honeypot-sensor"
MAX_PORTS = 8
LOW_PORT = 1024  # NovaShield's account is no root: sshd lets it listen from here up
BACKOFF_MAX_S = 300


def key(db) -> tuple[str, str]:
    """(private key in OpenSSH format, public key line) - made once per installation."""
    row = db.get(Setting, KEY_SETTING)
    if row is None or not isinstance(row.value, dict) or not row.value.get("private"):
        k = asyncssh.generate_private_key("ssh-ed25519", comment=KEY_COMMENT)
        value = {"private": get_vault().encrypt(k.export_private_key().decode(), "sensor"),
                 "public": k.export_public_key().decode().strip()}
        if row is None:
            db.add(Setting(key=KEY_SETTING, value=value))
        else:
            row.value = value
        db.flush()
        row = db.get(Setting, KEY_SETTING)
    return get_vault().decrypt(row.value["private"], "sensor"), row.value["public"]


def fingerprint(db) -> str:
    """Of the key above, as ssh-keygen shows it. "" while there is none."""
    row = db.get(Setting, KEY_SETTING)
    try:
        return asyncssh.import_public_key(row.value["public"]).get_fingerprint()
    except (AttributeError, KeyError, TypeError, asyncssh.KeyImportError):
        return ""


def ports(params: dict[str, Any], ssh_ports: list[int] | None = None) -> tuple[int, list[int]]:
    """(SSH honeypot port or 0, decoy TCP ports), validated - raises ValueError."""
    def one(v: Any) -> int:
        p = int(v)
        if not LOW_PORT <= p <= 65535:
            raise ValueError(f"port {p}: only {LOW_PORT}-65535 (NovaShield's account on the server is no root)")
        return p

    try:
        ssh = one(params["ssh_port"]) if str(params.get("ssh_port") or "0").strip() not in ("", "0") else 0
        tcp = sorted({one(x) for x in re.split(r"[\s,;]+", str(params.get("tcp_ports") or "")) if x})
    except (TypeError, ValueError) as exc:
        raise ValueError(str(exc) if "port" in str(exc) else "ports must be numbers") from exc
    if ssh and ssh in tcp:
        raise ValueError(f"port {ssh} is given twice")
    if not ssh and not tcp:
        raise ValueError("give at least one port")
    if len(tcp) + bool(ssh) > MAX_PORTS:
        raise ValueError(f"at most {MAX_PORTS} ports")
    taken = set(ssh_ports or [])
    clash = [p for p in [ssh, *tcp] if p in taken]
    if clash:
        raise ValueError(f"port {clash[0]} is the server's real SSH port")
    return ssh, tcp


def state(host: Host) -> dict[str, Any]:
    return dict((host.options or {}).get("honeypot_sensor") or {})


def decoys(host: Host) -> set[int]:
    """The ports its sshd opens for NovaShield. (After a broken connection sshd may keep them for a while.)"""
    cfg = state(host)
    return {p for p in (cfg.get("ssh"), *(cfg.get("tcp") or [])) if p}


def job_done(db, host: Host, params: dict[str, Any], status: str, output: str) -> None:
    """Remember what the playbook set up, then start or stop the listeners."""
    if status != "success":
        return
    opts = dict(host.options or {})
    if str((params or {}).get("action") or "install") == "remove":
        opts.pop("honeypot_sensor", None)
    else:
        ssh, tcp = ports(params)
        opts["honeypot_sensor"] = {"ssh": ssh, "tcp": tcp, "at": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")}
    host.options = opts


# --------------------------------------------------------------------------- the connections


class Sensor:
    """One server: an SSH connection with the sensor key that keeps its listeners open."""

    def __init__(self, host_id: int) -> None:
        self.host_id = host_id
        self.task: asyncio.Task | None = None
        self.status: dict[str, Any] = {"state": "starting", "error": "", "since": None, "ports": [], "connections": 0}

    def start(self) -> None:
        self.task = asyncio.get_running_loop().create_task(self._run())

    def stop(self) -> None:
        if self.task:
            self.task.cancel()

    async def _run(self) -> None:
        backoff = 10
        while True:
            try:
                await self._serve()
                backoff = 10
            except asyncio.CancelledError:
                break
            except Exception as exc:  # noqa: BLE001 - reported in the status, tried again
                self.status.update(state="error", error=str(exc)[:300] or type(exc).__name__)
                log.info("sensor %s: %s", self.host_id, exc)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, BACKOFF_MAX_S)

    def _visitor(self, orig_host: str) -> str:
        """The attacker's address as the server names it - it has to be one, before anything is recorded."""
        from . import shield

        ip = shield.valid_ip(orig_host)
        if ip is None:
            raise asyncssh.ChannelOpenError(asyncssh.OPEN_ADMINISTRATIVELY_PROHIBITED, "not an address")
        self.status["connections"] += 1
        return ip

    async def _serve(self) -> None:
        from . import engine, honeypot, ssh_honeypot
        from .connectors.ssh import connect

        with session_scope() as db:
            host = db.get(Host, self.host_id)
            if host is None or not state(host):
                raise RuntimeError("no sensor configured")
            if not host.host_key:
                raise RuntimeError("the server's host key is not pinned yet")
            cfg = state(host)
            target = engine.build_target(host)
            target.private_key, _ = key(db)
            target.passphrase = target.password = None
        conn = await connect(target)
        listeners = []
        try:
            def ssh_handler(port: int):
                def factory(orig_host: str, orig_port: int):
                    ip = self._visitor(orig_host)
                    return lambda r, w: ssh_honeypot.serve_forwarded(r, w, ip, port, self.host_id)
                return factory

            def tcp_handler(port: int):
                def factory(orig_host: str, orig_port: int):
                    ip = self._visitor(orig_host)
                    return lambda r, w: honeypot._handle(r, w, port, ip, self.host_id)
                return factory

            for p in [cfg["ssh"]] if cfg.get("ssh") else []:
                listeners.append(await conn.conn.start_server(ssh_handler(p), "", p))
            for p in cfg.get("tcp") or []:
                listeners.append(await conn.conn.start_server(tcp_handler(p), "", p))
            self.status.update(state="listening", error="", since=time.time(), ports=[cfg.get("ssh")] * bool(cfg.get("ssh")) + list(cfg.get("tcp") or []))
            await conn.conn.wait_closed()
            raise ConnectionError("the server closed the sensor connection")
        finally:
            for lst in listeners:
                lst.close()
            conn.conn.close()


_sensors: dict[int, Sensor] = {}


def reconcile() -> None:
    """Listeners for every server that is set up as a sensor, none for the others."""
    with session_scope() as db:
        wanted = {h.id for h in db.query(Host).filter(Host.enabled.is_(True), Host.kind == "linux").all() if state(h)}
    for hid in list(_sensors):
        if hid not in wanted:
            _sensors.pop(hid).stop()
    for hid in wanted - set(_sensors):
        s = _sensors[hid] = Sensor(hid)
        s.start()


def restart(host_id: int) -> None:
    s = _sensors.pop(host_id, None)
    if s:
        s.stop()
    reconcile()


def stop_all() -> None:
    for s in _sensors.values():
        s.stop()
    _sensors.clear()


def status() -> dict[int, dict[str, Any]]:
    return {hid: dict(s.status) for hid, s in _sensors.items()}
