# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Scan and probe orchestration."""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

from .audit import audit
from .connectors.ssh import Connection, HostKeyMismatch, SSHError, Target, connect, fingerprint
from .crypto import get_vault
from .db import session_scope
from .models import Finding, HealthSample, Host, RiskAcceptance, Scan, Vulnerability, utcnow
from .notify import notify
from .scanner import checks as checks_mod
from .scanner import internetdb
from .scanner.external import external_scan
from .scanner.parse import has_meta, parse_all
from .scanner.scoring import category_scores, grade, health_status, score
from .scanner import synology
from .scanner.vulns import ecosystem_for, lookup
from .scanner import windows as win
from .settings_store import all_settings
from . import alarms, botnet, gate, integrations, selfaddr, shield, traps

ALARM_CHECKS = {"HLT-001", "HLT-002", "HLT-003", "HLT-004", "HLT-005"}  # notified per metric by alarms.py
_bg: set = set()  # background tasks (keep references)

log = logging.getLogger("novashield.engine")

COLLECT_SCRIPT = (Path(__file__).parent / "scanner" / "collect.sh").read_text()

_running_scans: set[int] = set()
_running_probes: set[int] = set()
_sem: asyncio.Semaphore | None = None


def semaphore() -> asyncio.Semaphore:
    global _sem
    if _sem is None:
        from .config import get_settings

        _sem = asyncio.Semaphore(get_settings().max_parallel_scans)
    return _sem


def is_scanning(host_id: int) -> bool:
    return host_id in _running_scans


# --------------------------------------------------------------------------- connection helpers


def build_target(host: Host) -> Target:
    vault = get_vault()
    t = Target(address=host.address, port=host.port or 22, username=host.username or "root",
               pinned_host_key=host.host_key, sudo_mode=host.sudo_mode or "nopasswd",
               expected_fps=list((host.options or {}).get("host_key_fps") or []))
    cred = host.credential
    if cred is not None:
        secret = vault.decrypt(cred.secret_enc, "credential")
        if cred.kind == "ssh_key":
            t.private_key = secret
            if cred.passphrase_enc:
                t.passphrase = vault.decrypt(cred.passphrase_enc, "credential")
        else:
            t.password = secret
    if host.sudo_password_enc:
        t.sudo_password = vault.decrypt(host.sudo_password_enc, "sudo")
    return t


def build_api_target(host: Host) -> integrations.ApiTarget:
    mod = integrations.MODULES[host.kind]
    opts = {**mod.DEFAULTS, **(host.options or {})}
    secret = ""
    if host.credential is not None:
        if host.credential.kind == "ssh_key" or host.credential.managed:
            # an SSH private key is never sent anywhere as an API secret
            raise integrations.ApiError("an SSH key cannot be used as the secret of an API integration")
        secret = get_vault().decrypt(host.credential.secret_enc, "credential")
    return integrations.ApiTarget(address=host.address, port=host.port or int(opts.get("port", 443)), username=host.username or "",
                                  secret=secret, scheme=opts.get("scheme", "https"), verify_tls=bool(opts.get("verify_tls", True)),
                                  options=opts, tls_pin_pem=str(opts.get("tls_pin_pem") or ""))


async def pin_on_first_use(host_id: int, api: integrations.ApiTarget) -> None:
    """Devices with their own certificate (no public CA): on first contact NovaShield pins the certificate it is shown and
    from then on accepts only that one - a later man in the middle with another certificate is refused."""
    if not api.pinning or api.tls_pin_pem or api.transport is not None:
        return
    from .integrations.base import cert_fingerprint, fetch_certificate

    pem = await fetch_certificate(api.address, api.port)
    api.tls_pin_pem = pem
    with session_scope() as db:
        h = db.get(Host, host_id)
        if h is not None:
            h.options = {**(h.options or {}), "tls_pin_pem": pem, "tls_pin": cert_fingerprint(pem)}
            audit(db, "system", "tls.pinned", h.name, cert_fingerprint(pem))


async def _own_domains(address: str, names: list[str]) -> list[str]:
    """Domain names a server reports about itself are probed only when they point to that server or to a public
    address - a server cannot make NovaShield probe internal targets of its choice. URLs an operator entered
    (web_urls) are used as they are."""
    from .netutil import ip_obj, resolve

    own = {a for a in await resolve(address)}
    out = []
    for n in names:
        if not isinstance(n, str) or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", n) or ip_obj(n) is not None:
            continue  # names only - no ports, paths or addresses
        addrs = await resolve(n)
        if addrs and all(a in own or a.is_global for a in addrs):
            out.append(n)
    return out


def cert_pin(api: integrations.ApiTarget) -> str:
    from .integrations.base import cert_fingerprint

    return f"TLS {cert_fingerprint(api.tls_pin_pem)}" if api.tls_pin_pem else ""


def _tls_hint(exc: Exception, api: integrations.ApiTarget | None) -> str:
    msg = f"{type(exc).__name__}: {exc}"
    if api is not None and api.pinning and api.tls_pin_pem and "CERTIFICATE_VERIFY_FAILED" in str(exc):
        return ("the device presented a different TLS certificate than the one NovaShield pinned - if you renewed it, "
                "confirm the new one in the system settings ('Trust the new certificate'); otherwise someone may be "
                f"intercepting the connection. ({msg[:200]})")
    return msg


async def open_host(host_id: int, purpose: str = "scan") -> Connection:
    with session_scope() as db:
        host = db.get(Host, host_id)
        if host is None:
            raise SSHError("host not found")
        target = build_target(host)
        name = host.name
    try:
        conn = await connect(target)
    except HostKeyMismatch as exc:
        with session_scope() as db:
            host = db.get(Host, host_id)
            if host.status != "hostkey_mismatch":
                notify("hostkey_mismatch", "critical", f"SSH host key of {name} changed",
                       f"{exc}. NovaShield stopped connecting. If the server was reinstalled, reset the pinned key in the host settings.",
                       host=name, link_path=f"/#/hosts/{host_id}")
                audit(db, "system", "hostkey.mismatch", name, str(exc))
            host.status = "hostkey_mismatch"
            host.status_detail = str(exc)
        raise
    if conn.host_key != (target.pinned_host_key or "").strip():
        with session_scope() as db:
            host = db.get(Host, host_id)
            if host.host_key != conn.host_key:
                old = host.host_key_fp
                host.host_key = conn.host_key
                host.host_key_fp = fingerprint(conn.host_key)
                audit(db, "system", "hostkey.pinned" if not old else "hostkey.repinned",
                      name, host.host_key_fp + (f" (was {old}; matches the fingerprint verified by an admin)" if old else ""))
    return conn


# --------------------------------------------------------------------------- access: gate or legacy sudo


def access_of(host: Host) -> dict[str, Any]:
    """How NovaShield may act on a Linux server: {"mode": "gate"|"agent", "tier": ...} or {"mode": "legacy"} (full sudo)."""
    return dict((host.options or {}).get("access") or {"mode": "legacy"})


def access_of_id(host_id: int) -> dict[str, Any]:
    with session_scope() as db:
        host = db.get(Host, host_id)
        return access_of(host) if host else {}


def agent_shield(host_id: int) -> tuple[str, str]:
    """(hash, data) of the Active Shield a push agent should load - ("off", "") when it should have none."""
    with session_scope() as db:
        host = db.get(Host, host_id)
        # the agent's gate enforces the tier as well - NovaShield does not even offer rules the server did not allow
        if host is None or not host.shield_enabled or not gate.allows(access_of(host), "shield"):
            return "off", ""
        settings = all_settings(db)
        sets = shield.desired_sets(db, settings)
        ssh_ports = sorted(set((host.facts or {}).get("ssh_ports") or []) | {host.port or 22})
        pg = list(host.port_guard or [])
        observe = bool((host.options or {}).get("shield_observe"))
        cover, name = access_of(host).get("cover"), host.name
        data = gate.shield_data(sets, ssh_ports, host.shield_ssh_ratelimit, host.shield_drop_invalid, pg, observe, cover)
        renderer = gate.renderer(access_of(host))
    _cover_note(host_id, name, sets, cover)  # never inside a database session
    import hashlib

    # the agent re-applies whenever this hash changes - including after its gate was updated (same data, new rules)
    return hashlib.sha256(f"{renderer}\n{data}".encode()).hexdigest()[:24], data


def _cover_note(host_id: int, name: str, sets: dict[str, list[str]], cover: Any) -> None:
    dropped = gate.cover_dropped(sets, cover)
    if dropped:
        c = list(cover or gate.DEFAULT_COVER)
        notify("shield", "medium", f"Blocklist too broad for {name}: {dropped} networks left out",
               f"All blocked networks together may cover at most a /{c[0]} of IPv4 and a /{c[1]} of IPv6 on this server "
               "(a limit set on the server, so a compromised NovaShield cannot cut it off the internet). The broadest feed "
               "or country entries were left out; single attacker addresses always stay. Check your feeds and network "
               f"blocks, or raise the limit on the server as root: novashield-gate set-cover {max(1, c[0] - 1)} {max(1, c[1] - 2)}",
               host=name, dedup_key=f"cover:{host_id}:{dropped // 50}", link_path=f"/#/hosts/{host_id}")


def _store_access(host_id: int, record: dict[str, Any]) -> dict[str, Any]:
    with session_scope() as db:
        host = db.get(Host, host_id)
        if host is None:
            return record
        prev = (host.options or {}).get("access") or {}
        host.options = {**(host.options or {}), "access": record}
        if prev and (prev.get("mode"), prev.get("tier")) != (record.get("mode"), record.get("tier")):
            audit(db, "system", "access.changed", host.name,
                  f"{prev.get('mode')}/{prev.get('tier', '-')} -> {record.get('mode')}/{record.get('tier', '-')}")
            if record.get("mode") == "gate" and prev.get("mode") == "gate":
                notify("gate", "medium", f"NovaShield access on {host.name} is now '{record.get('tier')}'",
                       f"The server's admin changed the gate tier from '{prev.get('tier')}' to '{record.get('tier')}'.",
                       host=host.name, dedup_key=f"tier:{host_id}:{record.get('tier')}", link_path=f"/#/hosts/{host_id}")
        if record.get("state") == "modified" and prev.get("state") != "modified":
            notify("gate", "critical", f"NovaShield gate on {host.name} was modified",
                   "The gate files on the server do not match this NovaShield version although the version number does. "
                   "Someone changed them on the server - check who has root there.", host=host.name,
                   dedup_key=f"gate-mod:{host_id}", link_path=f"/#/hosts/{host_id}")
    return record


async def detect_access(conn: Connection, host_id: int) -> dict[str, Any]:
    """Ask the server whether NovaShield's key is bound to the gate, and with which tier."""
    try:
        r = await conn.run(gate.cmd("version"), timeout=30)
        info = gate.parse_version(r.stdout + "\n" + r.stderr)
    except SSHError:
        info = None
    return _store_access(host_id, gate.access_record(info, utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")))


async def gate_call(conn: Connection, access: dict[str, Any], verb: str, *args: Any, data: str = "",
                    timeout: float = 120):
    """A gate command: the installed gate (restricted access) or a temporary copy run as root (legacy access)."""
    if access.get("mode") == "gate":
        return await conn.run(gate.cmd(verb, *args), input=data or None, timeout=timeout)
    return await conn.run_script(gate.local_script([verb, *(str(a) for a in args)], data), privileged=True, timeout=timeout)


async def run_root(conn: Connection, access: dict[str, Any], script: str, timeout: float = 300, what: str = "This action"):
    """Run a script as root - through the gate's `run` (needs the manage tier) or sudo (legacy)."""
    if access.get("mode") == "gate":
        gate.require(access, "run", what)
        return await conn.run(gate.cmd("run"), input=script, timeout=timeout)
    return await conn.run_script(script, privileged=True, timeout=timeout)


async def stream_root(conn: Connection, access: dict[str, Any], script: str, on_output, timeout: float = 1800,
                      what: str = "This action"):
    if access.get("mode") == "gate":
        gate.require(access, "run", what)
        return await conn.stream(gate.cmd("run"), script, on_output, timeout)
    return await conn.stream_script(script, on_output, privileged=True, timeout=timeout)


async def run_collect(conn: Connection, mode: str, cursors: dict[str, Any], refresh: bool = False,
                      trivy: bool = False, access: dict[str, Any] | None = None) -> tuple[str, str]:
    timeout = 900 if mode == "scan" else 120
    if (access or {}).get("mode") == "gate":
        res = await conn.run(gate.cmd("collect", mode, int(float(cursors.get("ssh", 0) or 0)), int(float(cursors.get("web", 0) or 0)),
                                      int(bool(refresh)), int(bool(trivy))), timeout=timeout)
        if not has_meta(res.stdout):
            raise SSHError(f"gate collector failed (exit {res.exit_status}): {(res.stderr or res.stdout).strip()[:400]}")
        return res.stdout, ""
    env = {"NS_MODE": mode, "NS_REFRESH": "1" if refresh else "0",
           "NS_SINCE_SSH": int(float(cursors.get("ssh", 0) or 0)), "NS_SINCE_WEB": int(float(cursors.get("web", 0) or 0)),
           "NS_TRIVY": "1" if trivy else "0"}
    warning = ""
    res = await conn.run_script(COLLECT_SCRIPT, privileged=True, timeout=timeout, env=env)
    if not has_meta(res.stdout) and not conn.is_root and conn.target.sudo_mode != "none":
        warning = f"sudo failed ({res.stderr.strip()[:200]}) - ran without root, results are limited"
        res = await conn.run_script(COLLECT_SCRIPT, privileged=False, timeout=timeout, env=env)
    if not has_meta(res.stdout):
        raise SSHError(f"collector failed (exit {res.exit_status}): {res.stderr.strip()[:400]}")
    return res.stdout, warning


# --------------------------------------------------------------------------- host bookkeeping


def _older_than(stamp: str | None, seconds: float) -> bool:
    from datetime import datetime

    try:
        return (utcnow() - datetime.strptime(stamp or "", "%Y-%m-%dT%H:%M:%SZ")).total_seconds() > seconds
    except ValueError:
        return True


def _alarm_parts(host_id: int) -> tuple[str, ...]:
    """While a server streams 10-second metrics, CPU/load/memory/swap alarms are judged by the stream."""
    from . import realtime

    return alarms.PROBE_PARTS_WITH_STREAM if realtime.live_fresh(host_id) else alarms.ALL_PARTS


def _mark_offline(host_id: int, error: str) -> None:
    with session_scope() as db:
        host = db.get(Host, host_id)
        if host is None:
            return
        was = host.status
        if host.status != "hostkey_mismatch":
            host.status = "offline"
        host.status_detail = error[:1000]
        db.add(HealthSample(host_id=host_id, online=False))
        rebooting = (host.log_cursors or {}).get("reboot_until", 0) > time.time()
        if was == "online" and not rebooting:
            notify("host_down", "high", f"{host.name} is unreachable", error[:300], host=host.name,
                   dedup_key=f"down:{host_id}", link_path=f"/#/hosts/{host_id}")


def _mark_online(db, host: Host, facts: dict[str, Any]) -> None:
    if host.status in ("offline", "error") and host.last_seen:
        notify("host_up", "low", f"{host.name} is reachable again", host=host.name,
               dedup_key=f"up:{host.id}", link_path=f"/#/hosts/{host.id}")
    host.status = "online"
    host.status_detail = facts.get("meta", {}).get("_warning", "")
    host.last_seen = utcnow()
    meta = facts.get("meta", {})
    client = (meta.get("ssh_client") or "").split()
    if client:
        from .netutil import clean_ip

        ip = clean_ip(client[0])  # one plain address or nothing - never a network, never a scope ID
        if ip:
            host.observed_source_ip = ip
            selfaddr.note_seen(db, ip)  # notices when NovaShield's address changes (dynamic connection)
    os_ = facts.get("os") or {}
    if os_.get("id"):
        host.os_id, host.os_name, host.os_version = os_["id"], os_.get("pretty", ""), os_.get("version_id", "")
    if meta.get("kernel"):
        host.kernel = meta["kernel"]


def _release_upgrade(facts: dict[str, Any]) -> str:
    """Newer OS release this system can move to ('' if none or unknown)."""
    from . import releases

    os_ = facts.get("os") or {}
    if not os_.get("id"):
        return ""
    return releases.newer_release(os_["id"], os_.get("version_id", ""), (facts.get("release") or {}).get("new", "")) or ""


def _summary_facts(facts: dict[str, Any]) -> dict[str, Any]:
    h = facts.get("health", {})
    ctr = facts.get("containers", {})
    up = facts.get("updates", {})
    return {
        "hostname": facts.get("meta", {}).get("hostname", ""),
        "virt": facts.get("meta", {}).get("virt", "") or facts.get("meta", {}).get("container", ""),
        "uptime_s": float(facts.get("meta", {}).get("uptime") or 0),
        "arch": facts.get("meta", {}).get("arch", ""),
        "nproc": h.get("nproc"), "mem_total_mb": h.get("mem_total_mb"),
        "ssh_version": facts.get("ssh_version", ""),
        "pm": up.get("pm", ""), "pending_updates": up.get("total", 0), "security_updates": up.get("security_count", 0),
        "reboot_required": bool(h.get("reboot_required") or (facts.get("windows") or {}).get("rebootPending")),
        "release_upgrade": _release_upgrade(facts),
        "container_runtimes": list((ctr.get("runtimes") or {}).keys()),
        "containers_running": sum(1 for c in ctr.get("containers", []) if c.get("state") == "running"),
        "containers_total": len(ctr.get("containers", [])),
        "websites": facts.get("websites", {}).get("domains", []),
        "web_servers": facts.get("websites", {}).get("servers", []),
        "firewall": facts.get("firewall", {}).get("backends", []),
        "firewall_active": facts.get("firewall", {}).get("active", False),
        "package_count": facts.get("package_count", 0),
        "nft": facts.get("shield", {}).get("nft", False),
        "ssh_ports": [int(p) for p in facts.get("sshd", {}).get("config", {}).get("port", []) if str(p).isdigit()],
        "tz": facts.get("meta", {}).get("tz", "+0000"),
        "os_pretty": facts.get("os", {}).get("pretty", ""),
        "kernel": facts.get("kernel", {}).get("running", ""),
        "cpu_model": facts.get("kernel", {}).get("cpu_model", ""),
    }


def _ingest_logs(db, host: Host, facts: dict[str, Any], raw: dict[str, Any], settings: dict[str, Any]) -> shield.IngestResult:
    now = utcnow()
    cursors = dict(host.log_cursors or {})
    waf = {"waf": float(cursors.get("waf", 0) or 0), "app": float(cursors.get("app", 0) or 0)}
    events, c_ssh, c_web = shield.parse_log_batch(
        raw.get("ssh_log", []), raw.get("web_log", []), facts.get("meta", {}).get("tz", "+0000"), now,
        float(cursors.get("ssh", 0) or 0), float(cursors.get("web", 0) or 0),
        int(settings.get("shield_web_flood_requests", 1500) or 1500), cursors=waf, own_probe=selfaddr.own_probe,
        app_lines=raw.get("app_log", []), traffic=lambda info: botnet.observe(host.id, info),
        trap=traps.Lookup(db, host))
    res = shield.ingest(db, host, events, settings, now)
    try:
        botnet.check(db, host, settings, now, force=True)
    except Exception:  # noqa: BLE001 - the statistics must never break a scan
        log.exception("distributed-scraper check of %s failed", host.name)
    cursors = dict(host.log_cursors or {})  # ingest may have updated login_ips
    cursors["ssh"], cursors["web"] = max(c_ssh, float(cursors.get("ssh", 0) or 0)), max(c_web, float(cursors.get("web", 0) or 0))
    cursors["waf"] = max(waf["waf"], float(cursors.get("waf", 0) or 0))
    cursors["app"] = max(waf["app"], float(cursors.get("app", 0) or 0))
    host.log_cursors = cursors
    return res


def _scan_failed(host_id: int, scan_id: int, error: str) -> int:
    _mark_offline(host_id, error)
    with session_scope() as db:
        s = db.get(Scan, scan_id)
        s.status, s.error, s.finished_at = "failed", error[:2000], utcnow()
    return scan_id


def _ingest_windows(db, host: Host, raw: dict[str, Any], settings: dict[str, Any]) -> shield.IngestResult:
    now = utcnow()
    events = []
    for item in raw.get("win_failed") or []:
        ip = shield.valid_ip(str(item.get("ip", "")))
        if ip and int(item.get("count") or 0) > 0:
            events.append(shield.LogEvent(now, ip, "win_logon_failed", f"{item['count']} failed logons", extra={"count": int(item["count"])}))
    res = shield.ingest(db, host, events, settings, now)
    if raw.get("win_now"):
        cur = dict(host.log_cursors or {})
        cur["win"] = float(raw["win_now"])
        host.log_cursors = cur
    return res


def _after_block(newly: list) -> None:
    if newly:
        from . import realtime

        realtime.broadcast_block([t.ip for t in newly])


# --------------------------------------------------------------------------- shield sync


async def sync_shield(conn: Connection, host_id: int, force: bool = False, table_present: bool | None = None) -> str:
    """Bring the server's Active Shield in line with NovaShield's blocklist.

    The server receives data, not rules: the gate validates it, renders the nftables table, loads it and
    starts a dead-man timer. NovaShield then confirms over a NEW connection - if the new rules had locked
    NovaShield out, the server restores the previous rules by itself.
    """
    with session_scope() as db:
        host = db.get(Host, host_id)
        settings = all_settings(db)
        access = access_of(host)
        name = host.name
        if access.get("mode") == "gate" and not gate.allows(access, "shield"):
            if host.shield_enabled:
                host.shield_status = (f"error: this server grants NovaShield '{access.get('tier')}' access - the Active Shield "
                                      "needs 'protect' (on the server: novashield-gate set-tier protect)")
            return "restricted"
        if host.shield_enabled and access.get("shield_disabled"):
            host.shield_status = "error: switched off on the server by its admin (novashield-gate shield-on allows it again)"
            return "disabled on host"
        remove = not host.shield_enabled and (host.shield_status in ("active",) or force)
        if not host.shield_enabled and not remove:
            return "disabled"
    if remove:
        return await _remove_shield(conn, host_id, access)
    with session_scope() as db:
        host = db.get(Host, host_id)
        sets = shield.desired_sets(db, settings)
        ssh_ports = sorted(set((host.facts or {}).get("ssh_ports") or []) | {host.port or 22})
        pg = list(host.port_guard or [])
        observe = bool((host.options or {}).get("shield_observe"))
        # the gate that renders the rules is part of the hash: a new gate (or, on legacy servers, a new NovaShield with
        # a new gate copy) renders the same data into different rules, so the table is rebuilt once
        opts = {"ssh_ports": ssh_ports, "rl": host.shield_ssh_ratelimit, "inv": host.shield_drop_invalid, "pg": pg, "observe": observe,
                "gate": gate.renderer(access)}
        h = shield.sets_hash(sets, opts)
        stale = gate.stale_ruleset(access)  # the server says its loaded rules come from another gate version
        if not force and not stale and h == host.shield_hash and table_present is not False:
            return "unchanged"
        data = gate.shield_data(sets, ssh_ports, host.shield_ssh_ratelimit, host.shield_drop_invalid, pg, observe,
                                access.get("cover"))
    _cover_note(host_id, name, sets, access.get("cover"))
    res = await gate_call(conn, access, "shield-sync", data=data, timeout=180)
    return await _confirm_shield(host_id, name, access, res, h)


async def _remove_shield(conn: Connection, host_id: int, access: dict[str, Any]) -> str:
    # no database session is open while the server answers (a session must never wait across an await)
    res = await gate_call(conn, access, "shield-remove", timeout=60)
    with session_scope() as db:
        host = db.get(Host, host_id)
        if host is not None:
            host.shield_status = "" if res.exit_status == 0 else f"error: {res.stdout[-200:]}{res.stderr[-200:]}"
            host.shield_hash = ""
            acc = dict((host.options or {}).get("access") or {})
            if res.exit_status == 0 and acc.get("shield_gate") not in (None, "-"):
                host.options = {**(host.options or {}), "access": {**acc, "shield_gate": "-"}}
    return "disabled"


async def _confirm_shield(host_id: int, name: str, access: dict[str, Any], res, h: str) -> str:
    m = gate.TOKEN_RE.search(res.stdout)
    if res.exit_status != 0 or not m:
        msg = (res.stdout + res.stderr).strip()[-400:]
        with session_scope() as db:
            host = db.get(Host, host_id)
            host.shield_last_sync = utcnow()
            host.shield_status = f"error: {msg}"
        log.warning("shield sync failed on %s: %s", name, msg)
        return "error"
    confirmed, err = False, ""
    try:
        c2 = await open_host(host_id, "shield-confirm")
        async with c2:
            r2 = await gate_call(c2, access, "shield-confirm", m.group(1), timeout=60)
        confirmed = r2.exit_status == 0
        err = (r2.stdout + r2.stderr).strip()[-300:]
    except (SSHError, OSError, asyncio.TimeoutError) as exc:
        err = str(exc)[:300]
    with session_scope() as db:
        host = db.get(Host, host_id)
        host.shield_last_sync = utcnow()
        if confirmed:
            host.shield_status, host.shield_hash = "active", h
            acc = dict((host.options or {}).get("access") or {})
            if acc.get("mode") == "gate" and acc.get("shield_gate") is not None:
                acc["shield_gate"] = acc.get("version") or "-"  # the installed gate just rendered the loaded rules
                host.options = {**(host.options or {}), "access": acc}
            return "synced"
        host.shield_status = f"error: rolled back - NovaShield could not confirm the new rules over a new connection ({err})"
    notify("gate", "high", f"Shield change on {name} was rolled back",
           f"After loading the new firewall rules NovaShield could not log in again to confirm them ({err}). The server "
           "restores the previous rules automatically within 90 seconds.", host=name, dedup_key=f"shield-rb:{host_id}",
           link_path=f"/#/hosts/{host_id}")
    return "rolled back"


# --------------------------------------------------------------------------- full scan


def _demo() -> bool:
    from .config import get_settings

    return get_settings().demo_mode


async def scan_host(host_id: int, trigger: str = "manual", pushed: str | None = None) -> int | None:
    """Full scan. ``pushed``: collector output a push agent sent (NovaShield does not connect to the server)."""
    if host_id in _running_scans or _demo():
        return None
    _running_scans.add(host_id)
    try:
        async with semaphore():
            return await _scan(host_id, trigger, pushed)
    finally:
        _running_scans.discard(host_id)


async def _scan(host_id: int, trigger: str, pushed: str | None = None) -> int | None:
    started = time.monotonic()
    with session_scope() as db:
        host = db.get(Host, host_id)
        if host is None:
            return None
        settings = all_settings(db)
        scan = Scan(host_id=host_id, trigger=trigger, status="running")
        db.add(scan)
        db.flush()
        scan_id = scan.id
        prev = (db.query(Scan).filter(Scan.host_id == host_id, Scan.status == "done", Scan.id != scan_id)
                .order_by(Scan.id.desc()).first())
        prev_facts = prev.facts if prev else None
        prev_score = prev.score if prev else None
        prev_fail = {(f.check_id, f.title) for f in db.query(Finding).filter(Finding.scan_id == prev.id).all()
                     if f.status == "fail" and f.severity in ("critical", "high")} if prev else set()
        kind, address, name = host.kind, host.address, host.name
        expected, web_urls = list(host.expected_ports or []), list(host.web_urls or [])
        shield_enabled, username = host.shield_enabled, host.username

    facts: dict[str, Any] = {}
    raw: dict[str, Any] = {}
    if kind == "linux" and pushed is not None:
        facts, raw = parse_all(pushed)
        if "meta" not in facts or not facts.get("os"):
            return _scan_failed(host_id, scan_id, "the agent sent no usable collector output")
        with session_scope() as db:
            host = db.get(Host, host_id)
            facts["access"] = access_of(host)
            host.facts = {**(host.facts or {}), **_summary_facts(facts)}
    elif kind == "linux":
        if access_of_id(host_id).get("mode") == "agent":
            return _scan_failed(host_id, scan_id, "this server uses the push agent - it sends its scans itself")
        try:
            conn = await open_host(host_id)
            async with conn:
                access = await detect_access(conn, host_id)
                with session_scope() as db:
                    cursors = dict(db.get(Host, host_id).log_cursors or {})
                out, warning = await run_collect(conn, "scan", cursors, refresh=settings.get("refresh_package_index", True),
                                                 trivy=settings.get("container_image_scan", False), access=access)
                facts, raw = parse_all(out)
                facts["access"] = access
                if warning:
                    facts["meta"]["_warning"] = warning
                with session_scope() as db:
                    host = db.get(Host, host_id)
                    host.facts = {**(host.facts or {}), **_summary_facts(facts)}
                # keeps the blocklist in sync (and removes it when the shield was disabled)
                table = "table=1" in facts.get("shield", {}).get("lines", [])
                await sync_shield(conn, host_id, table_present=table if facts.get("shield", {}).get("nft") else None)
        except (SSHError, OSError, asyncio.TimeoutError) as exc:
            return _scan_failed(host_id, scan_id, str(exc))
    elif kind == "windows":
        try:
            conn = await open_host(host_id)
            async with conn:
                with session_scope() as db:
                    since = int(float((db.get(Host, host_id).log_cursors or {}).get("win", 0) or 0))
                res = await conn.run(win.command(since), input=win.SCRIPT, timeout=900)
            text = res.stdout[res.stdout.find("{"):] if "{" in res.stdout else ""
            if not text:
                raise SSHError(f"PowerShell collector returned no data (exit {res.exit_status}): {res.stderr.strip()[:300]}")
            data = json.loads(text)
            facts = win.to_facts(data)
            raw = {"win_failed": data.get("failedLogons") or [], "win_now": data.get("now")}
            with session_scope() as db:
                h = db.get(Host, host_id)
                h.facts = {**(h.facts or {}), **_summary_facts(facts)}
        except (SSHError, OSError, asyncio.TimeoutError, ValueError) as exc:
            return _scan_failed(host_id, scan_id, str(exc))
    elif kind in integrations.API_KINDS:
        try:
            with session_scope() as db:
                api = build_api_target(db.get(Host, host_id))
            await pin_on_first_use(host_id, api)
            facts = await integrations.collect(kind, api)
            with session_scope() as db:
                h = db.get(Host, host_id)
                h.facts = {**(h.facts or {}), "os_pretty": facts.get("os", {}).get("pretty", "")}
            if kind == "fritzbox":
                from . import discovery

                await discovery.upsert_router_devices(facts.get("fritzbox", {}).get("hosts", []), source=name)
            if facts.get("cloud_devices"):
                from . import discovery

                await discovery.upsert_router_devices(facts.pop("cloud_devices"), source=name)
        except Exception as exc:  # noqa: BLE001 - any API/network/parse error marks the system unreachable
            return _scan_failed(host_id, scan_id, _tls_hint(exc, locals().get("api")))

    with session_scope() as db:
        host = db.get(Host, host_id)
        if facts:
            _mark_online(db, host, facts)
        if kind == "linux":
            ires = _ingest_logs(db, host, facts, raw, settings)
        elif kind == "windows":
            ires = _ingest_windows(db, host, raw, settings)
        else:
            ires = shield.IngestResult()
        newly = shield.evaluate(db, settings, ires.touched)
        stats = shield.host_threat_stats(db, host_id) if kind in ("linux", "windows") else {}
        if ires.suspicious:
            stats["suspicious_logins"] = ires.suspicious
    _after_block(newly)

    vulns: list[dict[str, Any]] = []
    osv_status = "disabled"
    pkgs = raw.get("packages", {}).get("packages", {})
    if kind == "linux" and settings.get("osv_enabled", True) and facts.get("os", {}).get("id") == synology.OS_ID:
        # Synology DSM: Synology's own security advisories instead of OSV.dev (which does not cover DSM)
        syno = facts.setdefault("synology", {})
        try:
            res = await synology.lookup(facts["os"], syno.get("model", ""), pkgs, raw.get("packages", {}).get("names", {}))
            vulns, syno["online"] = res["vulns"], res["online"]
            osv_status = "ok"
        except Exception as exc:  # noqa: BLE001
            osv_status = f"error ({type(exc).__name__}: {str(exc)[:120]})"
            log.warning("Synology advisory lookup failed for %s: %s", name, exc)
    elif kind == "linux" and settings.get("osv_enabled", True) and pkgs:
        eco = ecosystem_for(facts.get("os", {}))
        if not eco:
            osv_status = "unsupported"
        else:
            try:
                vulns = await lookup(pkgs, eco)
                osv_status = "ok"
            except Exception as exc:  # noqa: BLE001
                osv_status = f"error ({type(exc).__name__}: {str(exc)[:120]})"
                log.warning("OSV lookup failed for %s: %s", name, exc)

    external = None
    if settings.get("external_scan_enabled", True) and kind != "aws":  # an AWS "address" is a region, not a machine
        extra = [l["port"] for l in facts.get("listening", []) if l.get("exposed") and l["proto"] == "tcp"]
        targets = web_urls or await _own_domains(address, facts.get("websites", {}).get("domains", [])[:10])
        try:
            async with selfaddr.scan_window():  # its probes show up in the servers' web logs - they are NovaShield's own
                external = await external_scan(address, extra, expected, targets)
        except Exception as exc:  # noqa: BLE001
            log.warning("external scan failed for %s: %s", name, exc)
            external = None
        if kind == "endpoint":
            with session_scope() as db:
                host = db.get(Host, host_id)
                was = host.status
                if external and external.get("open_ports"):
                    if was == "offline":
                        notify("host_up", "low", f"{name} is reachable again", host=name, dedup_key=f"up:{host_id}")
                    host.status, host.last_seen = "online", utcnow()
                else:
                    host.status = "offline"
                    if was == "online":
                        notify("host_down", "high", f"{name} is unreachable", "No TCP port answered.", host=name,
                               dedup_key=f"down:{host_id}")

    if settings.get("exposure_check_enabled", True):
        extra_ips = [(facts.get("fritzbox") or {}).get("wan_ip") or ""] + list((facts.get("aws") or {}).get("public_ips") or [])
        try:
            facts["internet_view"] = await internetdb.exposure(([] if kind == "aws" else [address]) + [w for w in extra_ips if w],
                                                               limit=20 if kind == "aws" else 6)
        except Exception as exc:  # noqa: BLE001
            log.warning("internet exposure lookup failed for %s: %s", name, exc)

    with session_scope() as db:
        hrow = db.get(Host, host_id)
        settings = {**settings, "_port_guard": list(hrow.port_guard or []), "_disk_alarms": dict((hrow.options or {}).get("disk_alarms") or {})}
    ctx = checks_mod.Context(kind=kind, facts=facts, settings=settings, threat_stats=stats, vulns=vulns,
                             osv_status=osv_status, external=external, shield_enabled=shield_enabled,
                             connect_user=username, previous=prev_facts)
    results = checks_mod.run_checks(ctx)
    now = utcnow()
    with session_scope() as db:
        accepted = {(a.check_id) for a in db.query(RiskAcceptance).all()
                    if (a.host_id in (None, host_id)) and (a.expires_at is None or a.expires_at > now)}
    findings = []
    for r in results:
        d = r.dict()
        d["accepted"] = r.check_id in accepted and r.status in ("fail", "warn")
        findings.append(d)
    sec = [f for f in findings if f["category"] != "health"]
    hlt = [f for f in findings if f["category"] == "health"]
    s = score(sec) if sec else None
    g = grade(s)
    hs = score(hlt) if hlt else None
    hstat = health_status(hs, hlt)
    counts = {sev: sum(1 for f in sec if f["severity"] == sev and f["status"] == "fail" and not f["accepted"])
              for sev in ("critical", "high", "medium", "low")}
    up = facts.get("updates", {})
    summary = {
        "counts": counts,
        "warnings": sum(1 for f in sec if f["status"] == "warn" and not f["accepted"]),
        "categories": category_scores(findings),
        "osv_status": osv_status,
        "vuln_counts": {sev: sum(1 for v in vulns if v["severity"] == sev and v["fixed_version"]) for sev in ("critical", "high", "medium", "low")},
        "vulns_unfixed": sum(1 for v in vulns if not v["fixed_version"]),
        "pending_updates": up.get("total", 0), "security_updates": up.get("security_count", 0),
        "threats": {k: v for k, v in stats.items() if not k.startswith("top_")},
        "open_ports": (external or {}).get("open_ports", []),
        "duration_s": round(time.monotonic() - started, 1),
        "warning": facts.get("meta", {}).get("_warning", ""),
    }
    stored_facts = {k: v for k, v in facts.items()}
    if external:
        stored_facts["external"] = external
    with session_scope() as db:
        sc = db.get(Scan, scan_id)
        sc.status, sc.finished_at = "done", utcnow()
        sc.score, sc.grade, sc.health_score, sc.summary, sc.facts = s, g, hs, summary, stored_facts
        for f in findings:
            db.add(Finding(scan_id=scan_id, host_id=host_id, **f))
        for v in vulns:
            db.add(Vulnerability(scan_id=scan_id, host_id=host_id, **{"source": "osv", **v}))
        for p in up.get("pending", [])[:2000]:
            db.add(Vulnerability(scan_id=scan_id, host_id=host_id, source="pkgmgr", package=p["name"][:255],
                                 installed_version=(p.get("current") or "")[:128], fixed_version=(p.get("new") or "")[:128],
                                 vuln_id=p.get("advisory", "")[:128], severity=(p.get("severity") or ("high" if p.get("security") else "low")).lower()[:16],
                                 security_update=bool(p.get("security"))))
        host = db.get(Host, host_id)
        host.score, host.grade, host.last_scan_at = s, g, utcnow()
        if hs is not None:
            host.health_score, host.health_status = hs, hstat
        h = facts.get("health", {})
        if h:
            db.add(HealthSample(host_id=host_id, online=True, load1=h.get("load1"), cpu_count=h.get("nproc"),
                                cpu_pct=h.get("cpu_pct"), mem_pct=h.get("mem_pct"), swap_pct=h.get("swap_pct"),
                                disk_pct=alarms.fullest(db.get(Host, host_id), facts.get("disks", [])),
                                failed_units=len(h.get("failed_units", [])), attacks=stats.get("ssh_failures_24h", 0)))
            db.flush()
            alarms.evaluate(db, host, facts, settings, parts=_alarm_parts(host_id))
    _scan_notifications(host_id, name, findings, prev_fail, s, prev_score, vulns, prev_facts is not None)
    log.info("scan %s of %s finished: score=%s grade=%s health=%s (%.1fs)", scan_id, name, s, g, hs, time.monotonic() - started)
    if kind == "linux":
        await _maybe_auto_gate(host_id)
    return scan_id


async def _maybe_auto_gate(host_id: int) -> None:
    """A new server that still gives NovaShield root or full sudo is switched to the gate after its first scan -
    with the tier chosen when it was added, and the key bound to the address the server saw NovaShield at."""
    with session_scope() as db:
        h = db.get(Host, host_id)
        tier = (h.options or {}).get("auto_gate") if h else None
        if not tier:
            return
        h.options = {k: v for k, v in (h.options or {}).items() if k != "auto_gate"}  # one attempt only
        if access_of(h).get("mode") != "legacy":
            return  # already on the gate (or the agent)
        name, seen = h.name, h.observed_source_ip or ""
        # bind the key to that address - unless it changes (home connection, IPv6 privacy address: its /64 instead)
        src = selfaddr.from_advice(db, seen)["value"] if seen else ""
        key_login = h.credential is not None and h.credential.kind == "ssh_key"
    if not key_login:
        notify("gate", "medium", f"{name} still gives NovaShield full root access",
               "The server was added with a password login - the gate needs the NovaShield key. Install the key and use "
               "Host page -> Access -> Restrict access.", host=name, dedup_key=f"autogate:{host_id}", link_path=f"/#/hosts/{host_id}")
        return
    try:
        await restrict_access(host_id, tier, from_=src, actor="system (new server)")
        notify("gate", "low", f"{name} now uses the NovaShield gate ({tier})",
               f"NovaShield's key works only through the gate{f' and only from {src}' if src else ''}; sudo allows nothing else. "
               "Change the tier on the server: novashield-gate set-tier <tier>.", host=name, dedup_key=f"autogate:{host_id}",
               link_path=f"/#/hosts/{host_id}")
    except Exception as exc:  # noqa: BLE001 - the previous access stays in place (restrict_access restores it)
        notify("gate", "medium", f"{name} could not be switched to the gate", f"{str(exc)[:400]} The server keeps its "
               "previous access for now (finding NSA-001).", host=name, dedup_key=f"autogate:{host_id}",
               link_path=f"/#/hosts/{host_id}")


def _scan_notifications(host_id: int, name: str, findings: list[dict], prev_fail: set, s: int | None,
                        prev_score: int | None, vulns: list[dict], had_previous: bool) -> None:
    link = f"/#/hosts/{host_id}"
    new_bad = [f for f in findings if f["status"] == "fail" and f["severity"] in ("critical", "high")
               and not f["accepted"] and (f["check_id"], f["title"]) not in prev_fail and f["category"] != "health"]
    if new_bad and had_previous:
        worst = "critical" if any(f["severity"] == "critical" for f in new_bad) else "high"
        compromise = any(f["check_id"] in ("INT-001", "INT-003", "INT-004", "EXP-103") for f in new_bad)
        notify("finding", worst, f"{len(new_bad)} new security issue(s) on {name}",
               "\n".join(f"- [{f['severity']}] {f['title']}: {f['detail'][:140]}" for f in new_bad[:6]),
               host=name, dedup_key=f"finding:{host_id}:{','.join(sorted(f['check_id'] for f in new_bad))}", link_path=link,
               actions=[{"action": "isolate_host", "params": {"host_id": host_id, "host": name}, "label": "Isolate server"}]
               if compromise else None)
    if s is not None and prev_score is not None and prev_score - s >= 10:
        notify("score_drop", "medium", f"Security score of {name} dropped {prev_score} -> {s}", host=name,
               dedup_key=f"drop:{host_id}:{s}", link_path=link)
    changes = [f for f in findings if f["check_id"].startswith("CHG-") and f["status"] == "warn"]
    if changes:
        sev = "high" if any(f["severity"] == "high" for f in changes) else "medium"
        notify("change", sev, f"Changes detected on {name}",
               "\n".join(f"- {f['title']}: {f['evidence'][:200]}" for f in changes), host=name,
               dedup_key=f"chg:{host_id}:{hash(tuple(f['evidence'] for f in changes))}", link_path=link)
    hb = [f for f in findings if f["category"] == "health" and f["status"] == "fail" and f["severity"] in ("high", "critical")
          and f["check_id"] not in ALARM_CHECKS]  # disk/CPU/memory/swap have their own alarms
    if hb:
        notify("health", "high" if all(f["severity"] != "critical" for f in hb) else "critical",
               f"Health problems on {name}", "\n".join(f"- {f['title']}: {f['detail'][:140]} {f['evidence'][:120]}" for f in hb),
               host=name, dedup_key=f"health:{host_id}:{','.join(sorted(f['check_id'] for f in hb))}", link_path=link)
    crit_v = [v for v in vulns if v["severity"] == "critical" and v["fixed_version"]]
    syno = [v for v in crit_v if v.get("source") == "synology"]
    if syno:  # Synology DSM: one advisory bundles several CVEs - name the advisory, its CVEs and the fixed release
        ids = sorted({v["vuln_id"] for v in syno})
        notify("vulnerability", "critical", f"{len(ids)} critical Synology security advisories with fixes on {name}",
               "\n".join(f"- {v['vuln_id']} ({v['package']} {v['installed_version']}, fixed in {v['fixed_version']}): "
                         f"{', '.join((v.get('aliases') or [])[:6])}" for v in sorted(syno, key=lambda v: v["vuln_id"])[:10])
               + "\nInstall the updates in DSM: Control Panel > Update & Restore (DSM), Package Center (packages).", host=name,
               dedup_key=f"vuln:{host_id}:{','.join(ids)}", link_path=link)
    elif crit_v:
        notify("vulnerability", "critical", f"{len(crit_v)} critical CVEs with fixes on {name}",
               ", ".join(sorted({v["vuln_id"] for v in crit_v})[:12]), host=name,
               dedup_key=f"vuln:{host_id}:{len(crit_v)}", link_path=link)


# --------------------------------------------------------------------------- probe (health + attacks, every few minutes)


async def probe_host(host_id: int, pushed: str | None = None) -> None:
    if host_id in _running_probes or host_id in _running_scans or _demo():
        return
    _running_probes.add(host_id)
    try:
        async with semaphore():
            await _probe(host_id, pushed)
    finally:
        _running_probes.discard(host_id)


async def _probe(host_id: int, pushed: str | None = None) -> None:
    with session_scope() as db:
        host = db.get(Host, host_id)
        if host is None or host.kind != "linux" or host.status == "hostkey_mismatch":
            return
        settings = all_settings(db)
        name = host.name
        prev_health = host.health_status
        agent = access_of(host).get("mode") == "agent"
    t0 = time.monotonic()
    latency = None
    if agent and pushed is None:
        return  # the agent reports by itself
    try:
        if pushed is not None:
            facts, raw = parse_all(pushed)
            if "meta" not in facts:
                return
        else:
            conn = await open_host(host_id, "probe")
            async with conn:
                latency = (time.monotonic() - t0) * 1000
                with session_scope() as db:
                    h0 = db.get(Host, host_id)
                    cursors, access = dict(h0.log_cursors or {}), access_of(h0)
                if access.get("mode") == "gate" and _older_than(access.get("checked"), 600):
                    access = await detect_access(conn, host_id)  # notice tier changes made on the server within minutes
                try:
                    out, warning = await run_collect(conn, "probe", cursors, access=access)
                except SSHError:
                    access = await detect_access(conn, host_id)  # the server's admin may have changed the access
                    out, warning = await run_collect(conn, "probe", cursors, access=access)
                facts, raw = parse_all(out)
                if warning:
                    facts["meta"]["_warning"] = warning
                table = "table=1" in facts.get("shield", {}).get("lines", [])
                await sync_shield(conn, host_id, table_present=table if facts.get("shield", {}).get("nft") else None)
    except (SSHError, OSError, asyncio.TimeoutError) as exc:
        with session_scope() as db:
            db.get(Host, host_id).last_probe_at = utcnow()
        _mark_offline(host_id, str(exc))
        return
    hres = checks_mod.health_results(facts, settings)
    hd = [r.dict() for r in hres]
    hs = score(hd) if hd else None
    hstat = health_status(hs, hd)
    with session_scope() as db:
        host = db.get(Host, host_id)
        _mark_online(db, host, facts)
        host.last_probe_at = utcnow()
        if hs is not None:
            host.health_score, host.health_status = hs, hstat
        f = dict(host.facts or {})
        f["health_now"] = {k: facts["health"].get(k) for k in ("load1", "load5", "load15", "nproc", "cpu_pct", "mem_pct", "swap_pct")}
        if "reboot_required" in facts["health"]:
            f["reboot_required"] = bool(facts["health"]["reboot_required"])
        f["disks_now"] = facts.get("disks", [])
        f["failing_health"] = [{"title": r["title"], "detail": r["detail"], "evidence": r["evidence"], "severity": r["severity"]}
                               for r in hd if r["status"] in ("fail", "warn")]
        f["uptime_s"] = float(facts.get("meta", {}).get("uptime") or 0)
        f["shield_counters"] = [l.strip() for l in facts.get("shield", {}).get("lines", []) if "counter packets" in l][:40]
        host.facts = f
        ires = _ingest_logs(db, host, facts, raw, settings)
        newly = shield.evaluate(db, settings, ires.touched)
        h = facts.get("health", {})
        db.add(HealthSample(host_id=host_id, online=True, load1=h.get("load1"), cpu_count=h.get("nproc"),
                            cpu_pct=h.get("cpu_pct"), mem_pct=h.get("mem_pct"), swap_pct=h.get("swap_pct"),
                            disk_pct=alarms.fullest(db.get(Host, host_id), facts.get("disks", [])),
                            failed_units=len(h.get("failed_units", [])), attacks=ires.attack_events,
                            latency_ms=round(latency, 1) if latency is not None else None))
        db.flush()
        alarms.evaluate(db, host, facts, settings, parts=_alarm_parts(host_id))
    _after_block(newly)
    bad = [r for r in hd if r["status"] == "fail" and r["check_id"] not in ALARM_CHECKS]
    if hstat and hstat != prev_health and hstat in ("degraded", "critical") and bad:
        notify("health", "critical" if hstat == "critical" else "medium", f"{name} health is {hstat}",
               "\n".join(f"- {r['title']}: {r['detail'][:120]} {r['evidence'][:100]}" for r in bad[:8]), host=name,
               dedup_key=f"hstate:{host_id}:{hstat}", link_path=f"/#/hosts/{host_id}")


_reboot_watch: set[int] = set()


async def watch_reboot(host_id: int, started: float | None = None, timeout_s: int = 900) -> None:
    """After a reboot: wait until the system answers again with a fresh uptime, notify, rescan."""
    if host_id in _reboot_watch:
        return
    _reboot_watch.add(host_id)
    started = started or time.time()
    try:
        with session_scope() as db:
            h = db.get(Host, host_id)
            name, kind = h.name, h.kind
            gate_mode = access_of(h).get("mode") == "gate"
            cur = dict(h.log_cursors or {})
            cur["reboot_until"] = started + timeout_s
            h.log_cursors = cur
            f = dict(h.facts or {})
            f["rebooting_since"] = started
            h.facts = f
        await asyncio.sleep(20)
        while time.time() - started < timeout_s:
            try:
                conn = await open_host(host_id, "reboot-watch")
                async with conn:
                    cmd = "powershell -NoProfile -Command \"[int]((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalSeconds\"" \
                        if kind == "windows" else gate.cmd("uptime") if gate_mode else "cut -d. -f1 /proc/uptime"
                    r = await conn.run(cmd, timeout=30)
                up = int((r.stdout or "0").strip().splitlines()[-1] or 0)
                if 0 < up < time.time() - started + 60:
                    took = int(time.time() - started)
                    with session_scope() as db:
                        h = db.get(Host, host_id)
                        f = dict(h.facts or {})
                        f.pop("rebooting_since", None)
                        f["reboot_required"] = False
                        h.facts = f
                        h.status, h.last_seen = "online", utcnow()
                        audit(db, "system", "host.rebooted", name, f"back after {took}s")
                    notify("job", "low", f"{name} is back online after the reboot", f"Took {took} seconds.", host=name,
                           dedup_key=f"rebooted:{host_id}:{int(started)}", link_path=f"/#/hosts/{host_id}")
                    spawn_scan = asyncio.get_running_loop().create_task(scan_host(host_id, trigger="after:reboot"))
                    _bg.add(spawn_scan)
                    spawn_scan.add_done_callback(_bg.discard)
                    return
            except (SSHError, OSError, asyncio.TimeoutError, ValueError, IndexError):
                pass
            await asyncio.sleep(15)
        with session_scope() as db:
            h = db.get(Host, host_id)
            f = dict(h.facts or {})
            f.pop("rebooting_since", None)
            h.facts = f
        notify("host_down", "critical", f"{name} did not come back after the reboot",
               f"No SSH answer {timeout_s // 60} minutes after the reboot was started. Check the console of the machine.",
               host=name, dedup_key=f"reboot-failed:{host_id}:{int(started)}", link_path=f"/#/hosts/{host_id}")
    finally:
        _reboot_watch.discard(host_id)


async def reboot_windows(host_id: int, actor: str) -> str:
    conn = await open_host(host_id, "reboot")
    async with conn:
        r = await conn.run('shutdown /r /t 10 /c "Restart requested in NovaShield"', timeout=30)
    if r.exit_status != 0:
        raise SSHError((r.stderr or r.stdout or "shutdown failed").strip()[:300])
    with session_scope() as db:
        audit(db, actor, "host.reboot", db.get(Host, host_id).name, "Windows restart in 10 s")
    started = time.time()
    t = asyncio.get_running_loop().create_task(watch_reboot(host_id, started))
    _bg.add(t)
    t.add_done_callback(_bg.discard)
    return "Windows restarts in 10 seconds"


async def switch_to_dedicated_user(host_id: int, user: str = "novashield", actor: str = "system",
                                   remove_root_key: bool = True) -> dict[str, Any]:
    """Move a host that NovaShield reaches as root to a dedicated sudo user.

    1. as root: create the user, sudoers entry and the NovaShield key (root's key stays for now)
    2. log in as the new user with the same key and confirm sudo gives root
    3. only then switch the host record and remove the NovaShield key from root's authorized_keys
    Any failure before step 3 leaves the host exactly as it was.
    """
    import dataclasses

    from .api.host_routes import remove_root_key_snippet, setup_body

    with session_scope() as db:
        host = db.get(Host, host_id)
        if host is None or host.kind != "linux":
            raise ValueError("only Linux systems can be switched")
        cred = host.credential
        if cred is None or cred.kind != "ssh_key" or not cred.public_key:
            raise ValueError("the system must use an SSH key credential (e.g. the NovaShield key)")
        if host.username == user:
            raise ValueError(f"already connecting as {user}")
        if access_of(host).get("mode") in ("gate", "agent"):
            raise ValueError("this server already uses the NovaShield gate")
        pub, name, target = cred.public_key, host.name, build_target(host)
    body = setup_body(pub, user, remove_root_key=False)
    conn = await open_host(host_id, "switch-user")
    try:
        res = await conn.run_script("set -e\n" + body, privileged=True, timeout=300)
    finally:
        await conn.close()
    out = (res.stdout + res.stderr).strip()
    if res.exit_status != 0 or "sudo ok" not in res.stdout:
        raise SSHError(f"setting up {user} failed (exit {res.exit_status}): {out[-600:]}")
    new_target = dataclasses.replace(target, username=user, sudo_mode="nopasswd", password=None, sudo_password=None)
    try:
        c2 = await connect(new_target)
    except SSHError as exc:
        raise SSHError(f"{user} was created but cannot log in yet ({exc}). NovaShield keeps using the current account.") from exc
    removed = ""
    try:
        chk = await c2.run_script("id -u", privileged=True, timeout=60)
        if chk.stdout.strip() != "0":
            raise SSHError(f"{user} logs in but sudo does not give root: {chk.stderr.strip()[:200]}")
        with session_scope() as db:
            host = db.get(Host, host_id)
            old = host.username
            host.username, host.sudo_mode, host.sudo_password_enc = user, "nopasswd", None
            audit(db, actor, "host.switched_user", name, f"{old} -> {user}")
        if remove_root_key:
            r = await c2.run_script(remove_root_key_snippet(pub), privileged=True, timeout=60)
            removed = "removed" if "removed the NovaShield key" in r.stdout else "not present"
    finally:
        await c2.close()
    fps = [l for l in out.splitlines() if "SHA256:" in l]
    return {"ok": True, "user": user, "root_key": removed or "kept", "host_keys": fps, "output": out[-1500:]}


async def restrict_access(host_id: int, tier: str, from_: str = "", actor: str = "system") -> dict[str, Any]:
    """Switch a server from full sudo to the NovaShield gate (or lower the gate's tier).

    1. over the current connection open a root shell that stays open throughout
    2. install the gate, bind NovaShield's key to it (restrict, command=, from=) and limit sudo to the gate
    3. log in again through the gate and check the tier and root access
    4. anything wrong: the open root shell restores the previous sudo rule and keys
    NovaShield can only lower its access this way - raising the tier is done on the server.
    """
    import dataclasses

    from .api.host_routes import remove_root_key_snippet

    if tier not in gate.TIERS:
        raise ValueError("tier must be monitor, protect or manage")
    if from_ and not gate.FROM_RE.match(from_):
        raise ValueError("from: comma separated addresses, networks or host patterns")
    with session_scope() as db:
        host = db.get(Host, host_id)
        if host is None or host.kind != "linux":
            raise ValueError("only Linux servers use the gate")
        cred = host.credential
        if cred is None or cred.kind != "ssh_key" or not cred.public_key:
            raise ValueError("the gate needs SSH key login (e.g. the NovaShield key) - a password cannot be bound to the gate")
        pub, name, target = cred.public_key, host.name, build_target(host)
        old_user = host.username or "root"
    if access_of_id(host_id).get("mode") == "agent":
        raise gate.Restricted("this server uses the push agent - change its tier on the server: novashield-gate set-tier <tier>")
    user = old_user if old_user != "root" else "novashield"
    conn = await open_host(host_id, "restrict")
    async with conn:
        access = await detect_access(conn, host_id)
        if access.get("mode") == "gate":
            cur = access.get("tier", "monitor")
            if gate.TIER_RANK[tier] > gate.TIER_RANK[cur]:
                raise gate.Restricted(f"NovaShield cannot raise its own access. On the server, as root: novashield-gate set-tier {tier}")
            if tier == cur:
                return {"ok": True, "tier": tier, "user": old_user, "output": "nothing to change"}
            r = await gate_call(conn, access, "lower", tier, timeout=60)  # allowed at every tier, can only go down
            out = (r.stdout + r.stderr).strip()
            if r.exit_status != 0:
                raise SSHError(f"lowering the tier failed: {out[-300:]}")
            access = await detect_access(conn, host_id)
            with session_scope() as db:
                audit(db, actor, "access.lowered", name, f"{cur} -> {tier}")
            return {"ok": access.get("tier") == tier, "tier": access.get("tier"), "user": old_user, "output": out}
        shell = await conn.root_shell()
        try:
            res = await shell.run(gate.installer(user=user, tier=tier, from_=from_, key=pub, keep_root_key=True, backup=True), timeout=600)
            out = res.stdout
            ok, err = res.exit_status == 0 and "gate self-test ok" in out, ""
            info = None
            if ok:
                try:
                    c2 = await connect(dataclasses.replace(target, username=user, sudo_mode="nopasswd", password=None, sudo_password=None))
                    async with c2:
                        r2 = await c2.run(gate.cmd("version"), timeout=30)
                    info = gate.parse_version(r2.stdout + "\n" + r2.stderr)
                    ok = bool(info and info["forced"] and info["root_ok"] and info["tier"] == tier and not info["sudo_full"])
                    if not ok:
                        err = (r2.stdout + r2.stderr).strip()[-300:]
                        if info and info["sudo_full"]:
                            err = f"another sudo rule still gives {user} full root - remove it first (sudo -l -U {user})"
                except SSHError as exc:
                    ok, err = False, str(exc)
            else:
                err = out.strip()[-600:]
            if not ok:
                rb = await shell.run(gate.rollback_script(user), timeout=120)
                raise SSHError(f"switching to the gate failed - the previous access was restored ({rb.stdout.strip()[-120:]}). "
                               f"Reason: {err}")
            cleanup = gate.cleanup_backups_script() + (remove_root_key_snippet(pub) if old_user == "root" else "")
            await shell.run(cleanup, timeout=60)
        finally:
            await shell.close()
    record = _store_access(host_id, gate.access_record(info, utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")))
    with session_scope() as db:
        host = db.get(Host, host_id)
        host.username, host.sudo_mode, host.sudo_password_enc = user, "nopasswd", None
        audit(db, actor, "access.restricted", name, f"gate tier {tier}, user {user}, from={from_ or 'any address'}")
    from . import realtime

    realtime.forget(host_id)
    realtime.reconcile()
    fps = [l for l in out.splitlines() if "SHA256:" in l]
    return {"ok": True, "tier": record.get("tier"), "user": user, "from": from_, "host_keys": fps, "output": out[-2000:]}


def signed_update_possible(access: dict[str, Any] | None) -> bool:
    """The server pinned a release key, accepts signed updates, and this NovaShield ships a release signed with that key."""
    from . import release

    access = access or {}
    rel = release.load()
    return bool(rel and access.get("release") and access.get("release") == rel["key_id"]
                and access.get("updates") not in ("off", "nocheck"))


async def update_gate(host_id: int, actor: str, url: str = "") -> dict[str, Any]:
    """Install the current gate files (tier and keys stay as they are).

    Servers with a pinned release key take the signed release at every tier - their gate checks the signature
    before it installs anything. Others need the 'manage' tier (or legacy sudo), or the server's admin."""
    from . import release

    base = (url or "https://NOVASHIELD/api/gate/install.sh").rsplit("/api/gate/install.sh", 1)[0]
    if access_of_id(host_id).get("mode") == "agent":
        acc = access_of_id(host_id)
        how = (gate.self_update_command(base) if signed_update_possible(acc) else
               gate.update_command(url or "https://NOVASHIELD/api/gate/install.sh"))
        raise gate.Restricted("NovaShield cannot change files on a server with the push agent - the agent installs signed "
                              "releases by itself; otherwise run this on the server as root:\n" + how)
    conn = await open_host(host_id, "gate-update")
    async with conn:
        access = await detect_access(conn, host_id)
        if access.get("mode") == "gate" and signed_update_possible(access):
            r = await gate_call(conn, access, "update", data=release.bundle() or "", timeout=300)
            out = (r.stdout + r.stderr).strip()
            if r.exit_status != 0:
                raise SSHError(f"signed gate update refused by the server: {out[-400:]}")
            return await _after_gate_update(conn, host_id, actor, out, signed=True)
        if access.get("mode") == "gate" and not gate.allows(access, "run"):
            how = (gate.self_update_command(base) if release.load() and access.get("release") else
                   gate.update_command(url or "https://NOVASHIELD/api/gate/install.sh"))
            raise gate.Restricted("Updating the gate needs a signed release with the server's pinned release key, or the "
                                  "'manage' tier. Run this on the server as root instead:\n" + how)
        r = await run_root(conn, access, gate.installer(), timeout=300, what="Updating the gate")
        out = (r.stdout + r.stderr).strip()
        if r.exit_status != 0:
            raise SSHError(f"gate update failed: {out[-400:]}")
        return await _after_gate_update(conn, host_id, actor, out, signed=False)


async def _after_gate_update(conn: Connection, host_id: int, actor: str, out: str, signed: bool) -> dict[str, Any]:
    access = await detect_access(conn, host_id)
    # the new gate renders the rules differently: rebuild the loaded table now, not when the blocklist changes next
    shield_result = ""
    with session_scope() as db:
        h = db.get(Host, host_id)
        rebuild = h.shield_enabled or h.shield_status == "active"
    if rebuild:
        try:
            shield_result = await sync_shield(conn, host_id, force=True)
        except (SSHError, OSError, asyncio.TimeoutError) as exc:
            shield_result = f"error: {exc}"[:300]
    with session_scope() as db:
        audit(db, actor, "gate.updated", db.get(Host, host_id).name,
              gate.version() + (" (signed release)" if signed else " (installer)") + (f"; shield {shield_result}" if shield_result else ""))
    from . import realtime

    realtime.forget(host_id)
    realtime.reconcile()
    return {"ok": True, "version": gate.version(), "state": access.get("state", ""), "shield": shield_result,
            "signed": signed, "output": out[-1500:]}


async def remove_from_host(host_id: int) -> str:
    """Remove everything NovaShield put on a Linux server: Active Shield, isolation, gate, agent, NovaShield's key
    and its sudo rule (a legacy account's full-sudo rule only when the account was NovaShield's alone). The account
    itself stays. NovaShield may always give up its access, so this works at every gate tier."""
    with session_scope() as db:
        host = db.get(Host, host_id)
        if host is None:
            raise ValueError("host not found")
        access = access_of(host)
        user = host.username if host.username and host.username != "root" else "-"
        pub = host.credential.public_key if host.credential is not None and host.credential.kind == "ssh_key" else ""
    if access.get("mode") == "agent":
        return "push agent: NovaShield has no access - run 'sudo novashield-gate uninstall' on the server"
    blob = pub.split()[1] if pub and len(pub.split()) > 1 else "-"
    user = user if gate.USER_RE.match(user) else "-"
    finish = "finish on the server with: sudo novashield-gate uninstall"
    conn = await asyncio.wait_for(open_host(host_id, "uninstall"), 25)
    async with conn:
        access = await detect_access(conn, host_id)
        r = await gate_call(conn, access, "uninstall", user, blob, timeout=120)
        out = (r.stdout + r.stderr).strip()
        if r.exit_status == 127 and "unknown command" in out and access.get("mode") == "gate":
            # a gate installed before NovaShield could remove itself remotely
            if gate.allows(access, "run"):
                r = await run_root(conn, access, gate.local_script(["uninstall", user, blob]), timeout=120, what="Removing NovaShield")
                out = (r.stdout + r.stderr).strip()
            elif gate.allows(access, "cleanup"):
                c = await gate_call(conn, access, "cleanup", timeout=60)
                return ("firewall rules removed" if c.exit_status == 0 else "firewall rules NOT removed") + \
                    f"; this server's gate is older and cannot remove itself - {finish}"
            else:
                return f"nothing changed (older gate, monitor tier) - {finish}"
    if r.exit_status != 0:
        raise SSHError(f"removal failed (exit {r.exit_status}): {out[-300:]}")
    return "; ".join(l.strip() for l in out.splitlines() if l.strip())[-600:] or "removed"


async def test_connection(host_id: int) -> dict[str, Any]:
    if _demo():
        return {"ok": False, "error": "demo mode - no SSH connections"}
    with session_scope() as db:
        host = db.get(Host, host_id)
        kind = host.kind
        api = build_api_target(host) if kind in integrations.API_KINDS else None
        access = access_of(host) if kind == "linux" else {}
    if access.get("mode") == "agent":
        from . import realtime

        alive = realtime.agent_alive(host_id)
        return {"ok": alive, "uname": "push agent - the server reports to NovaShield (no inbound access)",
                "root": True, "host_key_fp": "n/a (agent)", "access": access,
                "error": "" if alive else "the agent has not reported in the last 2 minutes - systemctl status novashield-agent"}
    if api is not None:
        try:
            await pin_on_first_use(host_id, api)
            facts = await integrations.collect(kind, api)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": _tls_hint(exc, api)}
        return {"ok": True, "uname": facts.get("os", {}).get("pretty", ""), "root": True,
                "host_key_fp": cert_pin(api) or "n/a (API)"}
    if kind == "windows":
        try:
            conn = await open_host(host_id, "test")
        except SSHError as exc:
            return {"ok": False, "error": str(exc)}
        async with conn:
            r = await conn.run('powershell -NoProfile -NonInteractive -Command "[Environment]::OSVersion.VersionString; '
                               '([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(544)"', timeout=60)
        lines = r.stdout.strip().splitlines()
        admin = bool(lines) and lines[-1].strip().lower() == "true"
        with session_scope() as db:
            fp = db.get(Host, host_id).host_key_fp
        return {"ok": r.exit_status == 0, "uname": lines[0] if lines else "", "root": admin, "host_key_fp": fp,
                "privilege_error": "" if admin else "the SSH user is not an administrator", "error": r.stderr[:300]}
    try:
        conn = await open_host(host_id, "test")
    except HostKeyMismatch as exc:
        return {"ok": False, "error": str(exc), "hostkey_mismatch": True}
    except SSHError as exc:
        return {"ok": False, "error": str(exc)}
    async with conn:
        access = await detect_access(conn, host_id)
        if access.get("mode") == "gate":
            r = await conn.run(gate.cmd("collect", "probe", 0, 0, 0, 0), timeout=120)
            res_text = next((l.split("=", 1)[1] for l in r.stdout.splitlines() if l.startswith("kernel=")), "")
            root_ok = "uid=0" in r.stdout
            priv_err = (r.stderr or r.stdout).strip()[:300]
        else:
            res = await conn.run("uname -a; id -un", timeout=20)
            priv = await conn.run_script("id -u", privileged=True, timeout=30)
            res_text, root_ok, priv_err = res.stdout.strip(), priv.stdout.strip() == "0", priv.stderr.strip()[:300]
    with session_scope() as db:
        host = db.get(Host, host_id)
        fp = host.host_key_fp
        if host.status in ("unknown", "offline", "error"):
            host.status = "online"
            host.last_seen = utcnow()
    return {"ok": True, "uname": (f"Linux {res_text} - NovaShield gate, tier '{access.get('tier')}'"
                                  if access.get("mode") == "gate" else res_text),
            "host_key_fp": fp, "root": root_ok, "access": access,
            "privilege_error": "" if root_ok else (priv_err or "sudo did not give root")}
