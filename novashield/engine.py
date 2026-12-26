# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Scan and probe orchestration."""
from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from weakref import WeakValueDictionary

from cryptography.exceptions import InvalidTag

from .audit import audit
from .connectors.ssh import (MAX_REPORT, Connection, ConnectionLost, HostKeyMismatch, OutputTooLarge, RootShell, RunResult, SSHError,
                             Target, connect, fingerprint)
from .crypto import get_vault
from .db import session_scope
from .models import Finding, HealthSample, Host, Job, Scan, Vulnerability, utcnow
from .netutil import MIB, TooMuchData, value_count
from .notify import notify
from .remediation import playbooks, runner
from .scanner import checks as checks_mod
from .scanner import internetdb
from .scanner.external import external_scan, user_agent
from .scanner.parse import CutOff, Report, check_end, complete_from, has_meta, parse_all, split_lines
from .scanner.scoring import category_scores, deduction, grade, health_status, score
from .scanner import synology
from .scanner.vulns import ecosystem_for, lookup
from .scanner import windows as win
from .settings_store import all_settings
from .values import clean, number
from . import alarms, botnet, gate, integrations, monitors, selfaddr, sensors, service_alarms, shield, traps
from . import findings as findings_mod

ALARM_CHECKS = {*alarms.METRICS, *alarms.PROBLEMS}  # told by alarms.py and service_alarms.py
_bg: set = set()  # background tasks (keep references)

log = logging.getLogger("novashield.engine")

COLLECT_SCRIPT = (Path(__file__).parent / "scanner" / "collect.sh").read_text()

_running_scans: dict[int, int | None] = {}  # host -> its row in the scans table (None until it exists)
_running_probes: set[int] = set()
_first_reports = asyncio.Semaphore(8)  # reports asked for at once by live streams that begin: they do not wait for the scans under way
EXTERNAL_EVERY_S = 3600  # external scans of a server that decides itself when it reports (push agent)
MAX_SITES = 10  # domains of one server that are checked from outside
external_asked: set[int] = set()  # push agent servers an admin asked to scan now
MAX_WINDOWS_REPORT, MAX_WINDOWS_VALUES = 4 * MIB, 500_000  # bytes the Windows collector may print (usually far below 1 MB), and values in them
_sem: asyncio.Semaphore | None = None


def semaphore() -> asyncio.Semaphore:
    global _sem
    if _sem is None:
        from .config import get_settings

        _sem = asyncio.Semaphore(get_settings().max_parallel_scans)
    return _sem


def is_scanning(host_id: int) -> bool:
    return host_id in _running_scans


SCAN_RETRY_MIN = (5, 15, 60, 180)  # waits after failed scans in a row - never longer than the scan interval


def scan_due(h: Host, now: datetime, every: timedelta) -> bool:
    """Is it time for the scheduled scan of this system? After a failure the next attempt waits longer each time; only
    a completed scan (or a change of the system's settings) ends the waiting."""
    lost = h.scan_fails and h.status == "offline" and h.kind != "linux"  # no probe tells whether it is back, however new its last scan is
    if h.last_scan_at is not None and timedelta(0) <= now - h.last_scan_at < every and not lost:  # (a time in the future: the clock was wrong then)
        return False
    if h.last_scan_try is None:
        return True
    if h.kind == "linux" and h.status == "offline":
        return now - h.last_scan_try >= every  # the probes notice when it is back
    if not h.scan_fails:
        return True
    wait = SCAN_RETRY_MIN[min(h.scan_fails, len(SCAN_RETRY_MIN)) - 1]
    if h.status == "offline":
        wait = min(wait, 15)  # nothing else checks these systems: the scan has to notice that they are back
    return now - h.last_scan_try >= min(timedelta(minutes=wait), every)


def start_scan(host_id: int, trigger: str) -> str:
    """Start a full scan the way this system is scanned: a push agent is asked for it, NovaShield scans all others itself.
    Returns "running" (one is under way already), "requested" (from the agent) or "started"."""
    if is_scanning(host_id):
        return "running"
    if _ask_agent(host_id):
        return "requested"
    t = asyncio.get_running_loop().create_task(scan_host(host_id, trigger=trigger))
    _bg.add(t)
    t.add_done_callback(_bg.discard)
    return "started"


def _ask_agent(host_id: int) -> bool:
    """A server with the push agent is asked for a scan (True); NovaShield cannot connect to it."""
    if access_of_id(host_id).get("mode") != "agent":
        return False
    from . import realtime

    realtime.request_scan(host_id)
    return True


def abort_stale_scans() -> int:
    """Scans an earlier NovaShield process left "running" can never finish: they are marked failed."""
    with session_scope() as db:
        return db.query(Scan).filter(Scan.status == "running").update(
            {"status": "failed", "error": "NovaShield was stopped during this scan", "finished_at": utcnow()}, synchronize_session=False)


# --------------------------------------------------------------------------- connection helpers


def _secret(enc: str, context: str, error: type[Exception] = SSHError) -> str:
    """A stored login secret; when it cannot be decrypted the connection fails with that reason."""
    try:
        return get_vault().decrypt(enc, context)
    except (InvalidTag, ValueError) as exc:
        raise error("the stored login of this system cannot be decrypted - was NOVASHIELD_SECRET_KEY changed?") from exc


def build_target(host: Host) -> Target:
    t = Target(address=host.address, port=host.port or 22, username=host.username or "root",
               pinned_host_key=host.host_key, sudo_mode=host.sudo_mode or "nopasswd",
               expected_fps=list((host.options or {}).get("host_key_fps") or []))
    cred = host.credential
    if cred is not None:
        secret = _secret(cred.secret_enc, "credential")
        if cred.kind == "ssh_key":
            t.private_key = secret
            if cred.passphrase_enc:
                t.passphrase = _secret(cred.passphrase_enc, "credential")
        else:
            t.password = secret
    if host.sudo_password_enc:
        t.sudo_password = _secret(host.sudo_password_enc, "sudo")
    return t


def build_api_target(host: Host) -> integrations.ApiTarget:
    mod = integrations.MODULES[host.kind]
    opts = {**mod.DEFAULTS, **(host.options or {})}
    secret = ""
    if host.credential is not None:
        if host.credential.kind == "ssh_key" or host.credential.managed:
            # an SSH private key is never sent anywhere as an API secret
            raise integrations.ApiError("an SSH key cannot be used as the secret of an API integration")
        secret = _secret(host.credential.secret_enc, "credential", integrations.ApiError)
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


async def _own_domains(names: list[str], own: set[Any]) -> tuple[dict[str, list[str]], list[dict[str, str]]]:
    """Domain names a server reports about itself: those to check as {name: addresses}, and the others with the reason.

    A name counts as the server's only when it points to an address NovaShield knows for it (in one of the networks
    ``own``), and it is checked only at that address. A name that points elsewhere - a CDN, another provider, a domain
    that moved away - may belong to somebody else. URLs an operator entered (web_urls) are used as they are."""
    from .netutil import ip_obj, resolve

    sites: dict[str, list[str]] = {}
    skipped: list[dict[str, str]] = []
    end = time.monotonic() + 30
    for n in names:
        if not isinstance(n, str) or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", n) or ip_obj(n) is not None:
            continue  # names only - no ports, paths or addresses
        if len(sites) >= MAX_SITES or time.monotonic() >= end:
            skipped.append({"name": n, "why": f"only {MAX_SITES} domains are checked" if len(sites) >= MAX_SITES else "name servers too slow"})
            continue
        try:
            addrs = await asyncio.wait_for(resolve(n), max(0.1, end - time.monotonic()))
        except asyncio.TimeoutError:
            addrs = []
        hits = [str(a) for a in addrs if any(a in net for net in own)]
        if hits:
            sites[n] = hits
        else:
            skipped.append({"name": n, "why": f"points to {', '.join(str(a) for a in addrs[:2])}" if addrs else "does not resolve"})
    return sites, skipped


def _home_addresses(db, host_id: int) -> set[Any]:
    """The public address of NovaShield's own connection, where the domains of servers behind the same router point to:
    as a FRITZ!Box reports it and as the other servers see NovaShield right now (not the server in question)."""
    from .netutil import ip_obj

    out = set()
    for h in db.query(Host).filter(Host.id != host_id, Host.status == "online").all():
        ip = h.observed_source_ip
        if h.kind == "fritzbox":
            s = db.query(Scan).filter(Scan.host_id == h.id, Scan.status == "done").order_by(Scan.id.desc()).first()
            ip = ((s.facts if s else {}) or {}).get("fritzbox", {}).get("wan_ip")
        out.add(ip_obj(ip))
    return {a for a in out if a is not None and a.is_global}


async def _site_networks(host_id: int, address: str) -> set[Any]:
    """Where the websites of a server are: its own address and the public address of NovaShield's connection. For a
    server in NovaShield's own network also the IPv6 /64 there - every device in it has a public address of its own."""
    import ipaddress

    from .discovery import local_networks
    from .netutil import resolve

    mine = set(await resolve(address))
    with session_scope() as db:
        out = {ipaddress.ip_network(a) for a in mine | _home_addresses(db, host_id)}
    here = {n for n, _ in selfaddr.own_networks() if n.version == 6}
    if any(a in n for a in mine for n in here | {ipaddress.ip_network(x) for x in local_networks()}):
        out |= here
    return out


async def _external(host_id: int, address: str, facts: dict[str, Any], expected: list[int], web_urls: list[str],
                    paced: bool = False, last: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """What a system looks like from NovaShield. ``paced``: at most one scan an hour while address, expected ports and
    entered websites stay the same, whatever became of it - in between the last stored result (``last``) counts."""
    spec = [address, expected, web_urls]
    with session_scope() as db:
        h = db.get(Host, host_id)
        begun = (h.log_cursors or {}).get("external") or {}
        if paced and begun.get("spec") == spec and 0 <= time.time() - begun["at"] < EXTERNAL_EVERY_S:
            return last if last and last.get("spec") == spec else None
        shield.set_marks(db, h, {"external": {"at": int(time.time()), "spec": spec}})
    sites: dict[str, list[str]] = {}
    skipped: list[dict[str, str]] = []
    if not web_urls:
        sites, skipped = await _own_domains(facts.get("websites", {}).get("domains", []), await _site_networks(host_id, address))
    extra = [l["port"] for l in facts.get("listening", []) if l.get("exposed") and l["proto"] == "tcp"]
    tag = secrets.token_hex(8)
    async with selfaddr.scan_window(tag):  # its requests show up in the servers' web logs - they are NovaShield's own
        res = await external_scan(address, extra, expected, web_urls or list(sites), pins=sites, ua=user_agent(tag))
    return {**res, "spec": spec, "not_checked": skipped[:50]}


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


async def _learn_addresses(host_id: int, address: str, conn: Connection | None = None) -> None:
    """A system added by name: remember the address NovaShield reached it at (after the host key was verified) - the Active Shield
    protects it like one added by address - and what else the DNS names for it (see selfaddr.py for what that counts for)."""
    from .netutil import ip_obj, resolve

    if ip_obj(address) is not None:
        return
    try:
        peer = conn.conn.get_extra_info("peername") if conn is not None else None
        here = [str(a) for a in [ip_obj(str(peer[0]).split("%", 1)[0]) if peer else None] if a is not None]
        try:
            named = {str(a) for a in await asyncio.wait_for(resolve(address), 10)}
        except asyncio.TimeoutError:
            named = set()
        if here or named:
            await asyncio.to_thread(_store_addresses, host_id, address, here, sorted(named - set(here))[:MAX_NAMED] if named else None)
    except Exception as exc:  # noqa: BLE001 - what is known already stays, and the connection is not given up for this
        log.debug("addresses of %s: %s", address, exc)


MAX_NAMED = 4  # addresses remembered of what the DNS names for one system


def _store_addresses(host_id: int, address: str, here: list[str], named: list[str] | None) -> None:
    """here: where NovaShield reached the system. named: what else its name stands for, None without an answer."""
    with session_scope() as db:
        h = db.get(Host, host_id)
        if h is None or h.address != address:
            return
        if list(h.own_ips or []) != [address, *here]:
            h.own_ips = [address, *here]
        if named is not None and list(h.dns_ips or []) != [address, *named]:
            h.dns_ips = [address, *named]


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
    try:
        if conn.host_key != (target.pinned_host_key or "").strip():
            with session_scope() as db:
                host = db.get(Host, host_id)
                if host.host_key != conn.host_key:
                    old = host.host_key_fp
                    host.host_key = conn.host_key
                    host.host_key_fp = fingerprint(conn.host_key)
                    audit(db, "system", "hostkey.pinned" if not old else "hostkey.repinned",
                          name, host.host_key_fp + (f" (was {old}; matches the fingerprint verified by an admin)" if old else ""))
        await _learn_addresses(host_id, target.address, conn)
    except BaseException:  # nobody else knows this connection yet
        await conn.close()
        raise
    return conn


# --------------------------------------------------------------------------- access: gate or legacy sudo


def access_of(host: Host) -> dict[str, Any]:
    """How NovaShield may act on a Linux server: {"mode": "gate"|"agent", "tier": ...} or {"mode": "legacy"} (full sudo)."""
    return dict((host.options or {}).get("access") or {"mode": "legacy"})


def access_of_id(host_id: int) -> dict[str, Any]:
    with session_scope() as db:
        host = db.get(Host, host_id)
        return access_of(host) if host else {}


agent_shields: dict[int, tuple[dict[str, list[str]], str, str, str]] = {}  # host -> (blocklist, its options, hash, data)
SHIELD_ERROR = "error: the firewall rules could not be updated"


def agent_shield(host_id: int) -> tuple[str, str]:
    """(hash, data) of the Active Shield a push agent should load - ("off", "") when it should have none, ("", "") when
    the rules cannot be prepared: the agent then keeps what it has, and the shield status says why. Worker thread."""
    try:
        h, data = _agent_shield(host_id)
        with session_scope() as db:
            host = db.get(Host, host_id)
            if host is not None and h == host.shield_hash and str(host.shield_status or "").startswith(SHIELD_ERROR):
                host.shield_status = "active"  # the rules can be prepared again and are the ones the agent has loaded
        return h, data
    except Exception as exc:  # noqa: BLE001 - never fails the agent's request
        _shield_error(host_id, exc)
        return "", ""


def _shield_error(host_id: int, exc: Exception) -> None:
    log.warning("shield of host %s: %s: %s", host_id, type(exc).__name__, exc)
    try:
        with session_scope() as db:
            host = db.get(Host, host_id)
            if host is not None and host.shield_enabled:
                host.shield_status = f"{SHIELD_ERROR} ({str(exc)[:300] or type(exc).__name__})"
    except Exception:  # noqa: BLE001 - e.g. the database is busy: the next sync tells
        log.exception("shield status of host %s not stored", host_id)


_agent_again: dict[int, int] = {}  # host -> how often its agent was asked to load rules again that had gone missing


def agent_rules(db, host: Host, facts: dict[str, Any]) -> None:
    """A push agent's report shows whether NovaShield's rules are loaded: the shield status goes by that. Rules that should be there
    and are not (its firewall was restarted) get another hash, so that agents of every version load them again."""
    seen = facts.get("shield")
    if not seen:
        return
    table, why = "table=1" in seen.get("lines", []), shield_denied(access_of(host))
    if host.shield_enabled and not why:
        # (a report that was begun before the agent loaded them says nothing: a probe takes five minutes at most)
        if seen.get("nft") and not table and host.shield_status == "active" and utcnow() - (host.shield_last_sync or datetime.min) > timedelta(minutes=6):
            host.shield_status = "error: the rules were gone from the server (was its firewall restarted?) - the agent loads them again"
            _agent_again[host.id] = _agent_again.get(host.id, 0) + 1
    elif table and host.shield_status:
        host.shield_status = f"{STILL_LOADED} - the agent removes them; if they stay, as root there: novashield-gate shield-off"
    else:
        host.shield_status, host.shield_hash = why if host.shield_enabled else "", ""


def _agent_shield(host_id: int) -> tuple[str, str]:
    """The data is written again only when the blocklist or an option of this server has changed."""
    with session_scope() as db:
        host = db.get(Host, host_id)
        # the agent's gate enforces the tier as well - NovaShield does not even offer rules the server did not allow
        if host is None or not host.shield_enabled or shield_denied(access_of(host)):
            agent_shields.pop(host_id, None)
            return "off", ""
        settings, name, access = all_settings(db), host.name, access_of(host)
        cover, renderer = access.get("cover"), gate.renderer(access)
        options = (sorted(set((host.facts or {}).get("ssh_ports") or []) | {host.port or 22}), host.shield_ssh_ratelimit, host.shield_drop_invalid,
                   list(host.port_guard or []), bool((host.options or {}).get("shield_observe")), cover)
    again = f"\n{_agent_again[host_id]}" if host_id in _agent_again else ""
    sets, key = shield.fleet_sets(settings), json.dumps([renderer, *options, access.get("pg"), again])
    last = agent_shields.get(host_id)
    if last and last[0] is sets and last[1] == key:
        return last[2:]
    data = gate.shield_data(sets, *options, access)
    _cover_note(host_id, name, sets, cover)  # never inside a database session
    import hashlib

    # the agent re-applies whenever this hash changes - including after its gate was updated (same data, new rules)
    h = hashlib.sha256(f"{renderer}\n{data}{again}".encode()).hexdigest()[:24]
    agent_shields[host_id] = (sets, key, h, data)
    return h, data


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


AGENT_NOTES = 3  # audit entries per server and hour about what its push agent says of itself
_agent_notes: dict[int, list[float]] = {}


def agent_note(db, host: Host, action: str, detail: str) -> bool:
    """Audit something a push agent reported about its server - a few entries an hour, the last one says that it is the last."""
    now = time.time()
    seen = _agent_notes[host.id] = [t for t in _agent_notes.get(host.id, []) if now - t < 3600]
    if len(seen) >= AGENT_NOTES:
        return False
    seen.append(now)
    audit(db, "system", action, host.name,
          detail + (" (further reports of this server within the hour are not listed)" if len(seen) == AGENT_NOTES else ""))
    return True


def renamed(db, host: Host, old: tuple[str, bool]) -> None:
    """NovaShield logs in another way from now on (old: selfaddr.way_in before). What a server logged until now may be read later."""
    shield.set_marks(db, host, {"account_before": [*old, int(time.time())]})


def _store_access(host_id: int, record: dict[str, Any], user: str = "") -> dict[str, Any]:
    """``user``: the account NovaShield logs in with from now on, with the gate as its only sudo rule."""
    record = clean(record)
    with session_scope() as db:
        host = db.get(Host, host_id)
        if host is None:
            return record
        if user:
            if user != host.username:
                renamed(db, host, selfaddr.way_in(host))
            host.username, host.sudo_mode, host.sudo_password_enc = user, "nopasswd", None
        prev = (host.options or {}).get("access") or {}
        host.options = {**(host.options or {}), "access": record}
        if prev and (prev.get("mode"), prev.get("tier")) != (record.get("mode"), record.get("tier")):
            change = f"{prev.get('mode')}/{prev.get('tier', '-')} -> {record.get('mode')}/{record.get('tier', '-')}"
            if record.get("mode") == "agent":
                agent_note(db, host, "access.changed", change)
            else:
                audit(db, "system", "access.changed", host.name, change)
            if record.get("mode") == "gate" and prev.get("mode") == "gate":
                notify("gate", "medium", f"NovaShield access on {host.name} is now '{record.get('tier')}'",
                       f"The server's admin changed the gate tier from '{prev.get('tier')}' to '{record.get('tier')}'.",
                       host=host.name, dedup_key=f"tier:{host_id}:{record.get('tier')}", link_path=f"/#/hosts/{host_id}")
        if record.get("state") == "modified" and prev.get("state") != "modified":
            notify("gate", "critical", f"NovaShield gate on {host.name} was modified",
                   "The gate files on the server do not match this NovaShield version although the version number does. "
                   "Someone changed them on the server - check who has root there.", host=host.name,
                   dedup_key=f"gate-files:{host_id}:crit", link_path=f"/#/hosts/{host_id}")
        elif prev.get("state") == "modified" and record.get("state") == "current":
            notify("gate", "low", f"NovaShield gate on {host.name} is intact again", "Its files match this NovaShield version.",
                   host=host.name, dedup_key=f"gate-files:{host_id}:ok", link_path=f"/#/hosts/{host_id}")
    return record


async def detect_access(conn: Connection, host_id: int) -> dict[str, Any]:
    """Ask the server whether NovaShield's key is bound to the gate, and with which tier."""
    try:
        r = await conn.run(gate.cmd("version"), timeout=30)
        info = gate.parse_version(r.stdout + "\n" + r.stderr)
    except (ConnectionLost, OutputTooLarge):
        raise  # says nothing about the access - what is known about it stays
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


def _since(cursor: Any) -> int:
    """A stored log position as whole seconds, 0 (from the start) when it is no time. For the server it came from: it is in
    that server's own time, so it is not compared with NovaShield's clock."""
    return int(number(cursor, 0, 2**33))


def _complete(res: RunResult) -> str:
    """The collector's report. It always ends with status 0 - anything else means that it was stopped half-way."""
    if res.exit_status != 0:
        raise SSHError(f"the collector was stopped before its report was complete (exit {res.exit_status}): {res.stderr.strip()[:300]}")
    return res.stdout


async def run_collect(conn: Connection, mode: str, cursors: dict[str, Any], refresh: bool = False,
                      trivy: bool = False, access: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """The server's report: (facts, raw)."""
    report, asked = Report(), time.monotonic()

    async def read(run, *args: Any, **kw: Any) -> RunResult:
        nonlocal report
        report = Report()
        try:
            return await run(*args, **kw, timeout=900 if mode == "scan" else 120, limit=MAX_REPORT, out=report)
        except ConnectionLost:
            raise
        except SSHError:
            if mode == "scan" or not report.in_logs():
                raise
            report.ended = True  # a probe has everything about the server's health in front of its logs
            return RunResult(0, report.decode("utf-8", "replace"), "", 0.0)

    if (access or {}).get("mode") == "gate":
        res = await read(conn.run, gate.cmd("collect", mode, _since(cursors.get("ssh")), _since(cursors.get("web")),
                                            int(bool(refresh)), int(bool(trivy))))
        if not has_meta(res.stdout):
            raise SSHError(f"gate collector failed (exit {res.exit_status}): {(res.stderr or res.stdout).strip()[:400]}")
        facts, raw = await asyncio.to_thread(_parse_report, _complete(res), report)
        return facts, {**raw, "asked": asked}
    env = {"NS_MODE": mode, "NS_REFRESH": "1" if refresh else "0",
           "NS_SINCE_SSH": _since(cursors.get("ssh")), "NS_SINCE_WEB": _since(cursors.get("web")),
           "NS_TRIVY": "1" if trivy else "0"}
    warning = ""
    res = await read(conn.run_script, COLLECT_SCRIPT, privileged=True, env=env)
    if not has_meta(res.stdout) and not conn.is_root and conn.target.sudo_mode != "none":
        warning = f"sudo failed ({res.stderr.strip()[:200]}) - ran without root, results are limited"
        res = await read(conn.run_script, COLLECT_SCRIPT, privileged=False, env=env)
    if not has_meta(res.stdout):
        raise SSHError(f"collector failed (exit {res.exit_status}): {res.stderr.strip()[:400]}")
    facts, raw = await asyncio.to_thread(_parse_report, _complete(res), report, warning)
    return facts, {**raw, "asked": asked}  # when it was asked for: it has everything logged until then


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
        if was in ("online", "error") and not rebooting:
            notify("host_down", "high", f"{host.name} is unreachable", error[:300], host=host.name,
                   dedup_key=f"down:{host_id}", link_path=f"/#/hosts/{host_id}")
        # a login with NovaShield's own key may still wait for a report of this server
        shield._handle_logins(db, host, shield.IngestResult(), all_settings(db), utcnow())


def _note_view(db, host: Host, facts: dict[str, Any]) -> None:
    """Remember where the server saw NovaShield's connection come from, if its report says so."""
    from .netutil import clean_ip

    client = (facts.get("meta", {}).get("ssh_client") or "").split()
    ip = clean_ip(client[0]) if client else None  # one plain address or nothing - never a network, never a scope ID
    if ip:
        selfaddr.note_view(db, host, ip)


def _mark_online(db, host: Host, facts: dict[str, Any], pushed: bool = False) -> None:
    if host.status == "offline" and host.last_seen:
        notify("host_up", "low", f"{host.name} is reachable again", host=host.name,
               dedup_key=f"up:{host.id}", link_path=f"/#/hosts/{host.id}")
    if host.status != "error" or host.kind == "linux":  # "error" (answers, but its scans fail) ends with a completed scan
        host.status = "online"
    host.status_detail = facts.get("meta", {}).get("_warning", "")
    host.last_seen = utcnow()
    meta = facts.get("meta", {})
    from .netutil import clean_ip

    if pushed:  # NovaShield does not log in to a push-agent server: it cannot know where NovaShield comes from
        host.observed_source_ip = ""
    else:
        _note_view(db, host, facts)
    wan = clean_ip((facts.get("fritzbox") or {}).get("wan_ip"))
    if wan:  # the router says which address the network behind it has on the internet
        host.own_ips = [host.address, wan]
    os_ = facts.get("os") or {}
    if os_.get("id"):
        host.os_id, host.os_name, host.os_version = os_["id"], os_.get("pretty", ""), os_.get("version_id", "")
    if meta.get("kernel"):
        host.kernel = meta["kernel"]


def _release_upgrade(facts: dict[str, Any]) -> str:
    """Newer OS release this system can move to ('' if none or unknown)."""
    from . import releases

    os_ = releases.system(facts)
    if not os_.get("id"):
        return ""
    return releases.newer_release(os_["id"], os_.get("version_id", ""), (facts.get("release") or {}).get("new", "")) or ""


def _uptime(facts: dict[str, Any]) -> float:
    return number(facts.get("meta", {}).get("uptime"), 0, 1e10)


def _summary_facts(facts: dict[str, Any]) -> dict[str, Any]:
    h = facts.get("health", {})
    ctr = facts.get("containers", {})
    up = facts.get("updates", {})
    return {
        "hostname": facts.get("meta", {}).get("hostname", ""),
        "virt": facts.get("meta", {}).get("virt", "") or facts.get("meta", {}).get("container", ""),
        "uptime_s": _uptime(facts),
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
        "ssh_ports": [int(p) for p in facts.get("sshd", {}).get("config", {}).get("port", []) if re.fullmatch(r"[0-9]{1,5}", str(p))],
        "tz": facts.get("meta", {}).get("tz", "+0000"),
        "os_pretty": facts.get("os", {}).get("pretty", ""),
        "kernel": facts.get("kernel", {}).get("running", ""),
        "cpu_model": facts.get("kernel", {}).get("cpu_model", ""),
    }


def _ingest_logs(db, host: Host, facts: dict[str, Any], raw: dict[str, Any], settings: dict[str, Any]) -> shield.IngestResult:
    now = utcnow()
    from . import realtime

    cut, both = shield.IngestResult(), realtime.overlap(host.id)
    brought, new = both.compare()
    lines = {k: shield.newest_lines(k, raw.get(f"{k}_log") or [], cut) for k in ("ssh", "web", "app")}
    cursors = dict(host.log_cursors or {})
    waf = {"waf": float(cursors.get("waf", 0) or 0), "app": float(cursors.get("app", 0) or 0)}
    events, c_ssh, c_web = shield.parse_log_batch(
        lines["ssh"], lines["web"], facts.get("meta", {}).get("tz", "+0000"), now,
        float(cursors.get("ssh", 0) or 0), float(cursors.get("web", 0) or 0),
        int(settings.get("shield_web_flood_requests", 1500) or 1500), cursors=waf, own_probe=selfaddr.own_requests(db, host),
        app_lines=lines["app"], traffic=lambda info: botnet.observe(host.id, info),
        trap=traps.Lookup(db, host), brought=brought)
    read = both.report(new, {k: max(v, float(cursors.get(k, 0) or 0)) for k, v in {"ssh": c_ssh, "web": c_web, **waf}.items()}, raw.get("asked"))
    res = shield.ingest(db, host, events, settings, now, read)
    res.lines = cut.lines
    try:
        botnet.check(db, host, settings, now, force=True)
    except Exception:  # noqa: BLE001 - the statistics must never break a scan
        log.exception("distributed-scraper check of %s failed", host.name)
    return res


def _read_logs(host_id: int, kind: str, facts: dict[str, Any], raw: dict[str, Any], settings: dict[str, Any],
               stats: bool = False) -> tuple[shield.IngestResult, list, dict[str, Any]]:
    """What a report says about attacks: (result, new blocks, statistics). Runs in a worker thread, in short transactions."""
    with shield.host_turn(host_id), session_scope() as db:
        host = db.get(Host, host_id)
        if host is None or kind not in ("linux", "windows"):
            return shield.IngestResult(), [], {}
        ires = _ingest_logs(db, host, facts, raw, settings) if kind == "linux" else _ingest_windows(db, host, raw, settings)
        db.commit()
        newly = shield.evaluate(db, settings, ires.touched)
        db.commit()
        return ires, newly, shield.host_threat_stats(db, host_id) if stats else {}


MAX_VULNS = 1500  # stored of a scan, the most important ones; a kernel can have thousands without a fix
MAX_FACTS = 2_000_000  # characters stored of a report, without its logs and packages (usually some hundred thousand)
MAX_VALUE = 20_000  # characters of a single value


def _bounded(value: Any, left: list[int], depth: int = 0) -> Any:
    """A copy of the value that ends where the characters left are used up - counted as they are stored. A list ends with its
    last complete entry: whoever reads it finds every field of what is there."""
    if isinstance(value, str):
        value = value[:MAX_VALUE]
        left[0] -= 8 + len(json.dumps(value))
        return value if left[0] >= 0 else ""
    left[0] -= 8
    if isinstance(value, (dict, list)) and depth > 50:
        return None
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for k, v in value.items():
            left[0] -= len(json.dumps(str(k)))
            if left[0] < 0:
                break
            out[k] = _bounded(v, left, depth + 1)
        return out
    if isinstance(value, list):
        items = []
        for v in value:
            item = _bounded(v, left, depth + 1)
            if left[0] < 0:
                break
            items.append(item)
        return items
    return value


def _parse_report(text: str, report: Report | None = None, warning: str = "", pushed: str = "") -> tuple[dict[str, Any], dict[str, Any]]:
    """Collector output -> (facts, raw), in a worker thread. The facts are stored with every scan: their size has a limit, and
    every value in them can be stored. What was left out goes into the status line, lists also into a finding of the scan.
    ``pushed``: "scan" or "probe" for the report of a push agent, which must be complete."""
    if report is None:  # sent by a push agent: read with the same limits as over SSH
        report = Report()
        report.extend(text.encode("utf-8", "replace"))
        text = report.decode("utf-8", "replace")
    if pushed:
        check_end(text, pushed)
    facts, raw = parse_all(text)
    cut, left = facts["meta"].pop("_cut", []), [MAX_FACTS]
    for name, value in facts.items():
        facts[name] = _bounded(value, left)
        if left[0] < 0:
            cut.append(name)
    cut = [name for name in dict.fromkeys(c.replace("_", " ") for c in cut) if name not in report.lists()]
    notes = (warning, facts["meta"].get("_warning"), report.note(),  # (the second one: what the collector had to leave out)
             f"Longer than NovaShield stores: the end of {', '.join(cut)[:300]} was cut off." if cut else "")
    if any(notes):
        facts["meta"]["_warning"] = " ".join(t if t.endswith(".") else f"{t}." for t in notes if t)
    facts["too_long"] = report.lists() + cut
    return clean(facts), raw


def _status_notes(host_id: int, facts: dict[str, Any], ires: shield.IngestResult) -> str:
    """One line for the server's page: what limits NovaShield's view of it (no root, logs too long to read)."""
    from . import realtime

    return " ".join(t for t in (facts.get("meta", {}).get("_warning", ""), ires.note(), realtime.skipped_note(host_id)) if t)


def _ssh_failed(host_id: int, scan_id: int, exc: Exception, final: bool, reached: bool) -> int:
    """A scan did not get its data. When the connection broke, scan_host first tries once more with a new one."""
    again = isinstance(exc, ConnectionLost) and not final
    _scan_failed(host_id, scan_id, str(exc) or type(exc).__name__, reached, again)
    if again:
        raise exc
    return scan_id


def _scan_failed(host_id: int, scan_id: int, error: str, reached: bool = False, again: bool = False) -> int:
    """``reached``: not a connection that failed, only the scan. Whether a Linux server is online is up to the probe, which
    follows right away (or to its agent); other systems have no probe: one that answers shows the status "error". Either
    way it is told once. ``again``: another attempt follows at once, this one does not count."""
    with session_scope() as db:
        s, host = db.get(Scan, scan_id), db.get(Host, host_id)
        if s is None or host is None or s.status != "running":
            return scan_id
        s.status, s.error, s.finished_at = "failed", error[:2000], utcnow()
        host.last_scan_try = utcnow()  # the wait begins now, however long the attempt took: the probes come first
        if again or (not reached and host.kind == "linux" and host.status == "offline"):
            host.scan_fails = max(0, (host.scan_fails or 0) - 1)  # known to be down: says nothing about its scans
        if again:
            return scan_id
        if host.kind == "linux" and (reached or host.status == "online"):
            if reached:
                tell_unscanned(host, error)
            if access_of(host).get("mode") != "agent":
                host.last_probe_at = None
            return scan_id
        if reached:
            if host.status != "error":
                _notify_unscanned(host, error)
            host.status, host.status_detail = "error", error[:1000]
    if not reached:
        _mark_offline(host_id, error)
    return scan_id


def tell_unscanned(host: Host, error: str) -> None:
    """A Linux server whose scans fail: said once, from the third failure in a row on, whatever became of the attempts in between."""
    if (host.scan_fails or 0) >= 3 and not host.scan_told:
        host.scan_told = True
        _notify_unscanned(host, error)


REPORT_LIMIT = timedelta(hours=1)  # a server that is online but sends no health report for this long (a scan may take 30 minutes)


def tell_silent(db, host: Host, now: datetime, waited: timedelta, scan_every: timedelta, probe_every: timedelta) -> None:
    """A system counts as online, but its health reports or its scans no longer get through - whatever the reason. It is an active
    alarm and told once. ``waited``: for how long this NovaShield could have received them at these intervals."""
    from . import realtime

    before, online = dict(host.alarm_state or {}), host.enabled and host.status == "online"
    told, link = before.get("reports"), f"/#/hosts/{host.id}"
    last, limit = host.last_report_at or host.last_scan_at or host.created_at or now, max(REPORT_LIMIT, 4 * probe_every)
    agent = access_of(host).get("mode") == "agent"
    if told and (not online or now - last <= limit and f"{last:%Y-%m-%dT%H:%M:%SZ}" != told.get("since")):  # (a system that is offline was told as such)
        alarms.store(db, host, before, {k: v for k, v in before.items() if k != "reports"})
        if online:
            notify("host_up", "low", f"{host.name} sends health reports again", host=host.name, dedup_key=f"reports:{host.id}:up", link_path=link)
    elif online and host.kind == "linux" and min(now - last, waited) > limit and (not agent or realtime.agent_alive(host.id)):
        why = (f"{'The agent is connected' if agent else 'The server answers'}, but its last {'' if agent else 'complete '}report came on {last:%Y-%m-%d at %H:%M} UTC: "
               f"health and findings are from then.{f' On the server: systemctl restart novashield-agent; {gate.NO_SYSTEMD}' if agent else ''}")
        if not told:
            alarms.store(db, host, before, {**before, "reports": {"level": "warn", "since": f"{last:%Y-%m-%dT%H:%M:%SZ}", "title": "No health reports", "value": None, "unit": ""}})
            notify("host_down", "medium", f"{host.name} sends no health reports", f"{why} {'' if agent else host.status_detail or ''}".strip(), host=host.name,
                   dedup_key=f"reports:{host.id}:down", link_path=link)
        if agent or not host.status_detail:
            host.status_detail = why
    elif online and not told and not host.scan_told and min(now - (host.last_scan_at or host.created_at or now), waited) > 3 * scan_every:
        host.scan_told = True
        _notify_unscanned(host, f"The last complete scan was on {host.last_scan_at:%Y-%m-%d}." if host.last_scan_at else "There was no complete scan yet.")


def _notify_unscanned(host: Host, error: str) -> None:
    notify("host_down", "medium", f"{host.name} could not be scanned", error[:300], host=host.name,
           dedup_key=f"noscan:{host.id}", link_path=f"/#/hosts/{host.id}")


def _ingest_windows(db, host: Host, raw: dict[str, Any], settings: dict[str, Any]) -> shield.IngestResult:
    now = utcnow()
    events = list(raw.get("win_ssh") or [])
    for item in win.items(raw.get("win_failed"), dict):
        ip, count = shield.valid_ip(str(item.get("ip", ""))), int(number(item.get("count"), 0, 100_000))
        if ip and count > 0:
            events.append(shield.LogEvent(now, ip, "win_logon_failed", f"{count} failed logons", extra={"count": count}))
    res = shield.ingest(db, host, events, settings, now)
    if raw.get("win_now"):
        shield.set_marks(db, host, {"win": _since(raw["win_now"]) or int(time.time())})  # the server's clock, or NovaShield's if that is no time
    return res


def _after_block(newly: list) -> None:
    if newly:
        from . import realtime

        realtime.broadcast_block([t.ip for t in newly])


# --------------------------------------------------------------------------- shield sync


def shield_denied(access: dict[str, Any]) -> str:
    """Why a server may have no rules of NovaShield although its shield is switched on here ("": it may)."""
    if access.get("mode") in ("gate", "agent") and not gate.allows(access, "shield"):
        return (f"error: this server grants NovaShield '{access.get('tier')}' access - the Active Shield "
                "needs 'protect' (on the server: novashield-gate set-tier protect)")
    if access.get("shield_disabled"):
        return "error: switched off on the server by its admin (novashield-gate shield-on allows it again)"
    return ""


STILL_LOADED = "error: the rules NovaShield loaded before are still on the server"


_shield_turns: WeakValueDictionary[int, asyncio.Lock] = WeakValueDictionary()  # (a lock exists as long as somebody uses it)


def _shield_turn(host_id: int) -> asyncio.Lock:
    """Held while the rules of a server are loaded and confirmed, or removed: other ones that are loaded in between would take the place
    of the token the first ones are confirmed with. No database session is open while somebody waits for it."""
    return _shield_turns.setdefault(host_id, asyncio.Lock())


async def sync_shield(conn: Connection, host_id: int, force: bool = False, table_present: bool | None = None) -> str:
    """Bring the server's Active Shield in line with NovaShield's blocklist.

    Where the shield is off - here, on the server, or by the server's tier - no rules stay behind: they are taken back, again at
    every probe until it worked, and as long as the status says that some may be there.

    The server receives data, not rules: the gate validates it, renders the nftables table, loads it and
    starts a dead-man timer. NovaShield then confirms over a NEW connection - if the new rules had locked
    NovaShield out, the server restores the previous rules by itself.

    A scan or probe that meets another change of the rules leaves it at that, the next probe looks again. ``force`` waits for its turn.
    """
    turn = _shield_turn(host_id)
    if turn.locked() and not force:
        return "unchanged"
    async with turn:
        return await _sync_shield(conn, host_id, force, table_present)


async def _sync_shield(conn: Connection, host_id: int, force: bool, table_present: bool | None) -> str:
    with session_scope() as db:
        host = db.get(Host, host_id)
        settings = all_settings(db)
        access = access_of(host)
        name = host.name
        denied = shield_denied(access)
        result = "disabled" if not host.shield_enabled else "restricted" if not gate.allows(access, "shield") else "disabled on host"
        why = denied if host.shield_enabled else ""
        if not host.shield_enabled and not (host.shield_status or host.shield_hash or force):
            return result  # any status: rules may be loaded there
        kept = access.get("shield_gate")  # the gate that made the rules this server loads at its start; "-": none, None: it does not say
        there = table_present or kept not in (None, "-") or (table_present is None and kept is None)
        view, off = host.observed_source_ip or "", bool(denied) or not host.shield_enabled
        if off and not there and (why or not gate.allows(access, "cleanup")):
            host.shield_status, host.shield_hash = why, ""
            return result
        if off and not gate.allows(access, "cleanup"):
            host.shield_status = f"{STILL_LOADED}; its older gate does not let NovaShield remove them at tier 'monitor'. As root there: novashield-gate shield-off"
            return result
    if off:
        return await _remove_shield(conn, host_id, access, why, result)
    sets = await asyncio.to_thread(shield.fleet_sets, settings, view)
    with session_scope() as db:
        host = db.get(Host, host_id)
        ssh_ports = sorted(set((host.facts or {}).get("ssh_ports") or []) | {host.port or 22})
        pg = list(host.port_guard or [])
        observe = bool((host.options or {}).get("shield_observe"))
        # the gate that renders the rules is part of the hash: a new gate (or, on legacy servers, a new NovaShield with
        # a new gate copy) renders the same data into different rules, so the table is rebuilt once. The same goes for the
        # server's own limits (set-pg-min, set-cover): they change what is sent
        opts = {"ssh_ports": ssh_ports, "rl": host.shield_ssh_ratelimit, "inv": host.shield_drop_invalid, "pg": gate.port_guard_lines(pg, access),
                "cover": access.get("cover"), "observe": observe, "gate": gate.renderer(access)}
        h = shield.sets_hash(sets, opts)
        stale = gate.stale_ruleset(access)  # the server says its loaded rules come from another gate version
        if not force and not stale and h == host.shield_hash and host.shield_status == "active" and table_present is not False:
            return "unchanged"
        wanted = (sets, ssh_ports, host.shield_ssh_ratelimit, host.shield_drop_invalid, pg, observe, access.get("cover"), access)
    data = await asyncio.to_thread(gate.shield_data, *wanted)  # a long blocklist takes a while
    await asyncio.to_thread(_cover_note, host_id, name, sets, access.get("cover"))
    try:
        res = await gate_call(conn, access, "shield-sync", data=data, timeout=180)
    except SSHError as exc:  # no answer: unconfirmed rules are taken back by the server, the next sync sends them again
        _shield_error(host_id, exc)
        return "error"
    return await _confirm_shield(host_id, name, access, res, h)


async def _keep_shield(conn: Connection, host_id: int, facts: dict[str, Any]) -> None:
    """The shield part of a scan or probe: keeps the blocklist in sync (and removes it when the shield was disabled).
    Whatever goes wrong with it becomes the shield status - the server is monitored all the same. The list must not have the
    address NovaShield comes from now: that is stored first."""
    table = "table=1" in facts.get("shield", {}).get("lines", [])
    try:
        with session_scope() as db:
            _note_view(db, db.get(Host, host_id), facts)
        await _follow_address(conn, host_id)  # first: what follows needs new connections
        await sync_shield(conn, host_id, table_present=table if facts.get("shield", {}).get("nft") else None)
    except Exception as exc:  # noqa: BLE001
        _shield_error(host_id, exc)


async def _follow_address(conn: Connection, host_id: int) -> None:
    """The firewall playbook lets NovaShield's address past ufw's rate limit for SSH. When the server sees NovaShield at another one, that
    rule moves along - once per address, over the connection that is open, and only where NovaShield may run playbooks."""
    with session_scope() as db:
        host = db.get(Host, host_id)
        net, access, name = str(selfaddr.view_of(host) or ""), access_of(host), host.name
        if not net or (host.log_cursors or {}).get("rule_for") == net or not gate.allows(access, "run") or db.query(Job.id).filter(
                Job.host_id == host_id, Job.playbook == "firewall_policy", Job.status == "success").first() is None:
            return
    try:
        r = await run_root(conn, access, playbooks.follow_address(), timeout=60)
    except SSHError as exc:  # the next probe tries again
        log.debug("firewall rule for NovaShield's address on %s: %s", name, exc)
        return
    if r.exit_status == 75:
        return
    with session_scope() as db:
        shield.set_marks(db, db.get(Host, host_id), {"rule_for": net})
        if r.exit_status != 10:
            audit(db, "system", "firewall.address", name, r.stdout.strip()[-300:])


async def _remove_shield(conn: Connection, host_id: int, access: dict[str, Any], why: str = "", result: str = "disabled") -> str:
    """``why``: the status once the rules are gone (the shield is still switched on here, but the server does not allow it)."""
    # no database session is open while the server answers (a session must never wait across an await)
    res = await gate_call(conn, access, "shield-remove", timeout=60)
    with session_scope() as db:
        host = db.get(Host, host_id)
        if host is not None and res.exit_status != 0:
            host.shield_status = f"{STILL_LOADED}: {(res.stdout + res.stderr).strip()[-300:]}"
            return "error"
        if host is not None:
            host.shield_status, host.shield_hash = why, ""
            acc = dict((host.options or {}).get("access") or {})
            if acc.get("shield_gate") not in (None, "-"):
                host.options = {**(host.options or {}), "access": {**acc, "shield_gate": "-"}}
    return result


async def _confirm_shield(host_id: int, name: str, access: dict[str, Any], res, h: str) -> str:
    """Whatever goes wrong here, the rules confirmed before (shield_hash) are still loaded or come back: new blocks are still sent
    there one by one. The next sync sends all rules again, changed or not, because the status is no longer "active"."""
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
    if host_id in _running_scans or _demo() or (pushed is None and _ask_agent(host_id)):
        return None
    _running_scans[host_id] = None
    try:
        async with semaphore():
            try:
                return await _scan(host_id, trigger, pushed)
            except ConnectionLost:
                return await _scan(host_id, trigger, pushed, final=True)
    except Exception as exc:  # noqa: BLE001 - whatever a server answers, its scan ends and the next one follows
        scan_id = _running_scans[host_id]
        log.exception("scan %s of host %s failed", scan_id, host_id)
        if scan_id is None:
            return None
        return _scan_failed(host_id, scan_id, f"the scan could not be completed ({type(exc).__name__}: {str(exc)[:500]})", reached=True)
    finally:
        _running_scans.pop(host_id, None)


async def _scan(host_id: int, trigger: str, pushed: str | None = None, final: bool = False) -> int | None:
    started = time.monotonic()
    with session_scope() as db:
        host = db.get(Host, host_id)
        if host is None:
            return None
        settings = all_settings(db)
        scan = Scan(host_id=host_id, trigger=trigger, status="running")
        db.add(scan)
        db.flush()
        scan_id = _running_scans[host_id] = scan.id
        host.last_scan_try = utcnow()
        if pushed is None or not host.scan_fails:  # further attempts of an agent count when it is asked for them
            host.scan_fails = (host.scan_fails or 0) + 1  # until this one is done
        prev = (db.query(Scan).filter(Scan.host_id == host_id, Scan.status == "done", Scan.id != scan_id)
                .order_by(Scan.id.desc()).first())
        prev_facts = prev.facts if prev else None
        prev_score = prev.score if prev else None
        prev_at = prev.started_at if prev else None
        kind, address, name = host.kind, host.address, host.name
        expected, web_urls = list(host.expected_ports or []), list(host.web_urls or [])
        shield_enabled, username = host.shield_enabled, host.username

    facts: dict[str, Any] = {}
    raw: dict[str, Any] = {}
    reached = False
    if kind == "linux" and pushed is not None:
        try:
            facts, raw = await asyncio.to_thread(_parse_report, pushed, pushed="scan")
        except (OutputTooLarge, CutOff) as exc:
            return _scan_failed(host_id, scan_id, str(exc), reached=True)
        if "meta" not in facts or not facts.get("os"):
            return _scan_failed(host_id, scan_id, "the agent sent no usable collector output", reached=True)
        with session_scope() as db:
            host = db.get(Host, host_id)
            facts["access"] = access_of(host)
            host.facts = {**(host.facts or {}), **_summary_facts(facts)}
    elif kind == "linux":
        try:
            conn = await open_host(host_id)
            reached = True
            async with conn:
                access = await detect_access(conn, host_id)
                with session_scope() as db:
                    cursors = dict(db.get(Host, host_id).log_cursors or {})
                facts, raw = await run_collect(conn, "scan", cursors, refresh=settings.get("refresh_package_index", True),
                                               trivy=settings.get("container_image_scan", False), access=access)
                facts["access"] = access
                with session_scope() as db:
                    host = db.get(Host, host_id)
                    host.facts = {**(host.facts or {}), **_summary_facts(facts)}
                await _keep_shield(conn, host_id, facts)
        except (SSHError, OSError, asyncio.TimeoutError) as exc:
            return _ssh_failed(host_id, scan_id, exc, final, reached)
    elif kind == "windows":
        try:
            conn = await open_host(host_id)
            reached = True
            async with conn:
                with session_scope() as db:
                    since = _since((db.get(Host, host_id).log_cursors or {}).get("win"))
                res = await conn.run(win.command(since), input=win.SCRIPT, timeout=900, limit=MAX_WINDOWS_REPORT)
            text = res.stdout[res.stdout.find("{"):] if "{" in res.stdout else ""
            if not text:
                raise SSHError(f"PowerShell collector returned no data (exit {res.exit_status}): {res.stderr.strip()[:300]}")
            if await asyncio.to_thread(value_count, text.encode()) > MAX_WINDOWS_VALUES:
                raise OutputTooLarge(f"{MAX_WINDOWS_VALUES:,} values")
            data = await asyncio.to_thread(json.loads, text)
            raw = await asyncio.to_thread(win.logons, data)
            facts = await asyncio.to_thread(win.to_facts, data)
            with session_scope() as db:
                h = db.get(Host, host_id)
                h.facts = {**(h.facts or {}), **_summary_facts(facts)}
        except (SSHError, OSError, asyncio.TimeoutError) as exc:
            return _ssh_failed(host_id, scan_id, exc, final, reached)
    elif kind in integrations.API_KINDS:
        try:
            with session_scope() as db:
                api = build_api_target(db.get(Host, host_id))
            await pin_on_first_use(host_id, api)
            facts = clean(await integrations.collect(kind, api))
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
            return _scan_failed(host_id, scan_id, _tls_hint(exc, locals().get("api")), reached=isinstance(exc.__cause__, TooMuchData))

    complete_from(facts, prev_facts)  # lists a time limit on the server cut short
    with session_scope() as db:
        host = db.get(Host, host_id)
        if facts:
            _mark_online(db, host, facts, pushed is not None)
    ires, newly, stats = await asyncio.to_thread(_read_logs, host_id, kind, facts, raw, settings, True)
    if ires.suspicious:
        stats["suspicious_logins"] = ires.suspicious
    _after_block(newly)
    note = _status_notes(host_id, facts, ires) if kind in ("linux", "windows") else ""
    if note:
        facts["meta"]["_warning"] = note
        with session_scope() as db:
            h = db.get(Host, host_id)
            if h is not None:
                h.status_detail = note

    vulns: list[dict[str, Any]] = []
    vulns_unread = 0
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
                vulns, vulns_unread = await lookup(pkgs, eco)
                osv_status = "ok"
            except Exception as exc:  # noqa: BLE001
                osv_status = f"error ({type(exc).__name__}: {str(exc)[:120]})"
                log.warning("OSV lookup failed for %s: %s", name, exc)

    external = None
    if settings.get("external_scan_enabled", True) and kind != "aws":  # an AWS "address" is a region, not a machine
        paced = pushed is not None and host_id not in external_asked  # an agent decides when it reports, not when NovaShield scans
        external_asked.discard(host_id)
        try:
            external = await _external(host_id, address, facts, expected, web_urls, paced, (prev_facts or {}).get("external"))
        except Exception as exc:  # noqa: BLE001
            log.warning("external scan failed for %s: %s", name, exc)
            external = {"failed": f"{type(exc).__name__}: {exc}"[:200]}
        if kind == "endpoint" and not (external or {}).get("failed"):  # (an error here says nothing about the device)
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
            facts["internet_view"] = clean(await internetdb.exposure(([] if kind == "aws" else [address]) + [w for w in extra_ips if w],
                                                                     limit=20 if kind == "aws" else 6))
        except Exception as exc:  # noqa: BLE001
            log.warning("internet exposure lookup failed for %s: %s", name, exc)

    with session_scope() as db:
        hrow = db.get(Host, host_id)
        files = [(f.get("integrity") or {}).get("files") or {} for f in (prev_facts or {}, facts)]
        settings = {**settings, "_port_guard": list(hrow.port_guard or []), "_disk_alarms": dict((hrow.options or {}).get("disk_alarms") or {}),
                    "_own_changes": runner.own_changes(db, host_id, prev_at, *files) if all(files) else set()}
        sensor_key, sensor_ports = sensors.fingerprint(db), sensors.decoys(hrow)
    ctx = checks_mod.Context(kind=kind, facts=facts, settings=settings, threat_stats=stats, vulns=vulns,
                             vulns_unread=vulns_unread, osv_status=osv_status, external=external, shield_enabled=shield_enabled,
                             connect_user=username, sensor_key=sensor_key, sensor_ports=sensor_ports, previous=prev_facts)
    results = await asyncio.to_thread(checks_mod.run_checks, ctx)
    now = utcnow()
    findings = [{**r.dict(), "items": findings_mod.items_of(r.items)} for r in results]
    with session_scope() as db:
        findings_mod.mark_accepted(db, host_id, findings, now)
        fresh_vulns = findings_mod.new_vulns(db, host_id, scan_id, vulns)
    sec = [f for f in findings if f["category"] != "health"]
    hlt = [f for f in findings if f["category"] == "health"]
    s = score(sec) if any(f["status"] != "na" for f in sec) else None  # (nothing could be checked: that is no A+)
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
    changes = [dict(f) for f in sec if f["check_id"].startswith(findings_mod.CHANGES) and f["status"] == "warn" and not f["accepted"]]
    with session_scope() as db:  # (the score counts a change once, in the scan that finds it)
        summary["changes"] = findings_mod.keep_changes(db, host_id, scan_id, findings, checks_mod.there(facts), now)
        known = findings_mod.known(db, host_id, scan_id, findings)
    if "integrity" in summary["categories"]:
        summary["categories"]["integrity"]["warn"] = sum(f["category"] == "integrity" and f["status"] == "warn" and not f["accepted"] for f in findings)
    stored_facts = {k: v for k, v in facts.items()}
    if external:
        stored_facts["external"] = clean(external)
    with session_scope() as db:
        sc = db.get(Scan, scan_id)
        sc.status, sc.finished_at = "done", utcnow()
        sc.score, sc.grade, sc.health_score, sc.summary, sc.facts = s, g, hs, summary, stored_facts
        for f in findings:
            db.add(Finding(scan_id=scan_id, host_id=host_id, **f))
        for v in vulns[:MAX_VULNS]:
            db.add(Vulnerability(scan_id=scan_id, host_id=host_id, **{"source": "osv", **v}))
        for p in up.get("pending", [])[:2000]:
            db.add(Vulnerability(scan_id=scan_id, host_id=host_id, source="pkgmgr", package=p["name"][:255],
                                 installed_version=(p.get("current") or "")[:128], fixed_version=(p.get("new") or "")[:128],
                                 vuln_id=p.get("advisory", "")[:128], severity=(p.get("severity") or ("high" if p.get("security") else "low")).lower()[:16],
                                 security_update=bool(p.get("security"))))
        host = db.get(Host, host_id)
        host.score, host.grade, host.last_scan_at, host.scan_fails, host.scan_told = s, g, utcnow(), 0, False
        if host.status == "error":
            host.status = "online"
        if hs is not None:
            host.health_score, host.health_status = hs, hstat
        h = facts.get("health", {})
        if h:
            db.add(HealthSample(host_id=host_id, online=True, load1=h.get("load1"), cpu_count=h.get("nproc"),
                                cpu_pct=h.get("cpu_pct"), mem_pct=h.get("mem_pct"), swap_pct=h.get("swap_pct"),
                                disk_pct=alarms.fullest(db.get(Host, host_id), facts.get("disks", [])),
                                failed_units=len(h.get("failed_units", [])), attacks=stats.get("ssh_failures_24h", 0)))
            db.flush()
            alarms.evaluate(db, host, facts, settings, parts=_alarm_parts(host_id), tell=prev_facts is not None)
            service_alarms.evaluate(db, host, facts, settings, tell=prev_facts is not None)
            host.last_report_at = utcnow()
        alarms.problems(db, host, hlt, tell=prev_facts is not None)
    _scan_notifications(host_id, name, findings, known, s, prev_score, fresh_vulns, prev_facts is not None, changes, trigger)
    log.info("scan %s of %s finished: score=%s grade=%s health=%s (%.1fs)", scan_id, name, s, g, hs, time.monotonic() - started)
    if kind == "linux":
        await _maybe_auto_gate(host_id)
    return scan_id


async def _maybe_auto_gate(host_id: int) -> None:
    """A new server that still gives NovaShield root or full sudo is switched to the gate after its first scan - with the tier
    chosen when it was added, and the key bound to the address the server saw NovaShield at if that one is known to stay."""
    with session_scope() as db:
        h = db.get(Host, host_id)
        tier = (h.options or {}).get("auto_gate") if h else None
        if not tier:
            return
        h.options = {k: v for k, v in (h.options or {}).items() if k != "auto_gate"}  # one attempt only
        if access_of(h).get("mode") != "legacy":
            return  # already on the gate (or the agent)
        name, seen = h.name, h.observed_source_ip or ""
        key_login = h.credential is not None and h.credential.kind == "ssh_key"
    if not key_login:
        notify("gate", "medium", f"{name} still gives NovaShield full root access",
               "The server was added with a password login - the gate needs the NovaShield key. Install the key and use "
               "Host page -> Access -> Restrict access.", host=name, dedup_key=f"autogate:{host_id}", link_path=f"/#/hosts/{host_id}")
        return
    try:
        src = (await asyncio.to_thread(_from_advice, seen))["value"] if seen else ""
        done = await restrict_access(host_id, tier, from_=src, actor="system (new server)")
        notify("gate", "low", f"{name} now uses the NovaShield gate ({tier})",
               f"NovaShield's key works only through the gate{f' and only from {src}' if src else ''}; sudo allows its account nothing else. "
               f"{' '.join([*done.get('notes', []), ''])}Change the tier on the server: novashield-gate set-tier <tier>.", host=name,
               dedup_key=f"autogate:{host_id}", link_path=f"/#/hosts/{host_id}")
    except asyncio.CancelledError:  # NovaShield stops: the next scan goes on with it (the installer starts from the state before)
        with session_scope() as db:
            h = db.get(Host, host_id)
            h.options = {**(h.options or {}), "auto_gate": tier}
        raise
    except Exception as exc:  # noqa: BLE001 - restrict_access says what became of the access
        notify("gate", "medium", f"{name} could not be switched to the gate", f"{str(exc)[:600]} (finding NSA-001)", host=name,
               dedup_key=f"autogate:{host_id}", link_path=f"/#/hosts/{host_id}")


def _from_advice(ip: str) -> dict[str, str]:
    """In a worker thread: it may ask the DNS."""
    with session_scope() as db:
        return selfaddr.from_advice(db, ip)


# findings that say that somebody else may already be in control: their message offers to isolate the server
COMPROMISE = ("INT-001", "INT-003", "INT-004", "ACC-001", "CTR-015", "EXP-103")


def _isolate(host_id: int, name: str, bad: list[dict]) -> list[dict[str, Any]] | None:
    return [{"action": "isolate_host", "params": {"host_id": host_id, "host": name}, "label": "Isolate server"}] \
        if any(f["check_id"] in COMPROMISE for f in bad) else None


def _first_scan_note(host_id: int, name: str, findings: list[dict], g: str | None) -> None:
    """Everything serious that is wrong with a system when it is added, in one message. Later scans tell what is new."""
    bad = [f for f in findings if f["status"] == "fail" and not f["accepted"] and (f["severity"] in ("critical", "high") or f["category"] == "health")]
    if not bad:
        return
    order = ("critical", "high", "medium", "low")
    bad.sort(key=lambda f: (order.index(f["severity"]) if f["severity"] in order else 9, f["check_id"] not in COMPROMISE))
    n = {sev: sum(f["severity"] == sev for f in bad) for sev in order}
    notify("finding" if any(f["category"] != "health" for f in bad) else "health", bad[0]["severity"],
           f"First scan of {name}: {f'grade {g}, ' if g else ''}{', '.join(f'{c} {sev}' for sev, c in n.items() if c)}",
           "\n".join(f"- [{f['severity']}] {f['title']}: {f['detail'][:140]}{f' ({ev[:80]})' if (ev := f['evidence']) else ''}" for f in bad[:10])
           + (f"\n... and {len(bad) - 10} more" if len(bad) > 10 else ""),
           host=name, dedup_key=f"first:{host_id}", link_path=f"/#/hosts/{host_id}", actions=_isolate(host_id, name, bad))


def _named(fresh: findings_mod.News) -> str:
    """The new things of a finding, for a message."""
    shown = [i for i in fresh.items if i != findings_mod.WHOLE]
    return (f" ({', '.join(shown[:5])[:200]}{f' and {len(shown) - 5} more' if len(shown) > 5 else ''})" if shown else "") + _often(fresh)


def _often(fresh: findings_mod.News) -> str:
    return " - this keeps coming and going, more about it when it stays" if fresh.often else ""


def _scan_notifications(host_id: int, name: str, findings: list[dict], known: dict, s: int | None,
                        prev_score: int | None, vulns: list[dict], had_previous: bool, changes: list[dict] | None = None, trigger: str = "") -> None:
    """``known``: what the scans before have found (findings.known); ``vulns`` and ``changes``: what they did not have. A state that
    is known and has not changed is no message."""
    if not had_previous:
        return _first_scan_note(host_id, name, findings, grade(s))
    link = f"/#/hosts/{host_id}"
    once = f"{host_id}:{time.time_ns()}"  # what is told here is news: the cooldown for repetitions has no say in it
    news = [(f, fresh) for f in sorted(findings, key=lambda f: f["severity"] != "critical") if f["status"] == "fail" and f["severity"] in ("critical", "high")
            and not f["accepted"] and (fresh := findings_mod.news(f, known))]
    new_bad = [(f, fresh) for f, fresh in news if f["category"] != "health"]
    since = [f for f in findings if f["status"] in ("fail", "warn") and f["category"] != "health" and not f["accepted"] and findings_mod.unseen(f, known)]
    dropped = s is not None and prev_score is not None and prev_score - s >= 10 and sum(map(deduction, since)) >= 10
    if new_bad:
        text = "\n".join(f"- [{f['severity']}] {f['title']}{_named(fresh)}: {f['detail'][:140]}" for f, fresh in new_bad[:6])
        if len(new_bad) > 6:
            text += f"\n... and {len(new_bad) - 6} more on the server's page"
        if dropped:
            text += f"\nSecurity score: {prev_score} -> {s}"
        notify("finding", new_bad[0][0]["severity"], f"{len(new_bad)} new security issue(s) on {name}", text,
               host=name, dedup_key=f"finding:{once}", link_path=link, actions=_isolate(host_id, name, [f for f, _ in new_bad]))
    elif dropped:
        notify("score_drop", "medium", f"Security score of {name} dropped {prev_score} -> {s}",
               "\n".join(f"- [{f['severity']}] {f['title']}" for f in since[:8]) + (f"\n... and {len(since) - 8} more" if len(since) > 8 else ""), host=name,
               dedup_key=f"drop:{once}", link_path=link)
    if changes:
        sev = "high" if any(f["severity"] == "high" for f in changes) else "medium"
        notify("change", sev, f"Changes detected on {name}",
               "\n".join(f"- {f['title']}: {f['evidence'][:200]}" + (f" ... ({len(f['items'])} in all)" if len(f["evidence"]) > 200 else "") for f in changes)
               + (f"\nThis scan followed NovaShield's playbook {trigger[6:]}, which may have made changes." if trigger.startswith("after:") else "")
               + "\nThey stay on the server's page until somebody confirms them there.", host=name,
               dedup_key=f"chg:{host_id}:{hash(tuple(f['evidence'] for f in changes))}", link_path=link)
    hb = [(f, fresh) for f, fresh in news if f["category"] == "health" and f["check_id"] not in ALARM_CHECKS]
    if hb:
        notify("health", hb[0][0]["severity"], f"Health problems on {name}",
               "\n".join(f"- {f['title']}{_often(fresh)}: {f['detail'][:140]} {f['evidence'][:120]}" for f, fresh in hb),
               host=name, dedup_key=f"health:{once}", link_path=link)
    crit_v = [v for v in vulns if v["severity"] == "critical" and v["fixed_version"]]
    syno = [v for v in crit_v if v.get("source") == "synology"]
    if syno:  # Synology DSM: one advisory bundles several CVEs - name the advisory, its CVEs and the fixed release
        ids = sorted({v["vuln_id"] for v in syno})
        notify("vulnerability", "critical", f"{len(ids)} new critical Synology security advisories with fixes on {name}",
               "\n".join(f"- {v['vuln_id']} ({v['package']} {v['installed_version']}, fixed in {v['fixed_version']}): "
                         f"{', '.join((v.get('aliases') or [])[:6])}" for v in sorted(syno, key=lambda v: v["vuln_id"])[:10])
               + "\nInstall the updates in DSM: Control Panel > Update & Restore (DSM), Package Center (packages).", host=name,
               dedup_key=f"vuln:{once}", link_path=link)
    elif crit_v:
        ids = sorted({v["vuln_id"] for v in crit_v})
        notify("vulnerability", "critical", f"{len(ids)} new critical CVEs with fixes on {name}",
               ", ".join(ids[:12]) + (f" and {len(ids) - 12} more" if len(ids) > 12 else ""), host=name,
               dedup_key=f"vuln:{once}", link_path=link)


# --------------------------------------------------------------------------- probe (health + attacks, every few minutes)


# A system that does not answer gets a second chance after this time. A firewall that limits new connections (ufw: 6 of one address
# within 30 seconds) takes new ones again by then
REACH_AGAIN_S = 35


async def probe_host(host_id: int, pushed: str | None = None) -> None:
    if host_id in _running_probes or host_id in _running_scans or _demo():
        return
    _running_probes.add(host_id)
    try:
        try:
            async with semaphore():
                return await _probe(host_id, pushed)
        except (SSHError, OSError, asyncio.TimeoutError):  # one connection that is refused or breaks is no outage: a new one decides
            await asyncio.sleep(REACH_AGAIN_S)
        async with semaphore():
            await _probe(host_id, pushed, final=True)
    except Exception as exc:  # noqa: BLE001 - recorded like any other attempt: the next one follows at its normal time
        log.exception("probe of host %s failed", host_id)
        with session_scope() as db:
            host = db.get(Host, host_id)
            if host is not None:
                host.last_probe_at = utcnow()
                host.status_detail = f"the last health check could not be completed ({type(exc).__name__}: {str(exc)[:300]})"
    finally:
        _running_probes.discard(host_id)


async def probe_first(host_id: int, conn: Connection, limit_s: float = 60) -> str:
    """Before the first lines of a live stream are judged: a report has what was logged while nobody followed the log, and says where
    the server sees NovaShield now - its address may be another one since the last connection. It comes over the connection of the
    stream (``conn``), and whatever scan or probe is under way: that one may have read the logs before the stream began, and can take
    minutes. What takes longer than the limit goes on beside the stream. A complete probe follows, so the firewall rules go by that
    address too. Returns what the report was too long for ("" = everything was read)."""
    def start(work: Any) -> asyncio.Task:
        t = asyncio.get_running_loop().create_task(work)
        _bg.add(t)
        t.add_done_callback(_bg.discard)
        return t
    first = start(_first_report(host_id, conn))
    await asyncio.wait({first}, timeout=limit_s)
    start(probe_host(host_id))
    return first.result() if first.done() else ""


async def _first_report(host_id: int, conn: Connection) -> str:
    try:
        async with _first_reports:
            with session_scope() as db:
                host = db.get(Host, host_id)
                settings, cursors, access = all_settings(db), dict(host.log_cursors or {}), access_of(host)
            facts, raw = await run_collect(conn, "probe", cursors, access=access)
        with session_scope() as db:
            _note_view(db, db.get(Host, host_id), facts)
        ires, newly, _ = await asyncio.to_thread(_read_logs, host_id, "linux", facts, raw, settings)
        _after_block(newly)
        return ires.note()
    except Exception as exc:  # noqa: BLE001 - the probe that follows says what is wrong with the server
        log.debug("first report of host %s: %s", host_id, exc)
        return ""


async def _probe(host_id: int, pushed: str | None = None, final: bool = False) -> None:
    """``final``: no other attempt follows when there is no connection, or when it breaks."""
    from . import realtime

    with session_scope() as db:
        host = db.get(Host, host_id)
        if host is None or host.kind != "linux" or host.status == "hostkey_mismatch":
            return
        settings = {**all_settings(db), "_disk_alarms": dict((host.options or {}).get("disk_alarms") or {})}
        address = host.address
        agent = access_of(host).get("mode") == "agent"
        if not agent:
            host.last_probe_at = utcnow()  # already now: if NovaShield stops during a probe, it does not start with the same one again
        final = final or pushed is not None or host.status != "online"
    t0 = time.monotonic()
    latency = None
    if agent and pushed is None:
        return  # the agent reports by itself
    try:
        if pushed is not None:
            facts, raw = await asyncio.to_thread(_parse_report, pushed, pushed="probe")
            await _learn_addresses(host_id, address)
            with session_scope() as db:
                agent_rules(db, db.get(Host, host_id), facts)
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
                    try:
                        facts, raw = await run_collect(conn, "probe", cursors, access=access)
                    except (ConnectionLost, OutputTooLarge):
                        raise
                    except SSHError:
                        access = await detect_access(conn, host_id)  # the server's admin may have changed the access
                        facts, raw = await run_collect(conn, "probe", cursors, access=access)
                except ConnectionLost:
                    raise
                except SSHError:  # the firewall rules do not depend on the report
                    await _keep_shield(conn, host_id, {})
                    raise
                await _keep_shield(conn, host_id, facts)
    except CutOff as exc:  # what was known before stays: health and alarms do not go by half a report
        with session_scope() as db:
            db.get(Host, host_id).status_detail = f"The last health report was not used: {exc}."
        return
    except (SSHError, OSError, asyncio.TimeoutError) as exc:
        if not final and (latency is None or isinstance(exc, ConnectionLost)):
            raise
        with session_scope() as db:
            h = db.get(Host, host_id)
            h.last_probe_at = utcnow()
            if isinstance(exc, OutputTooLarge):  # it answers: only its report is of no use
                _mark_online(db, h, {"meta": {"_warning": str(exc)}}, pushed is not None)
                return
            if realtime.live_fresh(host_id, 30):  # the live stream delivers: the server is there (when this goes on: tell_silent)
                h.status_detail = f"The last health check failed: {str(exc)[:900] or type(exc).__name__}"
                return
        _mark_offline(host_id, str(exc) or type(exc).__name__)
        return
    hres = await asyncio.to_thread(checks_mod.health_results, facts, settings)
    hd = [{**r.dict(), "items": findings_mod.items_of(r.items)} for r in hres]
    with session_scope() as db:
        host = db.get(Host, host_id)
        _mark_online(db, host, facts, pushed is not None)
        host.last_probe_at = utcnow()
        findings_mod.mark_accepted(db, host_id, hd, utcnow(), scan=False)
        if hd:
            host.health_score = score(hd)
            host.health_status = health_status(host.health_score, hd)
        f = dict(host.facts or {})
        f["health_now"] = {k: facts["health"].get(k) for k in ("load1", "load5", "load15", "nproc", "cpu_pct", "mem_pct", "swap_pct")}
        if "reboot_required" in facts["health"]:
            f["reboot_required"] = bool(facts["health"]["reboot_required"])
        f["disks_now"] = facts.get("disks", [])
        f["failing_health"] = [{"title": r["title"], "detail": r["detail"], "evidence": r["evidence"], "severity": r["severity"]}
                               for r in hd if r["status"] in ("fail", "warn")]
        f["uptime_s"] = _uptime(facts)
        if host_id not in _reboot_watch:  # NovaShield was restarted while the server was: nobody waits for it any more
            f.pop("rebooting_since", None)
        f["shield_counters"] = [l.strip() for l in facts.get("shield", {}).get("lines", []) if "counter packets" in l][:40]
        host.facts = f
    ires, newly, _ = await asyncio.to_thread(_read_logs, host_id, "linux", facts, raw, settings)
    _after_block(newly)
    with session_scope() as db:
        host = db.get(Host, host_id)
        if host is None:
            return
        host.status_detail = _status_notes(host_id, facts, ires)
        h = facts.get("health", {})
        db.add(HealthSample(host_id=host_id, online=True, load1=h.get("load1"), cpu_count=h.get("nproc"),
                            cpu_pct=h.get("cpu_pct"), mem_pct=h.get("mem_pct"), swap_pct=h.get("swap_pct"),
                            disk_pct=alarms.fullest(db.get(Host, host_id), facts.get("disks", [])),
                            failed_units=len(h.get("failed_units", [])), attacks=ires.attack_events,
                            latency_ms=round(latency, 1) if latency is not None else None))
        db.flush()
        host.last_report_at = utcnow()
        if alarms.awaiting_first_scan(db, host):
            return
        alarms.evaluate(db, host, facts, settings, parts=_alarm_parts(host_id))
        service_alarms.evaluate(db, host, facts, settings)
        if hd:
            alarms.problems(db, host, hd, add_up=True)


_reaching = asyncio.Semaphore(20)


def _reach_ports(db, host: Host) -> list[int]:
    """TCP ports that tell whether a system without probes is there. None for AWS: its "address" is a region."""
    if host.kind == "windows":
        return [host.port or 22]
    if host.kind in integrations.API_KINDS and host.kind != "aws":
        return [host.port or int(number((host.options or {}).get("port"), 1, 65535, 0) or integrations.MODULES[host.kind].DEFAULTS["port"])]
    if host.kind == "endpoint":  # what was open when a scan last found something - port 22 last: SSH servers count connections without a login
        for (summary,) in db.query(Scan.summary).filter(Scan.host_id == host.id, Scan.status == "done").order_by(Scan.id.desc()).limit(20):
            if ports := [int(p) for p in (summary or {}).get("open_ports") or [] if number(p, 1, 65535)]:
                return sorted(ports, key=lambda p: (p == 22, p not in (443, 80), p))[:3]
    return []


async def _no_answer(address: str, ports: list[int]) -> str:
    """Why none of the ports takes a connection, "" when one does. Nothing is sent and nobody signs in."""
    why = []
    async with _reaching:
        for port in ports:
            ok, _, _, err = await monitors.check_tcp(f"{address}:{port}", 10)
            if ok:
                return ""
            why.append(f"port {port}: {err}")
    return ", ".join(why)


async def reach_host(host_id: int) -> None:
    """Between two scans of a system that has no probes: does it still answer? It counts as unreachable after two attempts, and
    as back when it answers again after this check has found it away. A device without a login is back as soon as it answers, whoever
    found it away. Whether a login works is up to the scans: when the last one failed, the next one follows now and tells."""
    if host_id in _running_probes or host_id in _running_scans or _demo():
        return
    _running_probes.add(host_id)
    try:
        with session_scope() as db:
            host = db.get(Host, host_id)
            if host is None:
                return
            host.last_probe_at = utcnow()
            address, was, ports = host.address, host.status, _reach_ports(db, host)
            away = was == "offline" if host.kind == "endpoint" else bool((host.log_cursors or {}).get("away"))
        if not ports or was not in ("online", "error", "offline"):
            return
        why = await _no_answer(address, ports)
        if why and not away:
            await asyncio.sleep(REACH_AGAIN_S)
            why = await _no_answer(address, ports)
        if host_id in _running_scans:
            return  # it says more
        if why:
            _mark_offline(host_id, f"no answer ({why})")
        if bool(why) != away:
            with session_scope() as db:
                host = db.get(Host, host_id)
                if host is None:
                    return
                shield.set_marks(db, host, {"away": int(bool(why))})
                if not why and host.status == "offline" and host.scan_fails:
                    host.last_scan_try = None
                elif not why and host.status == "offline":
                    host.status, host.status_detail, host.last_seen = "online", "", utcnow()
                    if (host.log_cursors or {}).get("reboot_until", 0) <= time.time():
                        notify("host_up", "low", f"{host.name} is reachable again", host=host.name, dedup_key=f"up:{host_id}",
                               link_path=f"/#/hosts/{host_id}")
    except Exception:  # noqa: BLE001 - the next check follows at its time
        log.exception("reachability check of host %s failed", host_id)
    finally:
        _running_probes.discard(host_id)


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
            shield.set_marks(db, h, {"reboot_until": started + timeout_s})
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
                up = int(split_lines((r.stdout or "0").strip())[-1] or 0)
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
        r = await conn.run_script(gate.local_script(["whose", user, pub.split()[1]]), privileged=True, timeout=60)
        whose = (split_lines(r.stdout.strip()) or [""])[-1]
        if r.exit_status == 0 and whose not in ("new", "own"):
            raise ValueError(f"the account {user} on the server is not NovaShield's alone: {whose}. Choose another name - NovaShield creates the account")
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
            renamed(db, host, selfaddr.way_in(host))
            host.username, host.sudo_mode, host.sudo_password_enc = user, "nopasswd", None
            audit(db, actor, "host.switched_user", name, f"{old} -> {user}")
        if remove_root_key:
            r = await c2.run_script(remove_root_key_snippet(pub), privileged=True, timeout=60)
            removed = "removed" if "removed the NovaShield key" in r.stdout else "not present"
    finally:
        await c2.close()
    fps = [l for l in split_lines(out) if "SHA256:" in l]
    return {"ok": True, "user": user, "root_key": removed or "kept", "host_keys": fps, "output": out[-1500:]}


async def restrict_access(host_id: int, tier: str, from_: str = "", actor: str = "system") -> dict[str, Any]:
    """Switch a server from full sudo to the NovaShield gate (or lower the gate's tier).

    1. over the current connection open a root shell that stays open throughout
    2. ask the server whose the account is that NovaShield logs in with: one that is somebody's - or root - stays as it is, and
       NovaShield gets an account of its own
    3. install the gate, bind NovaShield's key to it (restrict, command=, from=) and limit the account's sudo to the gate
    4. log in again through the gate and check the tier and root access
    5. anything wrong: the open root shell puts back what was changed; otherwise the old account loses NovaShield's key
    NovaShield can only lower its access this way - raising the tier is done on the server.
    """
    import dataclasses

    from .api.host_routes import remove_key_snippet, remove_rule_snippet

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
        pub, name, target, generated = cred.public_key, host.name, build_target(host), cred.managed
        old_user = host.username or "root"
    if access_of_id(host_id).get("mode") == "agent":
        raise gate.Restricted("this server uses the push agent - change its tier on the server: novashield-gate set-tier <tier>")
    conn = await open_host(host_id, "restrict")
    async with conn:
        access = await detect_access(conn, host_id)
        if access.get("mode") == "gate":
            cur = access.get("tier", "monitor")
            if gate.TIER_RANK[tier] > gate.TIER_RANK[cur]:
                raise gate.Restricted(f"NovaShield cannot raise its own access. On the server, as root: novashield-gate set-tier {tier}")
            if tier == cur:
                return {"ok": True, "tier": tier, "user": old_user, "output": "nothing to change"}
            async with _shield_turn(host_id):
                if tier == "monitor" and not access.get("removes") and gate.allows(access, "cleanup"):
                    # the firewall rules go first: at this tier an older gate would not let NovaShield take them back
                    if await _remove_shield(conn, host_id, access) == "error":
                        raise SSHError("the Active Shield rules could not be removed from the server, so the tier was not lowered - its page shows why")
                r = await gate_call(conn, access, "lower", tier, timeout=60)  # allowed at every tier, can only go down
                out = (r.stdout + r.stderr).strip()
                if r.exit_status != 0:
                    raise SSHError(f"lowering the tier failed: {out[-300:]}")
                access = await detect_access(conn, host_id)
            with session_scope() as db:
                audit(db, actor, "access.lowered", name, f"{cur} -> {tier}")
            if tier == "monitor":  # no rules are left, and the status says so
                await sync_shield(conn, host_id, table_present=False)
            return {"ok": access.get("tier") == tier, "tier": access.get("tier"), "user": old_user, "output": out}
        shell = await conn.root_shell()
        notes: list[str] = []
        try:
            user, whose = await _own_account(shell, old_user, pub.split()[1])
            if whose and old_user != "root":
                notes.append(f"The account {old_user} is not NovaShield's alone ({whose}) and stays as it is; NovaShield now has its own account {user}.")
                if "(locked)" in whose:
                    notes.append(f"If somebody uses {old_user}: its password was locked, possibly by the setup of an earlier NovaShield version - "
                                 f"as root there: passwd -u {old_user}")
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
                    ok, err = False, " ".join([str(exc), *(l for l in split_lines(out) if l.startswith("NOTE: sshd only allows"))])
            else:
                err = out.strip()[-600:]
            if ok:
                try:  # stored before anything of the old access goes: from here on it is the one NovaShield uses
                    record = await asyncio.to_thread(_store_access, host_id, gate.access_record(info, utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")), user)
                except Exception as exc:  # noqa: BLE001
                    ok, err = False, f"it could not be stored ({exc})"
            if not ok:
                raise SSHError(f"switching to the gate failed ({err}) - {await _put_back(shell, user)}.")
            cleanup = gate.cleanup_backups_script()
            if old_user != user and generated:
                cleanup += remove_key_snippet(pub, old_user)
            elif old_user != user:  # an imported key may be the one its owner logs in with
                notes.append(f"The key NovaShield uses was imported, not made by NovaShield: it still opens {old_user}. Remove it there if nobody else needs it.")
            if old_user != user:
                cleanup += remove_rule_snippet(old_user)
            try:
                r = await shell.run(cleanup, timeout=60)
                said = split_lines(r.stdout.strip())
                notes += [l[6:] for l in said if l.startswith("NOTE: ")]
                if old_user != user and generated and "removed the NovaShield key" not in r.stdout:
                    notes.append(f"NovaShield's key is still in the authorized_keys file of {old_user} - remove it there. ({' '.join(l for l in said if not l.startswith('NOTE: '))[-200:]})")
            except SSHError as exc:
                notes.append(f"The connection was lost while NovaShield's key was removed from {old_user} - check its authorized_keys file. ({exc})")
        finally:
            await shell.close()
    with session_scope() as db:
        audit(db, actor, "access.restricted", name, f"gate tier {tier}, user {user}, from={from_ or 'any address'}")
    from . import realtime

    realtime.forget(host_id)
    realtime.reconcile()
    fps = [l for l in split_lines(out) if "SHA256:" in l]
    return {"ok": True, "tier": record.get("tier"), "user": user, "from": from_, "host_keys": fps, "output": out[-2000:], "notes": notes}


async def _own_account(shell: RootShell, current: str, key: str) -> tuple[str, str]:
    """(the account the gate is set up for, whose the current one is - "" if it is NovaShield's own). The installer locks and limits the
    account, so it is one that nobody else uses: the server looks (gate.sh: whose), before anything is changed there."""
    why, seen = "", []
    for user in dict.fromkeys((current, *gate.ACCOUNTS)):
        answer = "it is root" if user == "root" else "NovaShield uses other names for its own"
        if user != "root" and gate.USER_RE.match(user):
            r = await shell.run(gate.local_script(["whose", user, key]), timeout=60)
            answer = (split_lines(r.stdout.strip()) or [""])[-1].strip() if r.exit_status == 0 else f"it could not be checked: {r.stdout.strip()[-200:]}"
        if answer in ("new", "own"):
            return user, why
        why = why or answer
        seen.append(f"{user}: {answer}")
    raise SSHError(f"no account on the server can be NovaShield's own, nothing was changed ({'; '.join(seen)[:600]})")


async def _put_back(shell: RootShell, user: str) -> str:
    """Undo a switch that failed, and say what became of it. (An installer that failed has already done so itself.)"""
    try:
        r = await shell.run(gate.rollback_script(user), timeout=120)
    except SSHError as exc:
        return (f"NovaShield could not check whether the previous access was restored ({exc}); what was changed is noted on the server in "
                "/etc/novashield/backup.account")
    return "the previous access is in place" if r.exit_status == 0 else r.stdout.strip()[-600:]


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
        rebuild = h.shield_enabled or bool(h.shield_status)  # (switched off, but its rules may still be there)
    if rebuild:
        try:
            shield_result = await sync_shield(conn, host_id, force=True)
        except Exception as exc:  # noqa: BLE001 - the gate is updated either way
            _shield_error(host_id, exc)
            shield_result = f"error: {str(exc) or type(exc).__name__}"[:300]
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
        generated = bool(pub) and host.credential.managed
    if access.get("mode") == "agent":
        return "push agent: NovaShield has no access - run 'sudo novashield-gate uninstall' on the server"
    blob = pub.split()[1] if pub and len(pub.split()) > 1 else "-"
    user = user if gate.USER_RE.match(user) else "-"
    finish = "finish on the server with: sudo novashield-gate uninstall"
    conn = await asyncio.wait_for(open_host(host_id, "uninstall"), 25)
    async with conn:
        access = await detect_access(conn, host_id)
        by_hand = ""
        if blob != "-" and not generated:
            blob = "-"  # an imported key may be the owner's own, also in other accounts. The line that starts the gate is found by its command
            if access.get("mode") != "gate":
                by_hand = ". NOTE: the SSH key NovaShield used here was imported and may be your own, so it stays on the server: remove its line by hand if only NovaShield used it"
            elif access.get("version") != gate.version() and not gate.allows(access, "run"):  # this version's removal names such lines
                by_hand = ". NOTE: if root or another account also has NovaShield's key without the gate, remove that line by hand"
        if access.get("mode") == "gate" and access.get("version") != gate.version() and gate.allows(access, "run"):
            # an older gate may leave parts behind that it does not know: this version's removal does the work
            r = await run_root(conn, access, gate.local_script(["uninstall", user, blob]), timeout=120, what="Removing NovaShield")
        else:
            # over SSH the installed gate takes the account and the key from the server itself; older gates need the account
            r = await gate_call(conn, access, "uninstall", user, blob, timeout=120)
        out = (r.stdout + r.stderr).strip()
        if r.exit_status == 127 and "unknown command" in out and access.get("mode") == "gate":
            # a gate installed before NovaShield could remove itself remotely
            if gate.allows(access, "cleanup"):
                c = await gate_call(conn, access, "cleanup", timeout=60)
                return ("firewall rules removed" if c.exit_status == 0 else "firewall rules NOT removed") + \
                    f"; this server's gate is older and cannot remove itself - {finish}"
            else:
                return f"nothing changed (older gate, monitor tier) - {finish}"
    if r.exit_status != 0:
        raise SSHError(f"removal failed (exit {r.exit_status}): {out[-300:]}")
    return ("; ".join(l.strip() for l in split_lines(out) if l.strip())[-1500:] or "removed") + by_hand


async def test_connection(host_id: int) -> dict[str, Any]:
    try:
        return await _test_connection(host_id)
    except SSHError as exc:
        return {"ok": False, "error": str(exc)}


async def _test_connection(host_id: int) -> dict[str, Any]:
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
                "error": "" if alive else f"the agent has not reported in the last 2 minutes - systemctl status novashield-agent; {gate.NO_SYSTEMD}"}
    if api is not None:
        try:
            await pin_on_first_use(host_id, api)
            facts = clean(await integrations.collect(kind, api))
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
        lines = split_lines(r.stdout.strip())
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
            r = await conn.run(gate.cmd("collect", "probe", 0, 0, 0, 0), timeout=120, limit=MAX_REPORT, out=Report())
            res_text = next((l.split("=", 1)[1] for l in split_lines(r.stdout) if l.startswith("kernel=")), "")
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
