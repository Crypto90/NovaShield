# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""NovaShield's own security posture.

NovaShield holds keys and tokens for every system it watches, so it is the most valuable target in the
network. This self-audit checks the things that decide how bad a compromise of NovaShield would be and
how likely it is: who can reach it, how users sign in, where the master key lives, and how much access
NovaShield holds on the systems it manages.
"""
from __future__ import annotations

import ipaddress
import os
from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from .models import ApiToken, Host, Passkey, Scan, User, utcnow
from .settings_store import all_settings


def _public(ip: str | None) -> bool:
    try:
        return bool(ip) and ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _item(cid: str, title: str, status: str, detail: str, fix: str = "", link: str = "") -> dict[str, Any]:
    return {"id": cid, "title": title, "status": status, "detail": detail, "fix": fix, "link": link}


def evaluate(db: Session, request_scheme: str = "https", request_ip: str = "") -> list[dict[str, Any]]:
    from .config import get_settings

    s = all_settings(db)
    cfg = get_settings()
    out: list[dict[str, Any]] = []
    now = utcnow()

    # who can reach NovaShield
    nets = s.get("admin_networks") or []
    users = db.query(User).all()
    public_logins = sorted({u.last_login_ip for u in users if u.last_login and u.last_login > now - timedelta(days=30)
                            and _public(u.last_login_ip)})
    if nets:
        out.append(_item("NS-01", "UI and API only from trusted networks", "pass", f"Admin networks: {', '.join(nets)}"))
    else:
        out.append(_item("NS-01", "UI and API only from trusted networks", "fail" if public_logins else "warn",
                         ("Sign-ins from public addresses in the last 30 days: " + ", ".join(public_logins[:5]) + ". "
                          if public_logins else "") + "Anyone who can reach NovaShield's login page can attack it - and NovaShield "
                         "holds access to all your systems.",
                         "Set admin networks (LAN, VPN) below, or reach NovaShield only through a VPN / reverse proxy with its own "
                         "authentication. Never forward its port on the router or expose it in a DMZ.", "#/settings/security"))

    # how users sign in
    keys = {p.user_id for p in db.query(Passkey).all()}
    weak = [u.username for u in users if not u.totp_enabled and u.id not in keys]
    out.append(_item("NS-02", "Every user has a second factor (TOTP or passkey)", "fail" if weak and any(
        u.role == "admin" for u in users if u.username in weak) else "warn" if weak else "pass",
        f"Without a second factor: {', '.join(weak[:8])}" if weak else f"All {len(users)} users use TOTP or a passkey.",
        "Account (top right) -> Two-factor authentication / Passkeys", "#/settings/account"))

    # where the master key lives
    if os.environ.get("NOVASHIELD_SECRET_KEY") or os.environ.get("NOVASHIELD_SECRET_KEY_FILE"):
        out.append(_item("NS-03", "Master key kept apart from the data", "pass", "The vault key comes from the environment / a secret file."))
    else:
        out.append(_item("NS-03", "Master key kept apart from the data", "warn",
                         f"The vault key is stored in {cfg.data_dir / 'secret.key'} next to the database: a stolen backup of the "
                         "data volume contains both the encrypted credentials and the key to decrypt them.",
                         "Move the key to NOVASHIELD_SECRET_KEY (or a Docker secret via NOVASHIELD_SECRET_KEY_FILE) and delete "
                         "secret.key from the volume."))

    # transport
    tls = request_scheme == "https" or str(s.get("public_url") or "").startswith("https://")
    out.append(_item("NS-04", "Encrypted connections (HTTPS)", "pass" if tls else "warn",
                     "NovaShield is used over HTTPS." if tls else "Passwords and session cookies travel unencrypted.",
                     "" if tls else "Keep NOVASHIELD_TLS=auto (default) or put NovaShield behind a TLS reverse proxy."))

    # how much access NovaShield holds on the servers
    linux = db.query(Host).filter(Host.kind == "linux").all()
    modes: dict[str, list[str]] = {"legacy": [], "manage": [], "protect": [], "monitor": [], "agent": []}
    tampered = []
    for h in linux:
        a = (h.options or {}).get("access") or {"mode": "legacy"}
        if a.get("state") == "modified":
            tampered.append(h.name)
        key = "agent" if a.get("mode") == "agent" else a.get("tier", "monitor") if a.get("mode") == "gate" else "legacy"
        modes.setdefault(key, []).append(h.name)
    if linux:
        summary = ", ".join(f"{len(v)} {k}" for k, v in modes.items() if v)
        st = "fail" if modes["legacy"] and len(modes["legacy"]) * 2 >= len(linux) else "warn" if modes["legacy"] else "pass"
        out.append(_item("NS-05", "Least privilege on the servers", st,
                         f"{summary}." + (f" Unrestricted root access on: {', '.join(modes['legacy'][:8])}." if modes["legacy"] else
                                          " NovaShield cannot do more on any server than that server allows."),
                         "Host page -> Access -> Restrict access (gate) or use the push agent. Keep 'manage' only where you use "
                         "playbooks." if modes["legacy"] or modes["manage"] else ""))
    if tampered:
        out.append(_item("NS-06", "Gate files unchanged on the servers", "fail",
                         f"Modified on: {', '.join(tampered)}. Someone with root on these servers changed NovaShield's gate.",
                         "Investigate those servers, then reinstall the gate."))

    # integrations that can change things
    writable = []
    for h in db.query(Host).filter(Host.kind.in_(["portainer", "mikrotik"])).all():
        scan = db.query(Scan).filter(Scan.host_id == h.id, Scan.status == "done").order_by(Scan.id.desc()).first()
        f = (scan.facts if scan else {}) or {}
        if (f.get("portainer") or {}).get("token_admin") or (f.get("mikrotik") or {}).get("account_can_write"):
            writable.append(h.name)
    out.append(_item("NS-07", "Integrations use read-only accounts", "warn" if writable else "pass",
                     f"Accounts with write rights: {', '.join(writable)}." if writable else
                     "No integration account with write rights detected (Portainer, MikroTik).",
                     "Give NovaShield read-only accounts unless you use its actions (e.g. Portainer redeploy)." if writable else ""))

    # outward links and tokens
    if s.get("notify_actions", True) and s.get("public_url"):
        out.append(_item("NS-08", "Action links in notifications", "info",
                         "Phone notifications carry signed, single-use action links to " + str(s.get("public_url")) +
                         " - that address must be reachable from your phone.",
                         "Prefer Telegram buttons (outbound connection only) or reach NovaShield through a VPN."))
    old_tokens = db.query(ApiToken).filter(ApiToken.created_at < now - timedelta(days=180)).count()
    if old_tokens:
        out.append(_item("NS-09", "API tokens rotated", "warn", f"{old_tokens} API token(s) older than 180 days.",
                         "Replace long-lived tokens and delete unused ones (Settings -> API tokens)."))
    return out
