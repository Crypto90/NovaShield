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

from .models import ApiToken, Host, NotificationChannel, Passkey, Scan, User, utcnow
from .settings_store import all_settings


def _public(ip: str | None) -> bool:
    try:
        return bool(ip) and ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _item(cid: str, title: str, status: str, detail: str, fix: str = "", link: str = "") -> dict[str, Any]:
    return {"id": cid, "title": title, "status": status, "detail": detail, "fix": fix, "link": link}


def evaluate(db: Session, request_scheme: str = "https", request_ip: str = "", proxied_untrusted: bool = False) -> list[dict[str, Any]]:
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
    from .netutil import net_obj

    parsed = [n for n in (net_obj(x) for x in nets) if n is not None]
    if nets and os.environ.get("NOVASHIELD_ADMIN_NETWORKS_DISABLE") == "1":
        out.append(_item("NS-01", "UI and API only from trusted networks", "fail",
                         "Admin networks are set, but NOVASHIELD_ADMIN_NETWORKS_DISABLE=1 switches the check off.",
                         "Remove NOVASHIELD_ADMIN_NETWORKS_DISABLE from the environment once you can sign in again.",
                         "#/settings/security"))
    elif any(n.prefixlen == 0 or (n.version == 4 and n.prefixlen < 8) or (n.version == 6 and n.prefixlen < 16) for n in parsed):
        out.append(_item("NS-01", "UI and API only from trusted networks", "fail",
                         f"Admin networks include the whole internet or huge ranges: {', '.join(nets)}.",
                         "Limit them to your LAN and VPN networks.", "#/settings/security"))
    elif nets and proxied_untrusted:
        out.append(_item("NS-01", "UI and API only from trusted networks", "warn",
                         f"Admin networks: {', '.join(nets)} - but this request came through a proxy NovaShield does not trust, "
                         "so it sees the proxy's address for every client.",
                         "Set NOVASHIELD_TRUSTED_PROXIES to the proxy's address so NovaShield checks the real client address.",
                         "#/settings/security"))
    elif nets:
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
    if (os.environ.get("NOVASHIELD_SECRET_KEY") or os.environ.get("NOVASHIELD_SECRET_KEY_FILE")) and \
            (cfg.data_dir / "secret.key").exists():
        out.append(_item("NS-03", "Master key kept apart from the data", "warn",
                         f"The key comes from the environment, but an old {cfg.data_dir / 'secret.key'} is still in the data volume.",
                         "Check that it is not the current key (or an older key that encrypted backups), then delete it."))
    elif os.environ.get("NOVASHIELD_SECRET_KEY") or os.environ.get("NOVASHIELD_SECRET_KEY_FILE"):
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
    windows = [h.name for h in db.query(Host).filter(Host.kind == "windows").all()]
    modes: dict[str, list[str]] = {"legacy": [], "manage": [], "protect": [], "monitor": [], "agent": []}
    tampered = []
    for h in linux:
        a = (h.options or {}).get("access") or {"mode": "legacy"}
        if a.get("state") == "modified":
            tampered.append(h.name)
        key = "agent" if a.get("mode") == "agent" else a.get("tier", "monitor") if a.get("mode") == "gate" else "legacy"
        modes.setdefault(key, []).append(h.name)
    if linux or windows:
        modes["windows (admin over SSH)"] = windows  # no gate on Windows: NovaShield's account is an administrator
        modes["legacy"] = modes["legacy"] + windows
        linux = linux + windows
        summary = ", ".join(f"{len(v)} {k}" for k, v in modes.items() if v and k != "legacy") + \
            (f", {len(modes['legacy']) - len(windows)} legacy" if len(modes["legacy"]) > len(windows) else "")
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
    writable, unknown, inherent = [], [], []
    for h in db.query(Host).filter(Host.kind.in_(["portainer", "mikrotik", "fritzbox", "opnsense", "aws"])).all():
        scan = db.query(Scan).filter(Scan.host_id == h.id, Scan.status == "done").order_by(Scan.id.desc()).first()
        f = (scan.facts if scan else {}) or {}
        if h.kind == "portainer":
            pt = f.get("portainer") or {}
            if pt.get("token_admin") or pt.get("token_can_deploy"):
                writable.append(h.name)
            elif pt.get("token_admin") is None:
                unknown.append(h.name)
        elif h.kind == "mikrotik":
            if (f.get("mikrotik") or {}).get("account_can_write"):
                writable.append(h.name)
        else:  # FRITZ!Box ('settings' right), OPNsense ('System: Firmware'), AWS (policy not readable): cannot be proven read-only
            inherent.append(f"{h.name} ({h.kind})")
    parts = []
    if writable:
        parts.append(f"Accounts with write rights: {', '.join(writable)}.")
    if unknown:
        parts.append(f"Rights could not be determined: {', '.join(unknown)}.")
    if inherent:
        parts.append(f"Need rights that also allow changes, or cannot be checked: {', '.join(inherent)}.")
    out.append(_item("NS-07", "Integrations use read-only accounts", "warn" if writable or unknown or inherent else "pass",
                     " ".join(parts) or "No integration account with write rights detected.",
                     "Give NovaShield read-only accounts where the device allows it (Portainer read-only role, MikroTik "
                     "'read' group, AWS ReadOnly policies) - and keep NovaShield itself well protected, it holds these keys."
                     if parts else ""))

    # NovaShield running on a server it manages: root there can read NovaShield's database and vault key
    own = []
    for h in db.query(Host).filter(Host.kind == "linux").all():
        scan = db.query(Scan).filter(Scan.host_id == h.id, Scan.status == "done").order_by(Scan.id.desc()).first()
        ctrs = (((scan.facts if scan else {}) or {}).get("containers") or {}).get("containers") or []
        if any("novashield" in str(c.get("image", "")).lower() for c in ctrs if isinstance(c, dict)):
            own.append(h)
    if own:
        risky = [h.name for h in own if ((h.options or {}).get("access") or {}).get("mode") not in ("gate", "agent")
                 or ((h.options or {}).get("access") or {}).get("tier") == "manage"]
        out.append(_item("NS-10", "NovaShield's own server", "fail" if risky else "warn",
                         f"NovaShield runs on {', '.join(h.name for h in own)}. Root on that server can read NovaShield's database "
                         "and vault key - and with them every stored secret." + (
                             f" NovaShield itself holds root-level access there ({', '.join(risky)}): a takeover of one would "
                             "give the other." if risky else ""),
                         "Keep this server on the 'monitor' tier (or the push agent), protect its root accounts, and keep "
                         "the vault key outside the data volume (NOVASHIELD_SECRET_KEY)."))

    # does it work, and does anybody hear about it
    from . import vitals

    wrong = vitals.problems()
    out.append(_item("NS-SELF", "NovaShield's own background work", "fail" if wrong else "pass",
                     "; ".join(f"{p['text']}{' (' + p['error'] + ')' if p['error'] else ''}" for p in wrong) or "Scans, probes, block decisions and the database work.",
                     "docker logs novashield says more. Check the disk with NovaShield's data, then restart the container." if wrong else ""))
    channels = db.query(NotificationChannel).filter(NotificationChannel.enabled.is_(True)).all()
    broken = [c.name for c in channels if str(c.last_status or "").startswith("error")]
    if not channels or len(broken) == len(channels):
        out.append(_item("NS-ALERTS", "Alarms reach somebody", "fail" if broken else "warn",
                         f"The last message could not be delivered on any channel: {', '.join(broken[:5])}." if broken else
                         "No notification channel is switched on: alarms are only shown here.",
                         "Settings -> Notifications: set up a channel and press Test.", "#/settings/notifications"))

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
