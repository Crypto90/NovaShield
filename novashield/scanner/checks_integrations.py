# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Checks for API-based system types: FRITZ!Box, Portainer, OPNsense, MikroTik, AWS."""
from __future__ import annotations

import re
from datetime import date, datetime, timezone

from ..integrations.fritzbox import RISKY_FORWARD_PORTS
from .checks import Context, Result, check, unread, _pass


def _ver(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:3]) or (0,)


def _refused(cid: str, errors: dict[str, str], hint: str) -> list[Result]:
    """One finding that names what a device did not answer: the checks that need it are n/a and easily overlooked."""
    return [Result(cid, "access", "Some information could not be read", "low", "warn",
                   "The device refused these questions or did not answer them. What depends on them is shown as n/a.",
                   evidence="; ".join(f"{k}: {v}" for k, v in errors.items())[:500], remediation=hint)] if errors else []


# =========================================================================== FRITZ!Box


@check(kind="fritzbox")
def fritzbox(ctx: Context) -> list[Result]:
    f = ctx.facts.get("fritzbox") or {}
    if not f:
        return []
    out: list[Result] = []
    if f.get("upgrade_available"):
        out.append(Result("FRB-001", "updates", "FRITZ!OS update available", "high", "fail",
                          f"FRITZ!OS {f.get('firmware')} is installed, {f.get('upgrade_version') or 'a newer version'} is available. Router firmware updates close actively exploited holes.",
                          remediation="FRITZ!Box > System > Update, and enable automatic updates ('Install all updates')."))
    else:
        out.append(_pass("FRB-001", "updates", "FRITZ!OS update available", "high", f"FRITZ!OS {f.get('firmware')} is current."))
    ra = f.get("remote_access") or {}
    out.append(Result("FRB-002", "exposure", "Router UI reachable from the internet", "medium", "warn" if ra.get("enabled") else "pass",
                      (f"Internet access to the FRITZ!Box UI is enabled on port {ra.get('port')}. Use it only with a strong password, 2FA and "
                       "ideally VPN instead.") if ra.get("enabled") else "Internet access to the router UI is off.",
                      remediation="Internet > Permit Access > FRITZ!Box Services: disable, or use the FRITZ!Box VPN (WireGuard)."))
    up = f.get("upnp") or {}
    out.append(Result("FRB-004", "network", "Devices may open ports themselves (UPnP)", "medium", "fail" if up.get("enabled") else "pass",
                      "UPnP/IGD lets any device or malware in your LAN open ports to the internet without asking you." if up.get("enabled") else "",
                      remediation="Disable 'Permit independent port sharing' for devices that don't need it (Internet > Permit Access)."))
    maps = [m for m in f.get("port_mappings", []) if m.get("enabled")]
    risky = [m for m in maps if m["internal_port"] in RISKY_FORWARD_PORTS or m["external_port"] in RISKY_FORWARD_PORTS]
    if maps:
        sev = "high" if risky else "medium"
        out.append(Result("FRB-005", "exposure", "Ports forwarded to the internet", sev, "fail" if risky else "warn",
                          f"{len(maps)} port forwarding(s) expose LAN devices to the internet" + (", including sensitive services." if risky else "."),
                          evidence="; ".join(f"{m['protocol']} {m['external_port']} -> {m['internal_client']}:{m['internal_port']} ({m['description'] or 'no description'})"
                                             + (f" [{RISKY_FORWARD_PORTS.get(m['internal_port']) or RISKY_FORWARD_PORTS.get(m['external_port'])}]" if m in risky else "")
                                             for m in maps[:20]),
                          items=[f"{m['protocol']} {m['external_port']} -> {m['internal_client']}:{m['internal_port']}" for m in risky] or None,
                          remediation="Remove forwardings you don't need; reach services through the FRITZ!Box VPN instead of opening ports."))
    else:
        out.append(_pass("FRB-005", "exposure", "Ports forwarded to the internet", "high", "No port forwardings reported by the router."))
    for w in f.get("wlans", []):
        if not w.get("enabled"):
            continue
        b = (w.get("beacon") or "").lower()
        guest = w.get("index") == 3
        label, band = f"Wi-Fi security ({w.get('ssid')})", [f"radio {w.get('index')}"]  # 2.4 and 5 GHz often have the same name
        if b in ("none", "basic", ""):
            out.append(Result("FRB-006", "network", label, "medium" if guest else "critical", "fail",
                              "This Wi-Fi network is open or uses broken WEP encryption." + (" (guest network)" if guest else ""), items=band,
                              remediation="Use WPA2 + WPA3 (Wi-Fi > Security)."))
        elif b == "wpa":
            out.append(Result("FRB-006", "network", label, "high", "fail", "Only legacy WPA (TKIP) is used.", items=band,
                              remediation="Switch to WPA2 + WPA3."))
        else:
            out.append(_pass("FRB-006", "network", label, "high", f"Encryption: {w.get('beacon')}"))
        wps = (w.get("wps") or "").lower()
        if wps and wps not in ("off", "stop", "stopped", "disabled", "none", "0"):
            out.append(Result("FRB-007", "network", f"WPS enabled ({w.get('ssid')})", "medium", "warn",
                              "WPS makes joining easier - and for attackers too.", evidence=f"WPS mode: {w.get('wps')}",
                              remediation="Wi-Fi > Security > WPS: disable."))
    errors = f.get("errors") or {}
    unread(out, {**dict.fromkeys(f.get("missing") or [], "this model does not offer it"), **errors},
           {"update state": ("FRB-001",), "remote access": ("FRB-002",), "UPnP": ("FRB-004",), "port forwardings": ("FRB-005",)})
    return out + _refused("FRB-008", errors, "NovaShield's FRITZ!Box user needs the right 'FRITZ!Box settings' (System > FRITZ!Box Users).")


# =========================================================================== Portainer


@check(kind="portainer")
def portainer(ctx: Context) -> list[Result]:
    p = ctx.facts.get("portainer") or {}
    if not p:
        return []
    out: list[Result] = []
    down = [e["name"] for e in p.get("environments", []) if not e.get("up")]
    out.append(Result("PTN-001", "health", "Portainer environments unreachable", "high", "fail" if down else "pass",
                      "These Docker environments are down or their agent is unreachable." if down else f"{len(p.get('environments', []))} environments up.",
                      evidence=", ".join(down), items=down))
    cts = ctx.facts.get("containers", {}).get("containers", [])
    sick = [c for c in cts if c.get("health") == "unhealthy" or c.get("state") == "restarting" or (c.get("restarts") or 0) >= 5
            or (c.get("state") == "exited" and c.get("exit_code") not in (0, None) and c.get("restart_policy") not in ("", "no"))]
    out.append(Result("PTN-002", "health", "Unhealthy or crashing containers", "medium", "fail" if sick else "pass",
                      "Containers are unhealthy, crash-looping or died with an error." if sick else f"{sum(1 for c in cts if c.get('state') == 'running')} containers running.",
                      evidence=", ".join(f"{c['name']} ({c.get('health') or c.get('state')}, exit {c.get('exit_code')})" for c in sick[:15]), items=[c["name"] for c in sick]))
    latest = p.get("latest_release", "")
    if latest and _ver(latest) > _ver(p.get("version", "")):
        out.append(Result("PTN-003", "updates", "Portainer is outdated", "medium", "fail",
                          f"Portainer {p.get('version')} runs, {latest} is available. Portainer controls all containers - keep it current.",
                          remediation="Pull portainer/portainer-ce:latest (or -ee) and recreate the Portainer container."))
    elif latest:
        out.append(_pass("PTN-003", "updates", "Portainer is outdated", "medium", f"Portainer {p.get('version')} is current."))
    if p.get("token_admin") is True:
        out.append(Result("PTN-004", "access", "NovaShield's Portainer token has administrator rights", "medium", "warn",
                          "With this token whoever takes over NovaShield can deploy containers on every Docker host Portainer "
                          "manages. NovaShield only needs to read - unless you use its 'pull & redeploy' button.",
                          remediation="Create a standard (non-admin) Portainer user with read access to the environments and use "
                                      "its access token in NovaShield."))
    elif p.get("token_admin") is False and p.get("token_can_deploy"):
        out.append(Result("PTN-004", "access", "NovaShield's Portainer token can start containers", "low", "warn",
                          "The token belongs to a standard user, but that user has access to Docker environments - in Portainer "
                          "CE standard users with environment access can create and start containers.",
                          evidence=f"environments: {p.get('token_can_deploy')}",
                          remediation="Give NovaShield's user the read-only role (Portainer Business) or remove its environment "
                                      "access where NovaShield does not need to see containers."))
    elif p.get("token_admin") is False:
        out.append(_pass("PTN-004", "access", "NovaShield's Portainer token has administrator rights", "low", "Standard user token."))
    else:
        out.append(Result("PTN-004", "access", "Rights of NovaShield's Portainer token", "low", "unknown",
                          "Portainer did not say which user the token belongs to (/api/users/me failed), so its rights are unknown.",
                          remediation="Check the token's user in Portainer > Users."))
    errors = p.get("errors") or {}
    unread(out, errors, {"environments": ("PTN-001",), "containers": ("PTN-002",), "container details": ("PTN-002",)})
    return out + _refused("PTN-005", errors, "Give the token's user access to these environments (Portainer > Environments > Manage access).")


# =========================================================================== OPNsense


def _day(text: str | None) -> date | None:
    """The day of a time as `date` prints it: "Tue Dec 22 09:15:03 CET 2026"."""
    m = re.search(r"\b([A-Z][a-z]{2}) +(\d{1,2}) \d\d:\d\d:\d\d .*\b(\d{4})$", text or "")
    try:
        return datetime.strptime(" ".join(m.groups()), "%b %d %Y").date() if m else None
    except ValueError:
        return None


@check(kind="opnsense")
def opnsense(ctx: Context) -> list[Result]:
    o = ctx.facts.get("opnsense") or {}
    if not o:
        return []
    out: list[Result] = []
    version, latest, checked = o.get("version") or "", o.get("latest") or "", _day(o.get("last_check"))
    title, how = "OPNsense updates available", ("System > Firmware > Status > Check for updates. So that OPNsense looks every day: System > Settings > Cron, "
                                                "command 'Firmware update check'.")
    if o.get("updates") or o.get("status") in ("update", "upgrade"):
        out.append(Result("OPN-001", "updates", title, "high", "fail",
                          f"{o.get('updates') or 'Some'} package updates pending. {o.get('status_msg', '')}",
                          remediation="System > Firmware > Updates" + (" (it restarts the firewall)." if o.get("needs_reboot") else ".")))
    elif _ver(latest) > _ver(version.split("_")[0]):  # OPNsense fetches the list of releases every day on its own (_2: a hotfix)
        out.append(Result("OPN-001", "updates", title, "high", "fail", f"OPNsense {version} is installed, {latest} is available.",
                          remediation="System > Firmware > Updates (a restart may be needed)."))
    elif o.get("status") == "none" and checked and (ctx.today - checked).days <= 14:
        out.append(_pass("OPN-001", "updates", title, "high", f"OPNsense {version} is up to date (it looked on {checked})."))
    else:
        out.append(Result("OPN-001", "updates", title, "high", "na",
                          f"Whether OPNsense {version} is up to date is not known: " + (
                              f"it last looked for updates on {checked}." if o.get("status") == "none" and checked else
                              f"OPNsense says: {o.get('status_msg') or o.get('status') or 'nothing about updates'}"), remediation=how))
    stopped = [s["name"] for s in o.get("services", []) if not s.get("running")]
    out.append(Result("OPN-003", "health", "Stopped services", "low", "warn" if stopped else "pass",
                      "Configured services are not running." if stopped else "All listed services running.", evidence=", ".join(stopped[:20])))
    return unread(out, o.get("errors") or {}, {"services": ("OPN-003",)})


# =========================================================================== MikroTik


@check(kind="mikrotik")
def mikrotik(ctx: Context) -> list[Result]:
    m = ctx.facts.get("mikrotik") or {}
    if not m:
        return []
    out: list[Result] = []
    latest, inst = m.get("latest", ""), m.get("installed", "")
    if latest and _ver(latest) > _ver(inst):
        out.append(Result("MKT-001", "updates", "RouterOS update available", "high", "fail", f"RouterOS {inst} installed, {latest} available.",
                          remediation="/system package update install (and upgrade the RouterBOARD firmware afterwards)."))
    else:
        out.append(_pass("MKT-001", "updates", "RouterOS update available", "high", f"RouterOS {inst} ({m.get('update_status') or 'newest version'})."))
    svcs = {s["name"]: s for s in m.get("services", []) if s.get("enabled")}
    insecure = [n for n in ("telnet", "ftp", "www", "api") if n in svcs]
    out.append(Result("MKT-002", "network", "Insecure management services", "high", "fail" if insecure else "pass",
                      "Unencrypted management services are enabled." if insecure else "No plaintext management services.",
                      evidence=", ".join(f"{n} (port {svcs[n]['port']})" for n in insecure), items=insecure,
                      remediation="/ip service disable telnet,ftp,www,api - use winbox/ssh/www-ssl only."))
    open_mgmt = [n for n in ("winbox", "ssh", "www-ssl", "api-ssl") if n in svcs and not svcs[n].get("address")]
    out.append(Result("MKT-003", "network", "Management services not restricted to trusted networks", "medium", "warn" if open_mgmt else "pass",
                      "These services accept connections from any address." if open_mgmt else "",
                      evidence=", ".join(open_mgmt), remediation="/ip service set winbox,ssh,www-ssl address=192.168.88.0/24 (your admin network)."))
    if "admin" in m.get("users", []):
        out.append(Result("MKT-004", "accounts", "Default 'admin' user exists", "medium", "fail",
                          "Bots try 'admin' first.", remediation="Create a personal admin user and remove or rename 'admin'."))
    errors = m.get("errors") or {}
    if "firewall" not in errors and not any(r.get("action") == "drop" for r in m.get("input_rules", [])):
        out.append(Result("MKT-005", "network", "No input firewall", "high", "fail",
                          "The input chain has no drop rule - the router itself is open to the WAN.",
                          remediation="Apply the default firewall: accept established/related and LAN, drop everything else on input."))
    else:
        out.append(_pass("MKT-005", "network", "No input firewall", "high", "Input chain has drop rules."))
    for flag, cid, title, sev, why in (("dns_remote", "MKT-006", "DNS answers remote requests", "medium", "Open DNS resolvers are abused for DDoS amplification."),
                                       ("socks", "MKT-007", "SOCKS proxy enabled", "high", "A classic sign of compromise (botnets like Meris)."),
                                       ("proxy", "MKT-008", "Web proxy enabled", "high", "Often abused by malware on compromised MikroTik routers."),
                                       ("upnp", "MKT-009", "UPnP enabled", "medium", "Devices can open ports to the internet themselves."),
                                       ("snmp_public", "MKT-010", "SNMP with community 'public'", "medium", "Leaks configuration details.")):
        out.append(Result(cid, "network", title, sev, "fail" if m.get(flag) else "pass", why if m.get(flag) else ""))
    if m.get("account_can_write") is True:
        out.append(Result("MKT-011", "access", "NovaShield's RouterOS account can change the router", "medium", "warn",
                          f"The account is in group '{m.get('account_group')}' with write rights. NovaShield only reads - with a "
                          "write-capable account, whoever takes over NovaShield can reconfigure the router.",
                          remediation="/user group add name=novashield-ro policy=read,api,rest-api,!write,!policy,!sensitive,"
                                      "!reboot,!password ; /user set <user> group=novashield-ro"))
    elif m.get("account_can_write") is False:
        out.append(_pass("MKT-011", "access", "NovaShield's RouterOS account can change the router", "medium",
                         f"Read-only group '{m.get('account_group')}'."))
    unread(out, errors, {"updates": ("MKT-001",), "services": ("MKT-002", "MKT-003"), "firewall": ("MKT-005",), "DNS": ("MKT-006",), "SOCKS": ("MKT-007",),
                         "web proxy": ("MKT-008",), "UPnP": ("MKT-009",), "SNMP": ("MKT-010",)})
    return out + _refused("MKT-012", errors, "RouterOS may refuse a read-only account the search for updates: look in System > Packages > Check For "
                                             "Updates now and then. Everything else needs the policies read, api and rest-api.")


# =========================================================================== Windows


@check(kind="windows")
def windows(ctx: Context) -> list[Result]:
    from .windows import eol

    w = ctx.facts.get("windows") or {}
    if not w:
        return []
    out: list[Result] = []
    if not w.get("isAdmin"):
        out.append(Result("WIN-000", "accounts", "Collector runs without administrator rights", "medium", "warn",
                          "Some checks need an administrator account (updates, BitLocker, security log)."))
    d = w.get("defender") or {}
    other_av = w.get("av") or []
    doubt = [a for a in other_av if "defender" not in a.lower() and a in (w.get("avNotOn") or [])]
    av_ok = (d.get("enabled") and d.get("realtime")) or any("defender" not in a.lower() and a not in doubt for a in other_av)
    out.append(Result("WIN-001", "protection", "Antivirus with real-time protection", "medium" if doubt and not av_ok else "high",
                      "pass" if av_ok else "warn" if doubt else "fail",
                      "Real-time protection is active." if av_ok else
                      f"Windows does not list {', '.join(doubt)} as switched on - it may be off or expired - and Defender's real-time protection is off."
                      if doubt else "No antivirus with real-time protection is active.",
                      evidence=f"Defender enabled={d.get('enabled')} realtime={d.get('realtime')}; other: {', '.join(other_av) or 'none'}",
                      remediation="Enable Microsoft Defender real-time protection (and tamper protection)."))
    if d.get("enabled") and (d.get("sigAgeDays") or 0) > 3:
        out.append(Result("WIN-002", "protection", "Antivirus signatures outdated", "medium", "fail", f"Signatures are {d.get('sigAgeDays')} days old."))
    profiles = w.get("firewall") or []
    off, stopped = [p["name"] for p in profiles if not p.get("enabled")], w.get("firewallService") not in (None, "", "Running")
    out.append(Result("WIN-003", "network", "Windows Firewall enabled for all profiles", "high", "fail" if off or stopped else "pass",
                      "The Windows Defender Firewall service is not running: no rule is in force." if stopped else
                      "The firewall is off for these profiles." if off else "Firewall on for all profiles.",
                      evidence=f"service mpssvc: {w.get('firewallService')}" if stopped else ", ".join(off),
                      remediation=("Set-Service mpssvc -StartupType Automatic; Start-Service mpssvc; " if stopped else "") +
                                  "Set-NetFirewallProfile -All -Enabled True"))
    rdp = w.get("rdp") or {}
    if not rdp.get("enabled"):
        out.append(_pass("WIN-004", "network", "Remote Desktop without Network Level Authentication", "high", "Remote Desktop is off."))
    else:
        out.append(Result("WIN-004", "network", "Remote Desktop without Network Level Authentication", "high", "pass" if rdp.get("nla") else "fail",
                          "RDP requires NLA." if rdp.get("nla") else "RDP accepts connections before authentication (BlueKeep-class attack surface, brute force).",
                          evidence=f"RDP on port {rdp.get('port')}", remediation="Enable NLA; expose RDP only via VPN or RD Gateway."))
    smb = w.get("smb") or {}
    known = isinstance(w.get("smb"), dict) and smb.get("v1") is not None
    out.append(Result("WIN-005", "network", "SMBv1 enabled", "critical",
                      "fail" if smb.get("v1") else "pass" if known else "unknown",
                      "SMBv1 is insecure by design (no encryption, the protocol of EternalBlue/WannaCry) and nothing current "
                      "needs it." if smb.get("v1") else "" if known else
                      "The SMB server settings could not be read (no data from Get-SmbServerConfiguration) - SMBv1 is not proven off.",
                      remediation="Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force; "
                                  "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart"))
    no_uac = (w.get("uac") or {}).get("enabled") is False
    out.append(Result("WIN-006", "hardening", "User Account Control", "high", "fail" if no_uac else "pass",
                      "UAC is disabled - every program runs with full admin rights." if no_uac else ""))
    sysd = (w.get("systemDrive") or "C:").upper()
    bl = {(b.get("mount") or "").upper(): b for b in w.get("bitlocker") or []}
    if bl:
        on = str((bl.get(sysd) or {}).get("status", "")).lower() in ("on", "1")
        out.append(Result("WIN-007", "hardening", "System drive encrypted (BitLocker)", "medium", "pass" if on else "fail",
                          "" if on else "A stolen disk or machine exposes all data.", remediation="Enable BitLocker (or device encryption)."))
    out.append(Result("WIN-008", "accounts", "Guest account enabled", "high", "fail" if w.get("guestEnabled") else "pass", ""))
    ba = w.get("builtinAdmin") or {}
    out.append(Result("WIN-009", "accounts", "Built-in Administrator account enabled", "medium", "warn" if ba.get("enabled") else "pass",
                      f"'{ba.get('name')}' is a well-known target for password guessing." if ba.get("enabled") else ""))
    pend = w.get("pending") or []
    sec = [u for u in pend if u.get("security") or (u.get("severity") or "") in ("Critical", "Important", "Moderate", "Low")]  # only security updates have one
    if w.get("pendingError"):
        out.append(Result("WIN-010", "updates", "Pending Windows updates", "high", "na", f"Windows Update query failed: {w['pendingError'][:150]}"))
    elif sec:
        crit = any((u.get("severity") or "") == "Critical" for u in sec)
        out.append(Result("WIN-010", "updates", "Pending security updates", "critical" if crit else "high", "fail",
                          f"{len(sec)} security updates are not installed.", evidence="; ".join(u.get("title", "")[:90] for u in sec[:10]),
                          remediation="Install via Settings > Windows Update (or your WSUS/Intune)."))
    else:
        out.append(_pass("WIN-010", "updates", "Pending security updates", "high", f"{len(pend)} non-security updates pending." if pend else "Up to date."))
    out.append(Result("WIN-011", "updates", "Reboot pending", "medium", "fail" if w.get("rebootPending") else "pass",
                      "Installed updates only take effect after a restart." if w.get("rebootPending") else ""))
    last = (w.get("lastHotfix") or {}).get("installed")
    if last:
        try:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(last.replace("Z", "+00:00"))).days
            out.append(Result("WIN-012", "updates", "Last update installed", "medium", "fail" if age > 45 else "pass",
                              f"The last update was installed {age} days ago." + (" Monthly patches are being missed." if age > 45 else "")))
        except ValueError:
            pass
    o = w.get("os") or {}
    end = eol(o.get("caption", ""), o.get("displayVersion", ""), o.get("edition", ""), str(o.get("build") or ""))
    name, title = f"{o.get('caption') or 'Windows'} {o.get('displayVersion') or ''}".strip(), "Operating system support status"
    days = (end - ctx.today).days if end else 0
    if end is None:
        out.append(Result("WIN-013", "updates", title, "high", "info", f"{name}: support end date unknown."))
    elif days < 0:
        out.append(Result("WIN-013", "updates", title, "critical", "fail",
                          f"{name} is out of support since {end.isoformat()} - no more security fixes.",
                          remediation="Upgrade to a supported Windows release (or enrol in Extended Security Updates)."))
    elif days < 120:
        out.append(Result("WIN-013", "updates", title, "medium", "warn", f"{name} reaches its end of support on {end.isoformat()} ({days} days). Plan the upgrade."))
    else:
        out.append(_pass("WIN-013", "updates", title, "critical", f"Supported until {end.isoformat()}."))
    au = w.get("autoUpdate") or {}
    if str(au.get("noAutoUpdate")) == "1":
        out.append(Result("WIN-014", "updates", "Automatic updates disabled by policy", "medium", "fail", "Group policy disables automatic updates."))
    fl, ssh, other = w.get("failedLogons") or [], w.get("sshFailures") or 0, w.get("sshOther") or 0
    local = max(0, (w.get("failedNoAddress") or 0) - ssh)  # Windows notes the failures over SSH as well, but without their address
    total = sum(int(x.get("count") or 0) for x in fl) + ssh + local
    if total or other:
        out.append(Result("WIN-015", "protection", "Failed logons (RDP/SMB/local)", "medium" if total > 50 else "low", "warn" if total > 20 else "info",
                          f"{total} failed logons since the last scan" + (f", {ssh} of them over SSH" if ssh else "") + (
                              f", {local} without an address (on the machine itself, or by a service that does not name it)" if local else "") + "." + (
                              f" {other} entries in OpenSSH's log do not count: they were not written by the system account." if other else ""),
                          evidence=", ".join([f"{x['ip']} ({x['count']})" for x in fl[:10]] + [f"{x['ip']} (SSH, {x['count']})" for x in (w.get("sshFailed") or [])[:10]])))
    pw = w.get("pwNeverExpires") or []
    if pw:
        out.append(Result("WIN-016", "accounts", "Accounts whose password never expires", "low", "info", evidence=", ".join(pw[:15])))
    lost = {"firewall": len(profiles) < 3 and f"Get-NetFirewallProfile named {len(profiles)} of 3 profiles.", "rdp": rdp.get("enabled") is None,
            "uac": (w.get("uac") or {}).get("enabled") is None, "users": not w.get("users"), "reboot": w.get("rebootPending") is None}
    return unread(out, {k: v if isinstance(v, str) else "Windows gave no answer." for k, v in lost.items() if v},
                  {"firewall": ("WIN-003",), "rdp": ("WIN-004",), "uac": ("WIN-006",), "users": ("WIN-008", "WIN-009"), "reboot": ("WIN-011",)})


# =========================================================================== Proxmox VE (Linux add-on)


@check(kind="linux")
def proxmox(ctx: Context) -> list[Result]:
    p = ctx.facts.get("proxmox") or {}
    if not p.get("version"):
        return []
    out: list[Result] = []
    sub = (p.get("subscription") or "").lower()
    if p.get("enterprise_repo") and sub != "active":
        out.append(Result("PVE-001", "updates", "Proxmox enterprise repository without subscription", "medium", "fail",
                          "The enterprise repository is enabled but there is no active subscription - apt cannot fetch Proxmox updates.",
                          evidence="; ".join(p["enterprise_repo"][:3]),
                          remediation="Disable the enterprise repo and enable the 'pve-no-subscription' repository (or buy a subscription)."))
    else:
        out.append(_pass("PVE-001", "updates", "Proxmox update repository", "medium", f"subscription: {sub or 'n/a'}"))
    jobs = (p.get("backup_jobs") or 0) + (p.get("backup_cron") or 0)
    guests = len(p.get("vms", [])) + len(p.get("cts", []))
    out.append(Result("PVE-002", "hardening", "Backups of VMs and containers", "medium", "fail" if guests and not jobs else "pass",
                      f"{guests} guests but no backup job (vzdump) is configured." if guests and not jobs else f"{jobs} backup job(s) configured.",
                      remediation="Datacenter > Backup: add a scheduled job (ideally to Proxmox Backup Server or another host)."))
    out.append(Result("PVE-003", "accounts", "Two-factor authentication for root@pam", "medium", "pass" if p.get("tfa_root") else "fail",
                      "" if p.get("tfa_root") else "The Proxmox web UI root login has no second factor.",
                      remediation="Datacenter > Permissions > Two Factor: add TOTP or a WebAuthn key for root@pam."))
    out.append(Result("PVE-004", "network", "Proxmox firewall enabled", "low", "pass" if p.get("fw_cluster") == "1" else "warn",
                      "" if p.get("fw_cluster") == "1" else "The datacenter firewall is off (host firewall may still be active)."))
    out.append(Result("PVE-005", "integrity", "Guests on this hypervisor", "info", "info",
                      f"{len(p.get('vms', []))} VMs, {len(p.get('cts', []))} containers",
                      evidence=", ".join(f"{v['id']} {v['name']} ({v['status']})" for v in (p.get("vms", []) + p.get("cts", []))[:30])))
    return out


# =========================================================================== AWS (EC2 + Elastic Beanstalk)


@check(kind="aws")
def aws(ctx: Context) -> list[Result]:
    a = ctx.facts.get("aws") or {}
    if not a:
        return []
    out: list[Result] = []
    live = [i for i in a.get("instances", []) if i["state"] in ("running", "stopped", "pending")]
    # security groups open to the whole internet
    critical, lines = False, []
    for g in a.get("security_groups_open", []):
        if not g.get("in_use"):
            continue
        for r in g["open"]:
            if r.get("all"):
                critical = True
                lines.append(f"{g['id']} ({g['name']}): ALL ports from {', '.join(c for c in r['cidrs'] if c in ('0.0.0.0/0', '::/0'))}")
            elif r["exposes"]:
                # SSH/RDP open to the world is bad; databases, Docker or admin UIs open to the world are critical
                critical = critical or not all(e.split()[0] in ("22", "3389") for e in r["exposes"])
                lines.append(f"{g['id']} ({g['name']}): {', '.join(r['exposes'])}")
    sev = "critical" if critical else "high"
    out.append(Result("AWS-001", "network", "Security groups open to the internet", sev, "fail" if lines else "pass",
                      "Instances accept connections from anywhere (0.0.0.0/0 or ::/0) on sensitive ports. Bots find them within minutes."
                      if lines else "No security group in use exposes sensitive ports to the whole internet.",
                      evidence="; ".join(lines[:12]), items=lines,
                      remediation="Restrict the rules to your own addresses / a VPN, use SSM Session Manager instead of open SSH/RDP, "
                                  "and put databases in private subnets."))
    v1 = [i for i in live if i.get("imds_endpoint") != "disabled" and i.get("imds_tokens") != "required"]
    v1_public = [i for i in v1 if i.get("public_ip")]
    out.append(Result("AWS-002", "hardening", "Instance metadata service v1 (IMDSv1) allowed", "high" if v1_public else "medium",
                      "fail" if v1 else "pass",
                      "IMDSv1 hands out the instance's IAM credentials to any request - one SSRF bug in a web app is enough "
                      "to steal them (the Capital One breach)." if v1 else "All instances require IMDSv2 session tokens.",
                      evidence=", ".join(f"{i['name'] or i['id']}" for i in v1[:15]), items=[i["name"] or i["id"] for i in v1],
                      remediation="Use 'Enforce IMDSv2' on the Inventory tab (ModifyInstanceMetadataOptions HttpTokens=required) and set "
                                  "it as the account default for new instances."))
    if a.get("public_snapshots"):
        out.append(Result("AWS-003", "exposure", "EBS snapshots shared publicly", "critical", "fail",
                          "Anyone with an AWS account can copy these disk snapshots - including databases, keys and secrets on them.",
                          evidence=", ".join(a["public_snapshots"][:15]), items=a["public_snapshots"],
                          remediation="Remove the 'all' create-volume permission (EC2 > Snapshots > Modify permissions > Private) and enable "
                                      "'Block public access for EBS snapshots' for the region."))
    else:
        out.append(_pass("AWS-003", "exposure", "EBS snapshots shared publicly", "critical", "No public snapshots."))
    if a.get("public_images"):
        out.append(Result("AWS-004", "exposure", "Machine images (AMIs) shared publicly", "high", "fail",
                          "Your own AMIs are public - they often contain configuration, keys or application code.",
                          evidence=", ".join(a["public_images"][:15]), items=a["public_images"], remediation="Make the AMIs private and enable 'Block public access for AMIs'."))
    else:
        out.append(_pass("AWS-004", "exposure", "Machine images (AMIs) shared publicly", "high", "No public AMIs."))
    unenc = a.get("unencrypted_volumes") or []
    out.append(Result("AWS-005", "hardening", "Unencrypted EBS volumes", "medium", "warn" if unenc else "pass",
                      "These disks are not encrypted at rest (snapshots of them are not either)." if unenc else "All EBS volumes are encrypted.",
                      evidence=", ".join(f"{v['id']} ({v['size']} GB{', ' + v['instance'] if v['instance'] else ''})" for v in unenc[:12]),
                      remediation="Enable 'EBS encryption by default' for the region; migrate existing volumes via an encrypted snapshot copy."))
    if a.get("idle_eips"):
        out.append(Result("AWS-006", "network", "Unused Elastic IP addresses", "low", "info",
                          "Elastic IPs that are not attached cost money and can be re-pointed by mistake.", evidence=", ".join(a["idle_eips"][:10])))
    unread(out, a.get("errors") or {}, {"volumes": ("AWS-005",), "snapshots": ("AWS-003",), "images": ("AWS-004",)})
    if a.get("errors"):
        out.append(Result("AWS-007", "network", "AWS API permissions", "low", "warn",
                          "Some information could not be read - grant the read-only policies so every check can run.",
                          evidence="; ".join(f"{k}: {v}" for k, v in a["errors"].items())[:500]))
    # Elastic Beanstalk
    for e in a.get("eb", []):
        label = f"{e['name']} ({e['app']})"
        h = e.get("health")
        if h in ("Red", "Yellow"):
            out.append(Result(f"EB-001-{e['name']}"[:32], "health", f"Beanstalk environment health: {label}",
                              "high" if h == "Red" else "medium", "fail" if h == "Red" else "warn",
                              f"Health {h} ({e.get('health_status') or 'no detail'}), status {e.get('status')}.",
                              remediation="Check the environment's events and logs (or enable enhanced health reporting)."))
        elif h == "Green":
            out.append(_pass(f"EB-001-{e['name']}"[:32], "health", f"Beanstalk environment health: {label}", "high", "Health Green."))
        state = (e.get("platform_branch_state") or "").lower()
        if state in ("retired", "deprecated") or (e.get("platform_lifecycle") or "").lower() == "deprecated" and not state:
            retired = state == "retired"
            out.append(Result(f"EB-002-{e['name']}"[:32], "updates", f"Beanstalk platform {'retired' if retired else 'deprecated'}: {label}",
                              "critical" if retired else "high", "fail",
                              f"{e.get('platform_branch') or e.get('stack')} is {state or 'deprecated'} - it no longer gets security updates"
                              + (" and AWS can no longer support it." if retired else "."),
                              remediation="Migrate the environment to a supported platform branch (blue/green: clone to a new platform, swap URLs)."))
        if e.get("managed_updates") == "false":
            out.append(Result(f"EB-003-{e['name']}"[:32], "updates", f"Beanstalk managed platform updates off: {label}", "medium", "warn",
                              "Patch and minor platform updates are not applied automatically.",
                              remediation="Configuration > Managed updates: enable, level 'minor' (patch at least), weekly window."))
        if e.get("imdsv1_disabled") == "false":
            out.append(Result(f"EB-004-{e['name']}"[:32], "hardening", f"Beanstalk instances allow IMDSv1: {label}", "medium", "fail",
                              "The environment's instances accept IMDSv1 metadata requests.",
                              remediation="Configuration > Instances: 'Disable IMDSv1' (aws:autoscaling:launchconfiguration DisableIMDSv1=true)."))
        if e.get("env_type") == "LoadBalanced" and e.get("tier") != "Worker" and e.get("https_listener") is False:
            out.append(Result(f"EB-005-{e['name']}"[:32], "network", f"Beanstalk load balancer without HTTPS: {label}", "medium", "warn",
                              "The environment's load balancer has no HTTPS (443) listener - traffic is unencrypted.",
                              remediation="Add a 443 listener with an ACM certificate and redirect HTTP to HTTPS."))
    return out
