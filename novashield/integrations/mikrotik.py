# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""MikroTik RouterOS v7 via the REST API (needs the www-ssl service; use a read-only user group)."""
from __future__ import annotations

import httpx

from .base import ApiError, ApiTarget, section_kv, section_table

LABEL = "MikroTik RouterOS 7 (router)"
DEFAULTS = {"port": 443, "scheme": "https", "verify_tls": False}
FIELDS = {"username": "RouterOS user (read-only group)", "secret": "Password",
          "help": "NovaShield only reads. Enable the REST API (/ip service enable www-ssl, with a certificate, limited to "
                  "NovaShield's address) and create a read-only account: /user group add name=novashield-ro "
                  "policy=read,api,rest-api,!write,!policy,!sensitive,!reboot,!password ; /user add name=novashield "
                  "group=novashield-ro password=... RouterOS may refuse such an account the search for updates: NovaShield "
                  "then says that it does not know whether RouterOS is up to date."}


def _why(r: httpx.Response) -> str:
    """RouterOS says in "detail" what it did not like: "not enough permissions (9)"."""
    try:
        return f"HTTP {r.status_code} {r.json().get('detail') or ''}".strip()
    except (ValueError, AttributeError):
        return f"HTTP {r.status_code}"


async def collect(api: ApiTarget) -> dict:
    auth = (api.username, api.secret)
    async with api.client(timeout=30) as c:
        errors: dict[str, str] = {}  # what RouterOS refused or did not answer, and why

        async def get(what: str, path: str, default):
            try:
                r = await c.get(f"/rest{path}", auth=auth)
            except httpx.HTTPError as exc:
                errors[what] = str(exc) or type(exc).__name__
                return default
            if r.status_code == 401:
                raise ApiError("RouterOS rejected the login")
            if r.status_code >= 400:
                errors[what] = _why(r)
                return default
            return r.json()
        res = await get("system", "/system/resource", {}) or {}
        if not res:
            raise ApiError("RouterOS REST API not reachable (is the www-ssl service enabled?)")
        upd = {}
        try:
            r = await c.post("/rest/system/package/update/check-for-updates", auth=auth, json={})
            data = r.json() if r.status_code < 400 else []
            upd = data[-1] if isinstance(data, list) and data else (data if isinstance(data, dict) else {})
            if not upd.get("latest-version"):
                errors["updates"] = str(upd.get("status") or (_why(r) if r.status_code >= 400 else "RouterOS did not name the newest version"))
        except (httpx.HTTPError, ValueError) as exc:
            errors["updates"] = str(exc) or type(exc).__name__
        services = api.first(await get("services", "/ip/service", []))
        users = api.first(await get("users", "/user", []))
        dns = await get("DNS", "/ip/dns", {}) or {}
        fw = api.first(await get("firewall", "/ip/firewall/filter", []))
        upnp = await get("UPnP", "/ip/upnp", {}) or {}
        socks = await get("SOCKS", "/ip/socks", {}) or {}
        proxy = await get("web proxy", "/ip/proxy", {}) or {}
        snmp = await get("SNMP", "/snmp", {}) or {}
        snmp_comm = api.first(await get("SNMP", "/snmp/community", []))
        groups = api.first(await get("user groups", "/user/group", []))
    t = lambda v: str(v).lower() == "true"  # noqa: E731
    version = res.get("version", "")
    me = next((u for u in users if u.get("name") == api.username), {})
    grp = next((g for g in groups if g.get("name") == me.get("group")), None)
    policy = [x.strip() for x in str((grp or {}).get("policy", "")).split(",") if x.strip()]
    can_write = any(x in ("write", "policy", "sensitive", "reboot", "password") for x in policy) if grp else None
    mk = {
        "version": version, "board": res.get("board-name", ""), "uptime": res.get("uptime", ""),
        "installed": upd.get("installed-version", version), "latest": upd.get("latest-version", ""), "update_status": upd.get("status", ""),
        "services": [{"name": s.get("name"), "port": s.get("port"), "enabled": not t(s.get("disabled")), "address": s.get("address", "")} for s in services],
        "users": [u.get("name", "") for u in users],
        "dns_remote": t(dns.get("allow-remote-requests")),
        "input_rules": [r for r in fw if r.get("chain") == "input" and not t(r.get("disabled"))],
        "upnp": t(upnp.get("enabled")), "socks": t(socks.get("enabled")), "proxy": t(proxy.get("enabled")),
        "snmp": t(snmp.get("enabled")), "snmp_public": any(cm.get("name") == "public" and not t(cm.get("disabled")) for cm in snmp_comm),
        "account_group": me.get("group", ""), "account_can_write": can_write, "errors": errors,
    }
    facts = {"os": {"id": "routeros", "pretty": f"RouterOS {version} ({mk['board']})", "version_id": version},
             "meta": {"hostname": res.get("board-name", api.address)}, "mikrotik": mk}
    facts["inventory"] = {"sections": [
        section_kv("Router", {"Board": mk["board"], "RouterOS": version, "Latest": mk["latest"] or "-", "Update status": mk["update_status"] or "unknown",
                              "Uptime": mk["uptime"], "CPU load": f"{res.get('cpu-load', '?')}%"}),
        section_table("IP services", ["Service", "Port", "Enabled", "Allowed from"],
                      [[s["name"], s["port"], "yes" if s["enabled"] else "no", s["address"] or "anywhere"] for s in mk["services"]]),
        section_table("Firewall input rules", ["#", "Action", "Protocol", "Dst port", "In interface", "Src address", "Comment"],
                      [[i, r.get("action"), r.get("protocol", ""), r.get("dst-port", ""), r.get("in-interface", r.get("in-interface-list", "")),
                        r.get("src-address", r.get("src-address-list", "")), r.get("comment", "")] for i, r in enumerate(mk["input_rules"])]),
    ]}
    return api.keep(facts)
