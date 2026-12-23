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
                  "group=novashield-ro password=..."}


async def collect(api: ApiTarget) -> dict:
    auth = (api.username, api.secret)
    async with api.client(timeout=30) as c:
        async def get(path: str, default=None):
            try:
                r = await c.get(f"/rest{path}", auth=auth)
            except httpx.HTTPError:
                return default
            if r.status_code == 401:
                raise ApiError("RouterOS rejected the login")
            if r.status_code >= 400:
                return default
            return r.json()
        res = await get("/system/resource", {}) or {}
        if not res:
            raise ApiError("RouterOS REST API not reachable (is the www-ssl service enabled?)")
        upd = {}
        try:
            r = await c.post("/rest/system/package/update/check-for-updates", auth=auth, json={})
            data = r.json() if r.status_code < 400 else []
            upd = data[-1] if isinstance(data, list) and data else (data if isinstance(data, dict) else {})
        except (httpx.HTTPError, ValueError):
            upd = {}
        services = api.first(await get("/ip/service", []))
        users = api.first(await get("/user", []))
        dns = await get("/ip/dns", {}) or {}
        fw = api.first(await get("/ip/firewall/filter", []))
        upnp = await get("/ip/upnp", {}) or {}
        socks = await get("/ip/socks", {}) or {}
        proxy = await get("/ip/proxy", {}) or {}
        snmp = await get("/snmp", {}) or {}
        snmp_comm = api.first(await get("/snmp/community", []))
        groups = api.first(await get("/user/group", []))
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
        "account_group": me.get("group", ""), "account_can_write": can_write,
    }
    facts = {"os": {"id": "routeros", "pretty": f"RouterOS {version} ({mk['board']})", "version_id": version},
             "meta": {"hostname": res.get("board-name", api.address)}, "mikrotik": mk}
    facts["inventory"] = {"sections": [
        section_kv("Router", {"Board": mk["board"], "RouterOS": version, "Latest": mk["latest"] or "-", "Update status": mk["update_status"],
                              "Uptime": mk["uptime"], "CPU load": f"{res.get('cpu-load', '?')}%"}),
        section_table("IP services", ["Service", "Port", "Enabled", "Allowed from"],
                      [[s["name"], s["port"], "yes" if s["enabled"] else "no", s["address"] or "anywhere"] for s in mk["services"]]),
        section_table("Firewall input rules", ["#", "Action", "Protocol", "Dst port", "In interface", "Src address", "Comment"],
                      [[i, r.get("action"), r.get("protocol", ""), r.get("dst-port", ""), r.get("in-interface", r.get("in-interface-list", "")),
                        r.get("src-address", r.get("src-address-list", "")), r.get("comment", "")] for i, r in enumerate(mk["input_rules"])]),
    ]}
    return api.keep(facts)
