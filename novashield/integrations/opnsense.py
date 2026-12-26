# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""OPNsense firewall via its REST API (System > Access > Users > API keys)."""
from __future__ import annotations

import httpx

from .base import ApiError, ApiTarget, section_kv, section_table

LABEL = "OPNsense (firewall)"
DEFAULTS = {"port": 443, "scheme": "https", "verify_tls": False}
FIELDS = {"username": "API key", "secret": "API secret",
          "help": "NovaShield reads the firmware and service status. Create a dedicated user whose group has only the privileges "
                  "'System: Firmware' and 'Diagnostics' (no 'All pages', no 'Firewall: Rules'), then an API key for that user. "
                  "Note: 'System: Firmware' also allows starting updates - OPNsense has no read-only variant. NovaShield reads what "
                  "OPNsense found when it last looked for updates itself. It does so every day with the cron command 'Firmware "
                  "update check' (System > Settings > Cron on the firewall)."}


async def collect(api: ApiTarget) -> dict:
    auth = (api.username, api.secret)
    async with api.client(timeout=60) as c:
        async def get(path: str):
            r = await c.get(path, auth=auth)
            if r.status_code == 401:
                raise ApiError("OPNsense rejected the API key/secret")
            if r.status_code == 403:
                raise ApiError(f"OPNsense does not let this API key read {path} (HTTP 403)")
            r.raise_for_status()
            return r.json()
        if api.options.get("refresh_updates"):  # only when the admin asked for it: as a POST the same question looks for updates first
            try:
                await c.post("/api/core/firmware/status", auth=auth)
            except httpx.HTTPError:
                pass
        fw = await get("/api/core/firmware/status")
        errors: dict[str, str] = {}
        try:
            services = api.first((await get("/api/core/service/search")).get("rows", []))
            if not services:
                errors["services"] = "OPNsense listed no services"
        except (httpx.HTTPError, ApiError, ValueError) as exc:
            services, errors["services"] = [], str(exc) or type(exc).__name__
    product = fw.get("product") or {}
    version = product.get("product_version") or fw.get("product_version", "")
    status = fw.get("status", "")
    pkgs = fw.get("upgrade_packages") or fw.get("all_packages") or []
    facts = {
        "os": {"id": "opnsense", "pretty": f"OPNsense {version}", "version_id": version},
        "meta": {"hostname": api.address},
        "opnsense": {"version": version, "latest": product.get("product_latest", ""), "status": status,
                     "status_msg": fw.get("status_msg", ""), "updates": int(fw.get("updates") or len(pkgs) or 0),
                     "last_check": str(fw.get("last_check") or ""), "errors": errors,
                     "needs_reboot": str(fw.get("status_reboot", "0")) == "1",
                     "services": [{"name": s.get("name", ""), "running": str(s.get("running")) == "1", "description": s.get("description", "")} for s in services]},
    }
    o = facts["opnsense"]
    facts["inventory"] = {"sections": [
        section_kv("Firmware", {"Version": version, "Latest": o["latest"] or "-", "Status": o["status_msg"] or status, "Pending updates": o["updates"],
                                "Last looked for updates": o["last_check"] or "unknown",
                                "The update needs a reboot": ("yes" if o["needs_reboot"] else "no") if o["status"] in ("update", "upgrade") else "-"}),
        section_table("Services", ["Service", "Running", "Description"], [[s["name"], "yes" if s["running"] else "no", s["description"]] for s in o["services"]]),
    ]}
    return api.keep(facts)
