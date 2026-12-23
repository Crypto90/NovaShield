# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""OPNsense firewall via its REST API (System > Access > Users > API keys)."""
from __future__ import annotations

import asyncio

import httpx

from .base import ApiError, ApiTarget, section_kv, section_table

LABEL = "OPNsense (firewall)"
DEFAULTS = {"port": 443, "scheme": "https", "verify_tls": False}
FIELDS = {"username": "API key", "secret": "API secret",
          "help": "NovaShield reads the firmware and service status. Create a dedicated user whose group has only the privileges "
                  "'System: Firmware' and 'Diagnostics' (no 'All pages', no 'Firewall: Rules'), then an API key for that user. "
                  "Note: 'System: Firmware' also allows starting updates - OPNsense has no read-only variant. NovaShield only "
                  "asks OPNsense to refresh the update list if you enable 'refresh_updates' in the options."}


async def collect(api: ApiTarget) -> dict:
    auth = (api.username, api.secret)
    async with api.client(timeout=60) as c:
        async def get(path: str):
            r = await c.get(path, auth=auth)
            if r.status_code in (401, 403):
                raise ApiError("OPNsense rejected the API key/secret")
            r.raise_for_status()
            return r.json()
        if api.options.get("refresh_updates"):  # a POST: only when the admin asked for it
            try:
                await c.post("/api/core/firmware/check", auth=auth)  # refresh update information
                await asyncio.sleep(float(api.options.get("firmware_wait", 8)))
            except httpx.HTTPError:
                pass
        fw = await get("/api/core/firmware/status")
        try:
            services = api.first((await get("/api/core/service/search")).get("rows", []))
        except (httpx.HTTPError, ApiError, ValueError):
            services = []
    product = fw.get("product") or {}
    version = product.get("product_version") or fw.get("product_version", "")
    status = fw.get("status", "")
    pkgs = fw.get("upgrade_packages") or fw.get("all_packages") or []
    facts = {
        "os": {"id": "opnsense", "pretty": f"OPNsense {version}", "version_id": version},
        "meta": {"hostname": api.address},
        "opnsense": {"version": version, "latest": product.get("product_latest", ""), "status": status,
                     "status_msg": fw.get("status_msg", ""), "updates": int(fw.get("updates") or len(pkgs) or 0),
                     "needs_reboot": str(fw.get("status_reboot", "0")) == "1",
                     "services": [{"name": s.get("name", ""), "running": str(s.get("running")) == "1", "description": s.get("description", "")} for s in services]},
    }
    o = facts["opnsense"]
    facts["inventory"] = {"sections": [
        section_kv("Firmware", {"Version": version, "Latest": o["latest"] or "-", "Status": o["status_msg"] or status, "Pending updates": o["updates"],
                                "Reboot needed": "yes" if o["needs_reboot"] else "no"}),
        section_table("Services", ["Service", "Running", "Description"], [[s["name"], "yes" if s["running"] else "no", s["description"]] for s in o["services"]]),
    ]}
    return api.keep(facts)
