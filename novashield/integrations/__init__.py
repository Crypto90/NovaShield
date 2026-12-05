# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""API-based system types (routers, firewalls, container managers, cloud accounts).

Each module exposes:
  LABEL, DEFAULTS (port, scheme, verify_tls, username), FIELDS (help texts for the UI)
  async collect(api: ApiTarget) -> facts dict (facts["inventory"] is rendered generically by the UI)
  ACTIONS: {name: async fn(api, params) -> str}   (optional)
Checks for each kind live in novashield/scanner/checks_integrations.py.
"""
from __future__ import annotations

from . import aws, fritzbox, mikrotik, opnsense, portainer
from .base import ApiError, ApiTarget

MODULES = {"fritzbox": fritzbox, "portainer": portainer, "opnsense": opnsense, "mikrotik": mikrotik, "aws": aws}
API_KINDS = set(MODULES)


def meta() -> dict:
    return {k: {"label": m.LABEL, "defaults": m.DEFAULTS, "fields": m.FIELDS,
                "actions": list(getattr(m, "ACTIONS", {}).keys())} for k, m in MODULES.items()}


async def collect(kind: str, api: ApiTarget) -> dict:
    return await MODULES[kind].collect(api)


async def action(kind: str, api: ApiTarget, name: str, params: dict) -> str:
    acts = getattr(MODULES[kind], "ACTIONS", {})
    if name not in acts:
        raise ApiError(f"unknown action {name!r}")
    return await acts[name](api, params)


__all__ = ["API_KINDS", "ApiError", "ApiTarget", "collect", "action", "meta", "MODULES"]
