# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared API helpers."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from fastapi import HTTPException


def iso(dt: datetime | None) -> str | None:
    return dt.isoformat() + "Z" if dt else None


def not_found(what: str = "not found") -> HTTPException:
    return HTTPException(404, what)


ADDRESS_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]%_]{1,255}$")
NAME_RE = re.compile(r"^[\w .@:/+\-]{1,128}$")


def clean_tags(tags: list[str] | None) -> list[str]:
    out = []
    for t in tags or []:
        t = str(t).strip()[:32]
        if t and t not in out:
            out.append(t)
    return out[:20]


def model_dict(obj: Any, fields: list[str]) -> dict[str, Any]:
    out = {}
    for f in fields:
        v = getattr(obj, f)
        out[f] = iso(v) if isinstance(v, datetime) else v
    return out
