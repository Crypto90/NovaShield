# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared API helpers."""
from __future__ import annotations

import math
import re
from datetime import datetime
from typing import Any

from fastapi import HTTPException
from fastapi.responses import JSONResponse


def json_safe(value: Any) -> Any:
    """The same data without what JSON cannot carry: NaN, Infinity and numbers beyond any float become null, single
    surrogates become U+FFFD."""
    if isinstance(value, str):
        return value.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, int):
        return value if value.bit_length() <= 1023 else None
    if isinstance(value, dict):
        return {k if k is None or isinstance(k, (bool, int)) else json_safe(str(k)): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    return value


class SafeJSONResponse(JSONResponse):
    """Every API answer: one odd value (a server reported "nan" as its load) must not turn a page into an error."""

    def render(self, content: Any) -> bytes:
        try:
            return super().render(content)
        except ValueError:  # also UnicodeEncodeError
            return super().render(json_safe(content))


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
