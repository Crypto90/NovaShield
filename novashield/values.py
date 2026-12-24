# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Values that servers and devices report, brought into a form that can be stored and sent as JSON."""
from __future__ import annotations

import math
from typing import Any

MAX_INT = 2**53  # beyond this browsers round integers (and SQLite refuses them from 2**63 on)
MAX_DEPTH = 50  # lists and objects inside each other - reports and device answers need less than ten levels


def number(value: Any, low: float, high: float, default: float | None = 0) -> Any:
    """`value` as a finite number between low and high (an integer stays one), `default` for everything else."""
    try:
        n = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if not low <= n <= high:  # nan is never in between
        return default
    return value if type(value) is int else n


def clean(value: Any, depth: int = MAX_DEPTH) -> Any:
    """The same data with finite numbers (nan and infinity become None), integers of a normal size and valid text.
    A list or object inside more than MAX_DEPTH others becomes None. Lists and objects are changed in place,
    without a second copy of a long report."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return max(-MAX_INT, min(MAX_INT, value))
    if isinstance(value, str):
        try:
            value.encode()
            return value
        except UnicodeEncodeError:  # half of a surrogate pair: valid in JSON input, not in a response or a text column
            return value.encode("utf-8", "replace").decode()
    if isinstance(value, (dict, list, tuple)) and depth <= 0:
        return None
    if isinstance(value, dict):
        renamed = {}
        for k, v in value.items():
            value[k] = clean(v, depth - 1)
            if clean(k) != k:
                renamed[k] = clean(k)
        for old, new in renamed.items():
            value[new] = value.pop(old)
        return value
    if isinstance(value, tuple):
        value = list(value)
    if isinstance(value, list):
        for i, v in enumerate(value):
            value[i] = clean(v, depth - 1)
    return value
