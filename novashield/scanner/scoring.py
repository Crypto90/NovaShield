# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Turn findings into a 0-100 score and a letter grade."""
from __future__ import annotations

from typing import Any, Iterable

WEIGHTS = {"critical": 30, "high": 12, "medium": 5, "low": 2, "info": 0}
STATUS_FACTOR = {"fail": 1.0, "warn": 0.5}
GRADES = [(95, "A+"), (90, "A"), (80, "B"), (70, "C"), (60, "D"), (50, "E"), (0, "F")]


def deduction(f: dict[str, Any]) -> float:
    if f.get("accepted"):
        return 0.0
    return WEIGHTS.get(f.get("severity", "info"), 0) * STATUS_FACTOR.get(f.get("status", ""), 0.0)


def score(findings: Iterable[dict[str, Any]]) -> int:
    items = list(findings)
    total = sum(deduction(f) for f in items)
    s = max(0, round(100 - total))
    if any(f.get("severity") == "critical" and f.get("status") == "fail" and not f.get("accepted") for f in items):
        s = min(s, 49)  # an open critical issue always means failing grade
    return s


def grade(s: int | None) -> str | None:
    if s is None:
        return None
    for threshold, g in GRADES:
        if s >= threshold:
            return g
    return "F"


def category_scores(findings: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    cats: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        cats.setdefault(f["category"], []).append(f)
    out = {}
    for cat, items in cats.items():
        applicable = [f for f in items if f.get("status") != "na"]
        if not applicable:
            continue
        out[cat] = {
            "score": max(0, round(100 - sum(deduction(f) for f in items))),
            "fail": sum(1 for f in applicable if f["status"] == "fail" and not f.get("accepted")),
            "warn": sum(1 for f in applicable if f["status"] == "warn" and not f.get("accepted")),
            "pass": sum(1 for f in applicable if f["status"] == "pass"),
            "total": len(applicable),
        }
    return out


def health_status(s: int | None, findings: Iterable[dict[str, Any]]) -> str | None:
    if s is None:
        return None
    items = [f for f in findings if f.get("status") == "fail" and not f.get("accepted")]
    if s < 60 or any(f.get("severity") == "critical" for f in items):
        return "critical"
    if s < 90 or any(f.get("severity") == "high" for f in items):
        return "degraded"
    return "healthy"
