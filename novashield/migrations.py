# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Versioned data migrations. New columns are added automatically (db._add_missing_columns);
anything that changes existing data goes here as an ordered, idempotent step."""
from __future__ import annotations

import logging
import time
from typing import Callable

from sqlalchemy import or_
from sqlalchemy.orm import Session

log = logging.getLogger("novashield.migrations")
KEY = "_schema_version"


def _m1_baseline(db: Session) -> None:
    """Baseline of NovaShield 0.1."""


def _m2_host_options(db: Session) -> None:
    from .models import Host

    for h in db.query(Host).all():
        if h.options is None:
            h.options = {}
        if h.port_guard is None:
            h.port_guard = []


def _m3_finite_values(db: Session) -> None:
    """Numbers of servers are checked when they arrive (values.py). What was stored before is brought into the same form."""
    from .models import HealthSample, Host, Scan
    from .values import clean

    def fix(model, rid: int, field: str, form: Callable = clean) -> None:
        """One stored value at a time: one that cannot be read starts empty and does not keep NovaShield from starting."""
        stored = db.query(getattr(model, field)).filter(model.id == rid)
        try:
            new = form(stored.scalar())  # clean() changes what it gets: compared with a second copy
            if new == stored.scalar():  # nan differs from everything
                return
        except (ValueError, TypeError, AttributeError, RecursionError) as exc:
            log.warning("%s %s: stored %s not readable, starts empty (%s)", model.__tablename__, rid, field, type(exc).__name__)
            new = {}
        db.query(model).filter(model.id == rid).update({field: new}, synchronize_session=False)

    def alarms(state) -> dict:  # an alarm about a number that is none was none
        return clean({k: v for k, v in (state or {}).items() if not isinstance(v, dict) or clean(v.get("value")) == v.get("value")})

    ahead = time.time() + 86400

    def positions(cursors) -> dict:
        """Log lines up to these times count as read; a position more than a day ahead of the clock starts over."""
        return {k: 0 if k in ("ssh", "web", "waf", "app") and isinstance(v, (int, float)) and v > ahead else v
                for k, v in clean(cursors or {}).items()}

    for hid in [i for i, in db.query(Host.id).all()]:
        fix(Host, hid, "facts")
        fix(Host, hid, "log_cursors", positions)
        fix(Host, hid, "alarm_state", alarms)
        sid = db.query(Scan.id).filter(Scan.host_id == hid, Scan.status == "done").order_by(Scan.id.desc()).limit(1).scalar()
        if sid is not None:
            fix(Scan, sid, "facts")
            fix(Scan, sid, "summary")
    for f in ("load1", "cpu_pct", "mem_pct", "swap_pct", "disk_pct", "latency_ms"):
        col = getattr(HealthSample, f)
        db.query(HealthSample).filter(or_(col > 1e300, col < -1e300)).update({f: None}, synchronize_session=False)


def _m4_last_report(db: Session) -> None:
    """When the last report of a server came (new in 0.6.3), as far as it is known: with its last scan, or the last probe an agent sent."""
    from .models import Host

    for h in db.query(Host).filter(Host.last_report_at.is_(None)).all():
        agent = ((h.options or {}).get("access") or {}).get("mode") == "agent"
        h.last_report_at = max((t for t in (h.last_scan_at, h.last_probe_at if agent else None) if t), default=None)


MIGRATIONS: list[tuple[int, Callable[[Session], None]]] = [(1, _m1_baseline), (2, _m2_host_options), (3, _m3_finite_values), (4, _m4_last_report)]


def run(db: Session) -> int:
    from .models import Setting

    row = db.get(Setting, KEY)
    current = int(row.value) if row else 0
    for version, fn in MIGRATIONS:
        if version > current:
            log.info("applying migration %s (%s)", version, fn.__name__)
            fn(db)
            current = version
    if row is None:
        db.add(Setting(key=KEY, value=current))
    else:
        row.value = current
    return current
