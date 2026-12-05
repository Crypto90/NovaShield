# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Versioned data migrations. New columns are added automatically (db._add_missing_columns);
anything that changes existing data goes here as an ordered, idempotent step."""
from __future__ import annotations

import logging
from typing import Callable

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


MIGRATIONS: list[tuple[int, Callable[[Session], None]]] = [(1, _m1_baseline), (2, _m2_host_options)]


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
