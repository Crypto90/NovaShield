# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Append-only audit trail of security-relevant actions."""
from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from .models import AuditLog

log = logging.getLogger("novashield.audit")


def audit(db: Session, actor: str, action: str, target: str = "", detail: str = "", ip: str = "") -> None:
    db.add(AuditLog(actor=actor or "system", action=action, target=target[:255], detail=detail, ip=ip or ""))
    log.info("audit actor=%s action=%s target=%s %s", actor, action, target, detail)
