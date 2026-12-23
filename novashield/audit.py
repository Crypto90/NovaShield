# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Append-only audit trail of security-relevant actions (only the entry that counts refused attempts is updated)."""
from __future__ import annotations

import logging
import re
import threading
import time
from typing import Any

from sqlalchemy.orm import Session

from .models import AuditLog

log = logging.getLogger("novashield.audit")


def _log(actor: str, action: str, target: str, detail: str, ip: str) -> None:
    text = f"audit actor={actor} action={action} target={target} {detail}" + (f" ip={ip}" if ip else "")
    log.info("%s", re.sub(r"[\x00-\x1f\x7f]+", " ", text))  # always one line


def _entry(actor: str, action: str, target: str, detail: str, ip: str) -> AuditLog:
    return AuditLog(actor=actor or "system", action=action, target=target[:255], detail=detail, ip=ip or "")


def audit(db: Session, actor: str, action: str, target: str = "", detail: str = "", ip: str = "") -> None:
    db.add(_entry(actor, action, target, detail, ip))
    _log(actor, action, target, detail, ip)


# Refused sign-ins and confirmations. The request ends with an error and its transaction is rolled back, so they
# are written on their own. Anybody can cause them and entries are kept for a year or more, so within an hour each kind
# (wrong passwords: each account) gets a number of entries of its own, and one more entry that counts the rest.
# A wrong second factor after the right password and a wrong confirmation in a session are always written: the limits
# for them (auth.LoginThrottle) keep them few.
REFUSED = ("login.failed", "login.totp_failed", "login.passkey_failed", "login.sso_failed", "login.sso_denied", "confirm.failed")
ALWAYS = ("login.totp_failed", "confirm.failed")
PER_ADDRESS, PER_KIND = 5, 50
_refused: dict[tuple[str, str], dict[str, Any]] = {}
_refused_hour = 0
_refused_lock = threading.Lock()
_count_lock = threading.Lock()  # the entry with the count is written by one thread at a time


def audit_refused(actor: str, action: str, target: str = "", detail: str = "", ip: str = "") -> None:
    """Record a refused sign-in or confirmation at once, in a transaction of its own. `actor`: an existing account,
    a name the single sign-on provider confirmed, or "?"."""
    from .auth import address_groups
    from .db import session_scope

    global _refused_hour
    _log(actor, action, target, detail, ip)
    group, per_account = address_groups(ip)[0], action == "login.failed"
    with _refused_lock:
        hour = int(time.time() // 3600)
        if hour != _refused_hour:
            _refused.clear()
            _refused_hour = hour
        n = _refused.setdefault((action, actor if per_account else ""), {"by": {}, "more": 0, "written": 0, "row": None})
        single = action in ALWAYS or (sum(n["by"].values()) < PER_KIND and n["by"].get(group, 0) < PER_ADDRESS)
        if single:
            n["by"][group] = n["by"].get(group, 0) + 1
        else:
            n["more"] += 1
        mine = n["more"]
    try:
        if single:
            with session_scope() as db:
                db.add(_entry(actor, action, target, detail, ip))
            return
        with _count_lock, session_scope() as db:
            if n["written"] >= mine:  # while this one waited another one wrote a newer count
                return
            more = n["more"]
            row = db.get(AuditLog, n["row"]) if n["row"] else None
            if row is None:
                row = _entry(actor if per_account else "?", action, target if per_account else "", "", ip)
                db.add(row)
            row.ip = ip or ""
            row.detail = f"{more} more refused in this hour, the last at {time.strftime('%H:%M', time.gmtime())} UTC from {ip or '?'}"
            db.flush()
            n["row"], n["written"] = row.id, more
    except Exception:  # noqa: BLE001 - the answer to the client does not depend on it
        log.exception("audit entry %s could not be written", action)
