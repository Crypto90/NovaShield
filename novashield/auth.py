# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Authentication: server-side sessions, API tokens, roles, login throttling, CSRF guard."""
from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
from threading import Lock

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from .config import get_settings
from .crypto import new_token, token_hash
from .db import get_db, session_scope
from .models import ApiToken, User, UserSession, utcnow

COOKIE_NAME = "ns_session"
CSRF_HEADER = "x-novashield"
ROLE_LEVEL = {"viewer": 1, "operator": 2, "admin": 3}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass
class Principal:
    user_id: int
    username: str
    role: str
    via: str  # session | token
    ip: str

    def has(self, role: str) -> bool:
        return ROLE_LEVEL.get(self.role, 0) >= ROLE_LEVEL[role]


def client_ip(request: Request) -> str:
    if get_settings().trust_proxy_headers:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[0].strip()
        real = request.headers.get("x-real-ip")
        if real:
            return real.strip()
    return request.client.host if request.client else ""


# --------------------------------------------------------------------------- throttling


class LoginThrottle:
    """Exponential backoff per username and per source IP (in memory)."""

    def __init__(self) -> None:
        self._fails: dict[str, list[float]] = defaultdict(list)
        self._lock = Lock()

    def _key_delay(self, key: str, now: float) -> float:
        fails = [t for t in self._fails.get(key, []) if now - t < 3600]
        self._fails[key] = fails
        if len(fails) < 5:
            return 0.0
        delay = min(2 ** (len(fails) - 5) * 30, 3600)
        return max(0.0, fails[-1] + delay - now)

    def retry_after(self, *keys: str) -> float:
        now = time.time()
        with self._lock:
            return max((self._key_delay(k, now) for k in keys), default=0.0)

    def fail(self, *keys: str) -> None:
        now = time.time()
        with self._lock:
            for k in keys:
                self._fails[k].append(now)

    def reset(self, *keys: str) -> None:
        with self._lock:
            for k in keys:
                self._fails.pop(k, None)


throttle = LoginThrottle()


# --------------------------------------------------------------------------- sessions


def create_session(db: Session, user: User, ip: str, user_agent: str) -> str:
    token = new_token()
    db.add(
        UserSession(
            token_hash=token_hash(token),
            user_id=user.id,
            expires_at=utcnow() + timedelta(hours=get_settings().session_hours),
            ip=ip,
            user_agent=(user_agent or "")[:255],
        )
    )
    return token


def destroy_session(db: Session, token: str) -> None:
    db.query(UserSession).filter(UserSession.token_hash == token_hash(token)).delete()


# Authentication only READS the request's session. A write there (e.g. a token's last_used) would keep
# SQLite's write lock for the whole request - and endpoints that await SSH or HTTP calls while background
# code writes through its own session would then wait for a lock held by their own request.
_TOKEN_TOUCH_SECONDS = 60
_token_touched: dict[int, float] = {}
_touch_lock = Lock()


def _short_write(fn) -> None:
    """Run a small bookkeeping write in its own transaction, committed at once; never fail the request."""
    try:
        with session_scope() as db:
            fn(db)
    except Exception:  # noqa: BLE001 - bookkeeping only (e.g. the database is busy)
        pass


def _touch_token(token_id: int) -> None:
    """Record when a token was last used - at most once a minute, in a separate short transaction."""
    now = time.monotonic()
    with _touch_lock:
        if now - _token_touched.get(token_id, -1e9) < _TOKEN_TOUCH_SECONDS:
            return
        _token_touched[token_id] = now
    _short_write(lambda db: db.query(ApiToken).filter(ApiToken.id == token_id).update({"last_used": utcnow()}))


def _from_session(db: Session, token: str) -> User | None:
    sess = db.query(UserSession).filter(UserSession.token_hash == token_hash(token)).first()
    if not sess:
        return None
    if sess.expires_at < utcnow():
        sid = sess.id
        _short_write(lambda w: w.query(UserSession).filter(UserSession.id == sid).delete())
        return None
    return db.get(User, sess.user_id)


def _from_api_token(db: Session, token: str) -> User | None:
    row = db.query(ApiToken).filter(ApiToken.token_hash == token_hash(token)).first()
    if not row:
        return None
    user = db.get(User, row.user_id)
    _touch_token(row.id)
    return user


def current_principal(request: Request, db: Session = Depends(get_db)) -> Principal:
    ip = client_ip(request)
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        user = _from_api_token(db, auth[7:].strip())
        if not user:
            raise HTTPException(401, "invalid API token")
        return Principal(user.id, user.username, user.role, "token", ip)

    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise HTTPException(401, "not authenticated")
    user = _from_session(db, token)
    if not user:
        raise HTTPException(401, "session expired")
    # CSRF defence in depth (cookies are SameSite=Strict as well): browsers cannot
    # send this custom header cross-origin without a CORS preflight we never allow.
    if request.method not in SAFE_METHODS and request.headers.get(CSRF_HEADER) != "1":
        raise HTTPException(403, "missing CSRF header")
    return Principal(user.id, user.username, user.role, "session", ip)


def require(role: str):
    def dep(p: Principal = Depends(current_principal)) -> Principal:
        if not p.has(role):
            raise HTTPException(403, f"requires role '{role}'")
        return p

    return dep
