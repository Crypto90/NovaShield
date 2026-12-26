# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Authentication: server-side sessions, API tokens, roles, login throttling, CSRF guard."""
from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
from threading import Lock

from cryptography.exceptions import InvalidTag
from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from .config import get_settings
from .crypto import KdfBusy, get_vault, new_token, token_hash, verify_password
from .db import get_db, session_scope
from .models import ApiToken, User, UserSession, utcnow
from .oidc import get_config as sso_config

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


FORWARD_HEADERS = ("x-forwarded-for", "x-real-ip", "forwarded", "x-forwarded-proto", "x-forwarded-host")


def _trusted(ip: str) -> bool:
    from .netutil import ip_obj

    addr = ip_obj(ip)
    return addr is not None and any(addr.version == n.version and addr in n for n in get_settings().trusted_proxies)


def peer_ip(request: Request) -> str:
    """The address of the TCP peer - the client itself, or the proxy in front of NovaShield."""
    from .netutil import clean_ip

    return clean_ip(request.client.host if request.client else "") or ""


def client_ip(request: Request) -> str:
    """The client's address: one single, canonical address - never a network, never text from an untrusted header.

    Proxy headers count only when the TCP peer is a trusted proxy (NOVASHIELD_TRUSTED_PROXIES); then the
    X-Forwarded-For chain is read from the right and the first hop that is not a trusted proxy is the client
    (values a client put at the left of the chain are never used)."""
    from .netutil import clean_ip

    peer = peer_ip(request)
    if not peer or not _trusted(peer):
        return peer
    fwd = ",".join(request.headers.getlist("x-forwarded-for"))  # some proxies append to the client's line, others add one of their own
    hops = [h.strip() for h in fwd.split(",")][-32:] if fwd else [h.strip() for h in request.headers.getlist("x-real-ip")[-1:]]
    ip = peer
    for hop in reversed(hops):
        c = clean_ip(hop)
        if c is None:
            break
        ip = c
        if not _trusted(c):
            break
    return ip


def is_local(request: Request) -> bool:
    """A request from this machine itself, not relayed by a proxy (local recovery)."""
    from .netutil import ip_obj

    addr = ip_obj(peer_ip(request))
    return bool(addr is not None and addr.is_loopback and not any(h in request.headers for h in FORWARD_HEADERS))


def request_scheme(request: Request) -> str:
    """https when the connection is TLS - directly or, from a trusted proxy, X-Forwarded-Proto: https."""
    if request.url.scheme == "https":
        return "https"
    if _trusted(peer_ip(request)) and request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower() == "https":
        return "https"
    return request.url.scheme


def proxied_untrusted(request: Request) -> bool:
    """Forwarding headers from a peer that is not configured as a trusted proxy (they are ignored)."""
    return any(h in request.headers for h in FORWARD_HEADERS) and not _trusted(peer_ip(request))


def address_groups(ip: str) -> list[str]:
    """What counts as one client for limits: an IPv4 address; for IPv6 the /64 a device gets its addresses from and,
    second, the /48 a provider hands to one customer (at most)."""
    import ipaddress

    from .netutil import ip_obj

    addr = ip_obj(ip)
    if addr is None or addr.version == 4:
        return [str(addr or ip)]
    return [str(ipaddress.ip_network((int(addr), n), strict=False)) for n in (64, 48)]


def same_client(a: str | None, b: str | None) -> bool:
    return bool(a and b and address_groups(a)[0] == address_groups(b)[0])


# The last address of every session, API token and agent that was accepted: (kind, which one) -> (address, when).
# The web server prefers them when its connections run out (webserver.Places).
_signed_in: dict[tuple[str, int], tuple[str, float]] = {}
SIGNED_IN_S = 86400


def note_signed_in(kind: str, which: int, ip: str) -> None:
    now = time.monotonic()
    if len(_signed_in) > 1000:
        for k, (_, t) in list(_signed_in.items()):
            if now - t > SIGNED_IN_S:
                _signed_in.pop(k, None)
    _signed_in[(kind, which)] = (ip, now)


def signed_in_addresses() -> set[str]:
    now = time.monotonic()
    return {ip for ip, t in list(_signed_in.values()) if now - t < SIGNED_IN_S}


# --------------------------------------------------------------------------- throttling


class LoginThrottle:
    """Failed sign-ins, counted per (account, address) pair, per address and per account (in memory).
    Address means one IPv4 address or one IPv6 /64 (address_groups).

    * account + address: exponential backoff after 5 failures - an attacker slows down only their own tries
    * address: backoff after 30 failures across all accounts (password spraying from one place), after 120 for an
      IPv6 /48
    * account: after 50 failures from anywhere within an hour only the network the account last signed in
      from may still try - a soft limit, so nobody can lock the owner out from where they usually work
    * at home all devices share one /64, and what the others do must not keep the owner out: in the network of the last
      sign-in only account + address counts, and a device or address the account signed in from before (own_client), an
      open session and a registered passkey have a counter of their own, wherever they are
    Every attempt is counted before the password is checked, so parallel requests cannot exceed the limits.
    """

    FREE = {"pair": 5, "ip": 30, "site": 120, "user": 50}
    MAX_KEYS = 50_000

    def __init__(self) -> None:
        self._fails: dict[str, list[float]] = defaultdict(list)
        self._lock = Lock()

    def _key_delay(self, key: str, now: float, free: int = 5) -> float:
        fails = [t for t in self._fails.get(key, []) if now - t < 3600]
        if fails:
            self._fails[key] = fails
        else:
            self._fails.pop(key, None)
        if len(fails) < free:
            return 0.0
        delay = min(2 ** (len(fails) - free) * 30, 3600)
        return max(0.0, fails[-1] + delay - now)

    def _prune(self, now: float) -> None:
        if len(self._fails) > self.MAX_KEYS:
            for k in [k for k, v in self._fails.items() if not v or now - v[-1] > 3600]:
                del self._fails[k]
            if len(self._fails) > self.MAX_KEYS:  # still too many: forget the oldest half
                for k in sorted(self._fails, key=lambda k: self._fails[k][-1])[: len(self._fails) // 2]:
                    del self._fails[k]

    def begin(self, user: str, ip: str, known_ip: bool = False, own: str = "") -> tuple[float, tuple]:
        """Before checking credentials: (seconds to wait, attempt). The attempt is already counted as a failure.
        `known_ip`: the network the account last signed in from. `own`: what the attempt is counted for in place of the
        network: something nobody else can use up."""
        now = time.time()
        net, *site = address_groups(ip)
        keys = [(f"pair:{user}|{own or net}", self.FREE["pair"]), (f"ip:{net}", self.FREE["ip"])]
        keys += [(f"site:{x}", self.FREE["site"]) for x in site]
        if user:
            keys.append((f"user:{user}", self.FREE["user"]))
        with self._lock:
            wait = max(self._key_delay(k, now, free) for k, free in keys
                       if k.startswith("pair:") or not (known_ip or own))
            if wait > 0:
                return wait, ()
            self._prune(now)
            for k, _ in keys:
                self._fails[k].append(now)
        return 0.0, (tuple(k for k, _ in keys), now)

    def success(self, attempt: tuple) -> None:
        """Credentials were right: the pair starts fresh, the attempt is taken back from the other counters."""
        if not attempt:
            return
        keys, stamp = attempt
        with self._lock:
            for k in keys:
                if k.startswith("pair:"):
                    self._fails.pop(k, None)
                elif stamp in self._fails.get(k, []):
                    self._fails[k].remove(stamp)

    def cancel(self, attempt: tuple) -> None:
        """Nothing was checked: the attempt does not count."""
        if not attempt:
            return
        keys, stamp = attempt
        with self._lock:
            for k in keys:
                if stamp in self._fails.get(k, []):
                    self._fails[k].remove(stamp)

    # simple counters (setup token, ...)
    def retry_after(self, *keys: str) -> float:
        now = time.time()
        with self._lock:
            return max((self._key_delay(k, now) for k in keys), default=0.0)

    def fail(self, *keys: str) -> None:
        now = time.time()
        with self._lock:
            self._prune(now)
            for k in keys:
                self._fails[k].append(now)

    def reset(self, *keys: str) -> None:
        with self._lock:
            for k in keys:
                self._fails.pop(k, None)

    def clear(self) -> None:
        with self._lock:
            self._fails.clear()


throttle = LoginThrottle()


DEVICE_DAYS = 365


def remember_device(resp: Response, user: User) -> None:
    """After a sign-in the browser gets an id, encrypted for this account. It opens nothing: it only says that this
    device was here before, whatever address it has today."""
    resp.set_cookie(f"ns_device_{user.id}", get_vault().encrypt(new_token(8), f"device:{user.username}"), httponly=True,
                    samesite="strict", secure=get_settings().cookie_secure, max_age=DEVICE_DAYS * 86400, path="/api/auth/login")


def own_client(db: Session, request: Request, user: User) -> str:
    """The device this account signed in with before (remember_device), or the very address of its last sign-in or of a
    session that is still there. "" when it is neither."""
    try:
        return "device " + get_vault().decrypt(request.cookies.get(f"ns_device_{user.id}", ""), f"device:{user.username}")
    except (ValueError, InvalidTag):
        pass
    ip = client_ip(request)
    known = user.last_login_ip == ip or db.query(UserSession.id).filter(UserSession.user_id == user.id, UserSession.ip == ip).first()
    return ip if ip and known else ""


def check_password(password: str, encoded: str, attempt: tuple) -> bool:
    """verify_password for a counted attempt: when NovaShield is too busy to check it, the attempt is taken back."""
    try:
        return verify_password(password, encoded)
    except KdfBusy:
        throttle.cancel(attempt)
        raise


# --------------------------------------------------------------------------- sessions


def create_session(db: Session, user: User, ip: str, user_agent: str) -> str:
    if user.role not in ROLE_LEVEL:  # the single sign-on provider has taken it back
        raise HTTPException(403, "this account has no NovaShield role any more - ask an admin")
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
_token_touched: dict[str, float] = {}
_touch_lock = Lock()


def _short_write(fn) -> None:
    """Run a small bookkeeping write in its own transaction, committed at once; never fail the request."""
    try:
        with session_scope() as db:
            fn(db)
    except Exception:  # noqa: BLE001 - bookkeeping only (e.g. the database is busy)
        pass


def _touch_token(token_id: int, token_hash: str) -> None:
    """Record when a token was last used - at most once a minute, in a separate short transaction."""
    now = time.monotonic()
    with _touch_lock:
        if now - _token_touched.get(token_hash, -1e9) < _TOKEN_TOUCH_SECONDS:  # not by id: SQLite gives ids out again
            return
        _token_touched[token_hash] = now
    _short_write(lambda db: db.query(ApiToken).filter(ApiToken.id == token_id).update({"last_used": utcnow()}))


def _from_session(db: Session, token: str) -> User | None:
    sess = db.query(UserSession).filter(UserSession.token_hash == token_hash(token)).first()
    if not sess:
        return None
    if sess.expires_at < utcnow():
        sid = sess.id
        _short_write(lambda w: w.query(UserSession).filter(UserSession.id == sid).delete())
        return None
    user = db.get(User, sess.user_id)
    return user if user is not None and user.role in ROLE_LEVEL else None


def _from_api_token(db: Session, token: str) -> tuple[User, ApiToken] | None:
    row = db.query(ApiToken).filter(ApiToken.token_hash == token_hash(token)).first()
    if not row or (row.expires_at is not None and row.expires_at < utcnow()):
        return None
    user = db.get(User, row.user_id)
    if user is None or user.role not in ROLE_LEVEL:
        return None
    _touch_token(row.id, row.token_hash)
    return user, row


def current_principal(request: Request, db: Session = Depends(get_db)) -> Principal:
    p = _principal(request, db)
    db.commit()  # nothing was written: the connection is free while the request waits for its turn
    return p


def _principal(request: Request, db: Session) -> Principal:
    ip = client_ip(request)
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        found = _from_api_token(db, auth[7:].strip())
        if not found:
            raise HTTPException(401, "invalid or expired API token")
        user, row = found
        note_signed_in("token", row.id, ip)
        if row.read_only and request.method not in SAFE_METHODS:
            raise HTTPException(403, "this API token is read-only")
        return Principal(user.id, user.username, "viewer" if row.read_only else user.role, "token", ip)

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
    note_signed_in("session", hash(token), ip)
    return Principal(user.id, user.username, user.role, "session", ip)


def session_principal(p: Principal = Depends(current_principal)) -> Principal:
    """For what belongs to the person, not to a script: passkeys, API tokens, 2FA, AI chats."""
    if p.via != "session":
        raise HTTPException(403, "API tokens cannot do this - sign in to the web interface")
    return p


STEP_UP_MINUTES = 10


def step_up(db: Session, request: Request, p: Principal, password: str | None) -> None:
    """Sensitive actions (users, roles, passwords, API tokens, passkeys, 2FA, single sign-on, backups with the vault
    key, where backups go and how many are kept, restore) need proof that the account owner is at the keyboard: the password - or, for
    single-sign-on accounts, a sign-in within the last few minutes. API tokens can never do them.
    Checks a password hash: async endpoints call it in a worker thread."""
    session_principal(p)
    user = db.get(User, p.user_id)
    if user is None:
        raise HTTPException(401, "not authenticated")
    if user.oidc_sub and not password:
        sess = db.query(UserSession).filter(UserSession.token_hash == token_hash(request.cookies.get(COOKIE_NAME) or "")).first()
        if sess and sess.created_at and sess.created_at >= utcnow() - timedelta(minutes=STEP_UP_MINUTES):
            return
        raise HTTPException(403, "please confirm it is you: sign out and sign in again, then repeat this within "
                                 f"{STEP_UP_MINUTES} minutes")
    # counted for the session: failed sign-ins of others do not matter here, and another address gives no new tries
    wait, attempt = throttle.begin("", p.ip, own=f"session {token_hash(request.cookies.get(COOKIE_NAME) or '')}")
    if wait > 0:
        raise HTTPException(429, f"too many wrong passwords - try again in {int(wait) + 1}s")
    if not password:
        throttle.cancel(attempt)
        raise HTTPException(400, "your password is needed to confirm this - if the page has no field for it, reload it with Ctrl+F5")
    if not check_password(password, user.password_hash, attempt):
        from .audit import audit_refused

        audit_refused(user.username, "confirm.failed", f"{request.method} {request.url.path}", "wrong password", ip=p.ip)
        raise HTTPException(400, "your password is wrong - it is needed to confirm this")
    throttle.success(attempt)


def recheck_session(db: Session, request: Request) -> None:
    """Right before something is written that gives access (a password, account, token, passkey, second factor). Checking a password
    takes a while, and meanwhile an admin may have reset the account: then the session is gone and nothing is written. The
    statement takes the write lock: a reset is saved before it, or removes what is written here."""
    mine = db.query(UserSession).filter(UserSession.token_hash == token_hash(request.cookies.get(COOKIE_NAME) or ""))
    if not mine.update({"expires_at": UserSession.expires_at}, synchronize_session=False):
        raise HTTPException(401, "session expired")


def revoke_access(db: Session, user_id: int, keep_session: str | None = None, factors: bool = False) -> None:
    """Sessions (except the current one) and API tokens of a user - after a password change or reset. `factors`:
    also 2FA and passkeys (an admin resetting a lost or compromised account)."""
    from .models import Passkey

    q = db.query(UserSession).filter(UserSession.user_id == user_id)
    if keep_session:
        q = q.filter(UserSession.token_hash != token_hash(keep_session))
    q.delete()
    db.query(ApiToken).filter(ApiToken.user_id == user_id).delete()
    if factors:
        u = db.get(User, user_id)
        if u is not None:
            u.totp_enabled, u.totp_secret_enc = False, None
        db.query(Passkey).filter(Passkey.user_id == user_id).delete()


# --------------------------------------------------------------------------- single sign-on accounts

SSO_DAYS = 30  # passkeys and API tokens of these accounts work this long without another sign-in at the provider


def sso_days(db: Session, user: User) -> int:
    """How many of these days are left. All of them while single sign-on is switched off: nobody can sign in that way then."""
    return SSO_DAYS - (utcnow() - user.last_sso).days if user.last_sso and sso_config(db)["enabled"] else SSO_DAYS


def only_admin(db: Session, user: User) -> bool:
    """No other admin gets in, neither with a password nor through a sign-in at the provider within SSO_DAYS. Such an account keeps its role
    and its passkeys whatever the provider says: a mistake there or in the settings must not close NovaShield for everybody. Without a date
    of the last single sign-on (accounts from before 0.6.4) the last sign-in counts."""
    others = db.query(User.id).filter(User.id != user.id, User.role == "admin",
                                      or_(User.oidc_sub.is_(None), func.coalesce(User.last_sso, User.last_login) > utcnow() - timedelta(days=SSO_DAYS)))
    return user.role == "admin" and others.first() is None


def require(role: str):
    def dep(p: Principal = Depends(current_principal)) -> Principal:
        if not p.has(role):
            raise HTTPException(403, f"requires role '{role}'")
        return p

    return dep


# --------------------------------------------------------------------------- API token lifetime

TOKEN_GRACE_DAYS = 30  # tokens from before 0.4 (no expiry) get this long before they stop working
TOKEN_REMIND_DAYS = 7


def token_housekeeping(db: Session, now=None) -> dict:
    """No token lives forever: give old tokens without an expiry date one, remind before any token expires."""
    from .audit import audit
    from .models import Setting
    from .notify import notify

    now = now or utcnow()
    legacy = db.query(ApiToken).filter(ApiToken.expires_at.is_(None)).all()
    until = now + timedelta(days=TOKEN_GRACE_DAYS)
    for t in legacy:
        t.expires_at = until
    if legacy:
        names = ", ".join(sorted(t.name for t in legacy))[:200]
        audit(db, "system", "token.expiry_set", names, f"{len(legacy)} token(s) without expiry now expire {until:%Y-%m-%d}")
        notify("token", "medium", f"{len(legacy)} API token(s) without an expiry date now expire on {until:%Y-%m-%d}",
               f"Tokens created before NovaShield 0.4 never expired ({names}). They keep working until {until:%Y-%m-%d}; "
               "create new tokens (Settings -> API tokens) and replace them before then.", dedup_key="token-legacy",
               link_path="/#/settings/tokens")
    row = db.get(Setting, "token_reminders")
    sent = dict(row.value) if row is not None and isinstance(row.value, dict) else {}
    users = {u.id: u.username for u in db.query(User).all()}
    soon = db.query(ApiToken).filter(ApiToken.expires_at.isnot(None), ApiToken.expires_at > now,
                                     ApiToken.expires_at <= now + timedelta(days=TOKEN_REMIND_DAYS)).all()
    reminded = 0
    for t in soon:
        mark = t.expires_at.strftime("%Y-%m-%dT%H:%M")
        if sent.get(str(t.id)) == mark:
            continue
        sent[str(t.id)] = mark
        reminded += 1
        days = max(0, (t.expires_at - now).days)
        notify("token", "low", f"API token '{t.name}' of {users.get(t.user_id, '?')} expires "
               + ("today" if days == 0 else f"in {days} day{'s' if days != 1 else ''}"),
               f"It stops working on {t.expires_at:%Y-%m-%d %H:%M} UTC. Create a new token (Settings -> API tokens) "
               "and replace it where it is used (Prometheus, scripts ...).", dedup_key=f"token-exp:{t.id}",
               link_path="/#/settings/tokens")
    live = {str(t.id) for t in db.query(ApiToken).all()}
    sent = {k: v for k, v in sent.items() if k in live}
    if row is None:
        db.add(Setting(key="token_reminders", value=sent))
    else:
        row.value = sent
    return {"expiry_set": len(legacy), "reminded": reminded}
