# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Setup, login, 2FA, users and API tokens."""
from __future__ import annotations

import hmac
import secrets
from datetime import timedelta

from cryptography.exceptions import InvalidTag
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..audit import audit, audit_refused
from ..auth import (COOKIE_NAME, Principal, address_groups, check_password, client_ip, create_session, current_principal,
                    destroy_session, own_client, recheck_session, remember_device, require, revoke_access, same_client,
                    session_principal, sso_days, step_up, throttle)
from ..config import get_settings
from ..crypto import (DUMMY_PASSWORD_HASH, get_vault, hash_password, new_token, new_totp_secret, password_problems,
                      token_hash, totp_uri, verify_totp)
from ..db import DbRoute, get_db
from ..models import ApiToken, User, UserSession, utcnow
from ..notify import notify
from .. import __version__
from .common import iso

router = APIRouter(prefix="/api", route_class=DbRoute)
SETUP_STATE: dict[str, str | None] = {"token": None}


class LoginIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    totp: str | None = Field(default=None, max_length=12)


class SetupIn(BaseModel):
    token: str = Field(max_length=128)
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.\-@]+$")
    password: str = Field(max_length=256)


def _set_cookie(resp: Response, token: str, user: User) -> None:
    resp.set_cookie(COOKIE_NAME, token, httponly=True, samesite="strict", secure=get_settings().cookie_secure,
                    max_age=get_settings().session_hours * 3600, path="/")
    remember_device(resp, user)


def _user_out(u: User) -> dict:
    return {"id": u.id, "username": u.username, "role": u.role, "totp_enabled": u.totp_enabled, "sso": bool(u.oidc_sub),
            "last_login": iso(u.last_login), "last_login_ip": u.last_login_ip, "created_at": iso(u.created_at)}


@router.get("/status")
def status(request: Request, db: Session = Depends(get_db)):
    from .. import SUPPORT_URL, updates

    st = get_settings()
    out = {"setup_required": db.query(User).count() == 0, "name": "NovaShield", "support_url": SUPPORT_URL,
           "license": "AGPL-3.0-or-later", "source_url": st.source_url, "demo": st.demo_mode, "sso": _sso_status(db)}
    try:  # the exact version and update state only for signed-in users (it helps to find outdated instances)
        current_principal(request, db)
    except HTTPException:
        return out
    from ..settings_store import get_setting

    out.update(version=__version__, update={k: updates.state.get(k) for k in ("latest", "available", "url", "error")},
               admin_networks_set=bool(get_setting(db, "admin_networks")))
    return out


def _sso_status(db: Session) -> dict:
    from .. import oidc

    cfg = oidc.get_config(db)
    return {"enabled": bool(cfg["enabled"]), "label": cfg["label"] or "Single sign-on"}


@router.post("/setup")
def setup(body: SetupIn, request: Request, response: Response, db: Session = Depends(get_db)):
    if db.query(User).count() > 0:
        raise HTTPException(409, "already set up")
    counter = f"setup:{address_groups(client_ip(request))[0]}"
    if throttle.retry_after(counter) > 0:
        raise HTTPException(429, "too many wrong setup tokens - wait a moment")
    expected = SETUP_STATE["token"] or ""
    if not expected or not hmac.compare_digest(body.token.strip(), expected):
        throttle.fail(counter)
        raise HTTPException(403, "invalid setup token - it is in the file setup-token.txt of the data folder (docker exec novashield cat /data/setup-token.txt)")
    problems = password_problems(body.password)
    if problems:
        raise HTTPException(400, "password needs " + ", ".join(problems))
    user = User(username=body.username, password_hash=hash_password(body.password), role="admin",
                last_login=utcnow(), last_login_ip=client_ip(request))
    db.add(user)
    db.flush()
    _set_cookie(response, create_session(db, user, client_ip(request), request.headers.get("user-agent", "")), user)
    audit(db, user.username, "setup.admin_created", user.username, ip=client_ip(request))
    SETUP_STATE["token"] = None
    try:
        (get_settings().data_dir / "setup-token.txt").unlink()
    except OSError:
        pass
    return _user_out(user)


@router.post("/auth/login")
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = client_ip(request)
    user = db.query(User).filter(User.username == body.username).first()
    known = bool(user and same_client(user.last_login_ip, ip))
    own = own_client(db, request, user) if user else ""
    db.commit()  # only read so far: no database connection is held while the password is checked
    wait, attempt = throttle.begin(body.username.lower()[:64], ip, known, own)  # counted before the password is checked
    if wait > 0:
        raise HTTPException(429, f"too many failed logins - try again in {int(wait) + 1}s")
    ok = check_password(body.password, user.password_hash if user else DUMMY_PASSWORD_HASH, attempt)
    if not user or not ok:
        # only names of accounts: people type their password into the wrong field
        audit_refused(user.username if user else "?", "login.failed", user.username if user else "unknown account", ip=ip)
        raise HTTPException(401, "invalid username or password")
    seen = {"last_login": utcnow(), "last_login_ip": ip}
    if user.totp_enabled:
        if not body.totp:
            raise HTTPException(401, "totp_required")
        try:
            secret = get_vault().decrypt(user.totp_secret_enc, "totp")
        except (InvalidTag, ValueError) as exc:
            raise HTTPException(503, "the 2FA code cannot be checked: NovaShield runs with another vault key than before - start it with the "
                                     "NOVASHIELD_SECRET_KEY it had (its log says more)") from exc
        counter = verify_totp(secret, body.totp, user.totp_last_counter)
        if counter is None:
            audit_refused(user.username, "login.totp_failed", user.username, "right password, wrong 2FA code", ip=ip)
            raise HTTPException(401, "invalid 2FA code")
        seen["totp_last_counter"] = counter
    throttle.success(attempt)
    # a password that was changed while it was checked opens no session (the write lock: a reset is saved before this, or ends it)
    if not db.query(User).filter(User.id == user.id, User.password_hash == user.password_hash).update(seen):
        raise HTTPException(401, "invalid username or password")
    _set_cookie(response, create_session(db, user, ip, request.headers.get("user-agent", "")), user)
    audit(db, user.username, "login.success", user.username, ip=ip)
    return _user_out(user)


@router.post("/auth/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    token = request.cookies.get(COOKIE_NAME)
    if token:
        destroy_session(db, token)
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"ok": True}


@router.get("/auth/me")
def me(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    return _user_out(db.get(User, p.user_id))


class PasswordIn(BaseModel):
    current: str = Field(max_length=256)
    new: str = Field(max_length=256)


@router.post("/auth/password")
def change_password(body: PasswordIn, request: Request, p: Principal = Depends(session_principal), db: Session = Depends(get_db)):
    if not body.current:  # a recent single sign-on is not enough here: it must not turn into a password of its own
        raise HTTPException(400, "your current password is needed")
    step_up(db, request, p, body.current)
    problems = password_problems(body.new)
    if problems:
        raise HTTPException(400, "password needs " + ", ".join(problems))
    user, new = db.get(User, p.user_id), hash_password(body.new)
    recheck_session(db, request)
    user.password_hash = new
    revoke_access(db, user.id, keep_session=request.cookies.get(COOKIE_NAME))
    audit(db, p.username, "user.password_changed", p.username, "other sessions and all API tokens revoked", ip=p.ip)
    return {"ok": True}


@router.post("/auth/totp/setup")
def totp_setup(p: Principal = Depends(session_principal), db: Session = Depends(get_db)):
    user = db.get(User, p.user_id)
    if user.totp_enabled:
        raise HTTPException(400, "2FA already enabled")
    secret = new_totp_secret()
    user.totp_secret_enc = get_vault().encrypt(secret, "totp")
    return {"secret": secret, "uri": totp_uri(secret, user.username)}


class CodeIn(BaseModel):
    code: str = Field(max_length=12)
    password: str | None = Field(default=None, max_length=256)


@router.post("/auth/totp/enable")
def totp_enable(body: CodeIn, request: Request, p: Principal = Depends(session_principal), db: Session = Depends(get_db)):
    step_up(db, request, p, body.password)
    user = db.get(User, p.user_id)
    if not user.totp_secret_enc:
        raise HTTPException(400, "run setup first")
    counter = verify_totp(get_vault().decrypt(user.totp_secret_enc, "totp"), body.code)
    if counter is None:
        raise HTTPException(400, "invalid code - check the clock of your phone")
    recheck_session(db, request)
    user.totp_enabled, user.totp_last_counter = True, counter
    audit(db, p.username, "user.totp_enabled", p.username, ip=p.ip)
    return {"ok": True}


class PasswordConfirm(BaseModel):
    password: str | None = Field(default=None, max_length=256)


@router.post("/auth/totp/disable")
def totp_disable(body: PasswordConfirm, request: Request, p: Principal = Depends(session_principal), db: Session = Depends(get_db)):
    step_up(db, request, p, body.password)
    user = db.get(User, p.user_id)
    user.totp_enabled, user.totp_secret_enc = False, None
    audit(db, p.username, "user.totp_disabled", p.username, ip=p.ip)
    return {"ok": True}


# --------------------------------------------------------------------------- users (admin)


class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.\-@]+$")
    password: str = Field(max_length=256)
    role: str = Field(pattern="^(admin|operator|viewer)$")
    confirm_password: str | None = Field(default=None, max_length=256)  # the admin's own password


class UserPatch(BaseModel):
    role: str | None = Field(default=None, pattern="^(admin|operator|viewer)$")
    password: str | None = Field(default=None, max_length=256)
    reset_factors: bool = False  # lost or compromised account: 2FA, passkeys, sessions and API tokens are removed
    confirm_password: str | None = Field(default=None, max_length=256)


class UserDelete(BaseModel):
    confirm_password: str | None = Field(default=None, max_length=256)


def account_notice(title: str, by: str) -> None:
    """The other admins learn that somebody got (or got back) access to NovaShield. Every time, also within the pause
    between equal messages: each of these changes needs a password or a sign-in."""
    notify("account", "medium", f"NovaShield account: {title}", f"Done by {by}. If this was not expected, check "
           "Settings -> Users and the audit log.", dedup_key=f"ns-user:{secrets.token_hex(8)}", link_path="/#/settings/users")


@router.get("/users")
def list_users(p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    return [_user_out(u) for u in db.query(User).order_by(User.id).all()]


@router.post("/users")
def create_user(body: UserIn, request: Request, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    step_up(db, request, p, body.confirm_password)
    if db.query(User).filter(User.username == body.username).first():
        raise HTTPException(409, "username exists")
    problems = password_problems(body.password)
    if problems:
        raise HTTPException(400, "password needs " + ", ".join(problems))
    u = User(username=body.username, password_hash=hash_password(body.password), role=body.role)
    recheck_session(db, request)
    db.add(u)
    db.flush()
    audit(db, p.username, "user.created", u.username, f"role={u.role}", ip=p.ip)
    db.commit()
    if u.role == "admin":
        account_notice(f"new administrator '{u.username}'", p.username)
    return _user_out(u)


@router.patch("/users/{uid}")
def update_user(uid: int, body: UserPatch, request: Request, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    step_up(db, request, p, body.confirm_password)
    u = db.get(User, uid)
    if not u:
        raise HTTPException(404, "not found")
    if u.id == p.user_id and (body.password or body.reset_factors):
        raise HTTPException(400, "change your own password and second factors under Settings -> My account & 2FA")
    done, notices = [], []
    if body.role and body.role != u.role:
        if u.role == "admin" and db.query(User).filter(User.role == "admin").count() <= 1:
            raise HTTPException(400, "cannot demote the last admin")
        done.append(f"role {u.role} -> {body.role}")
        u.role = body.role
        if u.role == "admin":
            notices.append(f"'{u.username}' is an administrator now")
    if body.password:
        problems = password_problems(body.password)
        if problems:
            raise HTTPException(400, "password needs " + ", ".join(problems))
        u.password_hash = hash_password(body.password)
        revoke_access(db, u.id)
        done.append("new password, sessions and API tokens removed")
        notices.append(f"new password set for '{u.username}'")
    if body.reset_factors:
        revoke_access(db, u.id, factors=True)
        audit(db, p.username, "user.factors_reset", u.username, "2FA, passkeys, sessions and API tokens removed", ip=p.ip)
        notices.append(f"second factors of '{u.username}' removed")
    recheck_session(db, request)
    audit(db, p.username, "user.updated", u.username, ", ".join(done) or f"role={u.role}", ip=p.ip)
    db.commit()
    for title in notices:
        account_notice(title, p.username)
    return _user_out(u)


@router.delete("/users/{uid}")
def delete_user(uid: int, request: Request, body: UserDelete | None = None, p: Principal = Depends(require("admin")),
                db: Session = Depends(get_db)):
    step_up(db, request, p, body.confirm_password if body else None)
    u = db.get(User, uid)
    if not u:
        raise HTTPException(404, "not found")
    if u.id == p.user_id:
        raise HTTPException(400, "you cannot delete yourself")
    db.delete(u)
    audit(db, p.username, "user.deleted", u.username, ip=p.ip)
    return {"ok": True}


# --------------------------------------------------------------------------- API tokens


class TokenIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    days: int = Field(default=90, ge=1, le=730)  # tokens always expire
    read_only: bool = False
    password: str | None = Field(default=None, max_length=256)


@router.get("/tokens")
def list_tokens(p: Principal = Depends(session_principal), db: Session = Depends(get_db)):
    return [{"id": t.id, "name": t.name, "prefix": t.prefix, "created_at": iso(t.created_at), "last_used": iso(t.last_used),
             "expires_at": iso(t.expires_at), "read_only": bool(t.read_only)}
            for t in db.query(ApiToken).filter(ApiToken.user_id == p.user_id).all()]


@router.post("/tokens")
def create_token(body: TokenIn, request: Request, p: Principal = Depends(session_principal), db: Session = Depends(get_db)):
    step_up(db, request, p, body.password)  # API tokens cannot create tokens; a borrowed session alone cannot either
    user = db.get(User, p.user_id)
    days = min(body.days, max(1, sso_days(db, user))) if user.oidc_sub else body.days  # the provider is asked again at least monthly
    recheck_session(db, request)
    raw = "ns_" + new_token(30)
    db.add(ApiToken(user_id=p.user_id, name=body.name, token_hash=token_hash(raw), prefix=raw[:10],
                    expires_at=utcnow() + timedelta(days=days), read_only=body.read_only))
    audit(db, p.username, "token.created", body.name, f"{days} days" + (", read-only" if body.read_only else ""), ip=p.ip)
    return {"token": raw, "note": f"Shown only once. Use as 'Authorization: Bearer <token>'. Valid for {days} days with "
                                  + ("read-only (viewer) permissions." if body.read_only else "your role's permissions. It cannot "
                                     "change accounts or sign-in settings, use API tokens, passkeys or AI chats, or do anything that "
                                     "asks for your password.")}


@router.delete("/tokens/{tid}")
def delete_token(tid: int, p: Principal = Depends(session_principal), db: Session = Depends(get_db)):
    t = db.get(ApiToken, tid)
    if not t or t.user_id != p.user_id:
        raise HTTPException(404, "not found")
    db.delete(t)
    audit(db, p.username, "token.deleted", t.name, ip=p.ip)
    return {"ok": True}


def ensure_setup_token(db: Session) -> str | None:
    """Generate a one-time setup token when no user exists (stored in the data folder, the log only names the file)."""
    if db.query(User).count() > 0:
        return None
    path = get_settings().data_dir / "setup-token.txt"
    token = path.read_text().strip() if path.exists() else secrets.token_urlsafe(18)
    path.touch(mode=0o600)
    path.write_text(token)
    SETUP_STATE["token"] = token
    return token
