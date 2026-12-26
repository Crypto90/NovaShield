# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Passkey (WebAuthn) and OpenID Connect sign-in."""
from __future__ import annotations

import html
import logging
import secrets
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .. import oidc, webauthn
from ..audit import audit, audit_refused
from ..config import get_settings
from ..auth import (ROLE_LEVEL, SSO_DAYS, Principal, client_ip, create_session, only_admin, recheck_session, require,
                    session_principal, sso_days, step_up, throttle)
from ..crypto import hash_password
from ..db import DbRoute, get_db
from ..models import Passkey, User, utcnow
from ..settings_store import get_setting
from .auth_routes import _set_cookie, _user_out, account_notice
from .common import iso

router = APIRouter(prefix="/api", route_class=DbRoute)
log = logging.getLogger("novashield.sso")
OIDC_COOKIE = "ns_oidc"


def _origin(request: Request) -> str:
    return request.headers.get("origin", "")


def _login(db: Session, user: User, request: Request, response: Response, method: str) -> None:
    ip = client_ip(request)
    user.last_login, user.last_login_ip = utcnow(), ip
    _set_cookie(response, create_session(db, user, ip, request.headers.get("user-agent", "")), user)
    audit(db, user.username, "login.success", user.username, method, ip=ip)


# =========================================================================== passkeys

class PasskeyFinishIn(BaseModel):
    challenge_id: str = Field(max_length=64)
    credential: dict[str, Any]
    name: str = Field(default="Passkey", max_length=64)


@router.get("/auth/passkeys")
def list_passkeys(p: Principal = Depends(session_principal), db: Session = Depends(get_db)):
    return [{"id": k.id, "name": k.name, "rp_id": k.rp_id, "backed_up": k.backed_up, "created_at": iso(k.created_at),
             "last_used": iso(k.last_used)} for k in db.query(Passkey).filter(Passkey.user_id == p.user_id).order_by(Passkey.id)]


class ConfirmIn(BaseModel):
    password: str | None = Field(default=None, max_length=256)


@router.post("/auth/passkeys/register/begin")
def passkey_register_begin(request: Request, body: ConfirmIn | None = None, p: Principal = Depends(session_principal),
                           db: Session = Depends(get_db)):
    step_up(db, request, p, body.password if body else None)  # a borrowed session cannot add a passkey for later
    try:
        rp_id = webauthn.rp_from_origin(_origin(request))
    except webauthn.WebAuthnError as exc:
        raise HTTPException(400, str(exc)) from exc
    user = db.get(User, p.user_id)
    if not user.webauthn_handle:
        user.webauthn_handle = webauthn.b64u(secrets.token_bytes(32))
    cid, challenge = webauthn.challenges.new(kind="register", user_id=user.id, rp_id=rp_id, origin=_origin(request))
    existing = db.query(Passkey).filter(Passkey.user_id == user.id).all()
    return {"challenge_id": cid, "publicKey": {
        "challenge": webauthn.b64u(challenge), "rp": {"id": rp_id, "name": "NovaShield"},
        "user": {"id": user.webauthn_handle, "name": user.username, "displayName": user.username},
        "pubKeyCredParams": [{"type": "public-key", "alg": a} for a in webauthn.ALGS],
        "authenticatorSelection": {"residentKey": "required", "requireResidentKey": True, "userVerification": "required"},
        "excludeCredentials": [{"type": "public-key", "id": k.credential_id} for k in existing],
        "attestation": "none", "timeout": 120000}}


@router.post("/auth/passkeys/register/finish")
def passkey_register_finish(body: PasskeyFinishIn, request: Request, p: Principal = Depends(session_principal),
                            db: Session = Depends(get_db)):
    try:
        ch = webauthn.challenges.take(body.challenge_id)
        if ch["kind"] != "register" or ch["user_id"] != p.user_id or ch["origin"] != _origin(request):
            raise webauthn.WebAuthnError("challenge does not belong to this request")
        res = webauthn.verify_registration(body.credential, ch["challenge"], ch["origin"], ch["rp_id"])
    except webauthn.WebAuthnError as exc:
        raise HTTPException(400, f"passkey not accepted: {exc}") from exc
    if db.query(Passkey).filter(Passkey.credential_id == res["credential_id"]).first():
        raise HTTPException(409, "this passkey is already registered")
    recheck_session(db, request)
    db.add(Passkey(user_id=p.user_id, credential_id=res["credential_id"], public_key=res["public_key"], sign_count=res["sign_count"],
                   name=body.name.strip() or "Passkey", rp_id=ch["rp_id"], backed_up=res["backed_up"]))
    audit(db, p.username, "passkey.added", body.name, ch["rp_id"], ip=p.ip)
    return {"ok": True}


@router.delete("/auth/passkeys/{kid}")
def delete_passkey(kid: int, request: Request, body: ConfirmIn | None = None, p: Principal = Depends(session_principal),
                   db: Session = Depends(get_db)):
    step_up(db, request, p, body.password if body else None)
    k = db.get(Passkey, kid)
    if not k or k.user_id != p.user_id:
        raise HTTPException(404, "not found")
    db.delete(k)
    audit(db, p.username, "passkey.removed", k.name, ip=p.ip)
    return {"ok": True}


@router.post("/auth/passkey/login/begin")
def passkey_login_begin(request: Request):
    try:
        rp_id = webauthn.rp_from_origin(_origin(request))
    except webauthn.WebAuthnError as exc:
        raise HTTPException(400, str(exc)) from exc
    cid, challenge = webauthn.challenges.new(kind="login", rp_id=rp_id, origin=_origin(request))
    return {"challenge_id": cid, "publicKey": {"challenge": webauthn.b64u(challenge), "rpId": rp_id,
                                                "userVerification": "required", "allowCredentials": [], "timeout": 120000}}


class PasskeyLoginIn(BaseModel):
    challenge_id: str = Field(max_length=64)
    credential: dict[str, Any]


@router.post("/auth/passkey/login/finish")
def passkey_login_finish(body: PasskeyLoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = client_ip(request)
    cred_id = str(body.credential.get("rawId") or body.credential.get("id") or "")
    k = db.query(Passkey).filter(Passkey.credential_id == cred_id).first()
    # a passkey that exists has its own counter: only its owner's devices know the id
    wait, attempt = throttle.begin("", ip, own=f"passkey {cred_id}" if k is not None else "")
    if wait > 0:
        raise HTTPException(429, f"too many failed logins - try again in {int(wait) + 1}s")
    try:
        ch = webauthn.challenges.take(body.challenge_id)
        if ch["kind"] != "login" or ch["origin"] != _origin(request):
            raise webauthn.WebAuthnError("challenge does not belong to this request")
        if k is None or k.rp_id != ch["rp_id"]:
            raise webauthn.WebAuthnError("unknown passkey")
        user = db.get(User, k.user_id)
        handle = (body.credential.get("response") or {}).get("userHandle")
        if handle and user.webauthn_handle and handle != user.webauthn_handle:
            raise webauthn.WebAuthnError("passkey does not belong to this user")
        k.sign_count = webauthn.verify_assertion(body.credential, ch["challenge"], ch["origin"], ch["rp_id"], k.public_key, k.sign_count)
        k.last_used = utcnow()
    except webauthn.WebAuthnError as exc:
        audit_refused("?", "login.passkey_failed", str(exc)[:100], ip=ip)
        raise HTTPException(401, f"passkey sign-in failed: {exc}") from exc
    throttle.success(attempt)
    if user.oidc_sub:  # the provider has the last word about this account, so it is asked from time to time
        if sso_days(db, user) <= 0 and not only_admin(db, user):
            db.rollback()  # the audit entry is written on its own
            audit_refused(user.username, "login.passkey_failed", user.username, f"no single sign-on for {SSO_DAYS} days", ip=ip)
            raise HTTPException(403, f"your last single sign-on was {SSO_DAYS} or more days ago: sign in that way once, then this passkey "
                                     "works again - or ask an admin for an account with a password")
        user.last_sso = user.last_sso or utcnow()  # not known from before 0.6.4: the days count from now on
    _login(db, user, request, response, f"passkey {k.name}")
    db.commit()
    return _user_out(user)


# =========================================================================== OpenID Connect

def _redirect_uri(request: Request, db: Session) -> str:
    base = (get_setting(db, "public_url") or "").rstrip("/") or str(request.base_url).rstrip("/")
    return f"{base}/api/auth/oidc/callback"


def _bounce(target: str) -> HTMLResponse:
    """Navigate via meta refresh (no script needed): the follow-up request is same-site, so the
    SameSite=Strict session cookie set on this response is sent with it."""
    page = (f'<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url={html.escape(target)}">'
            f'<title>NovaShield</title><p>Continue to <a href="{html.escape(target)}">NovaShield</a></p>')
    return HTMLResponse(page)


@router.get("/auth/oidc/start")
async def oidc_start(request: Request, db: Session = Depends(get_db)):
    cfg = oidc.get_config(db)
    if not cfg["enabled"]:
        raise HTTPException(404, "single sign-on is not enabled")
    browser, redirect_uri = secrets.token_urlsafe(24), _redirect_uri(request, db)
    db.commit()  # only read so far: no database connection is held while the provider is asked
    try:
        url = await oidc.begin(cfg, redirect_uri, browser)
    except (oidc.OIDCError, Exception) as exc:  # noqa: BLE001
        log.warning("single sign-on could not start: %s", exc)
        return _bounce("/?sso_error=start")
    page = _bounce(url)
    # the provider sends the browser back with a top-level GET: SameSite=Lax cookies come along, other sites' links don't help
    page.set_cookie(OIDC_COOKIE, browser, max_age=600, httponly=True, samesite="lax", secure=get_settings().cookie_secure,
                    path="/api/auth/oidc")
    return page


@router.get("/auth/oidc/callback")
async def oidc_callback(request: Request, code: str = "", state: str = "", error: str = "", db: Session = Depends(get_db)):
    """The provider decides who gets in: nothing is guessed here, so refused answers have no part in the sign-in limits,
    which passkeys and other people at the same address share. The provider is asked only when this browser started the
    sign-in (oidc.finish)."""
    cfg = oidc.get_config(db)
    db.commit()
    ip = client_ip(request)
    if not cfg["enabled"]:
        raise HTTPException(404, "single sign-on is not enabled")

    async def refused(who: str, action: str, detail: str, code: str) -> HTMLResponse:
        await run_in_threadpool(audit_refused, who, action, detail, ip=ip)
        return _bounce(f"/?sso_error={code}")

    if error:  # only fixed codes reach the login page - never text from the provider or the URL
        return await refused("?", "login.sso_failed", f"provider: {error[:100]}", "provider")
    try:
        claims = await oidc.finish(cfg, code, state, request.cookies.get(OIDC_COOKIE, ""))
    except oidc.OIDCError as exc:
        return await refused("?", "login.sso_failed", str(exc)[:200], "verify")
    except httpx.HTTPError as exc:
        log.warning("single sign-on: the provider did not answer: %s", exc)
        return _bounce("/?sso_error=start")
    new_admin = False
    sub = f"{cfg['issuer']}|{claims.get('sub')}"
    user = db.query(User).filter(User.oidc_sub == sub).first()
    role = oidc.map_role(cfg, claims, user.role if user is not None and user.role in ROLE_LEVEL else None)
    keep = user is not None and role != "admin" and only_admin(db, user)
    if role is None:
        if user is not None and user.role in ROLE_LEVEL and not keep:  # its sessions, API tokens and passkeys count again when it gets a role
            audit(db, "sso", "user.role_synced", user.username, f"{user.role} -> none", ip=ip)
            user.role = "none"
            db.commit()
        return await refused(oidc.username_for(claims), "login.sso_denied", "no NovaShield role for this account"
                             + (" - it stays admin, no other admin could sign in" if keep else "") + oidc.unverified(cfg, claims), "no_role")
    if user is None:
        if not cfg["auto_create"]:
            return await refused(oidc.username_for(claims), "login.sso_denied", "account not provisioned", "not_linked")
        name = oidc.username_for(claims)
        # never merge into an existing local account with the same name (that would hand it to the provider)
        while db.query(User).filter(User.username == name).first():
            name = f"{name[:50]}-{secrets.token_hex(2)}"
        user = User(username=name, role=role, oidc_sub=sub,
                    password_hash=await run_in_threadpool(hash_password, secrets.token_urlsafe(32)))
        db.add(user)
        db.flush()
        new_admin = role == "admin"
        audit(db, "sso", "user.created", name, f"{role} via {cfg['issuer']}", ip=ip)
    elif keep:
        audit(db, "sso", "user.role_kept", user.username, f"the provider says {role}, but no other admin could sign in", ip=ip)
    elif user.role != role:
        audit(db, "sso", "user.role_synced", user.username, f"{user.role} -> {role}", ip=ip)
        user.role = role
        new_admin = role == "admin"
    page = _bounce("/")
    page.delete_cookie(OIDC_COOKIE, path="/api/auth/oidc")
    user.last_sso = utcnow()
    _login(db, user, request, page, f"SSO {cfg['issuer']}")
    db.commit()
    if new_admin:
        account_notice(f"'{user.username}' is an administrator now", f"the single sign-on provider ({cfg['issuer']})")
    return page


@router.get("/sso")
def sso_get(p: Principal = Depends(require("admin")), request: Request = None, db: Session = Depends(get_db)):
    return {"config": oidc.public_config(db), "redirect_uri": _redirect_uri(request, db)}


@router.put("/sso")
async def sso_put(values: dict[str, Any], request: Request, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    await run_in_threadpool(step_up, db, request, p, values.pop("confirm_password", None))  # it decides who gets in
    try:
        out = oidc.set_config(db, values)
    except KeyError as exc:
        raise HTTPException(400, f"unknown setting {exc}") from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if out["enabled"]:
        db.rollback()  # validated only: no write transaction may stay open while the provider is contacted
        try:
            await oidc.discovery(out["issuer"])
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(400, f"cannot read the provider configuration: {exc}") from exc
        out = oidc.set_config(db, values)
    recheck_session(db, request)
    audit(db, p.username, "sso.updated", out["issuer"], ", ".join(k for k in values if k != "client_secret"), ip=p.ip)
    db.commit()
    account_notice("single sign-on settings changed", p.username)
    return {"config": out, "redirect_uri": _redirect_uri(request, db)}
