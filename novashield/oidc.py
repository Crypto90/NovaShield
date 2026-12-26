# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Single sign-on with OpenID Connect (authorization code flow + PKCE).

Works with Authentik, Keycloak, Authelia, Zitadel, Microsoft Entra ID, Google and others.
The ID token signature is verified against the provider's published keys (JWKS); issuer,
audience, expiry and nonce are checked. Roles come from a claim (e.g. "groups").
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
from typing import Any
from urllib.parse import urlencode

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from sqlalchemy.orm import Session

from .crypto import get_vault
from .models import Setting
from .netutil import MIB, Client

TRANSPORT: httpx.AsyncBaseTransport | None = None
DEFAULT_CONFIG: dict[str, Any] = {
    "enabled": False,
    "issuer": "",
    "client_id": "",
    "scopes": "openid email profile",
    "label": "Single sign-on",
    "role_claim": "groups",
    "admin_values": ["novashield-admins"],
    "operator_values": ["novashield-operators"],
    "default_role": "none",  # role for everyone else the provider lets in ("none" = refuse them)
    "auto_create": True,
    "allowed_domains": [],  # e-mail domains allowed in (empty = any the provider authenticates)
}
_discovery: dict[str, tuple[float, dict[str, Any]]] = {}
_jwks: dict[str, tuple[float, dict[str, Any]]] = {}
_pending: dict[str, dict[str, Any]] = {}


class OIDCError(Exception):
    pass


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ------------------------------------------------------------------ configuration

def get_config(db: Session) -> dict[str, Any]:
    row = db.get(Setting, "oidc")
    cfg = dict(DEFAULT_CONFIG)
    if row and isinstance(row.value, dict):
        cfg.update({k: v for k, v in row.value.items() if k in DEFAULT_CONFIG or k == "client_secret_enc"})
    return cfg


def public_config(db: Session) -> dict[str, Any]:
    cfg = get_config(db)
    out = {k: v for k, v in cfg.items() if k != "client_secret_enc"}
    out["client_secret_set"] = bool(cfg.get("client_secret_enc"))
    return out


def set_config(db: Session, values: dict[str, Any]) -> dict[str, Any]:
    cfg = get_config(db)
    for k, v in values.items():
        if k == "client_secret":
            if v:
                cfg["client_secret_enc"] = get_vault().encrypt(str(v), "oidc")
            elif v == "":
                cfg.pop("client_secret_enc", None)
        elif k in ("enabled", "auto_create"):
            cfg[k] = bool(v)
        elif k in ("admin_values", "operator_values", "allowed_domains"):
            items = v if isinstance(v, list) else re.split(r"[\s,;]+", str(v or ""))
            cfg[k] = [str(x).strip() for x in items if str(x).strip()][:50]
        elif k == "default_role":
            if v not in ("viewer", "operator", "none"):
                raise ValueError("default_role must be viewer, operator or none")
            cfg[k] = v
        elif k == "issuer":
            v = str(v).strip().rstrip("/")
            if v and not v.startswith("https://") and not v.startswith("http://localhost"):
                raise ValueError("the issuer must be an https:// URL")
            cfg[k] = v
        elif k in ("client_id", "scopes", "label", "role_claim"):
            cfg[k] = str(v).strip()[:300]
        else:
            raise KeyError(k)
    if cfg["enabled"] and not (cfg["issuer"] and cfg["client_id"]):
        raise ValueError("issuer and client ID are required")
    if cfg["enabled"] and cfg["issuer"].startswith(PUBLIC_ISSUERS) and cfg.get("default_role") != "none" \
            and not cfg.get("allowed_domains"):
        raise ValueError("with this provider anyone who has an account there could sign in - set allowed e-mail domains, "
                         "or set the role for everyone else to 'none'")
    row = db.get(Setting, "oidc")
    if row is None:
        db.add(Setting(key="oidc", value=cfg))
    else:
        row.value = cfg
    return public_config(db)


# ------------------------------------------------------------------ provider metadata & keys

async def _get_json(url: str) -> dict[str, Any]:
    async with Client(limit=MIB, total=20, timeout=15, transport=TRANSPORT, headers={"User-Agent": "NovaShield"}) as c:
        r = await c.get(url)
    if r.status_code != 200:
        raise OIDCError(f"{url} -> HTTP {r.status_code}")
    return r.json()


async def discovery(issuer: str) -> dict[str, Any]:
    hit = _discovery.get(issuer)
    if hit and time.time() - hit[0] < 3600:
        return hit[1]
    meta = await _get_json(issuer.rstrip("/") + "/.well-known/openid-configuration")
    if meta.get("issuer", "").rstrip("/") != issuer.rstrip("/"):
        raise OIDCError("the provider reports a different issuer")
    _discovery[issuer] = (time.time(), meta)
    return meta


async def jwks(uri: str, force: bool = False) -> dict[str, Any]:
    hit = _jwks.get(uri)
    if hit and not force and time.time() - hit[0] < 3600:
        return hit[1]
    keys = await _get_json(uri)
    _jwks[uri] = (time.time(), keys)
    return keys


def _jwk_public_key(jwk: dict[str, Any]):
    if jwk.get("kty") == "RSA":
        return rsa.RSAPublicNumbers(int.from_bytes(_b64u_dec(jwk["e"]), "big"), int.from_bytes(_b64u_dec(jwk["n"]), "big")).public_key()
    if jwk.get("kty") == "EC":
        curve = {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1(), "P-521": ec.SECP521R1()}[jwk["crv"]]
        return ec.EllipticCurvePublicNumbers(int.from_bytes(_b64u_dec(jwk["x"]), "big"), int.from_bytes(_b64u_dec(jwk["y"]), "big"),
                                             curve).public_key()
    raise OIDCError(f"unsupported key type {jwk.get('kty')}")


HASHES = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}


def verify_jwt(token: str, keyset: dict[str, Any], issuer: str, audience: str, nonce: str | None, leeway: int = 120) -> dict[str, Any]:
    try:
        h64, p64, s64 = token.split(".")
        header, claims, sig = json.loads(_b64u_dec(h64)), json.loads(_b64u_dec(p64)), _b64u_dec(s64)
    except (ValueError, json.JSONDecodeError) as exc:
        raise OIDCError("malformed ID token") from exc
    alg = header.get("alg", "")
    if not re.fullmatch(r"(RS|PS|ES)(256|384|512)", alg):
        raise OIDCError(f"ID token algorithm {alg!r} is not allowed")
    keys = [k for k in keyset.get("keys", []) if not header.get("kid") or k.get("kid") == header.get("kid")]
    if not keys:
        raise OIDCError("no matching signing key")
    data = f"{h64}.{p64}".encode()
    h = HASHES[alg[2:]]()
    ok = False
    for jwk in keys:
        try:
            key = _jwk_public_key(jwk)
            if alg.startswith("RS"):
                key.verify(sig, data, padding.PKCS1v15(), h)
            elif alg.startswith("PS"):
                key.verify(sig, data, padding.PSS(padding.MGF1(h), h.digest_size), h)
            else:
                n = len(sig) // 2
                key.verify(encode_dss_signature(int.from_bytes(sig[:n], "big"), int.from_bytes(sig[n:], "big")), data, ec.ECDSA(h))
            ok = True
            break
        except (InvalidSignature, ValueError, KeyError, TypeError, OIDCError):
            continue
    if not ok:
        raise OIDCError("ID token signature is invalid")
    now = time.time()
    if claims.get("iss", "").rstrip("/") != issuer.rstrip("/"):
        raise OIDCError("ID token issuer mismatch")
    aud = claims.get("aud")
    if audience not in (aud if isinstance(aud, list) else [aud]):
        raise OIDCError("ID token audience mismatch")
    if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") not in (None, audience):
        raise OIDCError("ID token authorized party mismatch")
    if float(claims.get("exp", 0)) < now - leeway:
        raise OIDCError("ID token expired")
    if float(claims.get("iat", now)) > now + leeway:
        raise OIDCError("ID token issued in the future")
    if nonce is not None and not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
        raise OIDCError("nonce mismatch")
    return claims


# ------------------------------------------------------------------ login flow

MAX_PENDING = 2000
PUBLIC_ISSUERS = ("https://accounts.google.com", "https://login.microsoftonline.com/common",
                  "https://login.microsoftonline.com/consumers", "https://login.microsoftonline.com/organizations",
                  "https://appleid.apple.com", "https://gitlab.com")


def _binding(browser: str) -> str:
    return hashlib.sha256(("ns-oidc:" + browser).encode()).hexdigest()


async def begin(cfg: dict[str, Any], redirect_uri: str, browser: str = "") -> str:
    """Authorization URL. `browser` is a random value the caller also puts in a cookie of the browser that starts the
    sign-in: the answer is only accepted from that browser (no login CSRF with someone else's callback URL)."""
    meta = await discovery(cfg["issuer"])
    now = time.time()
    for k in [k for k, v in _pending.items() if v["exp"] < now]:
        _pending.pop(k, None)
    while len(_pending) >= MAX_PENDING:  # bounded: the oldest unfinished sign-ins go first
        _pending.pop(next(iter(_pending)))
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    _pending[state] = {"nonce": nonce, "verifier": verifier, "redirect_uri": redirect_uri, "exp": now + 600,
                       "browser": _binding(browser)}
    params = {"response_type": "code", "client_id": cfg["client_id"], "redirect_uri": redirect_uri, "scope": cfg["scopes"] or "openid",
              "state": state, "nonce": nonce, "code_challenge_method": "S256",
              "code_challenge": _b64u(hashlib.sha256(verifier.encode()).digest())}
    return meta["authorization_endpoint"] + ("&" if "?" in meta["authorization_endpoint"] else "?") + urlencode(params)


async def finish(cfg: dict[str, Any], code: str, state: str, browser: str = "") -> dict[str, Any]:
    pend = _pending.pop(state or "", None)
    if pend is None or pend["exp"] < time.time():
        raise OIDCError("login request expired or unknown - start again")
    if not browser or not secrets.compare_digest(pend.get("browser", ""), _binding(browser)):
        raise OIDCError("this sign-in was started in another browser - start again")
    meta = await discovery(cfg["issuer"])
    secret = get_vault().decrypt(cfg["client_secret_enc"], "oidc") if cfg.get("client_secret_enc") else ""
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": pend["redirect_uri"],
            "client_id": cfg["client_id"], "code_verifier": pend["verifier"]}
    if secret:
        form["client_secret"] = secret
    async with Client(limit=MIB, total=30, timeout=20, transport=TRANSPORT, headers={"User-Agent": "NovaShield", "Accept": "application/json"}) as c:
        r = await c.post(meta["token_endpoint"], data=form)
    if r.status_code != 200:
        raise OIDCError(f"token exchange failed (HTTP {r.status_code}): {r.text[:200]}")
    id_token = r.json().get("id_token")
    if not id_token:
        raise OIDCError("the provider returned no ID token (is the 'openid' scope set?)")
    keys = await jwks(meta["jwks_uri"])
    try:
        return verify_jwt(id_token, keys, cfg["issuer"], cfg["client_id"], pend["nonce"])
    except OIDCError as exc:
        if "signing key" not in str(exc) and "signature" not in str(exc):
            raise
        return verify_jwt(id_token, await jwks(meta["jwks_uri"], force=True), cfg["issuer"], cfg["client_id"], pend["nonce"])


def unverified(cfg: dict[str, Any], claims: dict[str, Any]) -> str:
    """Roles go by the e-mail address, and the provider does not say that it is confirmed."""
    if cfg.get("role_claim") != "email" or claims.get("email_verified") is True:
        return ""
    return " - the provider does not confirm its e-mail address (email_verified)"


def map_role(cfg: dict[str, Any], claims: dict[str, Any], known: str | None = None) -> str | None:
    """The role the provider gives this account (None: no access). `known`: the one it has now."""
    email = str(claims.get("email") or "")
    if cfg.get("allowed_domains"):
        allowed = {d.lower().lstrip("@") for d in cfg["allowed_domains"]}
        # Google Workspace names the organisation in "hd"; elsewhere the address counts only if the provider verified it
        domain = str(claims.get("hd") or "").lower() if claims.get("hd") else ""
        if not domain:
            if not email or claims.get("email_verified") is not True:
                return None
            domain = email.rsplit("@", 1)[-1].lower()
        if domain not in allowed:
            return None
    raw = claims.get(cfg.get("role_claim") or "groups")
    values = {str(x) for x in (raw if isinstance(raw, list) else [raw] if raw else [])}
    role = "admin" if values & set(cfg.get("admin_values") or []) else "operator" if values & set(cfg.get("operator_values") or []) else None
    if role and unverified(cfg, claims):
        # such an address gives nobody more than the account has now, but it can take away
        role = min(role, known, key=("viewer", "operator", "admin").index) if known else None
    if role:
        return role
    return None if cfg.get("default_role") == "none" else cfg.get("default_role", "viewer")


def username_for(claims: dict[str, Any]) -> str:
    base = str(claims.get("preferred_username") or claims.get("email") or claims.get("sub"))
    return re.sub(r"[^A-Za-z0-9_.\-@]", "_", base)[:56] or "sso-user"
