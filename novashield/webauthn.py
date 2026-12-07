# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Passkeys (WebAuthn) without third-party libraries: registration and assertion verification.

Attestation is not evaluated (NovaShield asks for "none"): what matters is that the same key signs
later logins. Every login requires user verification (PIN / biometrics), so a passkey replaces
password + TOTP. Supported algorithms: ES256, EdDSA (Ed25519), RS256.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

ALGS = [-7, -8, -257]  # ES256, EdDSA, RS256 (preference order)


class WebAuthnError(Exception):
    pass


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_dec(s: str) -> bytes:
    s = str(s)
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ------------------------------------------------------------------ minimal CBOR (RFC 8949) decoder

def cbor_decode(data: bytes, pos: int = 0, depth: int = 0) -> tuple[Any, int]:
    if depth > 16:
        raise WebAuthnError("CBOR nesting too deep")
    if pos >= len(data):
        raise WebAuthnError("truncated CBOR")
    ib = data[pos]
    major, info = ib >> 5, ib & 0x1F
    pos += 1
    if major == 7:
        if info in (20, 21, 22):
            return {20: False, 21: True, 22: None}[info], pos
        raise WebAuthnError("unsupported CBOR simple value")
    if info < 24:
        val = info
    elif info in (24, 25, 26, 27):
        n = 1 << (info - 24)
        if pos + n > len(data):
            raise WebAuthnError("truncated CBOR")
        val = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    else:
        raise WebAuthnError("unsupported CBOR encoding")
    if major == 0:
        return val, pos
    if major == 1:
        return -1 - val, pos
    if major in (2, 3):
        if pos + val > len(data):
            raise WebAuthnError("truncated CBOR")
        raw = data[pos:pos + val]
        return (raw if major == 2 else raw.decode("utf-8")), pos + val
    if major == 4:
        out = []
        for _ in range(val):
            item, pos = cbor_decode(data, pos, depth + 1)
            out.append(item)
        return out, pos
    if major == 5:
        m = {}
        for _ in range(val):
            k, pos = cbor_decode(data, pos, depth + 1)
            v, pos = cbor_decode(data, pos, depth + 1)
            m[k] = v
        return m, pos
    if major == 6:  # tag: ignore, return the tagged item
        return cbor_decode(data, pos, depth + 1)
    raise WebAuthnError("unsupported CBOR type")


# ------------------------------------------------------------------ authenticator data & keys

@dataclass
class AuthData:
    rp_id_hash: bytes
    flags: int
    sign_count: int
    credential_id: bytes | None = None
    public_key: bytes | None = None  # COSE key (CBOR bytes)

    @property
    def user_present(self) -> bool:
        return bool(self.flags & 0x01)

    @property
    def user_verified(self) -> bool:
        return bool(self.flags & 0x04)

    @property
    def backed_up(self) -> bool:
        return bool(self.flags & 0x10)


def parse_auth_data(ad: bytes) -> AuthData:
    if len(ad) < 37:
        raise WebAuthnError("authenticator data too short")
    out = AuthData(ad[:32], ad[32], struct.unpack(">I", ad[33:37])[0])
    if out.flags & 0x40:  # attested credential data
        if len(ad) < 55:
            raise WebAuthnError("attested credential data truncated")
        n = struct.unpack(">H", ad[53:55])[0]
        out.credential_id = ad[55:55 + n]
        _, end = cbor_decode(ad, 55 + n)
        out.public_key = ad[55 + n:end]
    return out


def cose_key(cose: bytes) -> tuple[Any, int]:
    k, _ = cbor_decode(cose)
    if not isinstance(k, dict):
        raise WebAuthnError("invalid COSE key")
    kty, alg = k.get(1), k.get(3)
    if kty == 2 and alg == -7 and k.get(-1) == 1:
        return ec.EllipticCurvePublicNumbers(int.from_bytes(k[-2], "big"), int.from_bytes(k[-3], "big"),
                                             ec.SECP256R1()).public_key(), alg
    if kty == 1 and alg == -8 and k.get(-1) == 6:
        return ed25519.Ed25519PublicKey.from_public_bytes(k[-2]), alg
    if kty == 3 and alg == -257:
        return rsa.RSAPublicNumbers(int.from_bytes(k[-2], "big"), int.from_bytes(k[-1], "big")).public_key(), alg
    raise WebAuthnError(f"unsupported key type/algorithm (kty {kty}, alg {alg})")


def verify_signature(cose: bytes, signature: bytes, data: bytes) -> None:
    key, alg = cose_key(cose)
    try:
        if alg == -7:
            key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        elif alg == -8:
            key.verify(signature, data)
        else:
            key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature as exc:
        raise WebAuthnError("invalid signature") from exc


# ------------------------------------------------------------------ relying party helpers

def rp_from_origin(origin: str) -> str:
    """The RP ID is the host the browser talks to. Browsers refuse IP addresses and plain HTTP (except localhost)."""
    u = urlsplit(origin or "")
    host = (u.hostname or "").lower()
    if not host:
        raise WebAuthnError("missing Origin header")
    if host.replace(".", "").isdigit() or ":" in host:
        raise WebAuthnError("passkeys need a domain name - open NovaShield via its hostname, not an IP address")
    if u.scheme != "https" and host != "localhost":
        raise WebAuthnError("passkeys need HTTPS (or localhost)")
    return host


def _client_data(b64: str, typ: str, challenge: bytes, origin: str) -> bytes:
    raw = b64u_dec(b64)
    try:
        cd = json.loads(raw)
    except ValueError as exc:
        raise WebAuthnError("invalid clientDataJSON") from exc
    if cd.get("type") != typ:
        raise WebAuthnError("wrong ceremony type")
    if not secrets.compare_digest(str(cd.get("challenge", "")), b64u(challenge)):
        raise WebAuthnError("challenge mismatch")
    if cd.get("origin") != origin:
        raise WebAuthnError("origin mismatch")
    if cd.get("crossOrigin"):
        raise WebAuthnError("cross-origin ceremonies are not allowed")
    return raw


def verify_registration(cred: dict[str, Any], challenge: bytes, origin: str, rp_id: str) -> dict[str, Any]:
    resp = cred.get("response") or {}
    _client_data(resp.get("clientDataJSON", ""), "webauthn.create", challenge, origin)
    att, _ = cbor_decode(b64u_dec(resp.get("attestationObject", "")))
    if not isinstance(att, dict) or not isinstance(att.get("authData"), bytes):
        raise WebAuthnError("invalid attestation object")
    ad = parse_auth_data(att["authData"])
    if ad.rp_id_hash != hashlib.sha256(rp_id.encode()).digest():
        raise WebAuthnError("RP ID mismatch")
    if not ad.user_present or not ad.user_verified:
        raise WebAuthnError("user presence and verification (PIN/biometrics) are required")
    if not ad.credential_id or not ad.public_key:
        raise WebAuthnError("no credential in the response")
    if b64u(ad.credential_id) != cred.get("rawId", cred.get("id")):
        raise WebAuthnError("credential id mismatch")
    cose_key(ad.public_key)  # reject unsupported keys now, not at first login
    return {"credential_id": b64u(ad.credential_id), "public_key": b64u(ad.public_key), "sign_count": ad.sign_count,
            "backed_up": ad.backed_up}


def verify_assertion(cred: dict[str, Any], challenge: bytes, origin: str, rp_id: str, public_key: str, prev_count: int) -> int:
    resp = cred.get("response") or {}
    raw_cd = _client_data(resp.get("clientDataJSON", ""), "webauthn.get", challenge, origin)
    ad_raw = b64u_dec(resp.get("authenticatorData", ""))
    ad = parse_auth_data(ad_raw)
    if ad.rp_id_hash != hashlib.sha256(rp_id.encode()).digest():
        raise WebAuthnError("RP ID mismatch")
    if not ad.user_present or not ad.user_verified:
        raise WebAuthnError("user verification (PIN/biometrics) is required")
    verify_signature(b64u_dec(public_key), b64u_dec(resp.get("signature", "")), ad_raw + hashlib.sha256(raw_cd).digest())
    if ad.sign_count and prev_count and ad.sign_count <= prev_count:
        raise WebAuthnError("signature counter went backwards - the passkey may have been cloned")
    return ad.sign_count


# ------------------------------------------------------------------ short-lived challenges

class Challenges:
    def __init__(self, ttl: float = 300) -> None:
        self.ttl = ttl
        self._items: dict[str, dict[str, Any]] = {}

    def new(self, **data: Any) -> tuple[str, bytes]:
        now = time.time()
        for k in [k for k, v in self._items.items() if v["exp"] < now]:
            self._items.pop(k, None)
        while len(self._items) >= 5000:  # bounded: the oldest open challenges go first
            self._items.pop(next(iter(self._items)))
        cid, challenge = secrets.token_urlsafe(16), secrets.token_bytes(32)
        self._items[cid] = {**data, "challenge": challenge, "exp": now + self.ttl}
        return cid, challenge

    def take(self, cid: str) -> dict[str, Any]:
        item = self._items.pop(str(cid), None)
        if item is None or item["exp"] < time.time():
            raise WebAuthnError("the request expired - try again")
        return item


challenges = Challenges()
OriginCheck = Callable[[str], bool]
