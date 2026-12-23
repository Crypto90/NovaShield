# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Vault encryption, password hashing, tokens and TOTP (RFC 6238)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import threading
import time
from contextlib import contextmanager
from urllib.parse import quote

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# --------------------------------------------------------------------------- vault


class Vault:
    """AES-256-GCM encryption for secrets at rest.

    Each ciphertext is bound to a context string (AAD) such as ``credential`` so
    encrypted values cannot be swapped between purposes.
    """

    VERSION = "v1"

    def __init__(self, master_secret: str):
        self._key = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=b"novashield-vault", info=b"aes-256-gcm"
        ).derive(master_secret.encode())
        self._aead = AESGCM(self._key)

    def encrypt(self, plaintext: str, context: str) -> str:
        nonce = os.urandom(12)
        ct = self._aead.encrypt(nonce, plaintext.encode(), context.encode())
        return f"{self.VERSION}:" + base64.urlsafe_b64encode(nonce + ct).decode()

    def decrypt(self, token: str, context: str) -> str:
        version, _, payload = token.partition(":")
        if version != self.VERSION:
            raise ValueError("unsupported vault version")
        raw = base64.urlsafe_b64decode(payload.encode())
        return self._aead.decrypt(raw[:12], raw[12:], context.encode()).decode()


_vault: Vault | None = None


def get_vault() -> Vault:
    global _vault
    if _vault is None:
        from .config import get_settings

        _vault = Vault(get_settings().secret_key)
    return _vault


def reset_vault() -> None:
    global _vault
    _vault = None


# --------------------------------------------------------------------------- passwords

_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**15, 8, 1


# scrypt needs 32 MiB per call: at most a few at once, whatever arrives in parallel. A few more may wait a moment;
# everything beyond that is told to come back, so password checks never occupy all worker threads.
_KDF_SLOTS = threading.BoundedSemaphore(4)
_KDF_PLACES = threading.BoundedSemaphore(12)  # running or waiting
KDF_WAIT_S = 2.0


class KdfBusy(Exception):
    """Too many password checks at the same time: nothing was checked, the caller may try again."""


@contextmanager
def _kdf_slot():
    if not _KDF_PLACES.acquire(blocking=False):
        raise KdfBusy
    try:
        if not _KDF_SLOTS.acquire(timeout=KDF_WAIT_S):
            raise KdfBusy
        try:
            yield
        finally:
            _KDF_SLOTS.release()
    finally:
        _KDF_PLACES.release()


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    with _kdf_slot():
        dk = hashlib.scrypt(password.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, maxmem=64 * 1024 * 1024)
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${b64(salt)}${b64(dk)}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algo, n, r, p, salt, dk = encoded.split("$")
        if algo != "scrypt" or len(password) > 1024:
            return False
        expected = base64.b64decode(dk)
        with _kdf_slot():
            got = hashlib.scrypt(
                password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                maxmem=64 * 1024 * 1024, dklen=len(expected),
            )
        return hmac.compare_digest(got, expected)
    except KdfBusy:
        raise
    except Exception:
        return False


# Used to keep login timing constant for unknown users.
DUMMY_PASSWORD_HASH = hash_password(secrets.token_hex(8))


def password_problems(password: str) -> list[str]:
    problems = []
    if len(password) < 12:
        problems.append("at least 12 characters")
    classes = sum(
        [any(c.islower() for c in password), any(c.isupper() for c in password),
         any(c.isdigit() for c in password), any(not c.isalnum() for c in password)]
    )
    if classes < 3 and len(password) < 20:
        problems.append("at least 3 of: lowercase, uppercase, digits, symbols (or 20+ characters)")
    return problems


# --------------------------------------------------------------------------- tokens


def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# --------------------------------------------------------------------------- TOTP


def new_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def _hotp(secret_b32: str, counter: int, digits: int = 6) -> str:
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code).zfill(digits)


def totp_now(secret_b32: str, at: float | None = None) -> str:
    return _hotp(secret_b32, int((at or time.time()) // 30))


def verify_totp(secret_b32: str, code: str, last_counter: int = 0, window: int = 1) -> int | None:
    """Return the matched counter (to store against replay) or None."""
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != 6:
        return None
    now = int(time.time() // 30)
    for c in range(now - window, now + window + 1):
        if c <= last_counter:
            continue
        if hmac.compare_digest(_hotp(secret_b32, c), code):
            return c
    return None


def totp_uri(secret_b32: str, username: str, issuer: str = "NovaShield") -> str:
    return (
        f"otpauth://totp/{quote(issuer)}:{quote(username)}?secret={secret_b32}"
        f"&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"
    )
