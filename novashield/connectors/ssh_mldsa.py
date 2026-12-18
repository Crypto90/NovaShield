# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Post-quantum SSH keys: the composite ``ssh-mldsa44-ed25519`` signature algorithm for asyncssh.

OpenSSH 10.6 added ``ssh-mldsa44-ed25519`` (draft-miller-sshm-mldsa44-ed25519-composite-sigs): every signature is an
ML-DSA-44 signature *and* an Ed25519 signature over the same message, so a key stays secure as long as either of the
two algorithms does. asyncssh does not know the algorithm yet; this module adds it as a regular key type, so NovaShield
can pin such host keys and log in with such client keys - also on servers that accept nothing else.

Wire format (identical to OpenSSH, see ssh-mldsa-eddsa.c):

* public key   ``string "ssh-mldsa44-ed25519"``, ``string pk``  with pk  = ML-DSA-44 public key (1312) || Ed25519 public key (32)
* private key  ``string pk``, ``string sk``                      with sk  = ML-DSA-44 seed (32) || Ed25519 seed (32)
* signature    ``string "ssh-mldsa44-ed25519"``, ``string sig``  with sig = ML-DSA-44 signature (2420) || Ed25519 signature (64)

Both signatures are made over ``M' = prefix || label || len(ctx) || ctx || SHA-512(message)`` with an empty context;
the ML-DSA signature additionally uses the label as its context string (draft-ietf-lamps-pq-composite-sigs).
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os

log = logging.getLogger("novashield.ssh")

ALGORITHM = "ssh-mldsa44-ed25519"

_PREFIX = b"CompositeAlgorithmSignatures2025"
_LABEL = b"COMPSIG-MLDSA44-Ed25519-SHA512"
_MLDSA_PK, _MLDSA_SIG, _SEED, _ED_PK, _ED_SIG = 1312, 2420, 32, 32, 64
PUBLIC_KEY_SIZE = _MLDSA_PK + _ED_PK
PRIVATE_KEY_SIZE = _SEED + _SEED
SIGNATURE_SIZE = _MLDSA_SIG + _ED_SIG

try:  # ML-DSA needs a recent cryptography release; without it everything else keeps working
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

    mldsa.MLDSA44PrivateKey.from_seed_bytes(bytes(_SEED))  # the OpenSSL build may lack ML-DSA
    _CRYPTO_OK = True
except Exception:  # noqa: BLE001 - ImportError, UnsupportedAlgorithm, ...
    _CRYPTO_OK = False

#: True once the algorithm is registered with asyncssh (see :func:`register`)
available = False


def _m_prime(data: bytes) -> bytes:
    return _PREFIX + _LABEL + b"\x00" + hashlib.sha512(data).digest()


class _CompositeKey:
    """The key material: the public halves, plus both seeds for a private key."""

    def __init__(self, public: bytes, private: bytes | None = None):
        if len(public) != PUBLIC_KEY_SIZE:
            raise ValueError("invalid ML-DSA-44/Ed25519 public key length")
        self.public_value = bytes(public)
        self.private_value = bytes(private) if private is not None else None
        self._mldsa_pub = mldsa.MLDSA44PublicKey.from_public_bytes(self.public_value[:_MLDSA_PK])
        self._ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(self.public_value[_MLDSA_PK:])
        self._mldsa_priv = self._ed_priv = None
        if self.private_value is not None:
            if len(self.private_value) != PRIVATE_KEY_SIZE:
                raise ValueError("invalid ML-DSA-44/Ed25519 private key length")
            self._mldsa_priv = mldsa.MLDSA44PrivateKey.from_seed_bytes(self.private_value[:_SEED])
            self._ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(self.private_value[_SEED:])
            if not hmac.compare_digest(self.derive_public(self._mldsa_priv, self._ed_priv), self.public_value):
                raise ValueError("private key does not match the public key")

    @staticmethod
    def derive_public(mldsa_priv, ed_priv) -> bytes:
        return mldsa_priv.public_key().public_bytes_raw() + ed_priv.public_key().public_bytes_raw()

    @classmethod
    def from_seeds(cls, mldsa_seed: bytes, ed_seed: bytes) -> "_CompositeKey":
        public = cls.derive_public(mldsa.MLDSA44PrivateKey.from_seed_bytes(mldsa_seed),
                                   ed25519.Ed25519PrivateKey.from_private_bytes(ed_seed))
        return cls(public, mldsa_seed + ed_seed)

    def sign(self, data: bytes) -> bytes:
        m = _m_prime(data)
        return self._mldsa_priv.sign(m, _LABEL) + self._ed_priv.sign(m)

    def verify(self, data: bytes, sig: bytes) -> bool:
        if len(sig) != SIGNATURE_SIZE:
            return False
        m = _m_prime(data)
        try:  # both halves must verify
            self._mldsa_pub.verify(sig[:_MLDSA_SIG], m, _LABEL)
            self._ed_pub.verify(sig[_MLDSA_SIG:], m)
        except InvalidSignature:
            return False
        return True


def _build_handler():
    """Create the asyncssh key class. Imported lazily: it relies on asyncssh's key-handler interface."""
    from asyncssh.packet import SSHPacket, String
    from asyncssh.public_key import KeyExportError, KeyImportError, SSHKey

    class MLDSA44Ed25519Key(SSHKey):
        """asyncssh handler for ssh-mldsa44-ed25519 keys."""

        algorithm = ALGORITHM.encode()
        sig_algorithms = (algorithm,)
        all_sig_algorithms = set(sig_algorithms)

        def __eq__(self, other: object) -> bool:
            return (isinstance(other, type(self)) and self._key.public_value == other._key.public_value
                    and self._key.private_value == other._key.private_value)

        def __hash__(self) -> int:
            return hash((self._key.public_value, self._key.private_value))

        @classmethod
        def generate(cls, algorithm: bytes) -> "MLDSA44Ed25519Key":  # type: ignore[override]
            return cls(_CompositeKey.from_seeds(os.urandom(_SEED), os.urandom(_SEED)))

        @classmethod
        def make_private(cls, key_params: object) -> SSHKey:
            try:
                public, private = key_params  # type: ignore[misc]
                return cls(_CompositeKey(public, private))
            except (TypeError, ValueError):
                raise KeyImportError("Invalid ML-DSA-44/Ed25519 private key") from None

        @classmethod
        def make_public(cls, key_params: object) -> SSHKey:
            try:
                public, = key_params  # type: ignore[misc]
                return cls(_CompositeKey(public))
            except (TypeError, ValueError):
                raise KeyImportError("Invalid ML-DSA-44/Ed25519 public key") from None

        @classmethod
        def decode_ssh_private(cls, packet: SSHPacket) -> tuple[bytes, bytes]:
            public = packet.get_string()
            private = packet.get_string()
            return public, private

        @classmethod
        def decode_ssh_public(cls, packet: SSHPacket) -> tuple[bytes]:
            return (packet.get_string(),)

        def encode_ssh_private(self) -> bytes:
            if self._key.private_value is None:
                raise KeyExportError("Key is not private")
            return String(self._key.public_value) + String(self._key.private_value)

        def encode_ssh_public(self) -> bytes:
            return String(self._key.public_value)

        def sign_ssh(self, data: bytes, sig_algorithm: bytes) -> bytes:
            if self._key.private_value is None:
                raise ValueError("Private key needed for signing")
            return String(self._key.sign(data))

        def verify_ssh(self, data: bytes, sig_algorithm: bytes, packet: SSHPacket) -> bool:
            sig = packet.get_string()
            packet.check_end()
            return self._key.verify(data, sig)

    return MLDSA44Ed25519Key


def register() -> bool:
    """Teach asyncssh the algorithm (idempotent). Returns whether ssh-mldsa44-ed25519 keys can be used."""
    global available
    if available:
        return True
    try:
        from asyncssh import public_key as pk

        if ALGORITHM.encode() in pk.get_public_key_algs():  # asyncssh learned it natively: nothing to add
            available = True
        elif _CRYPTO_OK:
            pk.register_public_key_alg(ALGORITHM.encode(), _build_handler(), True)
            available = True
    except Exception as exc:  # noqa: BLE001 - never let an optional algorithm break SSH for every other key type
        log.warning("ssh-mldsa44-ed25519 keys are not available: %s", exc)
    return available
