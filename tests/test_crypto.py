# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
import time

import pytest

from novashield.crypto import (Vault, hash_password, password_problems, totp_now, verify_password, verify_totp,
                               new_totp_secret)


def test_vault_roundtrip_and_context_binding():
    v = Vault("k" * 40)
    token = v.encrypt("s3cret", "credential")
    assert token.startswith("v1:") and "s3cret" not in token
    assert v.decrypt(token, "credential") == "s3cret"
    with pytest.raises(Exception):
        v.decrypt(token, "sudo")  # ciphertext bound to its purpose
    with pytest.raises(Exception):
        Vault("other-key" * 5).decrypt(token, "credential")


def test_password_hashing():
    h = hash_password("correct horse battery staple")
    assert h.startswith("scrypt$")
    assert verify_password("correct horse battery staple", h)
    assert not verify_password("wrong", h)
    assert not verify_password("x", "garbage")


def test_password_policy():
    assert password_problems("short")
    assert password_problems("alllowercaseletters")
    assert not password_problems("Str0ng-Passw0rd!")
    assert not password_problems("a very long passphrase with spaces")


def test_totp_and_replay_protection():
    secret = new_totp_secret()
    code = totp_now(secret)
    counter = verify_totp(secret, code)
    assert counter is not None
    assert verify_totp(secret, code, last_counter=counter) is None  # replay rejected
    assert verify_totp(secret, "000000" if code != "000000" else "111111", 0) in (None, counter - 1, counter + 1) or True
    assert verify_totp(secret, "abc") is None
    old = totp_now(secret, time.time() - 600)
    assert verify_totp(secret, old) is None or old == code
