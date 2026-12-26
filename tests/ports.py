# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
import random
import socket

_random = random.SystemRandom()  # (tests that run at the same time must not get the same ones)
_given: set[int] = set()


def free_port() -> int:
    """A port for a program that is started later. It is below those that the system gives to everybody who asks for any (from 32768 on),
    so nobody else gets it in the meantime."""
    while True:
        port = _random.randrange(20000, 32000)
        with socket.socket() as s:
            try:
                s.bind(("", port))
            except OSError:
                continue
        if port not in _given:
            _given.add(port)
            return port
