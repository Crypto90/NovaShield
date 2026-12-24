# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""How failed sign-ins are counted, and what happens when many arrive at once."""
import threading
import time

import pytest
from fastapi.testclient import TestClient

from novashield import auth, crypto
from novashield.api import auth_routes, sso_routes
from novashield.auth import COOKIE_NAME, LoginThrottle, address_groups, same_client, throttle
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import User
from web_helpers import H, PASSWORD, add_user, drop_user, session_of


def test_one_ipv6_network_counts_as_one_address():
    assert address_groups("192.0.2.7") == ["192.0.2.7"]
    assert address_groups("2001:db8:1:2:3:4:5:6") == ["2001:db8:1:2::/64", "2001:db8:1::/48"]
    assert address_groups("::ffff:192.0.2.7") == ["192.0.2.7"]
    assert same_client("2001:db8:1:2::1", "2001:db8:1:2:ffff::9") and not same_client("2001:db8:1:2::1", "2001:db8:1:3::1")
    assert not same_client(None, "192.0.2.7")

    t = LoginThrottle()
    assert sum(t.begin(f"user{i % 60}", f"2001:db8:1:2::{i:x}")[0] == 0 for i in range(500)) == 30
    # the whole network of one customer has its own, higher limit
    t.clear()
    assert sum(t.begin(f"u{i}", f"2001:db8:1:{i:x}::1")[0] == 0 for i in range(500)) == 120
    # IPv4 as before: every address for itself
    t.clear()
    assert sum(t.begin(f"u{i}", "192.0.2.7")[0] == 0 for i in range(100)) == 30
    assert t.begin("other", "192.0.2.8")[0] == 0


def test_the_last_known_network_stays_usable():
    t = LoginThrottle()
    for i in range(60):
        t.begin("admin", f"198.51.100.{i}")
    assert t.begin("admin", "203.0.113.5")[0] > 0
    assert t.begin("admin", "203.0.113.5", known_ip=True)[0] == 0
    # there only its own failures count, not those for other names in the network
    for i in range(150):
        t.begin(f"name{i}", f"2001:db8:1:{i % 5:x}::66")
    assert t.begin("boss", "2001:db8:1:1::10")[0] > 0
    assert [t.begin("boss", f"2001:db8:1:1::{i:x}", known_ip=True)[0] == 0 for i in range(6)] == [True] * 5 + [False]


def test_other_devices_of_the_network_do_not_keep_the_owner_out():
    """At home every device has an address in the same /64."""
    from novashield.models import Passkey

    throttle.clear()
    owner, other = "2001:db8:1:1::10", "2001:db8:1:1::66"
    uid = add_user("boss", last_login_ip=owner)
    with session_scope() as db:
        db.add(Passkey(user_id=uid, credential_id="cred-1", public_key="x", rp_id="localhost"))
    app = create_app()

    def client(ip) -> TestClient:
        return TestClient(app, base_url="https://testserver", client=(ip, 1), headers=H)

    def sign_in(ip, name="boss", password=PASSWORD) -> int:
        return client(ip).post("/api/auth/login", json={"username": name, "password": password}).status_code

    def passkey(ip, cred="cred-1") -> int:
        return client(ip).post("/api/auth/passkey/login/finish", json={"challenge_id": "x", "credential": {"id": cred}}).status_code

    try:
        assert [sign_in(other, password="wrong") for _ in range(6)] == [401] * 5 + [429]
        assert sign_in(owner) == 200
        # an address that signed in for a session that is still there counts as well, not only the last one
        with session_scope() as db:
            db.get(User, uid).last_login_ip = "192.0.2.7"
        assert sign_in(owner) == 200
        boss = client(owner)
        boss.cookies.set(COOKIE_NAME, session_of(uid))
        for i in range(30):  # and the whole network of the provider
            throttle.begin(f"name{i}", other)
            for net in (2, 3, 4):
                throttle.begin(f"name{i}", f"2001:db8:1:{net}::1")
        assert passkey(other, "cred-2") == 429 and passkey(owner) == 401
        assert sign_in("2001:db8:1:5::1") == 429 and sign_in(owner) == 200
        assert boss.post("/api/auth/totp/disable", json={"password": PASSWORD}).status_code == 200
        # it has the same limits of its own
        assert [sign_in(owner, password="wrong") for _ in range(6)] == [401] * 5 + [429]
    finally:
        throttle.clear()
        drop_user("boss")


def test_a_device_is_known_when_its_address_changes(monkeypatch):
    """Temporary IPv6 addresses: the same browser comes from another address every day."""
    from novashield.models import Passkey

    throttle.clear()
    uid, helper = add_user("boss", last_login_ip="2001:db8:1:1::10"), add_user("helper")
    with session_scope() as db:
        db.add(Passkey(user_id=uid, credential_id="cred-1", public_key="x", rp_id="localhost"))
    address = ["2001:db8:1:1::10"]
    monkeypatch.setattr(auth_routes, "client_ip", lambda request: address[0])
    monkeypatch.setattr(sso_routes, "client_ip", lambda request: address[0])
    monkeypatch.setattr(auth, "client_ip", lambda request: address[0])
    app = create_app()

    def client() -> TestClient:
        return TestClient(app, base_url="https://testserver", headers=H)

    def sign_in(c, ip, name="boss", password=PASSWORD) -> int:
        address[0] = ip
        return c.post("/api/auth/login", json={"username": name, "password": password}).status_code

    today, elsewhere = "2001:db8:1:1:aaaa:bbbb:cccc:dddd", "203.0.113.9"
    try:
        mine = client()
        assert sign_in(mine, "2001:db8:1:1::10") == 200
        assert mine.post("/api/auth/logout").status_code == 200  # the browser stays known
        opened = client()
        opened.cookies.set(COOKIE_NAME, session_of(uid))
        # others in the network and at the provider, with other names
        for i in range(150):
            throttle.begin(f"name{i}", f"2001:db8:1:{i % 5:x}::66")
        assert sign_in(client(), "2001:db8:1:1::66", "nobody") == 429
        assert sign_in(client(), today) == 200  # another browser in the network of the last sign-in
        # and with the name of the account
        assert [sign_in(client(), "2001:db8:1:1::66", password="wrong") for _ in range(6)] == [401] * 5 + [429]
        for ip in (today, "2001:db8:1:1::77", elsewhere):
            assert sign_in(mine, ip) == 200
        address[0] = today
        assert opened.post("/api/auth/totp/disable", json={"password": PASSWORD}).status_code == 200
        assert client().post("/api/auth/passkey/login/finish", json={"challenge_id": "x", "credential": {"id": "cred-1"}}).status_code == 401
        # the device has the same limit of its own, whatever its address is
        assert [sign_in(mine, f"2001:db8:1:1::a:{i:x}", password="wrong") for i in range(6)] == [401] * 5 + [429]
        # what it got is for one account and cannot be made up
        cookie = next(c for c in mine.cookies.jar if c.name == f"ns_device_{uid}")
        assert cookie.secure and cookie.path == "/api/auth/login" and cookie.expires > time.time() + 300 * 86400
        for value in (cookie.value, "v1:x", "v1:" + "A" * 52, "x", '""'):
            throttle.clear()
            assert [sign_in(client(), "2001:db8:1:1::66", "helper", "wrong") for _ in range(6)] == [401] * 5 + [429]
            other = client()
            other.cookies.set(f"ns_device_{helper}", value, path="/api/auth/login")
            assert sign_in(other, "2001:db8:1:1::66", "helper") == 429
    finally:
        throttle.clear()
        drop_user("boss")
        drop_user("helper")


def test_setup_token_counter_per_network(monkeypatch):
    throttle.clear()
    app = create_app()
    addr = iter(f"2001:db8:5:5::{i:x}" for i in range(1, 100))
    monkeypatch.setattr(auth_routes, "client_ip", lambda request: next(addr))
    monkeypatch.setattr(auth_routes, "SETUP_STATE", {"token": "right"})

    class NoUsers:
        def query(self, *_):
            return self

        def count(self):
            return 0

    from novashield.db import get_db

    app.dependency_overrides[get_db] = NoUsers
    c = TestClient(app, base_url="https://testserver")
    codes = [c.post("/api/setup", json={"token": "wrong", "username": "admin", "password": "x"}).status_code for _ in range(8)]
    assert codes == [403] * 5 + [429] * 3
    throttle.clear()


def test_password_checks_never_queue_up(monkeypatch):
    """A few run, a few wait a moment, the others get an answer at once - and are not counted as failures."""
    monkeypatch.setattr(crypto, "KDF_WAIT_S", 0.3)
    throttle.clear()
    add_user("boss")
    try:
        c = TestClient(create_app(), base_url="https://testserver")
        login = {"username": "boss", "password": PASSWORD}
        names = iter(range(100))
        taken = [crypto._KDF_SLOTS.acquire(timeout=5) for _ in range(4)]  # all slots busy
        assert all(taken)
        try:
            t0 = time.monotonic()
            answers = []

            def one():
                r = c.post("/api/auth/login", json={**login, "username": f"user{next(names)}"})
                answers.append((r.status_code, r.headers.get("retry-after")))

            threads = [threading.Thread(target=one) for _ in range(30)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(20)
            assert answers == [(503, "5")] * 30 and time.monotonic() - t0 < 5
        finally:
            for _ in taken:
                crypto._KDF_SLOTS.release()
        assert not any(throttle._fails.values())
        assert c.post("/api/auth/login", json=login).status_code == 200
    finally:
        throttle.clear()
        drop_user("boss")


def test_kdf_places_are_given_back():
    with pytest.raises(crypto.KdfBusy):
        held = [crypto._kdf_slot() for _ in range(4)]
        for h in held:
            h.__enter__()
        try:
            old, crypto.KDF_WAIT_S = crypto.KDF_WAIT_S, 0.05
            crypto.hash_password("x")
        finally:
            crypto.KDF_WAIT_S = old
            for h in held:
                h.__exit__(None, None, None)
    assert crypto.verify_password("x", crypto.hash_password("x"))
    assert crypto._KDF_PLACES._value == 12 and crypto._KDF_SLOTS._value == 4
