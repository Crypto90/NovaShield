# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Passkeys (with a software authenticator) and OpenID Connect (with a mock identity provider)."""
import base64
import hashlib
import json
import re
import struct
import time
from html import unescape
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from fastapi.testclient import TestClient

from novashield import oidc, webauthn
from novashield.main import create_app

H = {"X-NovaShield": "1"}
ORIGIN = "https://ns.example.test"
RP = "ns.example.test"


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def cbor(obj) -> bytes:
    def head(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if n < 1 << (8 * size):
                return bytes([major << 5 | info]) + n.to_bytes(size, "big")
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if isinstance(obj, int):
        return head(0, obj) if obj >= 0 else head(1, -1 - obj)
    if isinstance(obj, bytes):
        return head(2, len(obj)) + obj
    if isinstance(obj, str):
        return head(3, len(obj.encode())) + obj.encode()
    if isinstance(obj, list):
        return head(4, len(obj)) + b"".join(cbor(x) for x in obj)
    if isinstance(obj, dict):
        return head(5, len(obj)) + b"".join(cbor(k) + cbor(v) for k, v in obj.items())
    raise TypeError(obj)


class SoftAuthenticator:
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = b"cred-" + hashlib.sha256(str(time.time()).encode()).digest()[:16]
        self.count = 0
        self.user_handle = None

    def cose(self):
        n = self.key.public_key().public_numbers()
        return cbor({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})

    def create(self, pk, origin=ORIGIN, flags=0x45):
        self.user_handle = pk["user"]["id"]
        cd = json.dumps({"type": "webauthn.create", "challenge": pk["challenge"], "origin": origin, "crossOrigin": False}).encode()
        ad = hashlib.sha256(pk["rp"]["id"].encode()).digest() + bytes([flags]) + struct.pack(">I", 0) + b"\0" * 16 + \
            struct.pack(">H", len(self.cred_id)) + self.cred_id + self.cose()
        return {"id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key",
                "response": {"clientDataJSON": b64u(cd), "attestationObject": b64u(cbor({"fmt": "none", "attStmt": {}, "authData": ad}))}}

    def get(self, pk, origin=ORIGIN, flags=0x05, count=None):
        self.count = self.count + 1 if count is None else count
        cd = json.dumps({"type": "webauthn.get", "challenge": pk["challenge"], "origin": origin}).encode()
        ad = hashlib.sha256(pk["rpId"].encode()).digest() + bytes([flags]) + struct.pack(">I", self.count)
        sig = self.key.sign(ad + hashlib.sha256(cd).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key",
                "response": {"clientDataJSON": b64u(cd), "authenticatorData": b64u(ad), "signature": b64u(sig), "userHandle": self.user_handle}}


@pytest.fixture(scope="module")
def client():
    from novashield.api import auth_routes

    with TestClient(create_app(), base_url="https://testserver") as c:
        if c.get("/api/status").json()["setup_required"]:  # normally created by test_api.py
            c.post("/api/setup", json={"token": auth_routes.SETUP_STATE["token"], "username": "admin", "password": "Adm1n-Password!"})
        assert c.post("/api/auth/login", json={"username": "admin", "password": "Adm1n-Password!"}).status_code == 200
        yield c


def test_cbor_and_rp_rules():
    assert webauthn.cbor_decode(cbor({1: [b"ab", "x", -7, True]}))[0] == {1: [b"ab", "x", -7, True]}
    assert webauthn.rp_from_origin("https://ns.example.test:8443") == "ns.example.test"
    assert webauthn.rp_from_origin("http://localhost:8443") == "localhost"
    for bad in ("https://192.168.1.5:8443", "http://ns.example.test", "https://[::1]", ""):
        with pytest.raises(webauthn.WebAuthnError):
            webauthn.rp_from_origin(bad)


def test_passkey_register_and_login(client):
    auth = SoftAuthenticator()
    o = {"Origin": ORIGIN, **H}
    assert client.post("/api/auth/passkeys/register/begin", headers={"Origin": "https://10.0.0.5", **H},
                       json={"password": "Adm1n-Password!"}).status_code == 400
    assert client.post("/api/auth/passkeys/register/begin", headers=o).status_code == 400  # the password confirms it
    pw = {"password": "Adm1n-Password!"}
    begin = client.post("/api/auth/passkeys/register/begin", headers=o, json=pw).json()
    assert begin["publicKey"]["rp"]["id"] == RP and begin["publicKey"]["authenticatorSelection"]["userVerification"] == "required"
    # user verification is mandatory
    no_uv = client.post("/api/auth/passkeys/register/finish", headers=o,
                        json={"challenge_id": begin["challenge_id"], "credential": auth.create(begin["publicKey"], flags=0x41)})
    assert no_uv.status_code == 400 and "verification" in no_uv.json()["detail"]
    begin = client.post("/api/auth/passkeys/register/begin", headers=o, json=pw).json()
    r = client.post("/api/auth/passkeys/register/finish", headers=o,
                    json={"challenge_id": begin["challenge_id"], "credential": auth.create(begin["publicKey"]), "name": "Test key"})
    assert r.status_code == 200, r.text
    keys = client.get("/api/auth/passkeys").json()
    assert [k["name"] for k in keys] == ["Test key"] and keys[0]["rp_id"] == RP

    anon = TestClient(client.app, base_url="https://testserver")
    lb = anon.post("/api/auth/passkey/login/begin", headers={"Origin": ORIGIN}).json()
    r = anon.post("/api/auth/passkey/login/finish", headers={"Origin": ORIGIN},
                  json={"challenge_id": lb["challenge_id"], "credential": auth.get(lb["publicKey"])})
    assert r.status_code == 200 and r.json()["username"] == "admin"
    assert anon.get("/api/auth/me").json()["username"] == "admin"
    # a challenge can only be used once
    again = anon.post("/api/auth/passkey/login/finish", headers={"Origin": ORIGIN},
                      json={"challenge_id": lb["challenge_id"], "credential": auth.get(lb["publicKey"])})
    assert again.status_code == 401 and "expired" in again.json()["detail"]

    def attempt(**kw):
        lb = anon.post("/api/auth/passkey/login/begin", headers={"Origin": ORIGIN}).json()
        cred = auth.get(lb["publicKey"], **{k: v for k, v in kw.items() if k != "tamper"})
        if kw.get("tamper"):
            cred["response"]["signature"] = b64u(b"\x30\x06\x02\x01\x01\x02\x01\x01")
        return anon.post("/api/auth/passkey/login/finish", headers={"Origin": ORIGIN},
                         json={"challenge_id": lb["challenge_id"], "credential": cred})
    assert "origin" in attempt(origin="https://evil.example").json()["detail"]
    assert "verification" in attempt(flags=0x01).json()["detail"]
    assert "signature" in attempt(tamper=True).json()["detail"]
    assert "cloned" in attempt(count=1).json()["detail"]
    assert attempt().status_code == 429  # four failures in a row: the login throttle kicks in
    from novashield.auth import throttle

    throttle.clear()
    assert attempt().status_code == 200
    kid = keys[0]["id"]
    assert client.request("DELETE", f"/api/auth/passkeys/{kid}", headers=H, json=pw).json()["ok"]
    assert "unknown passkey" in attempt().json()["detail"]


# ------------------------------------------------------------------ OpenID Connect

ISSUER = "https://idp.example.test/realms/main"


class MockIdP:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.claims: dict = {}
        self.nonce = ""
        self.tamper = self.away = False
        self.token_requests: list[dict] = []

    def jwk(self):
        n = self.key.public_key().public_numbers()
        return {"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
                "n": b64u(n.n.to_bytes((n.n.bit_length() + 7) // 8, "big")), "e": b64u(n.e.to_bytes(3, "big"))}

    def id_token(self):
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": "novashield", "sub": "u-123", "iat": now, "exp": now + 300, "nonce": self.nonce, **self.claims}
        h = b64u(json.dumps({"alg": "RS256", "kid": "k1", "typ": "JWT"}).encode())
        p = b64u(json.dumps(claims).encode())
        sig = self.key.sign(f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
        if self.tamper:
            sig = bytes([sig[0] ^ 1]) + sig[1:]
        return f"{h}.{p}.{b64u(sig)}"

    def handler(self, req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json={"issuer": ISSUER, "authorization_endpoint": f"{ISSUER}/auth",
                                             "token_endpoint": f"{ISSUER}/token", "jwks_uri": f"{ISSUER}/certs"})
        if req.url.path.endswith("/certs"):
            return httpx.Response(200, json={"keys": [self.jwk()]})
        if req.url.path.endswith("/token"):
            if self.away:
                raise httpx.ConnectError("no answer")
            self.token_requests.append(parse_qs(req.content.decode()))
            return httpx.Response(200, json={"access_token": "x", "token_type": "Bearer", "id_token": self.id_token()})
        return httpx.Response(404)


def _sso_login(anon, idp):
    page = anon.get("/api/auth/oidc/start").text
    url = unescape(re.search(r'url=([^"]+)"', page).group(1))
    q = parse_qs(urlsplit(url).query)
    assert url.startswith(f"{ISSUER}/auth?") and q["code_challenge_method"] == ["S256"] and q["client_id"] == ["novashield"]
    idp.nonce = q["nonce"][0]
    return anon.get(f"/api/auth/oidc/callback?code=abc&state={q['state'][0]}"), q


def test_oidc_login_roles_and_safety(client, monkeypatch):
    idp = MockIdP()
    monkeypatch.setattr(oidc, "TRANSPORT", httpx.MockTransport(idp.handler))
    oidc._discovery.clear()
    oidc._jwks.clear()
    pw = {"confirm_password": "Adm1n-Password!"}  # these settings decide who gets in
    assert client.put("/api/sso", headers=H, json={"enabled": True, "issuer": "http://plain.example", **pw}).status_code == 400
    r = client.put("/api/sso", headers=H, json={"enabled": True, "issuer": ISSUER, "client_id": "novashield", "client_secret": "s3cret", **pw,
                                                "admin_values": "ns-admins", "operator_values": "ns-ops", "default_role": "none",
                                                "label": "Sign in with Keycloak"})
    assert r.status_code == 200 and r.json()["config"]["client_secret_set"] and "s3cret" not in r.text
    assert r.json()["redirect_uri"].endswith("/api/auth/oidc/callback")
    st = client.get("/api/status").json()["sso"]
    assert st == {"enabled": True, "label": "Sign in with Keycloak"}

    anon = TestClient(client.app, base_url="https://testserver")
    # the provider says this person is "admin" - must NOT take over the local admin account
    idp.claims = {"preferred_username": "admin", "email": "ops@example.com", "groups": ["ns-ops"]}
    resp, q = _sso_login(anon, idp)
    assert resp.status_code == 200 and 'url=/"' in resp.text
    me = anon.get("/api/auth/me").json()
    assert me["role"] == "operator" and me["username"].startswith("admin-") and me["username"] != "admin"
    tok = idp.token_requests[-1]
    assert tok["code_verifier"][0] and tok["client_secret"] == ["s3cret"] and tok["grant_type"] == ["authorization_code"]
    # same subject next time: same user, role synced from the provider
    anon2 = TestClient(client.app, base_url="https://testserver")
    idp.claims["groups"] = ["ns-admins"]
    _sso_login(anon2, idp)
    me2 = anon2.get("/api/auth/me").json()
    assert me2["username"] == me["username"] and me2["role"] == "admin"
    # no matching group and default "none": refused
    anon3 = TestClient(client.app, base_url="https://testserver")
    idp.claims = {"sub": "u-999", "preferred_username": "guest", "groups": ["staff"]}
    resp, _ = _sso_login(anon3, idp)
    assert "sso_error" in resp.text and anon3.get("/api/auth/me").status_code == 401
    # forged signature, replayed state
    idp.claims = {"sub": "u-123", "groups": ["ns-admins"]}
    idp.tamper = True
    resp, q = _sso_login(anon3, idp)
    assert "sso_error" in resp.text and anon3.get("/api/auth/me").status_code == 401
    idp.tamper = False
    replay = anon3.get(f"/api/auth/oidc/callback?code=abc&state={q['state'][0]}")
    assert "sso_error=verify" in unescape(replay.text) and anon3.get("/api/auth/me").status_code == 401
    # login CSRF: a callback URL started in the attacker's browser does not sign in someone else's browser
    idp.claims = {"sub": "u-777", "groups": ["ns-admins"]}
    attacker = TestClient(client.app, base_url="https://testserver")
    page = attacker.get("/api/auth/oidc/start").text
    q = parse_qs(urlsplit(unescape(re.search(r'url=([^"]+)"', page).group(1))).query)
    idp.nonce = q["nonce"][0]
    victim = TestClient(client.app, base_url="https://testserver")
    r = victim.get(f"/api/auth/oidc/callback?code=abc&state={q['state'][0]}")
    assert "sso_error=verify" in r.text and victim.get("/api/auth/me").status_code == 401
    # provider error text never reaches the login page
    r = anon3.get("/api/auth/oidc/callback?error=Your+account+was+suspended,+call+%2B1-555")
    assert "sso_error=provider" in r.text and "555" not in r.text
    # somebody without a role, or a provider that is away for a moment, does not keep others at the same address out
    idp.claims = {"sub": "u-999", "preferred_username": "guest", "groups": ["staff"]}
    for _ in range(8):
        assert "sso_error=no_role" in _sso_login(anon3, idp)[0].text
    idp.claims = {"sub": "u-123", "groups": ["ns-ops"]}
    idp.away = True
    for _ in range(8):
        assert "sso_error=start" in _sso_login(anon3, idp)[0].text
    idp.away = False
    assert anon3.get("/api/auth/me").status_code == 401
    assert 'url=/"' in _sso_login(anon3, idp)[0].text and anon3.get("/api/auth/me").json()["role"] == "operator"
    # public providers: either allowed domains or nobody without a role
    r = client.put("/api/sso", headers=H, json={"issuer": "https://accounts.google.com", "default_role": "viewer", **pw})
    assert r.status_code == 400


def test_jwt_checks():
    idp = MockIdP()
    keys = {"keys": [idp.jwk()]}
    idp.nonce = "n1"
    claims = oidc.verify_jwt(idp.id_token(), keys, ISSUER, "novashield", "n1")
    assert claims["sub"] == "u-123"
    for kw, msg in (({"audience": "other"}, "audience"), ({"nonce": "n2"}, "nonce"), ({"issuer": "https://evil"}, "issuer")):
        args = {"issuer": ISSUER, "audience": "novashield", "nonce": "n1", **kw}
        with pytest.raises(oidc.OIDCError, match=msg):
            oidc.verify_jwt(idp.id_token(), keys, args["issuer"], args["audience"], args["nonce"])
    idp.claims = {"exp": int(time.time()) - 3600}
    with pytest.raises(oidc.OIDCError, match="expired"):
        oidc.verify_jwt(idp.id_token(), keys, ISSUER, "novashield", "n1")
    none_alg = b64u(json.dumps({"alg": "none"}).encode()) + "." + b64u(b'{"sub":"x"}') + "."
    with pytest.raises(oidc.OIDCError, match="not allowed"):
        oidc.verify_jwt(none_alg, keys, ISSUER, "novashield", None)
    # ES256 tokens
    ek = ec.generate_private_key(ec.SECP256R1())
    n = ek.public_key().public_numbers()
    jwk = {"kty": "EC", "crv": "P-256", "kid": "e1", "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}
    h = b64u(json.dumps({"alg": "ES256", "kid": "e1"}).encode())
    p = b64u(json.dumps({"iss": ISSUER, "aud": ["novashield"], "exp": time.time() + 60, "sub": "e"}).encode())
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    r_, s_ = decode_dss_signature(ek.sign(f"{h}.{p}".encode(), ec.ECDSA(hashes.SHA256())))
    tok = f"{h}.{p}.{b64u(r_.to_bytes(32, 'big') + s_.to_bytes(32, 'big'))}"
    assert oidc.verify_jwt(tok, {"keys": [jwk]}, ISSUER, "novashield", None)["sub"] == "e"
    _ = serialization  # keep import for readers generating keys
