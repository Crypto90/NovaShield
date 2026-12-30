# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
import pytest
from fastapi.testclient import TestClient

from novashield.api import auth_routes
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import User

H = {"X-NovaShield": "1"}


@pytest.fixture(scope="module")
def client():
    with session_scope() as db:  # here NovaShield starts for the first time, whatever ran before in this process
        db.query(User).delete()
    with TestClient(create_app(), base_url="https://testserver") as c:
        yield c


def test_setup_login_csrf_and_roles(client):
    assert client.get("/api/status").json()["setup_required"] is True
    assert client.post("/api/setup", json={"token": "wrong", "username": "admin", "password": "Adm1n-Password!"}).status_code == 403
    token = auth_routes.SETUP_STATE["token"]
    assert client.post("/api/setup", json={"token": token, "username": "admin", "password": "weak"}).status_code == 400
    r = client.post("/api/setup", json={"token": token, "username": "admin", "password": "Adm1n-Password!"})
    assert r.status_code == 200 and r.json()["role"] == "admin"
    assert client.post("/api/setup", json={"token": token, "username": "second", "password": "Adm1n-Password!"}).status_code == 409
    # cookie auth without the CSRF header is refused for state-changing requests
    assert client.post("/api/scan-all").status_code == 403
    assert client.post("/api/scan-all", headers=H).status_code == 200
    # viewer cannot change anything
    viewer = {"username": "viewer1", "password": "Viewer-Pass-123", "role": "viewer"}
    assert client.post("/api/users", headers=H, json=viewer).status_code == 400  # needs the admin's own password
    assert client.post("/api/users", headers=H, json={**viewer, "confirm_password": "Adm1n-Password!"}).status_code == 200
    v = TestClient(client.app, base_url="https://testserver")
    assert v.post("/api/auth/login", json={"username": "viewer1", "password": "wrong-password"}).status_code == 401
    assert v.post("/api/auth/login", json={"username": "viewer1", "password": "Viewer-Pass-123"}).status_code == 200
    assert v.get("/api/hosts").status_code == 200
    assert v.post("/api/hosts", headers=H, json={"name": "x", "address": "192.0.2.1"}).status_code == 403
    assert v.put("/api/settings", headers=H, json={"shield_mode": "protect"}).status_code == 403


def test_security_headers_and_host_validation(client):
    r = client.get("/")
    assert "script-src 'self'" in r.headers["content-security-policy"] and r.headers["x-frame-options"] == "DENY"
    assert client.post("/api/hosts", headers=H, json={"name": "bad", "address": "1.2.3.4; rm -rf /"}).status_code == 400
    r = client.post("/api/hosts", headers=H, json={"name": "edge-router", "kind": "endpoint", "address": "192.0.2.1", "expected_ports": [80, 443]})
    assert r.status_code == 200 and r.json()["kind"] == "endpoint"
    assert client.patch(f"/api/hosts/{r.json()['id']}", headers=H, json={"port_guard": [{"proto": "tcp", "ports": "80;x"}]}).status_code == 400


def test_browsers_ask_whether_their_page_is_current(client):
    for path in ("/", "/assets/app.js", "/assets/pages/settings.js", "/assets/style.css", "/sw.js", "/status", "/favicon.svg"):
        assert client.get(path).headers["cache-control"] == "no-cache", path
    r = client.get("/assets/app.js")
    r = client.get("/assets/app.js", headers={"If-None-Match": r.headers["etag"]})
    assert r.status_code == 304 and r.headers["cache-control"] == "no-cache" and not r.content
    assert client.get("/api/status").headers["cache-control"] == "no-store"


def test_api_token_auth(client):
    # creating a token needs the password: a borrowed session alone cannot turn into lasting access
    assert client.post("/api/tokens", headers=H, json={"name": "ci"}).status_code == 400
    tok = client.post("/api/tokens", headers=H, json={"name": "ci", "password": "Adm1n-Password!"}).json()["token"]
    anon = TestClient(client.app, base_url="https://testserver")
    assert anon.get("/api/hosts").status_code == 401
    assert anon.get("/api/hosts", headers={"Authorization": f"Bearer {tok}"}).status_code == 200
    assert anon.get("/api/hosts", headers={"Authorization": "Bearer ns_invalid"}).status_code == 401
    bearer = {"Authorization": f"Bearer {tok}"}
    # tokens cannot do what needs the account owner
    assert anon.post("/api/tokens", headers=bearer, json={"name": "x", "password": "Adm1n-Password!"}).status_code == 403
    assert anon.post("/api/backup/create", headers=bearer, json={"passphrase": "x" * 12, "include_key": True,
                                                                  "password": "Adm1n-Password!"}).status_code == 403
    # read-only tokens act as viewers, and every token expires
    ro = client.post("/api/tokens", headers=H, json={"name": "ro", "days": 1, "read_only": True, "password": "Adm1n-Password!"}).json()
    assert "1 days" in ro["note"] and anon.post("/api/scan-all", headers={"Authorization": f"Bearer {ro['token']}"}).status_code == 403
    assert all(t["expires_at"] for t in client.get("/api/tokens").json())
    from novashield.db import session_scope
    from novashield.models import ApiToken, utcnow
    from datetime import timedelta

    with session_scope() as db:
        db.query(ApiToken).filter(ApiToken.name == "ro").update({"expires_at": utcnow() - timedelta(seconds=1)})
    assert anon.get("/api/hosts", headers={"Authorization": f"Bearer {ro['token']}"}).status_code == 401


def test_shield_manual_block_refuses_protected(client):
    assert client.post("/api/shield/block", headers=H, json={"ip": "10.1.2.3"}).status_code == 400
    assert client.post("/api/shield/block", headers=H, json={"ip": "203.0.113.99", "hours": 2}).status_code == 200


def test_ai_guardrails():
    from novashield import ai
    from novashield.db import session_scope
    from novashield.settings_store import all_settings

    with session_scope() as db:
        s = all_settings(db)
        assert ai._guard_block(db, "192.168.1.5", s)  # private range refused
        assert ai._guard_block(db, "not-an-ip", s)
        assert ai._guard_block(db, "203.0.113.77", s) is None
        cfg = {**ai.DEFAULT_CONFIG, "allowed_actions": ["block_ip", "run_safe_playbook"]}
        assert "not available" in ai._guard_playbook(db, 1, "custom_command", cfg, autopilot=True)


def test_bulk_actions_and_delete(client):
    ids = []
    for n in ("bulk-a", "bulk-b"):
        r = client.post("/api/hosts", headers=H, json={"name": n, "kind": "endpoint", "address": "192.0.2.50"})
        ids.append(r.json()["id"])
    assert client.post("/api/hosts/bulk", headers=H, json={"ids": ids, "action": "pause"}).json()["count"] == 2
    assert all(client.get(f"/api/hosts/{i}").json()["enabled"] is False for i in ids)
    assert client.post("/api/hosts/bulk", headers=H, json={"ids": ids, "action": "resume"}).status_code == 200
    assert client.post("/api/hosts/bulk", headers=H, json={"ids": ids, "action": "format-disks"}).status_code == 422
    r = client.patch(f"/api/hosts/{ids[0]}", headers=H, json={"name": "bulk-a2", "tags": ["x"], "enabled": False})
    assert r.status_code == 200 and r.json()["name"] == "bulk-a2" and r.json()["enabled"] is False
    assert client.delete(f"/api/hosts/{ids[0]}", headers=H).json()["ok"] is True
    assert client.get(f"/api/hosts/{ids[0]}").status_code == 404
    assert client.post("/api/hosts/bulk", headers=H, json={"ids": [ids[1]], "action": "delete"}).json()["count"] == 1


def test_backup_roundtrip_and_rekey(tmp_path):
    from novashield import backup
    from novashield.crypto import Vault
    from novashield.db import session_scope
    from novashield.models import Credential

    f = backup.create_backup("a-long-backup-passphrase", include_key=True)
    assert f.read().startswith(backup.MAGIC) and f.seek(0) == 0
    manifest, key, _ = backup.open_backup(f, "a-long-backup-passphrase", tmp_path / "copy.db")
    assert manifest["includes_key"] and key and (tmp_path / "copy.db").read_bytes().startswith(b"SQLite format 3")
    import pytest as _p

    with _p.raises(backup.BackupError):
        f.seek(0)
        backup.open_backup(f, "wrong passphrase!!", tmp_path / "other.db")
    # rekey re-encrypts secrets to a different vault key
    old, new = Vault(key), Vault("another-key-0123456789-0123456789-0123")
    with session_scope() as db:
        before = [old.decrypt(c.secret_enc, "credential") for c in db.query(Credential).all()]
        assert backup.rekey(db, old, new) >= len(before)
        after = [new.decrypt(c.secret_enc, "credential") for c in db.query(Credential).all()]
        assert before == after
        backup.rekey(db, new, old)  # restore original encryption for the other tests


def test_geo_map_network_block_and_intel_settings(client, monkeypatch):
    from novashield import geo, shield
    from novashield.db import session_scope
    from novashield.models import ThreatEvent, ThreatIP, utcnow
    from novashield.settings_store import all_settings

    db_geo = geo.GeoDB.parse(["45.155.204.0\t45.155.205.255\t48721\tNL\tBADHOST-AS", "185.220.100.0\t185.220.101.255\t60729\tDE\tTOR-EXIT"])
    monkeypatch.setattr(geo, "_db", db_geo)
    with session_scope() as db:
        db.add(ThreatIP(ip="45.155.205.9", score=30, status="blocked", kinds={"ssh_failed": 30}, host_ids=[], last_seen=utcnow()))
        db.add(ThreatEvent(ip="45.155.205.9", kind="ssh_failed", count=30, ts=utcnow()))
        db.add(ThreatEvent(ip="185.220.101.7", kind="web_scanner", count=2, ts=utcnow()))
    g = client.get("/api/shield/geo?hours=24").json()
    assert g["countries"]["NL"]["events"] == 30 and g["countries"]["NL"]["blocked"] == 1 and g["countries"]["DE"]["ips"] == 1
    assert g["asns"][0]["asn"] == 48721 and g["asns"][0]["network_block"] is None
    ipv = client.get("/api/shield/ips/45.155.205.9").json()
    assert ipv["ip"]["country"] == "NL" and ipv["geo"]["asn"] == 48721 and ipv["reputation_configured"] is False
    assert client.post("/api/shield/ips/45.155.205.9/reputation", headers=H).status_code == 400  # nothing configured
    # block a whole network: becomes a built-in feed, enforced through the normal block sets
    r = client.post("/api/shield/block-network", headers=H, json={"asn": 48721})
    assert r.status_code == 200 and r.json()["prefixes"] == 1
    assert client.post("/api/shield/block-network", headers=H, json={"asn": 48721}).status_code == 409
    assert client.post("/api/shield/block-network", headers=H, json={"asn": 1, "country": "DE"}).status_code == 400
    assert client.post("/api/shield/block-network", headers=H, json={"asn": 99999}).status_code == 400
    assert client.post("/api/shield/block-network", headers=H, json={"country": "de"}).status_code == 200
    with session_scope() as db:
        sets = shield.desired_sets(db, all_settings(db))
    assert "45.155.204.0/23" in sets["block4"] and "185.220.100.0/23" in sets["block4"]
    g = client.get("/api/shield/geo").json()
    assert g["asns"][0]["network_block"] and "DE" in g["blocked_countries"]
    # threat intelligence settings: keys are write-only
    r = client.put("/api/intel", headers=H, json={"abuseipdb_enabled": True, "abuseipdb_key": "k-123", "daily_budget": 50})
    cfg = r.json()["config"]
    assert r.status_code == 200 and cfg["abuseipdb_key_set"] and cfg["daily_budget"] == 50 and "k-123" not in r.text
    assert client.put("/api/intel", headers=H, json={"nope": 1}).status_code == 400
    assert client.get("/api/shield/ips/45.155.205.9").json()["reputation_configured"] is True
    hp = client.get("/api/shield/honeypot").json()
    assert hp["ssh"]["listening"] is False and "top_passwords" in hp
    assert client.put("/api/settings", headers=H, json={"honeypot_ssh_port": 70000}).status_code == 400


def test_dedicated_user_setup_script_and_verified_fingerprints(client):
    from novashield.connectors.ssh import parse_fingerprints

    creds = client.get("/api/credentials").json()
    managed = next(c for c in creds if c["name"] == "NovaShield key")
    r = client.get(f"/api/credentials/{managed['id']}/install?user=opsbot").json()
    blob = r["public_key"].split()[1]
    assert r["setup"].startswith("sh -es <<'NOVASHIELD'\nU=opsbot\n") and r["setup"].endswith("NOVASHIELD")
    assert "NOPASSWD:ALL" in r["setup"] and "visudo -cf" in r["setup"] and "ssh-keygen -lf" in r["setup"]
    assert f"drop_key /root/.ssh/authorized_keys '{blob}'" in r["setup"]  # NovaShield's key is removed from root
    assert client.get(f"/api/credentials/{managed['id']}/install?user=root").status_code == 400
    assert client.get(f"/api/credentials/{managed['id']}/install?user=bad;rm").status_code == 400
    out = "256 SHA256:/qEkF823rQHQFLC8wE/0/lENyKdlrneCBcj/vpfden0 root@vm (ED25519)\n3072 SHA256:3+RQFc+YeVX7FnaIcUqF313RbEKXd9QlOaRT4c/6EUg root@vm (RSA)"
    assert parse_fingerprints(out) == ["SHA256:/qEkF823rQHQFLC8wE/0/lENyKdlrneCBcj/vpfden0", "SHA256:3+RQFc+YeVX7FnaIcUqF313RbEKXd9QlOaRT4c/6EUg"]
    h = client.post("/api/hosts", headers=H, json={"name": "fp-host", "address": "192.0.2.77", "username": "novashield",
                                                   "options": {"host_key_fps": out}}).json()
    assert h["options"]["host_key_fps"][0].startswith("SHA256:/qEk") and len(h["options"]["host_key_fps"]) == 2
    assert client.patch(f"/api/hosts/{h['id']}", headers=H, json={"options": {"host_key_fps": "not a fingerprint"}}).status_code == 400
    assert client.post(f"/api/hosts/{h['id']}/switch-user", headers=H, json={"user": "root"}).status_code in (400, 422)


def test_generate_post_quantum_ssh_key(client):
    from novashield.connectors import ssh as ssh_mod

    managed = next(c for c in client.get("/api/credentials").json() if c["name"] == "NovaShield key")
    assert managed["key_type"] == "ssh-ed25519"  # the default stays the key every server accepts
    assert client.post("/api/credentials/generate", headers=H, json={"name": "bad type", "key_type": "rsa"}).status_code == 400
    if "mldsa44-ed25519" not in ssh_mod.key_types():
        pytest.skip("the installed cryptography has no ML-DSA support")
    r = client.post("/api/credentials/generate", headers=H, json={"name": "pq key", "key_type": "mldsa44-ed25519"})
    assert r.status_code == 200, r.text
    c = r.json()
    assert c["key_type"] == "ssh-mldsa44-ed25519" and c["public_key"].startswith("ssh-mldsa44-ed25519 ") and c["managed"]
    assert c["fingerprint"] == ssh_mod.fingerprint(c["public_key"])
    inst = client.get(f"/api/credentials/{c['id']}/install?from_=192.0.2.5").json()
    assert c["public_key"] in inst["command"] and c["public_key"] in inst["setup"] and c["public_key"] in inst["gate_setup"]
    # a host can use the key like the NovaShield key
    h = client.post("/api/hosts", headers=H, json={"name": "pq-host", "address": "192.0.2.78", "username": "novashield",
                                                    "credential_id": c["id"]})
    assert h.status_code == 200, h.text


def test_waf_policy_api(client):
    w = client.get("/api/waf").json()
    assert w["policy"]["mode"] == "detect" and len(w["hash"]) == 12
    assert client.put("/api/waf/policy", headers=H, json={**w["policy"], "rules": [{"id": 109001}]}).status_code == 400
    r = client.post("/api/waf/exclusions", headers=H, json={"id": 942100, "path": "/api/upload", "note": "upload form"})
    assert r.status_code == 200 and r.json()["hash"] != w["hash"]
    assert client.post("/api/waf/exclusions", headers=H, json={"id": 942100, "path": "/api/upload"}).status_code == 409
    assert client.post("/api/waf/exclusions", headers=H, json={"id": 942100, "path": "no-slash"}).status_code == 400
    assert client.put("/api/settings", headers=H, json={"waf_policy": {"mode": "block", "rules": [{"id": "x"}]}}).status_code == 400
    r = client.post("/api/waf/rollout", headers=H, json={})
    assert r.status_code == 200 and r.json()["started"] == []



def test_admin_networks_and_posture(client):
    from novashield.main import admin_nets, ip_allowed
    import ipaddress

    # the test client connects as "testclient" (not an IP): a list without it would lock the admin out
    assert client.put("/api/settings", headers=H, json={"admin_networks": ["10.0.0.0/8"]}).status_code == 400
    assert client.put("/api/settings", headers=H, json={"admin_networks": ["not-a-net"]}).status_code == 400
    nets = [ipaddress.ip_network("10.0.0.0/8")]
    assert ip_allowed("10.1.2.3", nets) and not ip_allowed("203.0.113.5", nets)
    # loopback alone proves nothing (a proxy on the same machine has it too) - only a direct local connection
    assert not ip_allowed("127.0.0.1", nets) and ip_allowed("127.0.0.1", nets, local=True)
    assert ip_allowed("::ffff:10.0.0.7", nets)
    admin_nets.__dict__.update(t=10**12, nets=nets, allow_act=True)  # simulate the setting
    try:
        assert client.get("/api/hosts").status_code == 403  # "testclient" is not in 10.0.0.0/8
        assert client.get("/api/public/status").status_code != 403  # the public status page is not behind the admin networks
        assert client.post("/api/agent/v1/stream", content="").status_code == 401  # agents reach their API (token required)
        assert client.get("/api/gate/install.sh").status_code == 200
    finally:
        admin_nets.__dict__.update(t=0, nets=[])
    items = {i["id"]: i for i in client.get("/api/system/posture").json()["items"]}
    assert items["NS-01"]["status"] in ("warn", "fail") and items["NS-02"]["status"] in ("warn", "fail")
    assert "NS-03" in items and "NS-04" in items


def test_the_exemption_of_search_engines_can_be_switched_off(client):
    page = client.get("/api/settings").json()
    assert page["values"]["shield_protect_search_engines"] is True and [x["name"] for x in page["search_engines"]] == ["Google", "Bing", "Apple", "DuckDuckGo"]
    for on in (False, True):
        assert client.put("/api/settings", headers=H, json={"shield_protect_search_engines": on}).status_code == 200
        assert client.get("/api/settings").json()["values"]["shield_protect_search_engines"] is on
