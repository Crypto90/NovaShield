# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The setup command of a push agent names the key of NovaShield's own certificate, whatever address the agents use."""
import re

import pytest
from fastapi.testclient import TestClient

from novashield import gate
from novashield.__main__ import ensure_certificate
from novashield.config import get_settings
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import Setting
from test_review_fixes import _login

OURS = {"X-NovaShield": "1"}


@pytest.fixture()
def certificate(monkeypatch, tmp_path):
    data = get_settings().data_dir
    kept = {n: (data / n).read_bytes() for n in ("tls.crt", "tls.key") if (data / n).exists()}
    monkeypatch.delenv("NOVASHIELD_TLS_CERT", raising=False)
    yield ensure_certificate(data)[0]
    for n in ("tls.crt", "tls.key"):
        (data / n).unlink(missing_ok=True)
        if n in kept:
            (data / n).write_bytes(kept[n])


def _setup(admin, public_url: str, name: str) -> tuple[str, str]:
    """(address, pin) in the command for a new server, and in the one after its token was renewed."""
    with session_scope() as db:
        db.merge(Setting(key="public_url", value=public_url))
    r = admin.post("/api/hosts", json={"name": name, "address": "192.0.2.77", "kind": "linux", "connection": "agent"}, headers=OURS)
    assert r.status_code == 200, r.text
    texts = [r.json()["agent_setup"], admin.post(f"/api/hosts/{r.json()['id']}/agent-token", headers=OURS).json()["agent_setup"]]
    admin.delete(f"/api/hosts/{r.json()['id']}", headers=OURS)
    out = {re.search(r"NS_AGENT_URL='?([^' ]+)'? .*NS_AGENT_PIN='?([^' ]*)'? ", t).groups() for t in texts}
    assert len(out) == 1
    return out.pop()


def test_the_pin_is_there_with_and_without_a_public_url(certificate, monkeypatch, tmp_path):
    pin = gate.tls_pin(certificate.read_bytes())
    try:
        with TestClient(create_app(), base_url="https://testserver") as c:
            admin = _login(c, "admin")
            assert _setup(admin, "", "pin-direct") == ("https://testserver", pin)
            assert _setup(admin, "https://novashield.home.example:8443", "pin-public") == ("https://novashield.home.example:8443", pin)
            other = ensure_certificate(tmp_path)[0]  # a certificate the operator has given
            monkeypatch.setenv("NOVASHIELD_TLS_CERT", str(other))
            assert _setup(admin, "https://novashield.home.example:8443", "pin-given")[1] == gate.tls_pin(other.read_bytes()) != pin
            monkeypatch.setenv("NOVASHIELD_TLS_CERT", str(tmp_path / "missing"))
            assert _setup(admin, "https://novashield.example.com", "pin-none")[1] == ""  # a reverse proxy does the TLS: checked as usual
    finally:
        with session_scope() as db:
            db.query(Setting).filter(Setting.key == "public_url").delete()
