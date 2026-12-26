# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Others may use NovaShield's address as well (a NAT, a VPN exit): it is never blocked, but what happens there is recorded and told."""
import time
from datetime import timedelta

import pytest
from sqlalchemy import func

from novashield import engine, shield
from novashield.api import host_routes
from novashield.db import session_scope
from novashield.models import Credential, Host, ThreatEvent, ThreatIP, utcnow
from test_address_change import NEW, OLD, STAMP, accepted, failed, logins
from test_protected_systems import SETTINGS, blocklist, connected, fleet  # noqa: F401  (the fixture)


def with_password(ip, user="root"):
    return accepted(ip, user).replace("publickey", "password").split(": ED25519")[0]


@pytest.fixture()
def web(fleet):
    a = fleet("web", address="192.0.2.70", username="novashield")
    connected(a, NEW)
    return a


def test_a_guessed_password_is_told(fleet, web):
    logins(web, *failed(NEW, 30), with_password(NEW))
    assert [t.split(" on ")[0] for t, _ in fleet.sent] == ["Successful SSH login after brute force"]
    assert "NovaShield uses this address as well" in fleet.sent[0][1] and "30 failed attempts" in fleet.sent[0][1]
    with session_scope() as db:
        t = db.query(ThreatIP).filter(ThreatIP.ip == NEW).one()
        assert (t.status, t.score, t.events_total, t.note) == ("observed", 0, 30, shield.SHARED_NOTE)
        shield.evaluate(db, SETTINGS)
        assert t.status == "observed" and NEW not in db.get(Host, web).log_cursors.get("login_ips", [])
    assert blocklist() == []


def test_the_owner_behind_the_same_router_is_no_news(fleet, web):
    logins(web, with_password(NEW, "admin"), accepted(NEW, "admin"), *failed(NEW, 3), with_password(NEW, "admin"))
    logins(web, *failed(NEW, 20), accepted(NEW, "admin"))  # a key is not guessed
    assert fleet.sent == []


def test_novashields_own_refused_logins_do_not_count(fleet, web):
    lines = [STAMP.format(utcnow()) + f"Invalid user novashield from {NEW} port {5000 + i}" for i in range(8)]
    lines += [STAMP.format(utcnow()) + f"Connection closed by authenticating user novashield {NEW} port {6000 + i} [preauth]" for i in range(8)]
    logins(web, *lines, with_password(NEW, "admin"))
    assert fleet.sent == []
    with session_scope() as db:
        assert db.query(ThreatEvent).count() == 0
    logins(web, *(l.replace(NEW, OLD) for l in lines))  # from elsewhere they are attacks like any other
    with session_scope() as db:
        assert db.query(ThreatIP).one().ip == OLD


@pytest.fixture()
def legacy(fleet):
    """NovaShield logs in to this server as root, with a password."""
    with session_scope() as db:
        key = Credential(name=f"password {time.time_ns()}", kind="password", secret_enc="x")
        db.add(key)
        db.flush()
        cid = key.id
    a = fleet("legacy", address="192.0.2.71", username="root", credential_id=cid)
    connected(a, NEW)
    yield a, cid
    with session_scope() as db:
        db.query(Credential).filter(Credential.id == cid).delete()


def kinds(ip):
    with session_scope() as db:
        return dict(db.query(ThreatEvent.kind, func.sum(ThreatEvent.count)).filter(ThreatEvent.ip == ip).group_by(ThreatEvent.kind).all())


def test_refused_passwords_of_novashields_account(fleet, legacy, web):
    """They are listed, but the next password login from there was not guessed - on any server. Those for other accounts count."""
    a, _ = legacy
    logins(a, *failed(NEW, 9), with_password(NEW, "admin"))
    logins(web, with_password(NEW, "admin"))
    assert fleet.sent == [] and kinds(NEW) == {"ssh_own": 9}
    logins(a, *(l.replace("for root", "for admin") for l in failed(NEW, 6)), with_password(NEW, "admin"))
    assert ["6 failed attempts" in m for _, m in fleet.sent] == [True] and kinds(NEW) == {"ssh_own": 9, "ssh_failed": 6}
    logins(a, *failed(OLD, 9), with_password(OLD))  # from elsewhere it is guessing
    assert ["9 failed attempts" in m for _, m in fleet.sent] == [False, True] and kinds(OLD) == {"ssh_failed": 9}


@pytest.mark.parametrize("change", [{}, {"username": "novashield"}])
def test_a_log_that_is_read_after_the_change_to_a_key(fleet, legacy, change):
    a, _ = legacy
    with session_scope() as db:
        key = Credential(name=f"key {time.time_ns()}", kind="ssh_key", secret_enc="x", public_key="ssh-ed25519 AAAA x")
        db.add(key)
        db.flush()
        host_routes._apply(db, db.get(Host, a), {"credential_id": key.id, **change}, "admin")
    with session_scope() as db:
        h = db.get(Host, a)
        assert h.log_cursors["account_before"][:2] == ["root", False] and h.credential.kind == "ssh_key"
        before = dict(h.log_cursors)
        host_routes._apply(db, h, {"credential_id": h.credential_id, "username": h.username, "notes": "same way in"}, "admin")
        assert h.log_cursors == before
    logins(a, *failed(NEW, 9), with_password(NEW))
    assert fleet.sent == [] and kinds(NEW) == {"ssh_own": 9}
    with session_scope() as db:
        h = db.get(Host, a)
        h.log_cursors = {**h.log_cursors, "account_before": ["root", False, h.log_cursors["account_before"][2] - 600]}
    logins(a, *failed(NEW, 7), with_password(NEW))  # long after the change: somebody else
    assert ["7 failed attempts" in m for _, m in fleet.sent] == [True]


def test_the_way_novashield_logs_in(fleet, legacy):
    """With a password the server's log shows other lines; the account it used before the switch to the gate is its own as well."""
    a, cid = legacy
    logins(a, *failed(NEW, 9), with_password(NEW))
    assert fleet.sent == []
    engine._store_access(a, {"mode": "gate", "tier": "protect"}, "novashield")
    with session_scope() as db:
        h = db.get(Host, a)
        assert h.username == "novashield" and h.log_cursors["account_before"][:2] == ["root", False]
        h.credential_id = None
        db.query(Credential).filter(Credential.id == cid).delete()
    logins(a, accepted(NEW, "root"), accepted(NEW))
    assert fleet.sent == []
    with session_scope() as db:
        h = db.get(Host, a)
        h.log_cursors = {**h.log_cursors, "account_before": ["root", False, h.log_cursors["account_before"][2] - 600]}
        h.observed_since = utcnow() - timedelta(hours=1)
    logins(a, *failed(NEW, 5), with_password(NEW))  # long after the switch: somebody else
    assert len(fleet.sent) == 1
