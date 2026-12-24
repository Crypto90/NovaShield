# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""'Keep history (days)' applies to everything that grows; what is still needed stays."""
from datetime import timedelta

from sqlalchemy import event

from novashield import allowsync, scheduler
from novashield.crypto import hash_password
from novashield.db import get_engine, session_scope
from novashield.models import (AIIncident, AIPendingAction, Finding, HoneypotSession, Job, Scan, ThreatIP, User, UserSession,
                               VulnCache, Vulnerability, utcnow)
from scan_helpers import add_host

OLD, NEW = utcnow() - timedelta(days=400), utcnow() - timedelta(days=1)


def _ids(model, **where) -> set:
    with session_scope() as db:
        return {r.id for r in db.query(model).filter_by(**where).all()}


def _add(*rows) -> list:
    with session_scope() as db:
        db.add_all(rows)
        db.flush()
        return [getattr(r, "id", None) for r in rows]


def test_old_history_goes_and_new_history_stays():
    gone = _add(HoneypotSession(ip="192.0.2.1", started_at=OLD), AIIncident(event="login", severity="high", title="t", created_at=OLD, status="done"),
                AIPendingAction(action="block_ip", created_at=OLD, status="executed"))
    kept = _add(HoneypotSession(ip="192.0.2.1", started_at=NEW), AIIncident(event="login", severity="high", title="t", created_at=NEW, status="done"),
                AIPendingAction(action="block_ip", created_at=NEW, status="executed"))
    with session_scope() as db:
        u = User(username="retention", password_hash=hash_password("x" * 12), role="viewer")
        db.add(u)
        db.flush()
        db.add_all([VulnCache(vuln_id="UNIT-OLD", data={}, fetched_at=OLD), VulnCache(vuln_id="UNIT-NEW", data={}, fetched_at=NEW),
                    UserSession(token_hash="unit-old", user_id=u.id, expires_at=OLD), UserSession(token_hash="unit-new", user_id=u.id, expires_at=utcnow())])
    scheduler.retention({"retention_days": 90})
    for model, a, b in zip((HoneypotSession, AIIncident, AIPendingAction), gone, kept):
        ids = _ids(model)
        assert a not in ids and b in ids, model
    with session_scope() as db:
        assert db.get(VulnCache, "UNIT-OLD") is None and db.get(VulnCache, "UNIT-NEW") is not None
        assert [s.token_hash for s in db.query(UserSession).filter(UserSession.token_hash.like("unit-%")).all()] == ["unit-new"]


def test_jobs_that_tell_what_is_installed_stay():
    hid = add_host("jobs")

    def job(playbook: str, status: str, when=OLD, **params) -> Job:
        return Job(host_id=hid, playbook=playbook, status=status, params=params, started_at=when, output="x" * 1000)

    ids = _add(job("fail2ban", "success", n=1), job("fail2ban", "success", n=2), job("fail2ban", "failed", n=3), job("fail2ban", "failed", n=4),
               job("time_sync", "running"), job("time_sync", "queued"), job("time_sync", "aborted"), job("time_sync", "success", NEW))
    scheduler.retention({"retention_days": 90})
    assert _ids(Job, host_id=hid) == {ids[1], ids[3], ids[4], ids[5], ids[7]}
    with session_scope() as db:
        assert allowsync.installed(db, hid) == [("fail2ban", {"n": 2})]


def test_what_waits_for_a_decision_stays():
    inc, other, running = _add(*(AIIncident(event="login", severity="high", title="t", created_at=OLD, status=s) for s in ("done", "done", "investigating")))
    pending, decided = _add(AIPendingAction(action="block_ip", created_at=OLD, status="pending", incident_id=inc),
                            AIPendingAction(action="block_ip", created_at=OLD, status="rejected", incident_id=other))
    scheduler.retention({"retention_days": 90})
    assert {inc, running} <= _ids(AIIncident) and other not in _ids(AIIncident)
    assert pending in _ids(AIPendingAction) and decided not in _ids(AIPendingAction)


def test_the_last_completed_scan_stays():
    hid = add_host("only-failures")
    ids = _add(*(Scan(host_id=hid, status=s, started_at=OLD) for s in ["done", "done", "running"] + ["failed"] * 45))
    _add(Finding(scan_id=ids[0], host_id=hid, check_id="X-1", category="x", title="t", severity="low", status="fail"),
         Vulnerability(scan_id=ids[0], host_id=hid, package="p"), Vulnerability(scan_id=ids[1], host_id=hid, package="p"))
    scheduler.retention({"retention_days": 90})
    assert _ids(Scan, host_id=hid) == {ids[1], ids[2], *ids[-5:]}
    assert not _ids(Finding, host_id=hid)
    with session_scope() as db:
        assert [v.scan_id for v in db.query(Vulnerability).filter(Vulnerability.host_id == hid).all()] == [ids[1]]


def test_rows_are_deleted_in_portions(monkeypatch):
    _add(*(HoneypotSession(ip="192.0.2.10", started_at=OLD) for _ in range(7)))
    rounds, real = [], scheduler.session_scope
    monkeypatch.setattr(scheduler, "session_scope", lambda: rounds.append(1) or real())
    monkeypatch.setattr(scheduler.time, "sleep", lambda s: rounds.append(s))
    assert scheduler._prune(HoneypotSession, HoneypotSession.ip == "192.0.2.10", batch=3) == 7
    assert rounds[0] == 1 and rounds.count(1) >= 3 and len(rounds) == 5  # three transactions, two pauses


def test_a_row_that_changed_meanwhile_stays():
    ids = _add(*(ThreatIP(ip=f"203.0.113.{n}", status="observed", last_seen=OLD) for n in (201, 202)))
    changed = []

    def between(conn, cursor, statement, parameters, context, executemany):  # after the selection, before the deletion
        if statement.startswith("DELETE FROM threat_ips") and not changed:
            changed.append(statement)
            with session_scope() as db:
                t = db.get(ThreatIP, ids[1])
                t.status, t.last_seen = "blocked", utcnow()

    event.listen(get_engine(), "before_cursor_execute", between)
    try:
        scheduler.retention({"retention_days": 90})
    finally:
        event.remove(get_engine(), "before_cursor_execute", between)
    assert changed and ids[0] not in _ids(ThreatIP) and ids[1] in _ids(ThreatIP, status="blocked")
