# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""0.4.7: encrypted local snapshots, no API token without an expiry date, pinned supply chain."""
import re
import sqlite3
import time
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from novashield import backup
from novashield.auth import TOKEN_GRACE_DAYS, token_housekeeping
from novashield.config import get_settings
from novashield.crypto import hash_password, token_hash
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import ApiToken, AuditLog, Setting, User, utcnow

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def backups():
    d = get_settings().data_dir / "backups"
    d.mkdir(exist_ok=True)
    for f in d.iterdir():
        f.unlink()
    yield d
    for f in d.iterdir():
        f.unlink()
    (get_settings().data_dir / backup.PENDING).unlink(missing_ok=True)


def test_automatic_snapshots_are_encrypted(backups):
    with session_scope() as db:
        db.add(Setting(key=f"marker-{time.time_ns()}", value={"text": "snapshot-plaintext-marker"}))
    path = backup.auto_backup(keep=7)
    assert path.suffix == ".nssnap" and path.stat().st_mode & 0o077 == 0
    blob = path.read_bytes()
    assert blob.startswith(backup.SNAP_MAGIC) and b"SQLite format 3" not in blob and b"snapshot-plaintext-marker" not in blob
    out = backups / "check.sqlite"
    with out.open("wb") as f:
        backup.decrypt_snapshot(path, f.write)
    with sqlite3.connect(out) as con:
        assert con.execute("select count(*) from settings where value like '%snapshot-plaintext-marker%'").fetchone()[0] == 1
    out.unlink()
    with pytest.raises(backup.BackupError, match="another vault key"):
        backup.decrypt_snapshot(path, lambda data: None, secret_key="some-other-instance-key-0123456789")
    assert [s["encrypted"] for s in backup.list_backups()] == [True]
    assert not list(backups.glob(".*"))  # no plain copy left behind


def test_plain_snapshots_from_older_versions_get_encrypted(backups):
    plain = backups / "novashield-20261201-030000.db"
    backup.snapshot_db(plain)
    backup.encrypt_plain_snapshots(backups)
    assert not plain.exists()
    enc = backups / "novashield-20261201-030000.nssnap"
    data = []
    backup.decrypt_snapshot(enc, data.append)
    assert data[0].startswith(b"SQLite format 3\x00")
    for i in range(3):  # keep: the oldest go
        backup.auto_backup(keep=2)
        time.sleep(1.05)
    assert len(list(backups.glob("novashield-*.nssnap"))) == 2


def test_snapshot_restore_is_staged_and_needs_the_password(backups):
    from sqlalchemy import create_engine

    from novashield.models import Base

    clean = backups / "clean.sqlite"  # the shared test database holds secrets of other tests' keys: a clean one
    eng = create_engine(f"sqlite:///{clean}")
    Base.metadata.create_all(eng)
    eng.dispose()
    path = backups / "novashield-20261207-030000.nssnap"
    backup.encrypt_snapshot(clean, path)
    clean.unlink()
    info = backup.stage_snapshot(path.name)
    pending = get_settings().data_dir / backup.PENDING
    assert info["snapshot"] == path.name and pending.read_bytes().startswith(b"SQLite format 3\x00")
    pending.unlink()
    for bad in ("../novashield.db", ".hidden.nssnap", "x.txt"):
        with pytest.raises(backup.BackupError):
            backup.stage_snapshot(bad)
    name = f"snap-admin-{time.time_ns()}"
    with session_scope() as db:
        db.add(User(username=name, password_hash=hash_password("Review-Pass-123!"), role="admin"))
    with TestClient(create_app(), base_url="https://testserver") as c:
        assert c.post("/api/auth/login", json={"username": name, "password": "Review-Pass-123!"}).status_code == 200
        r = c.post(f"/api/backup/snapshots/{path.name}/restore", json={}, headers={"X-NovaShield": "1"})
        assert r.status_code == 400 and "password" in r.json()["detail"]  # nothing staged without the password
        assert not pending.exists()
        assert c.get(f"/api/backup/snapshots/{path.name}", headers={"X-NovaShield": "1"}).content.startswith(backup.SNAP_MAGIC)


def test_tokens_without_expiry_get_one_and_reminders_go_out_once(monkeypatch):
    sent: list[tuple[str, str]] = []
    monkeypatch.setattr("novashield.notify.notify", lambda event, sev, title, *a, **k: sent.append((event, title)))
    now = utcnow()
    with session_scope() as db:
        u = User(username=f"tok-{time.time_ns()}", password_hash="x", role="admin")
        db.add(u)
        db.flush()
        old = ApiToken(user_id=u.id, name="grafana-legacy", token_hash=token_hash(f"a{time.time_ns()}"), prefix="ns_a", expires_at=None)
        soon = ApiToken(user_id=u.id, name="ci", token_hash=token_hash(f"b{time.time_ns()}"), prefix="ns_b",
                        expires_at=now + timedelta(days=3))
        db.add_all([old, soon])
        db.flush()
        r = token_housekeeping(db, now)
        assert r["expiry_set"] >= 1 and old.expires_at == now + timedelta(days=TOKEN_GRACE_DAYS)
        assert any("without an expiry date" in t for _, t in sent) and any("'ci'" in t and "in 3 days" in t for _, t in sent)
        assert db.query(AuditLog).filter(AuditLog.action == "token.expiry_set").count() >= 1
        assert db.query(ApiToken).filter(ApiToken.expires_at.is_(None)).count() == 0
    sent.clear()
    with session_scope() as db:
        token_housekeeping(db, now + timedelta(hours=1))
    assert not any("'ci'" in t for _, t in sent)  # reminded once


def test_supply_chain_is_pinned():
    for wf in (ROOT / ".github/workflows").glob("*.yml"):
        for line in wf.read_text().splitlines():
            m = re.search(r"uses:\s*([^\s#]+)", line)
            if m and not m.group(1).startswith("./"):
                assert re.search(r"@[0-9a-f]{40}$", m.group(1)), f"{wf.name}: {m.group(1)} is not pinned by commit"
    assert re.search(r"^FROM python:[\w.-]+@sha256:[0-9a-f]{64}$", (ROOT / "Dockerfile").read_text(), re.M)
    dep = (ROOT / ".github/dependabot.yml").read_text()
    assert all(f"package-ecosystem: {e}" in dep for e in ("github-actions", "docker", "pip"))


def test_version_parts_are_single_digits():
    from novashield import __version__

    assert re.fullmatch(r"\d\.\d\.\d", __version__), f"{__version__}: after x.y.9 comes x.(y+1).0, after x.9.9 comes (x+1).0.0"
    assert f'version = "{__version__}"' in (ROOT / "pyproject.toml").read_text()
    assert f"NOVASHIELD_VERSION:-{__version__}" in (ROOT / "deploy/portainer-stack.yml").read_text()
