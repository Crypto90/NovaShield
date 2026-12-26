# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Backups and snapshots of an earlier version: their database has fewer tables and columns than this one."""
import dataclasses
import io

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import Session

from novashield import backup, migrations
from novashield.config import get_settings
from novashield.crypto import Vault
from novashield.db import Base
from novashield.models import Credential, Host, NotificationChannel, Setting, User

PASSPHRASE = "a-long-passphrase"
OTHER_KEY = "another-vault-key-0123456789-0123456789-0123456789"
NEW_COLUMNS = {"hosts": ("last_scan_try", "scan_fails", "scan_told", "observed_since", "observed_at", "observed_before",
                         "own_ips", "dns_ips"),
               "threat_ips": ("shares", "held_by"), "honeypot_sessions": ("sensor", "score_due"), "users": ("oidc_sub",)}


def old_database(path, key: str) -> None:
    eng, vault = create_engine(f"sqlite:///{path}"), Vault(key)
    Base.metadata.create_all(eng)
    with Session(eng) as db:
        cred = Credential(name="login", kind="password", secret_enc=vault.encrypt("one", "credential"))
        db.add(cred)
        db.flush()
        db.add_all([Host(name="old", address="192.0.2.7", credential_id=cred.id, sudo_password_enc=vault.encrypt("two", "sudo"), log_cursors={"ssh": 5.0}),
                    User(username="owner", password_hash="x", role="admin", totp_secret_enc=vault.encrypt("three", "totp")),
                    NotificationChannel(name="phone", kind="ntfy", config_enc=vault.encrypt("{}", "notify:ntfy"), events=["*"]),
                    Setting(key="ai", value={"api_key_enc": vault.encrypt("four", "ai")}), Setting(key=migrations.KEY, value=2)])
        db.commit()
    with eng.begin() as c:
        c.execute(text("DROP TABLE web_traffic_hours"))
        for table, columns in NEW_COLUMNS.items():
            for index in inspect(eng).get_indexes(table):
                if set(index["column_names"]) & {*columns, "score"}:
                    c.execute(text(f"DROP INDEX {index['name']}"))
            for col in columns:
                c.execute(text(f"ALTER TABLE {table} DROP COLUMN {col}"))
    eng.dispose()


def test_an_earlier_version_can_go_on_with_a_new_database(tmp_path):
    """It does not know the columns that came later: a row it adds has no value for them."""
    eng = create_engine(f"sqlite:///{tmp_path}/new.db")
    Base.metadata.create_all(eng)
    for table, columns in NEW_COLUMNS.items():
        nullable = {c["name"]: c["nullable"] for c in inspect(eng).get_columns(table)}
        assert [c for c in columns if not nullable[c]] == []
    eng.dispose()


@pytest.fixture()
def pending():
    path = get_settings().data_dir / backup.PENDING
    yield path
    for f in path.parent.glob(backup.PENDING + "*"):
        f.unlink()


def files(pending) -> list[str]:
    return sorted(f.name for f in pending.parent.glob(backup.PENDING + "*"))


def made_with(key: str, tmp_path, monkeypatch, include_key: bool = True) -> tuple[bytes, bytes]:
    """(backup file, snapshot) of an old database whose secrets are encrypted with this key."""
    db_file, snap = tmp_path / "old.db", tmp_path / "old.nssnap"
    if not db_file.exists():
        old_database(db_file, key)
    with monkeypatch.context() as m:
        own = dataclasses.replace(get_settings(), secret_key=key)
        m.setattr(backup, "get_settings", lambda: own)
        m.setattr(backup, "snapshot_db", lambda dest: dest.write_bytes(db_file.read_bytes()))
        blob = backup.create_backup(PASSPHRASE, include_key).read()
        backup.encrypt_snapshot(db_file, snap)
    return blob, snap.read_bytes()


def check(pending) -> None:
    """The staged database has this version's columns, its data and secrets that open with the key NovaShield runs with."""
    assert files(pending) == [backup.PENDING]
    eng, vault = create_engine(f"sqlite:///{pending}"), Vault(get_settings().secret_key)
    tables = set(inspect(eng).get_table_names())
    assert set(Base.metadata.tables) <= tables
    for table, columns in NEW_COLUMNS.items():
        assert set(columns) <= {c["name"] for c in inspect(eng).get_columns(table)}
    with Session(eng) as db:
        h, u = db.query(Host).one(), db.query(User).one()
        assert (h.name, h.scan_fails, h.log_cursors) == ("old", 0, {"ssh": 5.0}) and u.username == "owner"
        assert vault.decrypt(h.credential.secret_enc, "credential") == "one" and vault.decrypt(h.sudo_password_enc, "sudo") == "two"
        assert vault.decrypt(u.totp_secret_enc, "totp") == "three"
        assert vault.decrypt(db.get(Setting, "ai").value["api_key_enc"], "ai") == "four"
        assert db.get(Setting, migrations.KEY).value == 2  # its data is migrated when NovaShield starts with it
        assert migrations.run(db) == migrations.MIGRATIONS[-1][0]
    eng.dispose()


@pytest.mark.parametrize("include_key", [True, False])
def test_a_backup_of_an_earlier_version_is_restored(tmp_path, monkeypatch, pending, include_key):
    blob, _ = made_with(get_settings().secret_key, tmp_path, monkeypatch, include_key)
    assert "rekeyed" not in backup.stage_restore(io.BytesIO(blob), PASSPHRASE)
    check(pending)


def test_a_backup_of_an_earlier_version_with_another_vault_key_is_restored(tmp_path, monkeypatch, pending):
    blob, _ = made_with(OTHER_KEY, tmp_path, monkeypatch)
    assert backup.stage_restore(io.BytesIO(blob), PASSPHRASE)["rekeyed"] == 5
    check(pending)


def test_a_snapshot_of_an_earlier_version_is_restored(tmp_path, monkeypatch, pending):
    _, snap = made_with(get_settings().secret_key, tmp_path, monkeypatch)
    folder = get_settings().data_dir / "backups"
    folder.mkdir(exist_ok=True)
    path = folder / "novashield-20261201-030000.nssnap"
    path.write_bytes(snap)
    try:
        assert backup.stage_snapshot(path.name)["snapshot"] == path.name
        check(pending)
    finally:
        path.unlink()


def test_a_backup_that_cannot_be_used_leaves_nothing_behind(tmp_path, monkeypatch, pending):
    blob, _ = made_with(OTHER_KEY, tmp_path, monkeypatch, include_key=False)
    with pytest.raises(backup.BackupError, match="different vault key"):
        backup.stage_restore(io.BytesIO(blob), PASSPHRASE)
    assert files(pending) == []
    whole = (tmp_path / "old.db").read_bytes()
    with pytest.raises(backup.BackupError, match="cannot be read"):
        damaged = tmp_path / "damaged.db"
        damaged.write_bytes(whole[:100] + b"\0" * (len(whole) - 100))
        backup._stage_db(damaged, None)
    assert files(pending) == []
    blob, _ = made_with(OTHER_KEY, tmp_path, monkeypatch)  # and the next one is taken as it is
    backup.stage_restore(io.BytesIO(blob), PASSPHRASE)
    check(pending)
