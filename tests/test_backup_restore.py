# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Backup and restore: nothing gets lost when a step fails or is cut off, large databases, the vault key, who can sign in afterwards."""
import dataclasses
import io
import json
import os
import re
import shutil
import sqlite3
import time
import tracemalloc
import zipfile
import zlib
from datetime import timedelta
from pathlib import Path
from urllib.parse import quote

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from novashield import __main__ as start
from novashield import ai, backup, config, db as store, engine, intel, notify, offsite, oidc, posture, sensors
from novashield.auth import throttle
from novashield.config import get_settings
from novashield.crypto import Vault, get_vault, token_hash
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import ActionToken, ApiToken, AuditLog, Credential, Host, Passkey, Setting, User, UserSession, utcnow
from web_helpers import PASSWORD, add_user, browser, drop_user, token_of

PASSPHRASE = "a-long-passphrase"
OTHER_KEY = "another-vault-key-0123456789-0123456789-0123456789"


@pytest.fixture(scope="module", autouse=True)
def own_database(tmp_path_factory):
    """These tests are about everything that is stored: what other files have left in the shared database is not part of it."""
    folder = tmp_path_factory.mktemp("own")
    with pytest.MonkeyPatch.context() as m:
        m.setattr(config, "_settings", dataclasses.replace(get_settings(), data_dir=folder, database_url=f"sqlite:///{folder}/test.db"))
        m.setattr(store, "_engine", None)
        m.setattr(store, "_SessionLocal", None)
        store.init_engine(get_settings().database_url)
        yield
        store.get_engine().dispose()


def sql(path, text: str) -> list:
    con = sqlite3.connect(path)
    try:
        return con.execute(text).fetchall()
    finally:
        con.close()


def opened(path: Path, key: str | None = None) -> bytes:
    data = []
    backup.decrypt_snapshot(path, data.append, key)
    return b"".join(data)


# --------------------------------------------------------------------------- the start with a restored database


@pytest.fixture()
def machine(tmp_path, monkeypatch):
    """A data folder of its own: the process was ended while its latest change was only in the write-ahead log, a restore is prepared."""
    work = tmp_path / "work.db"
    con = sqlite3.connect(work)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE users (name)")
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.execute("INSERT INTO users VALUES ('now')")
    con.commit()
    data = tmp_path / "data"
    data.mkdir()
    for suffix in ("", "-wal", "-shm"):
        shutil.copy(f"{work}{suffix}", data / f"novashield.db{suffix}")
    con.close()
    con = sqlite3.connect(data / backup.PENDING)
    con.executescript("CREATE TABLE users AS SELECT 'then' AS name; CREATE TABLE sessions (id); CREATE TABLE settings (key); CREATE TABLE credentials (id)")
    con.close()
    own = dataclasses.replace(get_settings(), data_dir=data, database_url=f"sqlite:///{data}/novashield.db")
    monkeypatch.setattr(backup, "get_settings", lambda: own)
    monkeypatch.setattr(backup, "_refused", "")
    return data


def test_the_copy_before_a_restore_has_the_latest_changes(machine, tmp_path):
    assert backup.activate_pending_restore(machine)
    assert sql(machine / "novashield.db", "SELECT name FROM users") == [("then",)]
    (copy,) = (machine / "backups").iterdir()
    assert re.fullmatch(r"pre-restore-[\d-]+\.nssnap", copy.name) and copy.stat().st_mode & 0o077 == 0
    (tmp_path / "copy.db").write_bytes(opened(copy))
    assert sql(tmp_path / "copy.db", "SELECT name FROM users") == [("now",)]


def test_a_damaged_database_can_be_replaced(machine):
    db = machine / "novashield.db"
    db.write_bytes(b"\0" * 100 + db.read_bytes()[100:])
    assert backup.activate_pending_restore(machine)
    assert sql(db, "SELECT name FROM users") == [("then",)]
    (copy,) = (machine / "backups").iterdir()
    assert b"now" in opened(copy)


def test_a_log_that_cannot_be_folded_in_stays_with_its_database(machine, monkeypatch, tmp_path):
    before = [(machine / f"novashield.db{x}").read_bytes() for x in ("", "-wal")]
    monkeypatch.setattr(backup, "_fold_log", lambda db_file: None)
    assert backup.activate_pending_restore(machine)
    backup.tidy(machine)
    assert sql(machine / "novashield.db", "SELECT name FROM users") == [("then",)]
    kept = sorted((machine / "backups").iterdir())
    assert [p.read_bytes() for p in kept] == before and kept[1].name == kept[0].name + "-wal"


@pytest.mark.parametrize("size", [0, 5000, -1000])
def test_a_half_written_restore_is_not_used(machine, size, monkeypatch):
    pending = machine / backup.PENDING
    pending.write_bytes(pending.read_bytes()[:size])
    assert not backup.activate_pending_restore(machine) and not pending.exists()
    assert sql(machine / "novashield.db", "SELECT name FROM users") == [("now",)]
    sent = []
    monkeypatch.setattr(notify, "notify", lambda *a, **k: sent.append(a))
    for _ in range(2):  # told once
        backup.report_restore()
    assert [a[:3] for a in sent] == [("backup", "high", "The restore was not carried out")]
    with session_scope() as db:
        assert db.query(AuditLog).filter(AuditLog.action == "backup.restore_failed").count() >= 1


def test_what_a_killed_process_left_is_removed_at_the_start(machine):
    folder = machine / "backups"
    left = [folder / "tmpab12cd34" / "snapshot.db", machine / ".restore-x1y2_z34" / "novashield.db", folder / ".novashield-20261201-030000.nssnap.tmp",
            machine / ".tls.key.tmp"]
    for f in left:
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(b"x")
    keep = [folder / "novashield-20261201-030000.nssnap", folder / "tmp-notes" / "a.txt", folder / "tmpab12cd35" / "mine.txt",
            machine / "restore-of-may" / "novashield.db", machine / ".hidden.tmp"]
    for f in keep:
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(b"x")
    backup.tidy(machine)
    assert not any(f.exists() for f in left) and not left[0].parent.exists() and not left[1].parent.exists()
    assert all(f.exists() for f in keep) and (machine / backup.PENDING).exists()


# --------------------------------------------------------------------------- files


def test_the_files_are_the_same_as_before(tmp_path):
    """Files of earlier versions, made and read in one piece."""
    f = backup.create_backup(PASSPHRASE)
    blob, n = f.read(), len(backup.MAGIC)
    with zipfile.ZipFile(io.BytesIO(AESGCM(backup._kdf(PASSPHRASE, blob[n:n + 16])).decrypt(blob[n + 16:n + 28], blob[n + 28:], backup.MAGIC))) as z:
        whole = z.read("novashield.db")
        assert json.loads(z.read("manifest.json"))["includes_key"] and z.read("secret.key").decode() == get_settings().secret_key
    db_file, snap = tmp_path / "a.db", tmp_path / "a.nssnap"
    db_file.write_bytes(whole)
    backup.encrypt_snapshot(db_file, snap)
    blob, n = snap.read_bytes(), len(backup.SNAP_MAGIC)
    aead = AESGCM(backup._snap_key())
    assert zlib.decompress(aead.decrypt(blob[n:n + 12], blob[n + 12:], backup.SNAP_MAGIC)) == whole == opened(snap)
    snap.write_bytes(backup.SNAP_MAGIC + b"n" * 12 + aead.encrypt(b"n" * 12, zlib.compress(whole, 6), backup.SNAP_MAGIC))
    assert opened(snap) == whole
    for damaged in (blob[:-1], blob[:len(blob) // 2], blob[:n + 20], blob[:-20] + b"\0" + blob[-19:]):
        snap.write_bytes(damaged)
        with pytest.raises(backup.BackupError, match="damaged"):
            opened(snap)


@pytest.fixture()
def staged():
    """The database that is prepared for the next start."""
    path = get_settings().data_dir / backup.PENDING
    path.unlink(missing_ok=True)
    yield path
    path.unlink(missing_ok=True)


def test_a_large_database_does_not_fill_the_memory(staged, monkeypatch, tmp_path):
    big = tmp_path / "big.db"
    backup.snapshot_db(big)
    con = sqlite3.connect(big)
    con.execute("CREATE TABLE ballast AS WITH n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 60) SELECT randomblob(1000000) AS x FROM n")
    con.commit()
    con.close()
    monkeypatch.setattr(backup, "_db_path", lambda: get_settings().data_dir / "other.db")
    monkeypatch.setattr(backup, "snapshot_db", lambda dest: shutil.copy(big, dest))
    steps = {}

    def measure(name, fn, *args):
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        out = fn(*args)
        steps[name] = (tracemalloc.get_traced_memory()[1] - before) / 2**20
        return out

    tracemalloc.start()
    try:
        snap = measure("snapshot", backup.auto_backup)
        f = measure("backup", backup.create_backup, PASSPHRASE)
        measure("restore of the snapshot", backup.stage_snapshot, snap.name)
        measure("restore of the backup", backup.stage_restore, f, PASSPHRASE)
        plain = snap.with_name("novashield-20260101-000000.db")
        shutil.copy(big, plain)
        measure("plain copy", backup.encrypt_plain_snapshots, plain.parent)
    finally:
        tracemalloc.stop()
        for x in snap.parent.iterdir():
            x.unlink()
    assert staged.stat().st_size > 60e6 and max(steps.values()) < 15, steps


def test_a_snapshot_that_fails_leaves_nothing(monkeypatch, tmp_path):
    def full(self, data):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(backup._Seal, "write", full)
    folder = get_settings().data_dir / "backups"
    before = set(folder.iterdir()) if folder.exists() else set()
    for step in (backup.auto_backup, lambda: backup.create_backup(PASSPHRASE)):
        with pytest.raises(OSError):
            step()
    assert set(folder.iterdir()) == before


def test_a_restore_without_room_changes_nothing(staged, monkeypatch):
    f = backup.create_backup(PASSPHRASE)
    real = shutil.copyfileobj

    def full(src, dst, size):
        dst.write(src.read(200_000))
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(backup.shutil, "copyfileobj", full)
    with pytest.raises(backup.BackupError, match="No space left on device.*nothing was changed"):
        backup.stage_restore(f, PASSPHRASE)
    assert not staged.exists() and not list(staged.parent.glob(backup.STAGING + "*"))
    monkeypatch.setattr(backup.shutil, "copyfileobj", real)
    f.seek(0)
    backup.stage_restore(f, PASSPHRASE)
    assert sql(staged, "PRAGMA integrity_check") == [("ok",)] and not list(staged.parent.glob(backup.STAGING + "*"))


def with_a_defect(tmp_path, monkeypatch, change) -> io.BytesIO:
    """A backup of this installation, its database changed by `change`(content, page size, name of a table or index -> its first page)."""
    path = tmp_path / "defect.db"
    backup.snapshot_db(path)
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE gone AS WITH n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 9) SELECT randomblob(4000) AS x FROM n")
    con.execute("DROP TABLE gone")  # pages that are free now
    con.commit()
    con.execute("PRAGMA journal_mode=DELETE")
    con.close()
    data, size = bytearray(path.read_bytes()), sql(path, "PRAGMA page_size")[0][0]
    change(data, size, dict(sql(path, "SELECT name, rootpage FROM sqlite_master")))
    path.write_bytes(data)
    assert sql(path, "PRAGMA quick_check(1)") != [("ok",)]
    with monkeypatch.context() as m:
        m.setattr(backup, "snapshot_db", lambda dest: shutil.copy(path, dest))
        return io.BytesIO(backup.create_backup(PASSPHRASE).read())


def broken(data: bytearray, size: int, page: int) -> None:
    data[(page - 1) * size:page * size] = b"\x55" * size


@pytest.mark.parametrize("change, what", [(lambda data, size, pages: data.__setitem__(slice(32, 40), bytes(8)), "never used"),  # the list of free pages
                                          (lambda data, size, pages: broken(data, size, pages["scans"]), "btreeInitPage")])
def test_a_defect_does_not_stop_the_restore(staged, tmp_path, monkeypatch, change, what):
    backup.stage_restore(with_a_defect(tmp_path, monkeypatch, change), PASSPHRASE)
    assert backup._complete(staged)
    told = sql(staged, "SELECT value FROM settings WHERE key = '_restored' UNION SELECT detail FROM audit_log WHERE action = 'backup.restored'")
    assert len(told) == 2 and all("The database in this backup has a defect (" in text and what in text for text, in told), told


@pytest.mark.parametrize("name", ["sessions", "ix_users_username", "settings", "credentials"])
def test_a_database_nobody_could_sign_in_with_is_refused(staged, tmp_path, monkeypatch, name):
    f = with_a_defect(tmp_path, monkeypatch, lambda data, size, pages: broken(data, size, pages[name]))
    with pytest.raises(backup.BackupError, match="cannot be read .*nothing was changed"):
        backup.stage_restore(f, PASSPHRASE)
    assert not staged.exists() and not backup._complete(tmp_path / "defect.db")  # (also checked at the start)


def test_a_damaged_table_does_not_stop_the_start(monkeypatch, caplog):
    def damaged():
        raise sqlite3.DatabaseError("database disk image is malformed")

    monkeypatch.setattr(engine, "abort_stale_scans", damaged)
    with TestClient(create_app(), base_url="https://testserver") as c:
        assert c.get("/healthz").status_code in (200, 503) and "damaged failed" in caplog.text


# --------------------------------------------------------------------------- over the interface


@pytest.fixture()
def boss(monkeypatch):
    throttle.clear()
    app = create_app()
    app.sent = []
    monkeypatch.setattr(notify, "notify", lambda *a, **k: app.sent.append(a))
    monkeypatch.setattr(os, "_exit", lambda code: None)  # the restart after a restore
    yield browser(app, add_user("boss"))
    drop_user("boss")


@pytest.mark.parametrize("phrase", ["Backup-100€-Passwort", "correct horse battery ", " Schlüssel mit Leerzeichen", "100%25 “quoted” 🔑 phrase"])
def test_any_passphrase_can_be_typed(boss, staged, phrase):
    r = boss.post("/api/backup/create", json={"passphrase": phrase, "include_key": True, "password": PASSWORD})
    assert r.status_code == 200 and len(r.content) == int(r.headers["content-length"])
    head = {"X-Backup-Passphrase-Enc": quote(phrase), "X-NovaShield-Password-Enc": quote(PASSWORD)}
    assert boss.post("/api/backup/restore", content=r.content, headers={**head, "X-Backup-Passphrase-Enc": quote(phrase + "x")}).status_code == 400
    assert not staged.exists()
    r = boss.post("/api/backup/restore", content=r.content, headers=head)
    assert r.status_code == 200 and staged.exists(), r.text


def test_a_backup_without_room_says_so(boss, monkeypatch):
    def full(dest):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(backup, "snapshot_db", full)
    r = boss.post("/api/backup/create", json={"passphrase": PASSPHRASE, "include_key": False})
    assert r.status_code == 507 and "could not be made (database or disk is full). It needs free space" in r.json()["detail"], r.text
    monkeypatch.undo()
    monkeypatch.setattr(backup._Seal, "write", lambda self, data: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    r = boss.post("/api/backup/create", json={"passphrase": PASSPHRASE, "include_key": False})
    assert r.status_code == 507 and "could not be made (No space left on device). It needs free space" in r.json()["detail"], r.text


def test_scripts_go_on_with_the_plain_headers(boss, staged):
    blob = boss.post("/api/backup/create", json={"passphrase": "plain-100%25-phrase", "include_key": False}).content
    r = boss.post("/api/backup/restore", content=blob, headers={"X-Backup-Passphrase": "plain-100%25-phrase", "X-NovaShield-Password": PASSWORD})
    assert r.status_code == 200 and staged.exists(), r.text


def test_the_page_encodes_what_was_typed():
    page = (Path(backup.__file__).parent / "web/assets/pages/settings.js").read_text()
    for name, field in (("X-Backup-Passphrase", "passphrase"), ("X-NovaShield-Password", "password"), ("X-Backup-Vault-Key", "vault_key")):
        assert f'"{name}-Enc": encodeURIComponent(form.elements.{field}.value)' in page and f'"{name}": ' not in page


# --------------------------------------------------------------------------- the vault key


def test_every_stored_secret_is_re_encrypted_and_checked():
    """Each module stores its secrets its own way: whatever is encrypted in the settings has to be found."""
    with session_scope() as db:
        sensors.key(db)
        ai.save_config(db, {"provider": "anthropic", "api_key": "secret-1"})
        oidc.set_config(db, {"client_secret": "secret-2"})
        intel.set_config(db, {"abuseipdb_key": "secret-3", "crowdsec_key": "secret-4"})
        offsite.save_config(db, {"secret_access_key": "secret-5", "passphrase": "offsite-pass-123"})
    old, new = get_vault(), Vault(OTHER_KEY)
    with session_scope() as db:
        found = {v for _, v, _ in backup._encrypted(db)}

        def stored(x):
            return [y for v in (x.values() if isinstance(x, dict) else x) for y in stored(v)] if isinstance(x, (dict, list)) else \
                [x] if isinstance(x, str) and x.startswith(f"{Vault.VERSION}:") else []

        values = [v for s in db.query(Setting).all() for v in stored(s.value)]
        assert len(values) >= 7 and set(values) <= found
        assert backup.verify_secrets(db, old) == []
        backup.rekey(db, old, new)
        assert backup.verify_secrets(db, new) == []
        assert "PRIVATE KEY" in new.decrypt(db.get(Setting, "honeypot_sensor_key").value["private"], "sensor")
        backup.rekey(db, new, old)


def with_database(path, change) -> None:
    eng = create_engine(f"sqlite:///{path}")
    with Session(eng) as db:
        change(db)
        db.commit()
    eng.dispose()


def installation(tmp_path, monkeypatch, key=OTHER_KEY, include_key=True, change=lambda db, vault: None) -> io.BytesIO:
    """A backup of another installation, with another vault key."""
    path, vault = tmp_path / "theirs.db", Vault(key)
    backup.snapshot_db(path)

    def fill(db):
        for model in (UserSession, ApiToken, Passkey, ActionToken, User, Credential, Setting, Host):
            db.query(model).delete()
        db.add_all([Credential(name="login", kind="password", secret_enc=vault.encrypt("one", "credential")),
                    User(id=901, username="anna", password_hash="then", role="admin", created_at=utcnow() - timedelta(days=99))])
        change(db, vault)

    with_database(path, fill)
    with monkeypatch.context() as m:
        own = dataclasses.replace(get_settings(), secret_key=key, data_dir=tmp_path)
        m.setattr(backup, "get_settings", lambda: own)
        m.setattr(backup, "snapshot_db", lambda dest: shutil.copy(path, dest))
        return io.BytesIO(backup.create_backup(PASSPHRASE, include_key).read())


def lost_sensor_key(db, vault):
    db.add_all([Setting(key="honeypot_sensor_key", value={"private": Vault("an-older-key").encrypt("x", "sensor"), "public": "p"}),
                Host(name="decoy", address="192.0.2.7", options={"honeypot_sensor": {"ssh": 2222}})])


@pytest.mark.parametrize("same", [False, True])
def test_a_sensor_key_an_earlier_restore_lost_does_not_stop_the_next(staged, tmp_path, monkeypatch, same):
    backup.stage_restore(installation(tmp_path, monkeypatch, get_settings().secret_key if same else OTHER_KEY, change=lost_sensor_key), PASSPHRASE)
    assert sql(staged, "SELECT count(*) FROM settings WHERE key = 'honeypot_sensor_key'") == [(0,)]
    assert "switch the sensors on again (decoy)" in sql(staged, "SELECT value FROM settings WHERE key = '_restored'")[0][0]


def test_what_was_made_with_an_empty_key_can_be_restored(staged, tmp_path, monkeypatch):
    """The key file was empty, now NovaShield has a real key: a backup that includes "the key", one that does not, and a snapshot."""
    for include_key in (True, False):
        for entered in ("", "a-wrong-one", get_settings().secret_key):
            f = installation(tmp_path, monkeypatch, "", include_key)
            assert backup.stage_restore(f, PASSPHRASE, entered)["rekeyed"] == 1
            assert get_vault().decrypt(sql(staged, "SELECT secret_enc FROM credentials")[0][0], "credential") == "one"
            staged.unlink()
    snap = backup._folder() / "novashield-20260102-030405.nssnap"
    with monkeypatch.context() as m:
        own = dataclasses.replace(get_settings(), secret_key="")
        m.setattr(backup, "get_settings", lambda: own)
        backup.encrypt_snapshot(tmp_path / "theirs.db", snap)
    try:
        backup.stage_snapshot(snap.name)
        assert get_vault().decrypt(sql(staged, "SELECT secret_enc FROM credentials")[0][0], "credential") == "one"
        assert backup.main(["decrypt-snapshot", str(snap), str(tmp_path / "out.db")]) == 0
        assert (tmp_path / "out.db").read_bytes() == (tmp_path / "theirs.db").read_bytes()
        assert backup.main(["decrypt-snapshot", str(snap), str(tmp_path / "out.db")]) == 1 and (tmp_path / "out.db").exists()  # not overwritten
    finally:
        snap.unlink()


def test_the_vault_key_can_be_entered(boss, staged, tmp_path, monkeypatch):
    f = installation(tmp_path, monkeypatch, include_key=False)
    with pytest.raises(backup.BackupError, match=r"different vault key.*enter that key.*nothing was changed"):
        backup.stage_restore(f, PASSPHRASE)
    f.seek(0)
    with pytest.raises(backup.BackupError, match="key you entered does not open.*nothing was changed"):
        backup.stage_restore(f, PASSPHRASE, "a-wrong-one")
    assert not staged.exists()
    head = {"X-Backup-Passphrase-Enc": PASSPHRASE, "X-NovaShield-Password-Enc": PASSWORD, "X-Backup-Vault-Key-Enc": quote(f" {OTHER_KEY}\n")}
    r = boss.post("/api/backup/restore", content=f.getvalue(), headers=head)
    assert r.status_code == 200 and r.json()["manifest"]["rekeyed"] == 1, r.text
    assert get_vault().decrypt(sql(staged, "SELECT secret_enc FROM credentials")[0][0], "credential") == "one"
    # not needed: whatever was filled in there does no harm
    f = installation(tmp_path, monkeypatch, get_settings().secret_key, include_key=False)
    assert "rekeyed" not in backup.stage_restore(f, PASSPHRASE, "a-wrong-one")


@pytest.fixture()
def fresh(tmp_path, monkeypatch):
    for name in ("NOVASHIELD_SECRET_KEY", "NOVASHIELD_SECRET_KEY_FILE"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


@pytest.mark.parametrize("content", ["", "\n", " \n "])
def test_an_empty_file_holds_no_vault_key(fresh, monkeypatch, content):
    monkeypatch.setenv("NOVASHIELD_DATA_DIR", str(fresh))
    (fresh / "secret.key").write_text(content)
    first = config.load_settings()
    assert len(first.secret_key) >= 32 and (fresh / "secret.key").read_text() == first.secret_key and first.key_in_volume
    assert (fresh / "secret.key").stat().st_mode & 0o077 == 0 and config.load_settings() == first
    given = fresh / "given"
    given.write_text(content)
    monkeypatch.setenv("NOVASHIELD_SECRET_KEY_FILE", str(given))
    assert config.load_settings() == first
    given.write_text(OTHER_KEY + "\n")
    assert config.load_settings().secret_key == OTHER_KEY and not config.load_settings().key_in_volume


@pytest.fixture()
def own_secrets():
    """The only stored secrets are the ones of this test. Yields a function that encrypts them with a key."""
    with session_scope() as db:
        rows = [(m, {c.name: getattr(x, c.name) for c in m.__table__.columns}) for m in (Credential, Setting) for x in db.query(m).all()]
        for m in (Credential, Setting):
            db.query(m).delete()

    def store(key: str) -> None:
        with session_scope() as db:
            db.query(Credential).delete()
            db.add(Credential(name="login", kind="password", secret_enc=Vault(key).encrypt("one", "credential")))

    yield store
    with session_scope() as db:
        for m in (Credential, Setting):
            db.query(m).delete()
        db.add_all([m(**values) for m, values in rows])


def rated(cid: str) -> dict | None:
    with session_scope() as db:
        return next((i for i in posture.evaluate(db) if i["id"] == cid), None)


def test_what_an_empty_key_encrypted_gets_the_real_one(own_secrets, caplog):
    own_secrets("")
    backup.check_key()
    with session_scope() as db:
        assert get_vault().decrypt(db.query(Credential).one().secret_enc, "credential") == "one"
    assert "1 stored secrets are encrypted with the present one" in caplog.text and rated("NS-03")["status"] == "pass"


def test_a_changed_vault_key_is_noticed(own_secrets, caplog):
    old = get_settings().data_dir / "secret.key"
    own_secrets(OTHER_KEY)
    backup.check_key()
    assert "1 of 1 stored secrets do not open" in caplog.text and "credential login" in caplog.text
    item = rated("NS-03")
    assert item["status"] == "fail" and "vault key it had before" in item["fix"]
    try:
        old.write_text(OTHER_KEY)
        item = rated("NS-03")
        assert item["status"] == "fail" and "set NOVASHIELD_SECRET_KEY to the content of this file" in item["fix"] and "Do not delete" in item["fix"]
        own_secrets(get_settings().secret_key)
        item = rated("NS-03")
        assert item["status"] == "warn" and "opens all stored secrets" in item["detail"]
    finally:
        old.unlink()


def test_a_short_vault_key_is_no_pass(own_secrets, monkeypatch):
    monkeypatch.setattr(config, "_settings", dataclasses.replace(get_settings(), secret_key="short"))
    item = rated("NS-03")
    assert item["status"] == "warn" and "only 5 characters" in item["detail"] and "restore the backup" in item["fix"]


def test_a_sensor_key_that_was_lost_is_told_once(own_secrets, monkeypatch):
    sent = []
    monkeypatch.setattr(notify, "notify", lambda *a, **k: sent.append(a))
    own_secrets(get_settings().secret_key)
    with session_scope() as db:
        lost_sensor_key(db, None)
    try:
        for _ in range(2):
            backup.check_key()
        assert [a[2] for a in sent] == ["Honeypot sensors have to be switched on again"] and "(decoy)" in sent[0][3]
        with session_scope() as db:
            assert "PRIVATE KEY" in sensors.key(db)[0]
            db.query(Setting).filter(Setting.key == "honeypot_sensor_key").delete()
            db.add(Setting(key="honeypot_sensor_key", value={"private": Vault(OTHER_KEY).encrypt("x", "sensor"), "public": "p"}))
        own_secrets(OTHER_KEY)  # NovaShield runs with another key for now: the sensor key is not lost
        backup.check_key()
        with session_scope() as db:
            assert db.get(Setting, "honeypot_sensor_key") is not None and len(sent) == 1
    finally:
        with session_scope() as db:
            db.query(Host).filter(Host.name == "decoy").delete()


def test_the_vault_key_can_be_changed_with_a_backup(staged, tmp_path, monkeypatch):
    """NovaShield runs with the new key already and cannot read what is stored: nobody's authenticator is another one because of that."""
    uid = add_user("carla", totp_enabled=True, totp_secret_enc=Vault(OTHER_KEY).encrypt("ABCDEFGH", "totp"))
    with session_scope() as db:
        carla = {c.name: getattr(db.get(User, uid), c.name) for c in User.__table__.columns}
    try:
        backup.stage_restore(installation(tmp_path, monkeypatch, change=lambda db, vault: db.add(User(**carla))), PASSPHRASE)
    finally:
        drop_user("carla")
    assert get_vault().decrypt(sql(staged, "SELECT totp_secret_enc FROM users WHERE username = 'carla'")[0][0], "totp") == "ABCDEFGH"
    assert "carla" not in sql(staged, "SELECT detail FROM audit_log WHERE action = 'backup.restored'")[0][0]


def test_the_sign_in_says_that_the_vault_key_is_another_one(boss):
    add_user("carla", totp_enabled=True, totp_secret_enc=Vault(OTHER_KEY).encrypt("ABCDEFGH", "totp"))
    try:
        r = boss.post("/api/auth/login", json={"username": "carla", "password": PASSWORD, "totp": "123456"})
        assert r.status_code == 503 and "another vault key" in r.json()["detail"]
        assert boss.post("/api/auth/login", json={"username": "carla", "password": "wrong", "totp": "123456"}).status_code == 401
    finally:
        drop_user("carla")


# --------------------------------------------------------------------------- the certificate push agents know


@pytest.fixture()
def certificate(tmp_path, monkeypatch, staged):
    """(folder of the other installation, folder of this one), each with a certificate of its own."""
    theirs, ours = tmp_path / "theirs", get_settings().data_dir
    theirs.mkdir()
    for folder in (theirs, ours):
        start.ensure_certificate(folder)
    real = backup._own_certificate

    def own():
        with monkeypatch.context() as m:
            m.setattr(backup, "get_settings", lambda: dataclasses.replace(get_settings(), data_dir=theirs, secret_key=OTHER_KEY))
            return real()

    monkeypatch.setattr(backup, "_own_certificate", own)
    yield theirs, ours
    for name in ("tls.crt", "tls.key"):
        (ours / name).unlink(missing_ok=True)


def pair(folder) -> tuple[bytes, bytes]:
    return (folder / "tls.crt").read_bytes(), (folder / "tls.key").read_bytes()


@pytest.mark.parametrize("include_key", [True, False])
def test_a_new_machine_gets_the_certificate(certificate, tmp_path, monkeypatch, include_key):
    theirs, ours = certificate
    f = installation(tmp_path, monkeypatch, include_key=include_key)
    assert pair(theirs) != pair(ours)
    assert backup.stage_restore(f, PASSPHRASE, "" if include_key else OTHER_KEY)["new_certificate"]
    assert pair(theirs) == pair(ours) and (ours / "tls.key").stat().st_mode & 0o077 == 0
    assert [p.read_bytes() for p in start.ensure_certificate(ours)] == list(pair(theirs))


def test_the_page_says_that_the_browser_will_ask(certificate, boss, tmp_path, monkeypatch):
    head = {"X-Backup-Passphrase-Enc": PASSPHRASE, "X-NovaShield-Password-Enc": PASSWORD}
    f = installation(tmp_path, monkeypatch).getvalue()
    for asks in (True, False):  # the second time NovaShield has this certificate already
        r = boss.post("/api/backup/restore", content=f, headers=head)
        assert r.status_code == 200 and ("accept that certificate in your browser" in r.json()["note"]) is asks, r.text
    page = (Path(backup.__file__).parent / "web/assets/pages/settings.js").read_text()
    assert page.count("waitForRestart(res.note);") == 2 and "<p>${note}</p>" in page and "worker.unregister()" in page


@pytest.mark.parametrize("env", [{"NOVASHIELD_TLS": "off"}, {"NOVASHIELD_TLS_CERT": "/x.crt", "NOVASHIELD_TLS_KEY": "/x.key"}])
def test_a_certificate_novashield_does_not_use_stays(certificate, tmp_path, monkeypatch, env):
    theirs, ours = certificate
    f, before = installation(tmp_path, monkeypatch), pair(ours)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert "new_certificate" not in backup.stage_restore(f, PASSPHRASE) and pair(ours) == before
    assert backup.open_backup(installation(tmp_path, monkeypatch), PASSPHRASE, tmp_path / "x.db")[2] is None


def test_the_key_of_the_certificate_needs_the_vault_key(certificate, tmp_path, monkeypatch):
    f = installation(tmp_path, monkeypatch, include_key=False)
    _, key, tls = backup.open_backup(f, PASSPHRASE, tmp_path / "x.db")
    assert key is None and "PRIVATE KEY" not in json.dumps(tls)
    with pytest.raises(Exception):
        get_vault().decrypt(tls["key_enc"], "tls")


def test_agents_keep_the_certificate_they_know(certificate, staged, tmp_path, monkeypatch):
    theirs, ours = certificate
    before = pair(ours)
    with session_scope() as db:
        db.add(Host(name="nas", address="192.0.2.8", options={"access": {"mode": "agent"}}))
    try:
        backup.stage_restore(installation(tmp_path, monkeypatch), PASSPHRASE)
    finally:
        with session_scope() as db:
            db.query(Host).filter(Host.name == "nas").delete()
    assert pair(ours) == before and "new setup command" in sql(staged, "SELECT value FROM settings WHERE key = '_restored'")[0][0]


def test_a_certificate_that_does_not_fit_is_not_used(certificate, tmp_path, monkeypatch):
    theirs, ours = certificate
    before, crt = pair(ours), (theirs / "tls.crt").read_bytes()
    (theirs / "tls.crt").unlink()
    start.ensure_certificate(theirs)
    (theirs / "tls.crt").write_bytes(crt)  # ... of another key
    backup.stage_restore(installation(tmp_path, monkeypatch), PASSPHRASE)
    assert pair(ours) == before


# --------------------------------------------------------------------------- who can sign in after a restore


def test_a_restore_brings_no_session_back_and_names_the_accounts(boss, staged, monkeypatch):
    kid, gone = add_user("kid", "viewer"), add_user("gone")
    kept, revoked, theirs = token_of(kid), token_of(kid), token_of(gone)
    with session_scope() as db:
        db.add_all([Passkey(user_id=kid, credential_id=f"c{time.time_ns()}", public_key="x", name="Old phone"),
                    ActionToken(token_hash=f"a{time.time_ns()}", action="block", expires_at=utcnow() + timedelta(hours=1))])
        db.add(Host(name="web", address="192.0.2.9", shield_hash="f" * 64))
    f = backup.create_backup(PASSPHRASE)
    try:
        with session_scope() as db:
            db.query(ApiToken).filter(ApiToken.token_hash == token_hash(revoked["Authorization"][7:])).delete()
            db.query(Passkey).filter(Passkey.user_id == kid).delete()
            db.get(User, kid).password_hash = "changed since"
        drop_user("gone")
        r = boss.post("/api/backup/restore", content=f.read(), headers={"X-Backup-Passphrase-Enc": PASSPHRASE, "X-NovaShield-Password-Enc": PASSWORD})
        assert r.status_code == 200 and "signs in again" in r.json()["note"], r.text
        assert sql(staged, "SELECT count(*) FROM sessions") == sql(staged, "SELECT count(*) FROM action_tokens") == [(0,)]
        left = {h for h, in sql(staged, "SELECT token_hash FROM api_tokens")}
        assert token_hash(kept["Authorization"][7:]) in left and not {token_hash(t["Authorization"][7:]) for t in (revoked, theirs)} & left
        assert sql(staged, "SELECT count(*) FROM hosts WHERE shield_hash != ''") == [(0,)]
        ((who, detail),) = sql(staged, "SELECT actor, detail FROM audit_log WHERE action = 'backup.restored'")
        assert who == "boss" and "user gone, passkey Old phone of kid, password of kid." in detail and "boss" not in detail
        told = json.loads(sql(staged, "SELECT value FROM settings WHERE key = '_restored'")[0][0])
        with session_scope() as db:
            db.merge(Setting(key="_restored", value=told))
        for _ in range(2):  # told once, by the NovaShield that starts with this data
            backup.report_restore()
        assert [a[:2] for a in boss.app.sent] == [("backup", "high")] and boss.app.sent[0][2].startswith("NovaShield was restored: backup of 20")
        assert "Restored by boss" in boss.app.sent[0][3] and "user gone" in boss.app.sent[0][3]
    finally:
        drop_user("kid")
        with session_scope() as db:
            db.query(Host).filter(Host.name == "web").delete()


def test_a_new_machine_keeps_the_api_tokens(staged, tmp_path, monkeypatch):
    def token(db, vault):
        db.add(ApiToken(user_id=901, name="metrics", token_hash="t" * 64, prefix="ns_"))

    backup.stage_restore(installation(tmp_path, monkeypatch, change=token), PASSPHRASE, by="setup")
    assert sql(staged, "SELECT name FROM api_tokens") == [("metrics",)]
    assert "user anna" in sql(staged, "SELECT detail FROM audit_log WHERE action = 'backup.restored'")[0][0]


def test_a_database_that_cannot_be_read_does_not_stop_the_restore(staged, monkeypatch):
    from sqlalchemy.exc import DatabaseError

    f = backup.create_backup(PASSPHRASE)

    def damaged():
        raise DatabaseError("SELECT", {}, Exception("database disk image is malformed"))

    monkeypatch.setattr(backup, "session_scope", damaged)
    backup.stage_restore(f, PASSPHRASE)
    assert "could not be read" in sql(staged, "SELECT detail FROM audit_log WHERE action = 'backup.restored'")[0][0]
