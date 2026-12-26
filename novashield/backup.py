# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Encrypted backup & restore of the NovaShield database (and optionally its vault key).

Format: MAGIC | salt(16) | nonce(12) | AES-256-GCM(scrypt(passphrase), zip(manifest, db, key))
A restore re-encrypts every stored secret to the running instance's vault key, so a backup can be
restored onto a fresh installation with a different NOVASHIELD_SECRET_KEY.
"""
from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import shutil
import sqlite3
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import __version__
from .config import get_settings
from .crypto import Vault
from .db import session_scope
from .models import Setting

log = logging.getLogger("novashield.backup")
MAGIC = b"NSBACKUP1\n"
PENDING = "restore-pending.db"


class BackupError(Exception):
    pass


def _db_path() -> Path:
    url = get_settings().database_url
    if not url.startswith("sqlite:///"):
        raise BackupError("backups are supported for the built-in SQLite database only (use your database's own tools)")
    return Path(url[len("sqlite:///"):])


def snapshot_db(dest: Path) -> None:
    """Consistent online copy of the live SQLite database."""
    src = sqlite3.connect(str(_db_path()))
    dst = sqlite3.connect(str(dest))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


def _kdf(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)


def create_backup(passphrase: str, include_key: bool = True) -> bytes:
    if len(passphrase) < 12:
        raise BackupError("the backup passphrase needs at least 12 characters")
    with tempfile.TemporaryDirectory() as tmp:
        db_copy = Path(tmp) / "novashield.db"
        snapshot_db(db_copy)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("manifest.json", json.dumps({"format": 1, "version": __version__, "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                                    "includes_key": include_key}))
            z.write(db_copy, "novashield.db")
            if include_key:
                z.writestr("secret.key", get_settings().secret_key)
    salt, nonce = os.urandom(16), os.urandom(12)
    return MAGIC + salt + nonce + AESGCM(_kdf(passphrase, salt)).encrypt(nonce, buf.getvalue(), MAGIC)


def open_backup(blob: bytes, passphrase: str) -> tuple[dict, bytes, str | None]:
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 28:
        raise BackupError("not a NovaShield backup file")
    salt = blob[len(MAGIC):len(MAGIC) + 16]
    nonce = blob[len(MAGIC) + 16:len(MAGIC) + 28]
    try:
        raw = AESGCM(_kdf(passphrase, salt)).decrypt(nonce, blob[len(MAGIC) + 28:], MAGIC)
    except Exception as exc:  # noqa: BLE001
        raise BackupError("wrong passphrase or damaged backup") from exc
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        manifest = json.loads(z.read("manifest.json"))
        db = z.read("novashield.db")
        key = z.read("secret.key").decode() if "secret.key" in z.namelist() else None
    return manifest, db, key


# --------------------------------------------------------------------------- re-encryption

def rekey(session, old: Vault, new: Vault) -> int:
    """Re-encrypt every secret in the database from ``old`` to ``new``. Returns the number of values."""
    from .models import Credential, Host, NotificationChannel, Setting, User

    n = 0

    def swap(value: str | None, ctx: str) -> str | None:
        nonlocal n
        if not value:
            return value
        n += 1
        return new.encrypt(old.decrypt(value, ctx), ctx)

    for c in session.query(Credential).all():
        c.secret_enc = swap(c.secret_enc, "credential")
        c.passphrase_enc = swap(c.passphrase_enc, "credential")
    for h in session.query(Host).all():
        h.sudo_password_enc = swap(h.sudo_password_enc, "sudo")
    for u in session.query(User).all():
        u.totp_secret_enc = swap(u.totp_secret_enc, "totp")
    for ch in session.query(NotificationChannel).all():
        ch.config_enc = swap(ch.config_enc, f"notify:{ch.kind}")
    for s in session.query(Setting).all():
        if isinstance(s.value, dict) and any(k.endswith("_enc") for k in s.value):
            val = dict(s.value)
            for k in list(val):
                if k.endswith("_enc") and isinstance(val[k], str):
                    val[k] = swap(val[k], setting_context(s.key, k))
            s.value = val
    return n


def setting_context(key: str, field: str) -> str:
    """The encryption context of a secret stored in a settings row - the same one its module encrypts with."""
    if key in ("intel", "offsite"):
        return f"{key}:{field[:-4] if field.endswith('_enc') else field}"
    return key  # "ai", "oidc", ...


def _encrypted(session) -> list[tuple[str, str, str]]:
    """Every encrypted value of a database: (where, ciphertext, context)."""
    from .models import Credential, Host, NotificationChannel, Setting, User

    out = []
    for c in session.query(Credential).all():
        out += [(f"credential {c.name}", v, "credential") for v in (c.secret_enc, c.passphrase_enc) if v]
    out += [(f"sudo password of {h.name}", h.sudo_password_enc, "sudo") for h in session.query(Host).all() if h.sudo_password_enc]
    out += [(f"2FA of {u.username}", u.totp_secret_enc, "totp") for u in session.query(User).all() if u.totp_secret_enc]
    out += [(f"channel {ch.name}", ch.config_enc, f"notify:{ch.kind}") for ch in session.query(NotificationChannel).all()
            if ch.config_enc]
    for st in session.query(Setting).all():
        if isinstance(st.value, dict):
            out += [(f"setting {st.key}.{k}", v, setting_context(st.key, k)) for k, v in st.value.items()
                    if k.endswith("_enc") and isinstance(v, str) and v]
    return out


def verify_secrets(session, vault: Vault) -> list[str]:
    """Encrypted values this vault key cannot open ([] = all fine)."""
    bad = []
    for where, value, ctx in _encrypted(session):
        try:
            vault.decrypt(value, ctx)
        except Exception:  # noqa: BLE001
            bad.append(where)
    return bad


def stage_restore(blob: bytes, passphrase: str) -> dict:
    """Validate a backup and stage it; it is activated on the next start."""
    manifest, db_bytes, key = open_backup(blob, passphrase)
    count = _stage_db(db_bytes, key)
    if count is not None:
        manifest["rekeyed"] = count
    return manifest


def _stage_db(db_bytes: bytes, key: str | None) -> int | None:
    """Write a database to the pending slot after checking that every secret opens with this instance's vault key
    (re-encrypting it from `key` first if the backup carries another one). Returns the number re-encrypted.
    A backup of an earlier version gets the tables and columns of this one first; its data is migrated at the next start."""
    from sqlalchemy import create_engine
    from sqlalchemy.exc import SQLAlchemyError
    from sqlalchemy.orm import Session

    from .db import update_schema

    if not db_bytes.startswith(b"SQLite format 3\x00"):
        raise BackupError("the backup does not contain a NovaShield database")
    count = None
    settings = get_settings()
    pending = settings.data_dir / PENDING

    def discard() -> None:
        for suffix in ("", "-wal", "-shm"):
            Path(f"{pending}{suffix}").unlink(missing_ok=True)
    discard()  # SQLite would read an old write-ahead log into the new file
    pending.write_bytes(db_bytes)
    os.chmod(pending, 0o600)
    eng = create_engine(f"sqlite:///{pending}")
    current = Vault(settings.secret_key)
    try:
        try:
            update_schema(eng)
        except SQLAlchemyError as exc:
            raise BackupError(f"the database in this backup cannot be read ({type(exc).__name__}) - nothing was changed") from exc
        with Session(eng) as s:
            if key and key != settings.secret_key:
                try:
                    count = rekey(s, Vault(key), current)
                except Exception as exc:  # noqa: BLE001
                    raise BackupError(f"the secrets in this backup could not be re-encrypted ({type(exc).__name__}) - "
                                      "nothing was changed") from exc
                s.commit()
            bad = verify_secrets(s, current)  # every secret must open with the key NovaShield runs with
            if bad:
                raise BackupError(("this backup was encrypted with a different vault key and does not include it - create "
                                   "the backup with 'include vault key'" if not key else "some secrets of this backup cannot "
                                   "be decrypted") + f" ({', '.join(bad[:5])}{' ...' if len(bad) > 5 else ''}) - nothing was changed")
    except BaseException:
        eng.dispose()
        discard()  # never leave a half-checked database to be activated at the next start
        raise
    eng.dispose()
    return count


def activate_pending_restore(data_dir: Path) -> bool:
    """Called at startup before the engine opens the database."""
    pending = data_dir / PENDING
    if not pending.exists():
        return False
    db = _db_path()
    backups = data_dir / "backups"
    backups.mkdir(exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    if db.exists():
        shutil.move(str(db), str(backups / f"pre-restore-{stamp}.db"))
        os.chmod(backups / f"pre-restore-{stamp}.db", 0o600)
        encrypt_plain_snapshots(backups)  # -> pre-restore-<stamp>.nssnap
        for old in sorted(backups.glob(f"pre-restore-*{SNAP_EXT}"))[:-2]:  # keep the two most recent ones
            old.unlink(missing_ok=True)
    for suffix in ("-wal", "-shm"):
        Path(str(db) + suffix).unlink(missing_ok=True)
    shutil.move(str(pending), str(db))
    log.warning("restored database from backup (previous database kept in backups/pre-restore-%s%s)", stamp, SNAP_EXT)
    return True


# --------------------------------------------------------------------------- local snapshots
# Automatic snapshots (and the copy kept before a restore) are encrypted with a key derived from the vault key
# (NOVASHIELD_SECRET_KEY): a copy of the data volume alone - without that key - reveals nothing. Restoring one
# needs the same key, which is what this instance runs with.
SNAP_MAGIC = b"NSSNAP1\n"
SNAP_EXT = ".nssnap"


def _snap_aead(secret_key: str | None = None) -> AESGCM:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"novashield-snapshot",
               info=b"aes-256-gcm").derive((secret_key or get_settings().secret_key).encode())
    return AESGCM(key)


def encrypt_snapshot(db_file: Path, dest: Path) -> None:
    """SNAP_MAGIC | nonce(12) | AES-256-GCM(zlib(database)) - written via a temporary file, mode 0600."""
    import zlib

    nonce = os.urandom(12)
    blob = SNAP_MAGIC + nonce + _snap_aead().encrypt(nonce, zlib.compress(db_file.read_bytes(), 6), SNAP_MAGIC)
    tmp = dest.with_name(f".{dest.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(blob)
    os.replace(tmp, dest)


def decrypt_snapshot(path: Path, secret_key: str | None = None) -> bytes:
    """The database of an encrypted snapshot (or of a plaintext one from before 0.4.7)."""
    import zlib

    blob = path.read_bytes()
    if blob.startswith(b"SQLite format 3\x00"):
        return blob
    if not blob.startswith(SNAP_MAGIC) or len(blob) < len(SNAP_MAGIC) + 28:
        raise BackupError("not a NovaShield snapshot")
    nonce = blob[len(SNAP_MAGIC):len(SNAP_MAGIC) + 12]
    try:
        return zlib.decompress(_snap_aead(secret_key).decrypt(nonce, blob[len(SNAP_MAGIC) + 12:], SNAP_MAGIC))
    except Exception as exc:  # noqa: BLE001
        raise BackupError("this snapshot was encrypted with another vault key (NOVASHIELD_SECRET_KEY) or is damaged") from exc


def encrypt_plain_snapshots(backups: Path) -> int:
    """Snapshots from before 0.4.7 (and copies kept before a restore) were plain SQLite files: encrypt them."""
    if not backups.is_dir():
        return 0
    n = 0
    for plain in sorted(backups.glob("*.db")):
        if not plain.is_file() or plain.is_symlink():
            continue
        dest = plain.with_suffix(SNAP_EXT)
        try:
            encrypt_snapshot(plain, dest)
            if decrypt_snapshot(dest) != plain.read_bytes():
                raise BackupError("verification failed")
            os.utime(dest, (plain.stat().st_atime, plain.stat().st_mtime))  # keeps its age in the list
            plain.unlink()
            n += 1
        except (OSError, BackupError) as exc:
            log.warning("could not encrypt snapshot %s: %s", plain.name, exc)
    return n


def auto_backup(keep: int = 7) -> Path:
    """Daily local snapshot, encrypted (secrets inside stay encrypted with the vault key as well)."""
    backups = get_settings().data_dir / "backups"
    backups.mkdir(exist_ok=True)
    os.chmod(backups, 0o700)
    encrypt_plain_snapshots(backups)
    dest = backups / f"novashield-{time.strftime('%Y%m%d-%H%M%S')}{SNAP_EXT}"
    with tempfile.TemporaryDirectory(dir=backups) as tmp:  # the plain copy never leaves the protected folder
        db_copy = Path(tmp) / "snapshot.db"
        snapshot_db(db_copy)
        encrypt_snapshot(db_copy, dest)
    snaps = sorted(backups.glob(f"novashield-*{SNAP_EXT}"))
    for old in snaps[:-(keep if keep > 0 else 7)]:
        old.unlink(missing_ok=True)
    return dest


_unsaved: dict[str, dict[str, Any]] = {}  # what the database did not take, for example because the volume is full


def state(db, setting: str) -> dict[str, Any]:
    """What is remembered about the backups under this setting: "backup_state" or "offsite"."""
    row = db.get(Setting, setting)
    return {**(row.value if row is not None and isinstance(row.value, dict) else {}), **_unsaved.get(setting, {})}


def remember(setting: str, values: dict[str, Any]) -> None:
    """Whether a failure was told must be known the next time, whatever became of the database."""
    try:
        with session_scope() as db:
            db.merge(Setting(key=setting, value={**state(db, setting), **values}))
    except Exception as exc:  # noqa: BLE001
        _unsaved[setting] = {**_unsaved.get(setting, {}), **values}
        log.warning("%s cannot be stored: %s", setting, exc)
    else:
        _unsaved.pop(setting, None)


def outcome(before: dict[str, Any], name: str, key: str, error: str) -> dict[str, Any]:
    """What to remember after an automatic backup. That it fails is told once, and every week it goes on; then that it works again."""
    from .notify import notify

    now, told = time.time(), before.get("failed_told") or 0
    if not error:
        if told:
            notify("backup", "low", f"{name} works again", dedup_key=f"{key}:ok", link_path="/#/settings/backup", heard="high")
        return {"failed_since": 0, "failed_told": 0}
    since = before.get("failed_since") or now
    if now - told >= 7 * 86400:
        days = int((now - since) / 86400)
        notify("backup", "high", f"{name} failed" + (f" for {days} days" if days else ""),
               f"{error[:300]}. NovaShield keeps trying and says when it works again.", dedup_key=f"{key}:fail", link_path="/#/settings/backup")
        told = now
    return {"failed_since": since, "failed_told": told}


def snapshot_overdue(hours: float = 48) -> bool:
    """No snapshot for two days: NovaShield never ran in the maintenance window. Then the next one does not wait for it."""
    try:
        age = [time.time() - p.stat().st_mtime for p in (get_settings().data_dir / "backups").glob(f"novashield-*{SNAP_EXT}")]
    except OSError:
        return False
    return not any(-3600 < a < hours * 3600 for a in age)


def list_backups() -> list[dict]:
    backups = get_settings().data_dir / "backups"
    if not backups.exists():
        return []
    files = [p for p in backups.iterdir() if p.is_file() and p.suffix in (SNAP_EXT, ".db") and not p.name.startswith(".")]
    return [{"name": p.name, "size": p.stat().st_size, "encrypted": p.suffix == SNAP_EXT,
             "created": datetime.fromtimestamp(p.stat().st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
            for p in sorted(files, key=lambda p: p.stat().st_mtime, reverse=True)]


def stage_snapshot(name: str) -> dict:
    """Stage a local snapshot for restore (activated at the next start, like a backup file)."""
    import re

    if not re.fullmatch(r"[A-Za-z0-9._-]+\.(nssnap|db)", name):
        raise BackupError("invalid snapshot name")
    path = get_settings().data_dir / "backups" / name
    if not path.is_file() or path.is_symlink():
        raise BackupError("snapshot not found")
    _stage_db(decrypt_snapshot(path), None)
    return {"snapshot": name, "created": datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def main(argv: list[str] | None = None) -> int:
    """python -m novashield.backup decrypt-snapshot SNAPSHOT OUT.db (needs NOVASHIELD_SECRET_KEY of the instance)."""
    import argparse
    import sys

    ap = argparse.ArgumentParser(prog="python -m novashield.backup")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("decrypt-snapshot", help="write the database of an encrypted snapshot to a file")
    d.add_argument("snapshot", type=Path)
    d.add_argument("out", type=Path)
    a = ap.parse_args(argv)
    try:
        data = decrypt_snapshot(a.snapshot)
    except (OSError, BackupError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    print(f"wrote {a.out} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
