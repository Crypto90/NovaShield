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

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import __version__
from .config import get_settings
from .crypto import Vault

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
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    manifest, db_bytes, key = open_backup(blob, passphrase)
    settings = get_settings()
    pending = settings.data_dir / PENDING
    pending.write_bytes(db_bytes)
    os.chmod(pending, 0o600)
    eng = create_engine(f"sqlite:///{pending}")
    current = Vault(settings.secret_key)
    try:
        with Session(eng) as s:
            if key and key != settings.secret_key:
                try:
                    count = rekey(s, Vault(key), current)
                except Exception as exc:  # noqa: BLE001
                    raise BackupError(f"the secrets in this backup could not be re-encrypted ({type(exc).__name__}) - "
                                      "nothing was changed") from exc
                s.commit()
                manifest["rekeyed"] = count
            bad = verify_secrets(s, current)  # every secret must open with the key NovaShield runs with
            if bad:
                raise BackupError(("this backup was encrypted with a different vault key and does not include it - create "
                                   "the backup with 'include vault key'" if not key else "some secrets of this backup cannot "
                                   "be decrypted") + f" ({', '.join(bad[:5])}{' ...' if len(bad) > 5 else ''}) - nothing was changed")
    except BaseException:
        pending.unlink(missing_ok=True)  # never leave a half-checked database to be activated at the next start
        raise
    finally:
        eng.dispose()
    return manifest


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
        for old in sorted(backups.glob("pre-restore-*.db"))[:-2]:  # keep the two most recent ones
            old.unlink(missing_ok=True)
    for suffix in ("-wal", "-shm"):
        Path(str(db) + suffix).unlink(missing_ok=True)
    shutil.move(str(pending), str(db))
    log.warning("restored database from backup (previous database kept in backups/pre-restore-%s.db)", stamp)
    return True


def auto_backup(keep: int = 7) -> Path:
    """Daily local snapshot (secrets stay encrypted with the vault key; the key itself is not included)."""
    backups = get_settings().data_dir / "backups"
    backups.mkdir(exist_ok=True)
    os.chmod(backups, 0o700)
    dest = backups / f"novashield-{time.strftime('%Y%m%d-%H%M%S')}.db"
    snapshot_db(dest)
    os.chmod(dest, 0o600)
    snaps = sorted(backups.glob("novashield-*.db"))
    for old in snaps[:-keep]:
        old.unlink(missing_ok=True)
    return dest


def list_backups() -> list[dict]:
    backups = get_settings().data_dir / "backups"
    if not backups.exists():
        return []
    return [{"name": p.name, "size": p.stat().st_size,
             "created": datetime.fromtimestamp(p.stat().st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
            for p in sorted(backups.glob("*.db"), reverse=True)]
