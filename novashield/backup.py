# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Encrypted backup & restore of the NovaShield database (and optionally its vault key).

Format: MAGIC | salt(16) | nonce(12) | AES-256-GCM(scrypt(passphrase), zip(manifest, db, key, tls))
A restore re-encrypts every stored secret to the running instance's vault key, so a backup can be
restored onto a fresh installation with a different NOVASHIELD_SECRET_KEY.
Databases can be larger than the memory NovaShield may use: everything is read and written in pieces.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import sqlite3
import tempfile
import time
import zipfile
import zlib
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from . import __version__
from .config import get_settings, write_private
from .crypto import Vault
from .db import session_scope
from .models import Setting

log = logging.getLogger("novashield.backup")
MAGIC = b"NSBACKUP1\n"
SQLITE = b"SQLite format 3\x00"
PENDING = "restore-pending.db"
STAGING = ".restore-"  # folders in which a restore is prepared, next to the database
PIECE = 1024 * 1024


class BackupError(Exception):
    pass


def _db_path() -> Path:
    url = get_settings().database_url
    if not url.startswith("sqlite:///"):
        raise BackupError("backups are supported for the built-in SQLite database only (use your database's own tools)")
    return Path(url[len("sqlite:///"):])


def _folder() -> Path:
    """data/backups. Plain copies of the database are only ever made in folders of their own in here."""
    backups = get_settings().data_dir / "backups"
    backups.mkdir(exist_ok=True)
    os.chmod(backups, 0o700)
    return backups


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


class _Seal:
    """Encrypts what is written to it into `out`: the same bytes AES-256-GCM makes of all of it at once."""

    def __init__(self, out: BinaryIO, key: bytes, nonce: bytes, aad: bytes) -> None:
        self._out, self._enc = out, Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
        self._enc.authenticate_additional_data(aad)

    def write(self, data: bytes) -> int:
        self._out.write(self._enc.update(data))
        return len(data)

    def flush(self) -> None:
        pass

    def finish(self) -> None:
        self._out.write(self._enc.finalize() + self._enc.tag)


def _unseal(f: BinaryIO, key: bytes, nonce: bytes, aad: bytes, write: Callable[[bytes], Any]) -> None:
    """Decrypt the rest of a file. What was written counts only when this returns: the last 16 bytes tell whether it is genuine."""
    start = f.tell()
    end = f.seek(0, os.SEEK_END) - 16
    if end < start:
        raise InvalidTag
    f.seek(end)
    dec = Cipher(algorithms.AES(key), modes.GCM(nonce, f.read(16))).decryptor()
    dec.authenticate_additional_data(aad)
    f.seek(start)
    while piece := f.read(min(PIECE, end - f.tell())):
        write(dec.update(piece))
    dec.finalize()


def create_backup(passphrase: str, include_key: bool = True) -> BinaryIO:
    """The backup in a temporary file without a name: it is gone once it is closed or NovaShield ends."""
    if len(passphrase) < 12:
        raise BackupError("the backup passphrase needs at least 12 characters")
    salt, nonce = os.urandom(16), os.urandom(12)
    out = tempfile.TemporaryFile(dir=_folder())
    try:
        with tempfile.TemporaryDirectory(dir=_folder()) as tmp:
            db_copy = Path(tmp) / "novashield.db"
            snapshot_db(db_copy)
            out.write(MAGIC + salt + nonce)
            seal = _Seal(out, _kdf(passphrase, salt), nonce, MAGIC)
            with zipfile.ZipFile(seal, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("manifest.json", json.dumps({"format": 1, "version": __version__, "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                                        "includes_key": include_key}))
                z.write(db_copy, "novashield.db")
                if include_key:
                    z.writestr("secret.key", get_settings().secret_key)
                if tls := _own_certificate():
                    z.writestr("tls.json", json.dumps(tls))
            seal.finish()
        out.seek(0)
    except BaseException:
        out.close()
        raise
    return out


def open_backup(f: BinaryIO, passphrase: str, db_file: Path) -> tuple[dict, str | None, dict | None]:
    """Write the database of a backup to `db_file`. Returns the manifest, the vault key and the certificate, if they are in it."""
    head = f.read(len(MAGIC) + 28)
    if not head.startswith(MAGIC) or len(head) < len(MAGIC) + 28:
        raise BackupError("not a NovaShield backup file")
    with tempfile.TemporaryFile(dir=db_file.parent) as plain:  # it has no name: the key in it stays nowhere
        try:
            _unseal(f, _kdf(passphrase, head[len(MAGIC):-12]), head[-12:], MAGIC, plain.write)
        except InvalidTag as exc:
            raise BackupError("wrong passphrase or damaged backup") from exc
        with zipfile.ZipFile(plain) as z:
            manifest, names = json.loads(z.read("manifest.json")), z.namelist()
            with z.open("novashield.db") as src, _private(db_file) as dst:
                shutil.copyfileobj(src, dst, PIECE)
            return manifest, z.read("secret.key").decode() if "secret.key" in names else None, json.loads(z.read("tls.json")) if "tls.json" in names else None


def _private(path: Path) -> BinaryIO:
    """A new file that only NovaShield can read."""
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb")


# --------------------------------------------------------------------------- the certificate push agents know

def _uses_own_certificate() -> bool:
    """Does NovaShield run with a certificate it made for itself? (see __main__)"""
    env = os.environ
    return env.get("NOVASHIELD_TLS", "auto").lower() != "off" and not (env.get("NOVASHIELD_TLS_CERT") and env.get("NOVASHIELD_TLS_KEY"))


def _own_certificate() -> dict | None:
    """The certificate NovaShield made for itself. Push agents know its key, so a new machine needs it. That key is encrypted
    with the vault key: a backup without the vault key does not give it away."""
    data_dir = get_settings().data_dir
    if not _uses_own_certificate():
        return None
    try:
        crt, key = (data_dir / "tls.crt").read_text(), (data_dir / "tls.key").read_text()
    except OSError:
        return None
    return {"crt": crt, "key_enc": Vault(get_settings().secret_key).encrypt(key, "tls")}


def _certificate_of(tls: dict, vault: Vault, agents: bool) -> tuple[bytes, bytes] | str:
    """The certificate and key in a backup, if they are to be used here - or why not ("": nothing to tell). `agents`: push agents of
    this installation know the one it has and would stay away."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    data_dir = get_settings().data_dir
    try:
        crt, key = tls["crt"].encode(), vault.decrypt(tls["key_enc"], "tls").encode()
        if x509.load_pem_x509_certificate(crt).public_key() != load_pem_private_key(key, None).public_key():
            raise ValueError("certificate and key do not belong together")
    except (InvalidTag, ValueError, KeyError) as exc:
        log.warning("the certificate in the backup cannot be used: %s", str(exc) or type(exc).__name__)
        return ""
    if not _uses_own_certificate() or (data_dir / "tls.key").exists() and (data_dir / "tls.key").read_bytes() == key:
        return ""
    if agents:
        return ("NovaShield keeps its present certificate because push agents rely on it. Agents set up with the one in the backup "
                "need a new setup command.")
    return crt, key


def _install_certificate(crt: bytes, key: bytes) -> None:
    data_dir = get_settings().data_dir
    (data_dir / "tls.crt").unlink(missing_ok=True)  # never two that do not fit together: with one of them missing, a new pair is made
    write_private(data_dir / "tls.key", key)
    write_private(data_dir / "tls.crt", crt)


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
        if fields := secret_fields(s):
            s.value = {**s.value, **{k: swap(s.value[k], setting_context(s.key, k)) for k in fields}}
    return n


SENSOR_KEY = ("honeypot_sensor_key", "private")  # the only one whose name does not end in _enc


def secret_fields(row: Setting) -> list[str]:
    """The encrypted values in a settings row."""
    return [k for k, v in (row.value if isinstance(row.value, dict) else {}).items()
            if isinstance(v, str) and v and (k.endswith("_enc") or (row.key, k) == SENSOR_KEY)]


def setting_context(key: str, field: str) -> str:
    """The encryption context of a secret stored in a settings row - the same one its module encrypts with."""
    if key in ("intel", "offsite"):
        return f"{key}:{field[:-4] if field.endswith('_enc') else field}"
    return "sensor" if (key, field) == SENSOR_KEY else key  # "ai", "oidc", ...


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
        out += [(f"setting {st.key}.{k}", st.value[k], setting_context(st.key, k)) for k in secret_fields(st)]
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


def _drop_lost_sensor_key(session, vault: Vault) -> str:
    """Earlier versions did not re-encrypt the key of the honeypot sensors when a backup came from another vault key. When it is the only
    secret that does not open, it goes: sensors.py makes a new one. Returns what to do then ("": nothing was lost)."""
    from .models import Host

    if verify_secrets(session, vault) != ["setting " + ".".join(SENSOR_KEY)]:
        return ""
    session.query(Setting).filter(Setting.key == SENSOR_KEY[0]).delete()
    names = [h.name for h in session.query(Host).all() if (h.options or {}).get("honeypot_sensor")]
    return f"The key of the honeypot sensors was lost in an earlier restore: switch the sensors on again ({', '.join(names)})." if names else ""


def key_trouble(db) -> tuple[str, str] | None:
    """Which stored secrets do not open with the vault key NovaShield runs with, and what to do. None: all of them open."""
    settings = get_settings()
    if not (bad := verify_secrets(db, Vault(settings.secret_key))):
        return None
    what = (f"{len(bad)} of {len(_encrypted(db))} stored secrets do not open with the vault key NovaShield runs with "
            f"({', '.join(bad[:5])}{' ...' if len(bad) > 5 else ''}).")
    path = settings.data_dir / "secret.key"
    try:
        old = path.read_text().strip()
    except OSError:
        old = ""
    if old and old != settings.secret_key and not set(bad) & set(verify_secrets(db, Vault(old))):
        return what, f"The key that opens them is in {path}: set NOVASHIELD_SECRET_KEY to the content of this file and restart NovaShield. Do not delete the file before."
    return what, "Start NovaShield with the vault key it had before (NOVASHIELD_SECRET_KEY). Only if that one is lost, enter these secrets again."


def check_key() -> None:
    """At the start: do the stored secrets open? What an empty key file has let NovaShield encrypt with an empty key gets the real one."""
    from .notify import notify

    with session_scope() as db:
        vault = Vault(get_settings().secret_key)
        if verify_secrets(db, vault) and not verify_secrets(db, Vault("")):
            n = rekey(db, Vault(""), vault)
            log.warning("the vault key was empty until now: %d stored secrets are encrypted with the present one", n)
        lost, trouble = _drop_lost_sensor_key(db, vault), key_trouble(db)
    if lost:
        log.warning(lost)
        notify("backup", "medium", "Honeypot sensors have to be switched on again", lost, dedup_key="sensor-key", link_path="/#/shield")
    if trouble:
        log.error("%s %s", *trouble)


# --------------------------------------------------------------------------- restore


@contextmanager
def _staging() -> Iterator[Path]:
    """Where the database of a restore is prepared. Nothing in there counts before _stage_db has put it into the pending slot."""
    try:
        with tempfile.TemporaryDirectory(dir=_db_path().parent, prefix=STAGING) as tmp:
            yield Path(tmp) / "novashield.db"
    except OSError as exc:
        raise BackupError(f"the restore could not be prepared ({exc.strerror or exc}) - nothing was changed") from exc


def stage_restore(f: BinaryIO, passphrase: str, vault_key: str = "", by: str = "", ip: str = "") -> dict:
    """Validate a backup and stage it; it is activated on the next start. `vault_key`: for a backup that does not include it."""
    with _staging() as db_file:
        manifest, key, tls = open_backup(f, passphrase, db_file)
        done = _stage_db(db_file, key or vault_key.strip() or None, f"backup of {manifest.get('created', '?')}", by, ip, tls, entered=not key)
    return {**manifest, **done}


def _stage_db(db_file: Path, key: str | None, source: str = "", by: str = "", ip: str = "", tls: dict | None = None, entered: bool = False) -> dict[str, Any]:
    """Put a database into the pending slot after checking that it is complete and that every secret opens with this instance's vault
    key (re-encrypting it from `key` first if that is another one). Returns the number re-encrypted ("rekeyed") and whether NovaShield
    now has the certificate of the backup ("new_certificate"), each only if so.
    A backup of an earlier version gets the tables and columns of this one first; its data is migrated at the next start."""
    from sqlalchemy import create_engine, text
    from sqlalchemy.exc import SQLAlchemyError
    from sqlalchemy.orm import Session

    from .db import update_schema

    with db_file.open("rb") as f:
        if f.read(len(SQLITE)) != SQLITE:
            raise BackupError("the backup does not contain a NovaShield database")
    done: dict[str, Any] = {}
    settings = get_settings()
    current = Vault(settings.secret_key)
    eng = create_engine(f"sqlite:///{db_file}")
    try:
        update_schema(eng)
        with Session(eng) as s:
            defect = s.execute(text("PRAGMA quick_check(1)")).scalar_one().splitlines()[-1]
            # what its secrets are encrypted with, if not the current key (a key that was entered counts only when it is needed)
            own = Vault(key) if key and key != settings.secret_key and (not entered or verify_secrets(s, current)) else None
            if verify_secrets(s, own or current) and not verify_secrets(s, Vault("")):  # made while the key file was empty (see check_key)
                own = Vault("")
            lost = _drop_lost_sensor_key(s, own or current)
            if bad := verify_secrets(s, own or current):
                raise BackupError(("this backup was encrypted with a different vault key and does not include it - enter that key with the restore "
                                   "(NOVASHIELD_SECRET_KEY or data/secret.key of the installation the backup is from)" if not key else
                                   "the vault key you entered does not open the secrets of this backup" if entered else
                                   "some secrets of this backup cannot be decrypted")
                                  + f" ({', '.join(bad[:5])}{' ...' if len(bad) > 5 else ''}) - nothing was changed")
            if own:
                done["rekeyed"] = rekey(s, own, current)
            now = _present()
            certificate = _certificate_of(tls, own or current, now is None or now["agents"]) if tls else ""
            damage = "" if defect == "ok" else f"The database in this backup has a defect ({defect}). If something does not work now, restore another backup."
            _settle(s, now, source, by, ip, [x for x in (damage, lost, certificate) if x and isinstance(x, str)])
            s.commit()
    except SQLAlchemyError as exc:
        raise BackupError(f"the database in this backup cannot be read ({getattr(exc, 'orig', None) or type(exc).__name__}) - nothing was changed") from exc
    finally:
        eng.dispose()
    if not _complete(db_file):
        raise BackupError("the database in this backup cannot be read (it is damaged) - nothing was changed")
    if isinstance(certificate, tuple):
        _install_certificate(*certificate)
        done["new_certificate"] = True
    with db_file.open("rb") as f:
        os.fsync(f.fileno())
    os.replace(db_file, _db_path().parent / PENDING)
    return done


def _complete(db_file: Path) -> bool:
    """Is this a whole NovaShield database that it can start and let somebody sign in with? A defect anywhere else is no reason to do
    without the rest (_stage_db tells it). It is a single file then, without a write-ahead log beside it."""
    con = sqlite3.connect(str(db_file))
    try:
        if con.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
            return False
        pages, size = (con.execute(f"PRAGMA {x}").fetchone()[0] for x in ("page_count", "page_size"))
        return db_file.stat().st_size >= pages * size and all(
            con.execute(f"PRAGMA quick_check({table})").fetchone()[0] == "ok" for table in ("users", "sessions", "settings", "credentials"))
    except sqlite3.DatabaseError:
        return False
    finally:
        con.close()


def _access(db, vault: Vault) -> dict[str, set[tuple[str, str]]]:
    """User -> what signs them in: (what, its value)."""
    from .models import Passkey, User

    out, names = {}, {}
    for u in db.query(User).all():
        names[u.id] = u.username
        try:
            code = vault.decrypt(u.totp_secret_enc or "", "totp") if u.totp_enabled else ""
        except (InvalidTag, ValueError):
            code = "?"  # not to be compared
        out[u.username] = {(f"role {u.role} of {u.username}", ""), (f"password of {u.username}", u.password_hash),
                           (f"authenticator of {u.username}" if code else f"{u.username} without an authenticator", code)}
    for p in db.query(Passkey).all():
        if p.user_id in names:
            out[names[p.user_id]].add((f"passkey {p.name} of {names[p.user_id]}", p.credential_id))
    return out


def _present() -> dict[str, Any] | None:
    """The installation that a restore replaces. None: its database cannot be read, perhaps the reason for the restore."""
    from sqlalchemy.exc import SQLAlchemyError

    from .models import ApiToken, Host

    try:
        with session_scope() as db:
            return {"access": _access(db, Vault(get_settings().secret_key)), "tokens": {h for h, in db.query(ApiToken.token_hash).all()}, "accounts": _accounts(db),
                    "agents": any(((h.options or {}).get("access") or {}).get("mode") == "agent" for h in db.query(Host).all())}
    except SQLAlchemyError as exc:
        log.warning("the database in use cannot be read: %s", exc)
        return None


def _accounts(db) -> set[tuple]:
    from .models import User

    return {(u.id, u.created_at) for u in db.query(User).all()}


def _settle(s, now: dict[str, Any] | None, source: str, by: str, ip: str, notes: list[str]) -> None:
    """Data of an earlier day also brings back who could sign in then. Sessions, links in messages and API tokens that were revoked since
    stay out. Users, passwords, authenticators and passkeys are those of the backup: only the admin can know which of them are right, so
    the message at the next start and the audit log name what differs from now."""
    from .audit import audit
    from .models import ActionToken, ApiToken, Host, UserSession

    s.query(UserSession).delete()
    s.query(ActionToken).delete()
    s.query(Host).update({Host.shield_hash: ""})  # the servers may have newer rules: they are sent again
    if now is None:
        notes = ["The data from before could not be read. Check users, passkeys and API tokens.", *notes]
    else:
        if now["accounts"] & _accounts(s):  # the same installation: it knows which tokens are left
            for t in s.query(ApiToken).all():
                if t.token_hash not in now["tokens"]:
                    s.delete(t)
        then, today = _access(s, Vault(get_settings().secret_key)), now["access"]
        back = [f"user {u}" for u in sorted(then.keys() - today.keys())] + sorted(
            what for u in then.keys() & today.keys() for what, _ in then[u] - today[u] if (what, "?") not in today[u])
        if back:
            notes = [f"Different from before the restore: {', '.join(back[:15])}{f' and {len(back) - 15} more' if len(back) > 15 else ''}. "
                     "Change or delete what should not be there.", *notes]
    audit(s, by, "backup.restored", source, " ".join(notes), ip=ip)
    s.merge(Setting(key=RESTORED, value={"title": f"NovaShield was restored: {source}", "text": " ".join([
        f"Restored by {by or 'an admin'}. Everything is as it was then, changes since are gone (systems, allow list, blocks, settings). "
        "Everybody signs in again.", *notes])}))


RESTORED = "_restored"  # what to tell at the first start with restored data
_refused = ""  # why the pending database was not used at this start


def report_restore() -> None:
    """At the start: tell once that the data was restored - or that it was not."""
    from .audit import audit
    from .notify import notify

    global _refused
    with session_scope() as db:
        row = db.get(Setting, RESTORED)
        told = dict(row.value) if row is not None and isinstance(row.value, dict) else {}
        if row is not None:
            db.delete(row)
        if _refused:
            told = {"title": "The restore was not carried out", "text": _refused}
            audit(db, "system", "backup.restore_failed", "", _refused)
            _refused = ""
    if told:
        notify("backup", "high", told.get("title", ""), told.get("text", ""), dedup_key=f"restore:{told.get('title')}", link_path="/#/settings/users")


def activate_pending_restore(data_dir: Path) -> bool:
    """Called at startup before the engine opens the database."""
    global _refused
    pending = data_dir / PENDING
    if not pending.exists():
        return False
    if not _complete(pending):  # cut short: no space was left, or the process ended while an earlier version wrote it
        _refused = "The database that was prepared for it is not complete. NovaShield goes on with the data it had - start the restore again."
        log.error("%s", _refused)
        for suffix in ("", "-wal", "-shm"):
            Path(f"{pending}{suffix}").unlink(missing_ok=True)
        return False
    db = _db_path()
    backups = data_dir / "backups"
    backups.mkdir(exist_ok=True)
    kept = backups / f"pre-restore-{time.strftime('%Y%m%d-%H%M%S')}.db"
    if db.exists():
        _fold_log(db)
        for suffix in ("", "-wal"):  # a log that could not be folded in belongs to its database
            if Path(f"{db}{suffix}").exists():
                shutil.move(f"{db}{suffix}", f"{kept}{suffix}")
                os.chmod(f"{kept}{suffix}", 0o600)
    for suffix in ("-wal", "-shm"):  # SQLite would read an old write-ahead log into the new file
        Path(f"{db}{suffix}").unlink(missing_ok=True)
    shutil.move(str(pending), str(db))
    log.warning("restored database from backup (previous database kept in backups/%s)", kept.with_suffix(SNAP_EXT).name)
    encrypt_plain_snapshots(backups)  # -> pre-restore-<stamp>.nssnap
    for old in sorted(backups.glob(f"pre-restore-*{SNAP_EXT}"))[:-2]:  # keep the two most recent ones
        old.unlink(missing_ok=True)
    return True


def _fold_log(db_file: Path) -> None:
    """The latest changes are in SQLite's write-ahead log until it writes them into the database file."""
    con = sqlite3.connect(str(db_file))
    try:
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    except sqlite3.DatabaseError as exc:  # damaged, perhaps the reason for the restore
        log.warning("the database that is replaced cannot be read: %s", exc)
    finally:
        con.close()


def tidy(data_dir: Path) -> None:
    """At the start: what a process that was killed has left half-done, and plain snapshots of earlier versions."""
    backups = data_dir / "backups"
    for folder in (*backups.glob("tmp" + "?" * 8), *data_dir.glob(STAGING + "?" * 8)):  # (tempfile adds eight characters)
        if folder.is_dir() and not folder.is_symlink() and all(f.name.startswith(("snapshot.db", "novashield.db")) for f in folder.iterdir()):
            shutil.rmtree(folder, ignore_errors=True)
    for left in (*backups.glob(f".*{SNAP_EXT}.tmp"), *data_dir.glob(".tls.*.tmp")):
        left.unlink(missing_ok=True)
    encrypt_plain_snapshots(backups)


# --------------------------------------------------------------------------- local snapshots
# Automatic snapshots (and the copy kept before a restore) are encrypted with a key derived from the vault key
# (NOVASHIELD_SECRET_KEY): a copy of the data volume alone - without that key - reveals nothing. Restoring one
# needs the same key, which is what this instance runs with.
SNAP_MAGIC = b"NSSNAP1\n"
SNAP_EXT = ".nssnap"


def _snap_key(secret_key: str | None = None) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"novashield-snapshot",
                info=b"aes-256-gcm").derive((get_settings().secret_key if secret_key is None else secret_key).encode())


def encrypt_snapshot(db_file: Path, dest: Path) -> None:
    """SNAP_MAGIC | nonce(12) | AES-256-GCM(zlib(database)) - written via a temporary file, mode 0600."""
    nonce, z = os.urandom(12), zlib.compressobj(6)
    tmp = dest.with_name(f".{dest.name}.tmp")
    tmp.unlink(missing_ok=True)
    try:
        with db_file.open("rb") as src, _private(tmp) as out:
            out.write(SNAP_MAGIC + nonce)
            seal = _Seal(out, _snap_key(), nonce, SNAP_MAGIC)
            while piece := src.read(PIECE):
                seal.write(z.compress(piece))
            seal.write(z.flush())
            seal.finish()
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, dest)
    finally:
        tmp.unlink(missing_ok=True)


def decrypt_snapshot(path: Path, write: Callable[[bytes], Any], secret_key: str | None = None) -> None:
    """Write out the database of an encrypted snapshot (or of a plaintext one from before 0.4.7). It is good once this returns."""
    z = zlib.decompressobj()

    def inflate(data: bytes) -> None:
        while data:
            write(z.decompress(data, PIECE))
            data = z.unconsumed_tail

    with path.open("rb") as f:
        head = f.read(len(SNAP_MAGIC) + 12)
        if head.startswith(SQLITE):
            f.seek(0)
            while piece := f.read(PIECE):
                write(piece)
            return
        if not head.startswith(SNAP_MAGIC):
            raise BackupError("not a NovaShield snapshot")
        try:
            _unseal(f, _snap_key(secret_key), head[len(SNAP_MAGIC):], SNAP_MAGIC, inflate)
            write(z.flush())
        except (InvalidTag, ValueError, zlib.error) as exc:
            raise BackupError("this snapshot was encrypted with another vault key (NOVASHIELD_SECRET_KEY) or is damaged") from exc


def unpack_snapshot(path: Path, dest: Path) -> None:
    """The database of a snapshot as a new file. A snapshot made while the key file was empty opens with the empty key (see check_key)."""
    for key in (None, ""):
        with _private(dest) as out:
            try:
                return decrypt_snapshot(path, out.write, key)
            except BaseException as exc:
                dest.unlink()
                if key == "" or not isinstance(exc, BackupError):
                    raise


def encrypt_plain_snapshots(backups: Path) -> int:
    """Snapshots from before 0.4.7 (and copies kept before a restore) were plain SQLite files: encrypt them."""
    if not backups.is_dir():
        return 0
    n = 0
    for plain in sorted(backups.glob("*.db")):
        if not plain.is_file() or plain.is_symlink() or Path(f"{plain}-wal").exists():  # (without its log it would not be complete)
            continue
        dest = plain.with_suffix(SNAP_EXT)
        try:
            encrypt_snapshot(plain, dest)
            decrypt_snapshot(dest, (copy := hashlib.sha256()).update)
            with plain.open("rb") as f:
                if hashlib.file_digest(f, "sha256").digest() != copy.digest():
                    raise BackupError("verification failed")
            os.utime(dest, (plain.stat().st_atime, plain.stat().st_mtime))  # keeps its age in the list
            plain.unlink()
            n += 1
        except (OSError, BackupError) as exc:
            log.warning("could not encrypt snapshot %s: %s", plain.name, exc)
    return n


def auto_backup(keep: int = 7) -> Path:
    """Daily local snapshot, encrypted (secrets inside stay encrypted with the vault key as well)."""
    backups = _folder()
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


def last_try() -> float:
    """When the last automatic snapshot was tried, also by a NovaShield that has ended since (1.0: never, or the clock was wrong then)."""
    with session_scope() as db:
        t = state(db, "backup_state").get("last_try") or 0
    return t if 0 < t <= time.time() else 1.0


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


def stage_snapshot(name: str, by: str = "", ip: str = "") -> dict:
    """Stage a local snapshot for restore (activated at the next start, like a backup file)."""
    import re

    if not re.fullmatch(r"[A-Za-z0-9._-]+\.(nssnap|db)", name):
        raise BackupError("invalid snapshot name")
    path = get_settings().data_dir / "backups" / name
    if not path.is_file() or path.is_symlink():
        raise BackupError("snapshot not found")
    created = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with _staging() as db_file:
        unpack_snapshot(path, db_file)
        _stage_db(db_file, None, f"snapshot of {created}", by, ip)
    return {"snapshot": name, "created": created}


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
        unpack_snapshot(a.snapshot, a.out)
    except (OSError, BackupError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"wrote {a.out} ({a.out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
