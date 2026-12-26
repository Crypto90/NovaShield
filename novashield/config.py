# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Runtime configuration, read once from environment variables.

All settings use the ``NOVASHIELD_`` prefix. See ``.env.example`` for documentation.
"""
from __future__ import annotations

import logging
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger("novashield.config")


def _bool(name: str, default: bool) -> bool:
    val = os.environ.get(name)
    if val is None or val == "":
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    val = os.environ.get(name)
    try:
        return int(val) if val else default
    except ValueError:
        log.warning("Invalid integer for %s=%r, using %s", name, val, default)
        return default


def write_private(path: Path, data: bytes) -> None:
    """A file only NovaShield can read. It is there completely or not at all, whatever interrupts this."""
    tmp = path.with_name(f".{path.name}.tmp")
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def given_key() -> str:
    """The vault key that comes from outside the data directory: NOVASHIELD_SECRET_KEY, or the file in
    NOVASHIELD_SECRET_KEY_FILE (docker secrets). "": none is set, or the file is empty."""
    key = os.environ.get("NOVASHIELD_SECRET_KEY", "").strip()
    key_file = os.environ.get("NOVASHIELD_SECRET_KEY_FILE", "").strip()
    return key or (Path(key_file).read_text().strip() if key_file else "")


def _load_secret_key(data_dir: Path) -> str:
    """Master key for the credential vault: the one that is given, otherwise a key generated once and stored in the
    data directory. An empty file holds no key."""
    if key := given_key():
        return key
    if os.environ.get("NOVASHIELD_SECRET_KEY_FILE", "").strip():
        log.warning("the file in NOVASHIELD_SECRET_KEY_FILE is empty: using the key in the data directory")
    path = data_dir / "secret.key"
    if path.exists() and (key := path.read_text().strip()):
        return key
    key = secrets.token_urlsafe(48)
    write_private(path, key.encode())
    log.warning(
        "No NOVASHIELD_SECRET_KEY set: generated a vault key at %s. Back it up - "
        "without it stored credentials cannot be decrypted. For better protection "
        "provide the key via environment/docker secret instead of the data volume.",
        path,
    )
    return key


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    database_url: str
    secret_key: str
    cookie_secure: bool
    session_hours: int
    allow_custom_commands: bool
    max_parallel_scans: int
    trust_proxy_headers: bool
    trusted_proxies: tuple  # networks whose X-Forwarded-For / X-Forwarded-Proto NovaShield believes
    log_level: str
    demo_mode: bool
    source_url: str
    key_in_volume: bool  # the vault key exists only in the data directory: it is lost together with the database


def load_settings() -> Settings:
    data_dir = Path(os.environ.get("NOVASHIELD_DATA_DIR", "./data")).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(data_dir, 0o700)
    except OSError:
        pass
    db_url = os.environ.get("NOVASHIELD_DATABASE_URL") or f"sqlite:///{data_dir / 'novashield.db'}"
    return Settings(
        data_dir=data_dir,
        database_url=db_url,
        secret_key=_load_secret_key(data_dir),
        # Secure cookies unless explicitly switched off (plain-HTTP test setups only)
        cookie_secure=_bool("NOVASHIELD_COOKIE_SECURE", True),
        session_hours=_int("NOVASHIELD_SESSION_HOURS", 12),
        allow_custom_commands=_bool("NOVASHIELD_ALLOW_CUSTOM_COMMANDS", False),
        max_parallel_scans=_int("NOVASHIELD_MAX_PARALLEL_SCANS", 8),
        trust_proxy_headers=_bool("NOVASHIELD_TRUST_PROXY_HEADERS", False),
        trusted_proxies=_trusted_proxies(),
        log_level=os.environ.get("NOVASHIELD_LOG_LEVEL", "INFO").upper(),
        demo_mode=_bool("NOVASHIELD_DEMO", False),
        # AGPL-3.0 section 13: users interacting over the network must be offered the source.
        # Point this at your fork if you run a modified version.
        source_url=os.environ.get("NOVASHIELD_SOURCE_URL", "https://github.com/Crypto90/NovaShield"),
        key_in_volume=not given_key(),
    )


# NOVASHIELD_TRUST_PROXY_HEADERS=true without a list: proxies on this machine or in private networks (a reverse
# proxy container, a proxy in the LAN). NOVASHIELD_TRUSTED_PROXIES names them exactly and is preferred.
DEFAULT_TRUSTED_PROXIES = ("127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")


def _trusted_proxies() -> tuple:
    from .netutil import net_obj

    raw = os.environ.get("NOVASHIELD_TRUSTED_PROXIES", "").replace(";", ",")
    items = [x.strip() for x in raw.split(",") if x.strip()]
    if not items and _bool("NOVASHIELD_TRUST_PROXY_HEADERS", False):
        items = list(DEFAULT_TRUSTED_PROXIES)
    nets = []
    for x in items:
        n = net_obj(x)
        if n is None:
            log.warning("NOVASHIELD_TRUSTED_PROXIES: ignoring %r (not an address or network)", x)
        else:
            nets.append(n)
    return tuple(nets)


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = load_settings()
    return _settings


def reset_settings() -> None:
    """Testing helper."""
    global _settings
    _settings = None
