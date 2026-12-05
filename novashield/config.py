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


def _load_secret_key(data_dir: Path) -> str:
    """Master key for the credential vault.

    Order: NOVASHIELD_SECRET_KEY, NOVASHIELD_SECRET_KEY_FILE (docker secrets),
    otherwise a key generated once and stored in the data directory.
    """
    key = os.environ.get("NOVASHIELD_SECRET_KEY", "").strip()
    if key:
        return key
    key_file = os.environ.get("NOVASHIELD_SECRET_KEY_FILE", "").strip()
    if key_file:
        return Path(key_file).read_text().strip()
    path = data_dir / "secret.key"
    if path.exists():
        return path.read_text().strip()
    key = secrets.token_urlsafe(48)
    path.touch(mode=0o600)
    path.write_text(key)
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
    log_level: str
    demo_mode: bool
    source_url: str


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
        cookie_secure=_bool("NOVASHIELD_COOKIE_SECURE", False),
        session_hours=_int("NOVASHIELD_SESSION_HOURS", 12),
        allow_custom_commands=_bool("NOVASHIELD_ALLOW_CUSTOM_COMMANDS", False),
        max_parallel_scans=_int("NOVASHIELD_MAX_PARALLEL_SCANS", 8),
        trust_proxy_headers=_bool("NOVASHIELD_TRUST_PROXY_HEADERS", False),
        log_level=os.environ.get("NOVASHIELD_LOG_LEVEL", "INFO").upper(),
        demo_mode=_bool("NOVASHIELD_DEMO", False),
        # AGPL-3.0 section 13: users interacting over the network must be offered the source.
        # Point this at your fork if you run a modified version.
        source_url=os.environ.get("NOVASHIELD_SOURCE_URL", "https://github.com/Crypto90/NovaShield"),
    )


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
