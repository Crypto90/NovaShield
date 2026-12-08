# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Database engine and session handling (SQLite by default, any SQLAlchemy URL works)."""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    pass


_engine: Engine | None = None
_SessionLocal: sessionmaker[Session] | None = None
# How long a statement waits for SQLite's write lock. On the event loop a wait blocks every request, the
# realtime streams and the scheduler, so it must stay short there (the statement fails instead); worker
# threads (sync endpoints, dependencies) may wait longer.
LOOP_BUSY_MS = 5000
THREAD_BUSY_MS = 30000


def _on_event_loop() -> bool:
    try:
        asyncio.get_running_loop()
        return True
    except RuntimeError:
        return False


def init_engine(url: str) -> Engine:
    global _engine, _SessionLocal
    kwargs: dict = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
    if url.startswith("sqlite:///"):
        from pathlib import Path

        from .backup import activate_pending_restore, encrypt_plain_snapshots

        data_dir = Path(url[len("sqlite:///"):]).parent
        activate_pending_restore(data_dir)
        try:
            encrypt_plain_snapshots(data_dir / "backups")  # plain snapshots from before 0.4.7
        except Exception:  # noqa: BLE001 - never keeps NovaShield from starting
            pass
    _engine = create_engine(url, **kwargs)

    if url.startswith("sqlite"):
        @event.listens_for(_engine, "connect")
        def _sqlite_pragmas(dbapi_conn, _record):  # pragma: no cover - trivial
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.close()

        @event.listens_for(_engine, "before_cursor_execute")
        def _busy_timeout(conn, cursor, statement, parameters, context, executemany):  # pragma: no cover - trivial
            want = LOOP_BUSY_MS if _on_event_loop() else THREAD_BUSY_MS
            info = conn.connection.info
            if info.get("busy_ms") != want:
                cursor.connection.execute(f"PRAGMA busy_timeout={int(want)}")
                info["busy_ms"] = want

    _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False)
    from . import models  # noqa: F401  (register tables)

    Base.metadata.create_all(_engine)
    _add_missing_columns(_engine)
    from . import migrations

    with session_scope() as db:
        migrations.run(db)
    return _engine


def _add_missing_columns(engine: Engine) -> None:
    """Minimal forward migration: add columns introduced by newer NovaShield versions."""
    from sqlalchemy import inspect, text

    insp = inspect(engine)
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            existing = {c["name"] for c in insp.get_columns(table.name)}
            for col in table.columns:
                if col.name in existing:
                    continue
                ddl = f'ALTER TABLE {table.name} ADD COLUMN {col.name} {col.type.compile(engine.dialect)}'
                default = col.default.arg if col.default is not None and not callable(col.default.arg) else None
                if isinstance(default, bool):
                    ddl += f" DEFAULT {1 if default else 0}"
                elif isinstance(default, (int, float)):
                    ddl += f" DEFAULT {default}"
                elif isinstance(default, str):
                    ddl += " DEFAULT '" + default.replace("'", "''") + "'"
                conn.execute(text(ddl))


def get_engine() -> Engine:
    assert _engine is not None, "database not initialised"
    return _engine


@contextmanager
def session_scope() -> Iterator[Session]:
    """Transactional scope for background tasks."""
    assert _SessionLocal is not None, "database not initialised"
    db = _SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def get_db() -> Iterator[Session]:
    """FastAPI dependency."""
    assert _SessionLocal is not None, "database not initialised"
    db = _SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
