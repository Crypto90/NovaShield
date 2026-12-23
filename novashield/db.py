# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Database engine and session handling (SQLite by default, any SQLAlchemy URL works)."""
from __future__ import annotations

import asyncio
import functools
import inspect
from contextlib import contextmanager
from typing import Any, Callable, Iterator

from fastapi import Depends
from fastapi.routing import APIRoute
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
# Connections that stay open. Requests, worker threads and the event loop share them; code on the event loop must
# never wait for a free one (it would stand still, and with it the requests that hold them). A SQLite connection
# is only a few open files, so more are opened whenever they are needed; a database server has a limit of its own.
POOL_SIZE = 20
POOL_EXTRA = 60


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
    else:
        kwargs.update(pool_size=POOL_SIZE, max_overflow=POOL_EXTRA, pool_timeout=10)
    if url.startswith("sqlite:///"):
        kwargs.update(pool_size=POOL_SIZE, max_overflow=-1)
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
    update_schema(_engine)
    from . import migrations

    with session_scope() as db:
        migrations.run(db)
    return _engine


def update_schema(engine: Engine) -> None:
    """Bring a database of any earlier version to the tables, columns and indexes of this one (its data stays as it is)."""
    from . import models  # noqa: F401  (register tables)

    Base.metadata.create_all(engine)
    _add_missing_columns(engine)


def _add_missing_columns(engine: Engine) -> None:
    """Minimal forward migration: add columns and indexes introduced by newer NovaShield versions."""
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
            for index in table.indexes:
                index.create(conn, checkfirst=True)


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


def _request_session() -> Iterator[Session]:
    with session_scope() as db:
        yield db


async def get_db(db: Session = Depends(_request_session, scope="function")) -> Session:
    """FastAPI dependency: one session per request. It is committed (or rolled back) and closed when the endpoint
    returns, before the answer is sent (scope "function"): "ok" means saved, a failed commit is an error, and a
    slow client keeps no database connection. (Routes: DbRoute)"""
    return db


class DbRoute(APIRoute):
    """The route class of every router whose endpoints use get_db. A request that has written something holds SQLite's write
    lock until its transaction ends, and code on the event loop may be waiting for that lock - then the loop never gets to the
    end of the request. So the transaction ends in the same call as the endpoint: a sync endpoint is committed in its worker
    thread, and after an error everything is taken back at once. An async endpoint that has flushed something commits it by
    itself, before its next await and before it returns; what it only adds or changes is written when its session closes."""

    def __init__(self, path: str, endpoint: Callable[..., Any], **options: Any) -> None:
        if inspect.iscoroutinefunction(endpoint):
            @functools.wraps(endpoint)
            async def run(**values: Any) -> Any:
                with _transaction(values, commit=False):
                    return await endpoint(**values)
        else:
            @functools.wraps(endpoint)
            def run(**values: Any) -> Any:
                with _transaction(values, commit=True):
                    return endpoint(**values)
        run.__signature__ = inspect.signature(endpoint, eval_str=True)  # older FastAPI versions would look for its types in this file
        super().__init__(path, run, **options)


@contextmanager
def _transaction(values: dict[str, Any], commit: bool) -> Iterator[None]:
    sessions = [v for v in values.values() if isinstance(v, Session)]
    try:
        yield
        for db in sessions if commit else ():
            db.commit()
    except BaseException:
        for db in sessions:
            db.rollback()
        raise
