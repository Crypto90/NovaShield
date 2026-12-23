# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accounts, sessions and a real HTTP server for the tests of the web interface."""
import socket
import threading
import time
from contextlib import contextmanager
from datetime import timedelta

from fastapi.testclient import TestClient

from novashield import auth, webserver
from novashield.crypto import hash_password, new_token, token_hash
from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import ApiToken, AuditLog, User, UserSession, utcnow

H = {"X-NovaShield": "1"}
PASSWORD = "Correct-Horse-42"
_HASH = hash_password(PASSWORD)


def add_user(name: str, role: str = "admin", **fields) -> int:
    drop_user(name)
    with session_scope() as db:
        u = User(username=name, password_hash=_HASH, role=role, **fields)
        db.add(u)
        db.flush()
        return u.id


def drop_user(name: str) -> None:
    with session_scope() as db:
        u = db.query(User).filter(User.username == name).first()
        if u is not None:
            db.delete(u)


def session_of(uid: int, age_minutes: float = 0) -> str:
    tok = new_token()
    with session_scope() as db:
        db.add(UserSession(token_hash=token_hash(tok), user_id=uid, expires_at=utcnow() + timedelta(hours=1), ip="",
                           created_at=utcnow() - timedelta(minutes=age_minutes)))
    return tok


def token_of(uid: int, read_only: bool = False) -> dict:
    tok = "ns_" + new_token(30)
    with session_scope() as db:
        db.add(ApiToken(user_id=uid, name="script", token_hash=token_hash(tok), prefix=tok[:10], read_only=read_only,
                        expires_at=utcnow() + timedelta(days=1)))
    return {"Authorization": f"Bearer {tok}"}


def browser(app, uid: int, **kw) -> TestClient:
    """A signed-in browser: session cookie and the header the interface sends."""
    c = TestClient(app, base_url="https://testserver", headers=H)
    c.cookies.set(auth.COOKIE_NAME, session_of(uid, **kw))
    return c


def audit_rows(action: str) -> list[AuditLog]:
    with session_scope() as db:
        return db.query(AuditLog).filter(AuditLog.action == action).order_by(AuditLog.id).all()


@contextmanager
def http_server(app=None, sndbuf: int = 0, **kwargs):
    """NovaShield on a real socket, without the background loops: (host, port). `sndbuf`: how much the system buffers."""
    sockets = webserver.listen_on("127.0.0.1", 0)
    if sndbuf:
        sockets[0].setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, sndbuf)
    server = webserver.server(app or create_app(), lifespan="off", timeout_graceful_shutdown=1, **{"log_level": "critical", **kwargs})
    t = threading.Thread(target=server.run, kwargs={"sockets": sockets}, daemon=True)
    t.start()
    while not server.started:
        time.sleep(0.01)
    try:
        yield sockets[0].getsockname()
    finally:
        server.should_exit = True
        t.join(10)
