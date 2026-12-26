# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""FastAPI application factory."""
from __future__ import annotations

import warnings

warnings.filterwarnings("ignore", message=".*DSA is deprecated.*")

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import __version__, geo, honeypot, honeyworld, sensors, monitors, notify, realtime, scheduler, ssh_honeypot, telegram_bot, vitals
from .api import act_routes, agent_routes, ai_routes, auth_routes, host_routes, monitor_routes, sso_routes, system_routes, trap_routes, waf_routes
from .api.common import SafeJSONResponse
from .config import get_settings
from .crypto import KdfBusy
from .db import init_engine, session_scope
from .settings_store import all_settings

log = logging.getLogger("novashield")
WEB = Path(__file__).parent / "web"

CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    init_engine(settings.database_url)
    notify.set_loop(asyncio.get_running_loop())
    from .watchdog import Watchdog, limit_from_env

    dog = Watchdog(limit_from_env())
    dog.start()
    from .remediation import runner as job_runner

    stale = job_runner.abort_stale_jobs()  # jobs of the previous process can never finish
    if stale:
        log.warning("%d job(s) of the previous run marked aborted", stale)
    from . import engine

    engine.abort_stale_scans()
    with session_scope() as db:
        host_routes.ensure_managed_key(db)
        token = auth_routes.ensure_setup_token(db)
        app_settings = all_settings(db)
    if token:
        banner = "=" * 72
        # the token itself never goes to the log (logs are often shipped elsewhere or readable in Portainer)
        log.warning("\n%s\n  NovaShield first start - open the web UI and enter the setup token from\n\n      %s\n\n"
                    "  e.g.  docker exec novashield cat /data/setup-token.txt\n%s", banner,
                    settings.data_dir / "setup-token.txt", banner)
    task = None
    if settings.demo_mode:
        log.warning("DEMO MODE: sample data only - scans, probes, jobs and SSH connections are disabled")
    else:
        mon_task = asyncio.get_running_loop().create_task(monitors.loop())
        tg_task = asyncio.get_running_loop().create_task(telegram_bot.loop())
        honeypot.set_tarpit(app_settings.get("honeypot_tarpit", False))
        if app_settings.get("honeypot_ports"):
            await honeypot.reconfigure(app_settings["honeypot_ports"])
        # also without a port of its own: sensor servers pass their connections to it (sensors.py)
        await ssh_honeypot.reconfigure(app_settings["honeypot_ssh_port"], app_settings.get("honeypot_ssh_shell", False),
                                       app_settings.get("honeypot_ssh_ai", True), honeyworld.options(app_settings))
        sensors.reconcile()
        await asyncio.to_thread(geo.load_local)
        vitals.start()
        task = asyncio.get_running_loop().create_task(scheduler.loop())  # its first tick refreshes the network blocks from that data
        vital_task = asyncio.get_running_loop().create_task(vitals.loop())
    log.info("NovaShield %s started (data: %s)", __version__, settings.data_dir)
    try:
        from . import autoupdate

        autoupdate.report(settings.data_dir)  # what deploy/novashield-autoupdate.sh did before this start
    except Exception:  # noqa: BLE001 - never blocks the start
        log.exception("auto-update report failed")
    yield
    if task:
        task.cancel()
        vital_task.cancel()
        vitals.stop()
        mon_task.cancel()
        tg_task.cancel()
    await notify.stop()
    realtime.stop_all()
    dog.stop()
    sensors.stop_all()
    await honeypot.reconfigure([])
    await ssh_honeypot.reconfigure(0)


ALWAYS_PUBLIC = ("/api/agent/v1/", "/api/gate/install.sh", "/api/gate/bundle", "/api/public/", "/status", "/assets/", "/sw.js", "/favicon",
                 "/healthz", "/manifest")
ACTION_PATHS = ("/act/", "/api/act/")


def ip_allowed(ip: str, nets: list, local: bool = False) -> bool:
    """Is a client address inside the admin networks? `local`: a direct connection from this machine (no proxy) -
    local recovery always works. A loopback address alone proves nothing: a proxy on the same machine has it too."""
    from .netutil import ip_obj

    if local:
        return True
    addr = ip_obj(ip)
    if addr is None:
        return False
    return any(addr.version == n.version and addr in n for n in nets)


def admin_nets() -> list:
    """Admin networks from the settings (cached for 10 s)."""
    import os
    import time as _t

    if os.environ.get("NOVASHIELD_ADMIN_NETWORKS_DISABLE") == "1":
        return []
    c = admin_nets.__dict__
    if _t.time() - c.get("t", 0) > 10:
        from .db import session_scope
        from .settings_store import all_settings

        try:
            with session_scope() as db:
                st = all_settings(db)
            from .netutil import net_obj

            nets = [n for n in (net_obj(x) for x in st.get("admin_networks") or []) if n is not None]
            c.update(t=_t.time(), nets=nets, allow_act=bool(st.get("admin_networks_allow_action_links", True)))
        except Exception:  # noqa: BLE001
            # database busy or not ready: keep the networks known so far (fail closed); before the first read
            # there are none yet
            c["t"] = _t.time() - 5  # retry soon
            return c.get("nets", [])
    return c.get("nets", [])


admin_nets.allow_act = True


class BodyLimit:
    """Request bodies are read only up to a limit per path. JSON takes many times its size in memory and is read before
    an endpoint looks at who sends it: without a sign-in only small ones are."""

    KIB, MIB = 1024, 1024 * 1024
    SMALL = 16 * KIB
    # the restore and the agents' endpoints check first who is asking and read then
    LIMITS = (("/api/backup/restore", 512 * MIB + 1), ("/api/agent/v1/report", 33 * MIB), ("/api/agent/v1/stream", 9 * MIB),
              ("/api/agent/v1/", MIB), ("/api/auth/", SMALL), ("/api/setup", SMALL), ("/api/act/", SMALL))
    SIGNED_IN = MIB  # everywhere else

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        from starlette.exceptions import HTTPException as StarletteHTTPException

        path = scope.get("path", "")
        limit = next((n for prefix, n in self.LIMITS if path.startswith(prefix)), None)
        first, limit = (limit, limit) if limit else (self.SMALL, self.SIGNED_IN)  # beyond `first` only when signed in

        async def check(size: int) -> None:
            nonlocal first
            if size > limit:
                raise StarletteHTTPException(413, "request body too large")
            if size > first:
                await run_in_threadpool(_signed_in, Request(scope))
                first = limit

        length = dict(scope.get("headers") or []).get(b"content-length", b"")
        try:
            await check(int(length) if length.isdigit() else 0)
        except StarletteHTTPException as exc:
            return await JSONResponse({"detail": exc.detail}, status_code=exc.status_code)(scope, receive, send)
        seen = 0

        async def limited():
            nonlocal seen
            msg = await receive()
            if msg.get("type") == "http.request":
                seen += len(msg.get("body", b""))
                await check(seen)
            return msg

        return await self.app(scope, limited, send)


def _signed_in(request: Request) -> None:
    from .auth import current_principal

    with session_scope() as db:
        current_principal(request, db)


class InPieces:
    """A large answer goes out piece by piece, the next one when the client has taken most of the last. Written in one
    go it would count as sent, and the connection would be closed while a slow client is still reading."""

    PIECE = 64 * 1024

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        async def pieces(msg):
            body = msg.get("body", b"")
            if (n := len(body)) > self.PIECE:
                for end in range(self.PIECE, n, self.PIECE):  # all but the last one
                    await send({**msg, "body": body[end - self.PIECE:end], "more_body": True})
                msg = {**msg, "body": body[(n - 1) // self.PIECE * self.PIECE:]}
            await send(msg)

        await self.app(scope, receive, pieces)


class ClientLimit:
    """Behind a trusted proxy all clients come through its connections, so the requests of each client are counted."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        from . import webserver
        from .auth import _trusted, client_ip, peer_ip

        if scope["type"] != "http" or not _trusted(peer_ip(request := Request(scope))):
            return await self.app(scope, receive, send)
        place = webserver.requests.take(client_ip(request), scope.get("state", {}).get("connection"))
        if place is None:
            return await JSONResponse({"detail": "too many requests at the same time from this address"}, status_code=429,
                                      headers={"Retry-After": "5"})(scope, receive, send)
        try:
            await self.app(scope, receive, send)
        finally:
            webserver.requests.give_back(place)


def create_app() -> FastAPI:
    settings = get_settings()
    logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("asyncssh").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    app = FastAPI(title="NovaShield", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None,
                  openapi_url=None, default_response_class=SafeJSONResponse)

    from .auth import current_principal

    @app.get("/api/openapi.json", include_in_schema=False)
    def openapi_schema(p=Depends(current_principal)):
        """The API description - for signed-in users and API tokens only."""
        return app.openapi()

    app.add_middleware(BodyLimit)

    if settings.demo_mode:
        @app.middleware("http")
        async def demo_read_only(request: Request, call_next):
            """The demo changes nothing and sends nothing anywhere: only signing in and out is allowed."""
            path = request.url.path
            if request.method not in ("GET", "HEAD", "OPTIONS") and path.startswith("/api/") and \
                    not path.startswith(("/api/auth/login", "/api/auth/logout", "/api/auth/passkey/login/")):
                return JSONResponse({"detail": "demo mode - read only"}, status_code=403)
            return await call_next(request)

    @app.middleware("http")
    async def admin_networks(request: Request, call_next):
        """Only trusted networks reach the UI and API (Settings -> NovaShield security)."""
        path = request.url.path
        nets = [] if path.startswith(ALWAYS_PUBLIC) else admin_nets()
        if nets and not (admin_nets.allow_act and path.startswith(ACTION_PATHS)):
            from .auth import client_ip, is_local

            ip = client_ip(request)  # proxy headers count only from trusted proxies (NOVASHIELD_TRUSTED_PROXIES)
            if not ip_allowed(ip, nets, local=is_local(request)):
                from fastapi.responses import JSONResponse

                return JSONResponse({"detail": "NovaShield is only reachable from its admin networks"}, status_code=403)
        return await call_next(request)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        h = response.headers
        h["Content-Security-Policy"] = CSP
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), interest-cohort=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        from .auth import request_scheme

        if request_scheme(request) == "https":
            h["Strict-Transport-Security"] = "max-age=31536000"
        if request.url.path.startswith("/api/"):
            h["Cache-Control"] = "no-store"
        else:  # browsers ask whether their copy is current: page and scripts always fit this version
            h.setdefault("Cache-Control", "no-cache")
        return response

    app.add_middleware(ClientLimit)
    app.add_middleware(InPieces)

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        log.exception("unhandled error on %s", request.url.path)
        return JSONResponse({"detail": "internal error - see NovaShield logs"}, status_code=500)

    @app.exception_handler(KdfBusy)
    async def busy(request: Request, exc: KdfBusy):
        return JSONResponse({"detail": "too many sign-ins at the same time - try again in a few seconds"}, status_code=503,
                            headers={"Retry-After": "5"})

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError):
        # what is wrong and where, without repeating what was sent
        return SafeJSONResponse({"detail": [{k: e.get(k) for k in ("type", "loc", "msg")} for e in exc.errors()]}, status_code=422)

    app.include_router(auth_routes.router)
    app.include_router(host_routes.router)
    app.include_router(system_routes.router)
    app.include_router(ai_routes.router)
    app.include_router(monitor_routes.router)
    app.include_router(act_routes.router)
    app.include_router(sso_routes.router)
    app.include_router(agent_routes.router)
    app.include_router(waf_routes.router)
    app.include_router(trap_routes.router)

    @app.get("/healthz", include_in_schema=False)
    async def healthz():  # needs no worker thread and no database: the background loops have said how they are (vitals.py)
        return {"ok": True} if vitals.healthy() else JSONResponse({"ok": False}, status_code=503)

    app.mount("/assets", StaticFiles(directory=WEB / "assets"), name="assets")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(WEB / "index.html")

    @app.get("/sw.js", include_in_schema=False)
    def service_worker():
        return FileResponse(WEB / "sw.js", media_type="text/javascript", headers={"Cache-Control": "no-cache"})

    @app.get("/act/{token}", include_in_schema=False)
    def act_page(token: str):
        return FileResponse(WEB / "act.html")

    @app.get("/status", include_in_schema=False)
    def status_page():
        return FileResponse(WEB / "status.html")

    @app.get("/favicon.svg", include_in_schema=False)
    def favicon():
        return FileResponse(WEB / "assets" / "logo.svg", media_type="image/svg+xml")

    return app
