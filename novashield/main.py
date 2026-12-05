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

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import __version__, geo, honeypot, monitors, notify, realtime, scheduler, ssh_honeypot, telegram_bot
from .api import act_routes, agent_routes, ai_routes, auth_routes, host_routes, monitor_routes, sso_routes, system_routes, waf_routes
from .config import get_settings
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
    with session_scope() as db:
        host_routes.ensure_managed_key(db)
        token = auth_routes.ensure_setup_token(db)
        app_settings = all_settings(db)
    if token:
        banner = "=" * 72
        log.warning("\n%s\n  NovaShield first start - open the web UI and use this setup token:\n\n      %s\n\n"
                    "  (also stored in %s)\n%s", banner, token, settings.data_dir / "setup-token.txt", banner)
    task = None
    if settings.demo_mode:
        log.warning("DEMO MODE: sample data only - scans, probes, jobs and SSH connections are disabled")
    else:
        task = asyncio.get_running_loop().create_task(scheduler.loop())
        mon_task = asyncio.get_running_loop().create_task(monitors.loop())
        tg_task = asyncio.get_running_loop().create_task(telegram_bot.loop())
        if app_settings.get("honeypot_ports"):
            await honeypot.reconfigure(app_settings["honeypot_ports"])
        if app_settings.get("honeypot_ssh_port"):
            await ssh_honeypot.reconfigure(app_settings["honeypot_ssh_port"], app_settings.get("honeypot_ssh_shell", False))
        await asyncio.to_thread(geo.load_local)
    log.info("NovaShield %s started (data: %s)", __version__, settings.data_dir)
    yield
    if task:
        task.cancel()
        mon_task.cancel()
        tg_task.cancel()
    realtime.stop_all()
    dog.stop()
    await honeypot.reconfigure([])
    await ssh_honeypot.reconfigure(0)


ALWAYS_PUBLIC = ("/api/agent/v1/", "/api/gate/install.sh", "/api/public/", "/status", "/assets/", "/sw.js", "/favicon",
                 "/healthz", "/manifest")
ACTION_PATHS = ("/act/", "/api/act/")


def ip_allowed(ip: str, nets: list) -> bool:
    import ipaddress

    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_loopback:
        return True  # local recovery always works
    if getattr(addr, "ipv4_mapped", None):
        addr = addr.ipv4_mapped
    return any(addr.version == n.version and addr in n for n in nets)


def admin_nets() -> list:
    """Admin networks from the settings (cached for 10 s)."""
    import ipaddress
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
            nets = []
            for x in st.get("admin_networks") or []:
                try:
                    nets.append(ipaddress.ip_network(str(x), strict=False))
                except ValueError:
                    continue
            c.update(t=_t.time(), nets=nets, allow_act=bool(st.get("admin_networks_allow_action_links", True)))
        except Exception:  # noqa: BLE001 - database not ready: do not lock anyone out
            return []
    return c.get("nets", [])


admin_nets.allow_act = True


def create_app() -> FastAPI:
    settings = get_settings()
    logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("asyncssh").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    app = FastAPI(title="NovaShield", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None,
                  openapi_url="/api/openapi.json")

    @app.middleware("http")
    async def admin_networks(request: Request, call_next):
        """Only trusted networks reach the UI and API (Settings -> NovaShield security)."""
        nets = admin_nets()
        path = request.url.path
        if nets and not path.startswith(ALWAYS_PUBLIC) and not (admin_nets.allow_act and path.startswith(ACTION_PATHS)):
            from .auth import client_ip

            ip = client_ip(request)  # honours X-Forwarded-For only with NOVASHIELD_TRUST_PROXY_HEADERS
            if not ip_allowed(ip, nets):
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
        if request.url.scheme == "https" or settings.cookie_secure:
            h["Strict-Transport-Security"] = "max-age=31536000"
        if request.url.path.startswith("/api/"):
            h["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        log.exception("unhandled error on %s", request.url.path)
        return JSONResponse({"detail": "internal error - see NovaShield logs"}, status_code=500)

    app.include_router(auth_routes.router)
    app.include_router(host_routes.router)
    app.include_router(system_routes.router)
    app.include_router(ai_routes.router)
    app.include_router(monitor_routes.router)
    app.include_router(act_routes.router)
    app.include_router(sso_routes.router)
    app.include_router(agent_routes.router)
    app.include_router(waf_routes.router)

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"ok": True}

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
