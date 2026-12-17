"""Application factory: wiring, middleware, error handling, lifecycle and scheduler."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from sqlalchemy import select, text
from starlette.concurrency import run_in_threadpool

from sentinel import __version__
from sentinel.common.logging import configure_logging, request_id_var
from sentinel.server import audit
from sentinel.server.api import alerts, auth, endpoints, incidents, ops, ws
from sentinel.server.automation.engine import run_due_workflows
from sentinel.server.config import Settings, get_settings
from sentinel.server.db import Database
from sentinel.server.models import Endpoint, Role, User
from sentinel.server.ratelimit import SlidingWindowLimiter
from sentinel.server.security import PasswordPolicyError, hash_password, validate_password_strength

log = logging.getLogger("sentinel.server")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
}
DEFAULT_FRONTEND_DIST = Path(__file__).resolve().parents[3] / "frontend" / "dist"


def bootstrap(db: Database, settings: Settings) -> None:
    with db.session() as session:
        if settings.bootstrap_admin_username and not session.scalars(select(User).limit(1)).first():
            password = settings.bootstrap_admin_password.get_secret_value()
            try:
                validate_password_strength(password, settings.bootstrap_admin_username)
            except PasswordPolicyError as exc:
                raise RuntimeError(f"SENTINEL_BOOTSTRAP_ADMIN_PASSWORD rejected: {exc}") from exc
            session.add(
                User(
                    username=settings.bootstrap_admin_username,
                    role=Role.ADMIN,
                    password_hash=hash_password(password),
                    full_name="Bootstrap administrator",
                )
            )
            audit.record(
                session,
                action="user.bootstrap",
                actor="system",
                details={"username": settings.bootstrap_admin_username},
            )
            log.info("bootstrap admin created", extra={"username": settings.bootstrap_admin_username})
        if settings.demo_mode and not session.scalars(select(Endpoint).where(Endpoint.is_demo.is_(True))).first():
            from sentinel.server.demo.lab import seed_demo

            log.info("demo mode: seeding deterministic demo lab")
            seed_demo(session, settings)


async def scheduler_loop(db: Database, settings: Settings) -> None:
    while True:
        try:
            await run_in_threadpool(run_due_workflows, db.session_factory, settings)
        except Exception:
            log.exception("scheduler tick failed")
        await asyncio.sleep(settings.scheduler_tick_seconds)


def create_app(settings: Settings | None = None, database: Database | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level, settings.json_logs)
    db = database or Database(settings.database_url)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if settings.environment != "production":
            db.create_all()  # production schema is managed exclusively by Alembic migrations
        bootstrap(db, settings)
        task = asyncio.create_task(scheduler_loop(db, settings)) if settings.scheduler_enabled else None
        log.info("sentinel server started", extra={"version": __version__, "env": settings.environment})
        yield
        if task:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    app = FastAPI(
        title="Sentinel API",
        version=__version__,
        description="Endpoint monitoring, detection and incident response.",
        lifespan=lifespan,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.state.settings = settings
    app.state.db = db
    app.state.limiter = SlidingWindowLimiter()

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-Agent-Id"],
    )

    @app.middleware("http")
    async def request_context(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        rid = request.headers.get("x-request-id", "")[:64] or uuid.uuid4().hex
        token = request_id_var.set(rid)
        try:
            response = await call_next(request)
        finally:
            request_id_var.reset(token)
        response.headers["X-Request-ID"] = rid
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        if settings.environment == "production":
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            {"detail": exc.detail, "request_id": request_id_var.get()}, status_code=exc.status_code, headers=exc.headers
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Return field locations and messages only - never echo the submitted values back.
        errors = [{"loc": list(e.get("loc", [])), "msg": e.get("msg", "")} for e in exc.errors()[:20]]
        return JSONResponse({"detail": errors, "request_id": request_id_var.get()}, status_code=422)

    @app.exception_handler(Exception)
    async def unhandled_error(request: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled error", extra={"path": request.url.path})
        return JSONResponse({"detail": "internal server error", "request_id": request_id_var.get()}, status_code=500)

    for router in (auth.router, endpoints.router, alerts.router, incidents.router, ops.router):
        app.include_router(router, prefix="/api/v1")
    app.include_router(ws.router, prefix="/api/v1")

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/readyz", include_in_schema=False)
    def readyz() -> JSONResponse:
        try:
            with db.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
        except Exception:
            return JSONResponse({"status": "database unavailable"}, status_code=503)
        return JSONResponse({"status": "ready"})

    frontend_dist = settings.frontend_dist or DEFAULT_FRONTEND_DIST
    if frontend_dist.is_dir():
        index = frontend_dist / "index.html"

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str) -> FileResponse:
            if path.startswith("api/"):
                raise HTTPException(404, "not found")
            candidate = (frontend_dist / path).resolve()
            # Path traversal guard: only serve files that live inside the dist directory.
            if path and candidate.is_file() and frontend_dist.resolve() in candidate.parents:
                return FileResponse(candidate)
            return FileResponse(index)

    return app
