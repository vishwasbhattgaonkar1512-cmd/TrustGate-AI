"""FastAPI application entry point."""

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.staticfiles import StaticFiles

from trustgate.api.errors import register_exception_handlers
from trustgate.api.routes.audit import router as audit_router
from trustgate.api.routes.auth import router as auth_router
from trustgate.api.routes.components import (
    assessments_router,
    components_router,
    overview_router,
)
from trustgate.api.routes.health import router as health_router
from trustgate.api.routes.imports import router as imports_router
from trustgate.api.routes.reviews import router as reviews_router
from trustgate.core.config import get_settings
from trustgate.core.logging import configure_logging, request_id_ctx
from trustgate.persistence.db import create_db_engine, create_session_factory


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Manage application-scoped SQLAlchemy engine and session factory lifecycle."""
    settings = get_settings()
    engine = create_db_engine(settings.database_url)
    app.state.db_engine = engine
    app.state.db_session_factory = create_session_factory(engine)
    try:
        yield
    finally:
        if getattr(app.state, "db_engine", None) is not None:
            app.state.db_engine.dispose()
            app.state.db_engine = None
            app.state.db_session_factory = None


def create_app() -> FastAPI:
    """Create and configure the TrustGate AI FastAPI application."""
    settings = get_settings()
    configure_logging(settings.log_level)

    app = FastAPI(title=settings.app_name, lifespan=lifespan)

    @app.middleware("http")
    async def request_id_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        req_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        token = request_id_ctx.set(req_id)
        oversized = False
        if request.method == "POST" and request.url.path == "/api/projects/imports":
            from fastapi.responses import JSONResponse

            from trustgate.api.routes.imports import _MAX_REQUEST_BYTES

            cl = request.headers.get("content-length")
            if cl is not None and cl.isdigit() and int(cl) > _MAX_REQUEST_BYTES:
                request_id_ctx.reset(token)
                return JSONResponse(
                    status_code=413,
                    content={"detail": "Upload request exceeds maximum allowed size."},
                    headers={"X-Request-ID": req_id},
                )
            orig_receive = request._receive
            total_bytes = 0

            async def _bounded_receive() -> dict[str, object]:
                nonlocal total_bytes, oversized
                msg = await orig_receive()
                if msg.get("type") == "http.request":
                    total_bytes += len(msg.get("body", b""))
                    if total_bytes > _MAX_REQUEST_BYTES:
                        oversized = True
                        raise RuntimeError("Upload request exceeds maximum allowed size.")
                return msg

            request._receive = _bounded_receive  # type: ignore[method-assign]
        try:
            response = await call_next(request)
        except Exception:
            if oversized:
                from fastapi.responses import JSONResponse

                return JSONResponse(
                    status_code=413,
                    content={"detail": "Upload request exceeds maximum allowed size."},
                    headers={"X-Request-ID": req_id},
                )
            raise
        finally:
            request_id_ctx.reset(token)
        if oversized:
            from fastapi.responses import JSONResponse

            return JSONResponse(
                status_code=413,
                content={"detail": "Upload request exceeds maximum allowed size."},
                headers={"X-Request-ID": req_id},
            )
        response.headers["X-Request-ID"] = req_id
        return response

    register_exception_handlers(app)
    app.include_router(health_router)
    app.include_router(auth_router)
    app.include_router(components_router)
    app.include_router(assessments_router)
    app.include_router(reviews_router)
    app.include_router(audit_router)
    app.include_router(imports_router)
    app.include_router(overview_router)

    frontend_dir = Path(__file__).resolve().parents[3] / "frontend"
    if frontend_dir.is_dir():
        app.mount("/", StaticFiles(directory=str(frontend_dir), html=True), name="frontend")
    return app


app = create_app()
