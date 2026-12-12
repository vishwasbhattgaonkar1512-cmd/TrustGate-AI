"""FastAPI application entry point."""

import uuid
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response

from trustgate.api.errors import register_exception_handlers
from trustgate.api.routes.audit import router as audit_router
from trustgate.api.routes.auth import router as auth_router
from trustgate.api.routes.components import assessments_router, components_router
from trustgate.api.routes.health import router as health_router
from trustgate.api.routes.reviews import router as reviews_router
from trustgate.core.config import get_settings
from trustgate.core.logging import configure_logging, request_id_ctx


def create_app() -> FastAPI:
    """Create and configure the TrustGate AI FastAPI application."""
    settings = get_settings()
    configure_logging(settings.log_level)

    app = FastAPI(title=settings.app_name)

    @app.middleware("http")
    async def request_id_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        req_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        token = request_id_ctx.set(req_id)
        try:
            response = await call_next(request)
        finally:
            request_id_ctx.reset(token)
        response.headers["X-Request-ID"] = req_id
        return response

    register_exception_handlers(app)
    app.include_router(health_router)
    app.include_router(auth_router)
    app.include_router(components_router)
    app.include_router(assessments_router)
    app.include_router(reviews_router)
    app.include_router(audit_router)
    return app


app = create_app()
