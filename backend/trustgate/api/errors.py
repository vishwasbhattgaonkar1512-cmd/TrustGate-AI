"""Uniform API error envelope and FastAPI exception handlers."""

from typing import Any

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from trustgate.core.logging import request_id_ctx
from trustgate.mcp_security.models import McpParseError
from trustgate.persistence.repositories.tenants import RepositoryError
from trustgate.security.auth import AuthenticationError, AuthorizationError


def error_response(
    *,
    status_code: int,
    code: str,
    message: str,
    detail: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """Build a uniform TrustGate error envelope preserving request_id."""
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "code": code,
                "message": message,
                "detail": detail or {},
                "request_id": request_id_ctx.get(),
            }
        },
        headers=headers,
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Register uniform exception handlers on the FastAPI application."""

    @app.exception_handler(AuthenticationError)
    async def _auth_error(request: Request, exc: AuthenticationError) -> JSONResponse:
        return error_response(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="AUTHENTICATION_FAILED",
            message=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        )

    @app.exception_handler(AuthorizationError)
    async def _authz_error(request: Request, exc: AuthorizationError) -> JSONResponse:
        return error_response(
            status_code=status.HTTP_403_FORBIDDEN,
            code="FORBIDDEN",
            message=str(exc),
        )

    @app.exception_handler(RepositoryError)
    async def _repo_error(request: Request, exc: RepositoryError) -> JSONResponse:
        return error_response(
            status_code=status.HTTP_409_CONFLICT,
            code="REPOSITORY_CONFLICT",
            message=str(exc),
        )

    @app.exception_handler(McpParseError)
    async def _mcp_error(request: Request, exc: McpParseError) -> JSONResponse:
        return error_response(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            code="INVALID_MCP_INPUT",
            message=str(exc),
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        return error_response(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            code="VALIDATION_ERROR",
            message="Request validation failed.",
            detail={"errors": exc.errors()},
        )

    @app.exception_handler(HTTPException)
    async def _http_error(request: Request, exc: HTTPException) -> JSONResponse:
        return error_response(
            status_code=exc.status_code,
            code=f"HTTP_{exc.status_code}",
            message=str(exc.detail),
            headers=dict(exc.headers) if exc.headers else None,
        )
