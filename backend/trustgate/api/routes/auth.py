"""Authentication API routes (/api/auth/login, /api/auth/me)."""

from collections.abc import Iterator
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from trustgate.api.deps import get_current_principal
from trustgate.core.config import Settings, get_settings
from trustgate.persistence.db import create_db_engine, create_session_factory
from trustgate.security.auth import AuthenticatedPrincipal, AuthenticationError
from trustgate.services.auth_service import (
    LoginRequest,
    TokenResponse,
    UserMeResponse,
    authenticate_user,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


def get_db_session(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> Iterator[Session]:
    """Yield a SQLAlchemy Session from the application-scoped session factory."""
    factory = getattr(request.app.state, "db_session_factory", None)
    if factory is None and settings.database_url:
        engine = create_db_engine(settings.database_url)
        factory = create_session_factory(engine)
        request.app.state.db_engine = engine
        request.app.state.db_session_factory = factory
    if factory is None:
        raise AuthenticationError("Database is not configured.")
    with factory() as session:
        try:
            yield session
        finally:
            session.close()


@router.post("/login", response_model=TokenResponse)
def login(
    body: LoginRequest,
    session: Annotated[Session, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> TokenResponse:
    """Authenticate user credentials and return an HS256 JWT."""
    return authenticate_user(
        session=session,
        tenant_slug=body.tenant_slug,
        email=body.email,
        password=body.password,
        secret_key=settings.jwt_secret_key,
    )


@router.get("/me", response_model=UserMeResponse)
def get_me(
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
) -> UserMeResponse:
    """Return the authenticated principal's user_id, tenant_id, and role."""
    return UserMeResponse(
        user_id=principal.user_id,
        tenant_id=principal.tenant_id,
        role=principal.role.value,
    )
