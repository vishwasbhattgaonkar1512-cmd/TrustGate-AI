"""Authentication API routes (/api/auth/login, /api/auth/me)."""

from collections.abc import Iterator
from typing import Annotated

from fastapi import APIRouter, Depends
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
    settings: Annotated[Settings, Depends(get_settings)],
) -> Iterator[Session]:
    """Yield a SQLAlchemy Session for request-scoped database operations."""
    engine = create_db_engine(settings.database_url)
    factory = create_session_factory(engine)
    if factory is None:
        raise AuthenticationError("Database is not configured.")
    with factory() as session:
        yield session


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
