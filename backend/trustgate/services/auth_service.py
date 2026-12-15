"""Authentication service for credential verification and JWT issuance."""

import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from trustgate.persistence.repositories import TenantRepository, UserRepository
from trustgate.security.auth import (
    AuthenticationError,
    Role,
    create_access_token,
    verify_password,
)


class LoginRequest(BaseModel):
    """Strict login credential payload."""

    model_config = ConfigDict(extra="forbid")

    tenant_slug: str = Field(..., min_length=1, max_length=128)
    email: str = Field(..., min_length=3, max_length=320)
    password: str = Field(..., min_length=1, max_length=256)


class TokenResponse(BaseModel):
    """Issued bearer token response."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int


class UserMeResponse(BaseModel):
    """Authenticated principal identity response."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    user_id: uuid.UUID
    tenant_id: uuid.UUID
    role: str


def authenticate_user(
    *,
    session: Session,
    tenant_slug: str,
    email: str,
    password: str,
    secret_key: str,
    expires_minutes: int = 60,
) -> TokenResponse:
    """Verify user credentials and issue an HS256 JWT."""
    tenant = TenantRepository(session).get_tenant_by_slug(slug=tenant_slug)
    if tenant is None:
        raise AuthenticationError("Invalid email or password.")

    user = UserRepository(session).get_user_by_email(tenant_id=tenant.id, email=email)
    if user is None or not verify_password(password, user.password_hash):
        raise AuthenticationError("Invalid email or password.")

    token = create_access_token(
        user_id=user.id,
        tenant_id=user.tenant_id,
        role=Role(user.role),
        secret_key=secret_key,
        expires_minutes=expires_minutes,
    )
    return TokenResponse(
        access_token=token,
        token_type="bearer",
        expires_in=expires_minutes * 60,
    )
