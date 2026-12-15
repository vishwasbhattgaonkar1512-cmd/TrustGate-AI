"""Authentication, PBKDF2-HMAC-SHA256 password hashing, HS256 JWT, and RBAC."""

import base64
import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from enum import StrEnum

import jwt
from pydantic import BaseModel, ConfigDict

PBKDF2_ALGORITHM = "pbkdf2_sha256"
PBKDF2_ITERATIONS = 600_000
PBKDF2_SALT_BYTES = 16
JWT_ALGORITHM = "HS256"
MIN_JWT_SECRET_BYTES = 32
DEFAULT_JWT_ISSUER = "trustgate-ai"
DEFAULT_JWT_AUDIENCE = "trustgate-api"


class Role(StrEnum):
    """Supported RBAC roles."""

    DEVELOPER = "developer"
    REVIEWER = "reviewer"
    ADMIN = "admin"


class AuthenticationError(ValueError):
    """Raised when credentials or JWT tokens are invalid."""


class AuthorizationError(PermissionError):
    """Raised when an authenticated principal lacks required permissions."""


class AuthenticatedPrincipal(BaseModel):
    """Immutable authenticated identity derived from a verified JWT."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    user_id: uuid.UUID
    tenant_id: uuid.UUID
    role: Role


def hash_password(password: str, *, iterations: int = PBKDF2_ITERATIONS) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a 16-byte random salt."""
    if not isinstance(password, str) or not password:
        raise AuthenticationError("Password must be a non-empty string.")
    salt = secrets.token_bytes(PBKDF2_SALT_BYTES)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    dk_b64 = base64.b64encode(dk).decode("ascii")
    return f"{PBKDF2_ALGORITHM}${iterations}${salt_b64}${dk_b64}"


def verify_password(password: str, encoded_hash: str | None) -> bool:
    """Verify a password against a stored PBKDF2-HMAC-SHA256 hash in constant time."""
    if not password or not encoded_hash:
        return False
    parts = encoded_hash.split("$")
    if len(parts) != 4 or parts[0] != PBKDF2_ALGORITHM:
        return False
    try:
        iterations = int(parts[1])
        if iterations < 1:
            return False
        salt = base64.b64decode(parts[2], validate=True)
        expected_dk = base64.b64decode(parts[3], validate=True)
    except (ValueError, TypeError):
        return False
    actual_dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual_dk, expected_dk)


def _validate_jwt_secret(secret_key: str) -> str:
    """Ensure JWT signing secret is non-empty and at least 32 UTF-8 bytes."""
    if not isinstance(secret_key, str) or not secret_key.strip():
        raise AuthenticationError("JWT signing secret must be non-empty.")
    if len(secret_key.encode("utf-8")) < MIN_JWT_SECRET_BYTES:
        raise AuthenticationError(
            f"JWT signing secret must be at least {MIN_JWT_SECRET_BYTES} bytes."
        )
    return secret_key


def create_access_token(
    *,
    user_id: uuid.UUID,
    tenant_id: uuid.UUID,
    role: Role,
    secret_key: str,
    expires_minutes: int = 60,
    issuer: str = DEFAULT_JWT_ISSUER,
    audience: str = DEFAULT_JWT_AUDIENCE,
) -> str:
    """Issue a signed HS256 JWT with required governance claims."""
    _validate_jwt_secret(secret_key)
    now = datetime.now(UTC)
    payload = {
        "sub": str(user_id),
        "tenant_id": str(tenant_id),
        "role": role.value,
        "iss": issuer,
        "aud": audience,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expires_minutes)).timestamp()),
    }
    return jwt.encode(payload, secret_key, algorithm=JWT_ALGORITHM)


def decode_access_token(
    token: str,
    *,
    secret_key: str,
    issuer: str = DEFAULT_JWT_ISSUER,
    audience: str = DEFAULT_JWT_AUDIENCE,
) -> AuthenticatedPrincipal:
    """Validate an HS256 JWT and return an immutable AuthenticatedPrincipal."""
    _validate_jwt_secret(secret_key)
    if not token or not token.strip():
        raise AuthenticationError("Missing bearer token.")
    try:
        claims = jwt.decode(
            token,
            secret_key,
            algorithms=[JWT_ALGORITHM],
            issuer=issuer,
            audience=audience,
            options={"require": ["sub", "tenant_id", "role", "iss", "aud", "iat", "exp"]},
        )
        return AuthenticatedPrincipal(
            user_id=uuid.UUID(claims["sub"]),
            tenant_id=uuid.UUID(claims["tenant_id"]),
            role=Role(claims["role"]),
        )
    except (jwt.PyJWTError, ValueError, KeyError) as exc:
        raise AuthenticationError("Invalid or expired authentication token.") from exc


def authorize_baseline_approval(
    principal: AuthenticatedPrincipal,
    resource_tenant_id: uuid.UUID,
) -> None:
    """Enforce matching tenant_id and reviewer/admin role for baseline approval."""
    if principal.tenant_id != resource_tenant_id:
        raise AuthorizationError("Cross-tenant baseline approval is forbidden.")
    if principal.role not in {Role.REVIEWER, Role.ADMIN}:
        raise AuthorizationError("Baseline approval requires reviewer or admin role.")
