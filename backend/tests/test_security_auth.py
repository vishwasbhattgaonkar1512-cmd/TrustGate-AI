"""Tests for Phase 6 authentication, PBKDF2, HS256 JWT, RBAC, and approval auth."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

import jwt
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from trustgate.api.deps import get_current_principal, require_roles
from trustgate.core.config import Settings, get_settings
from trustgate.security.auth import (
    DEFAULT_JWT_AUDIENCE,
    DEFAULT_JWT_ISSUER,
    AuthenticationError,
    AuthorizationError,
    Role,
    authorize_baseline_approval,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)

TEST_SECRET = "test-signing-secret-at-least-32-bytes-long"


def test_pbkdf2_password_hashing_and_verification() -> None:
    encoded = hash_password("correct-horse-battery", iterations=10_000)
    assert encoded.startswith("pbkdf2_sha256$10000$")
    assert verify_password("correct-horse-battery", encoded) is True
    assert verify_password("wrong-password", encoded) is False
    assert verify_password("anything", None) is False
    assert verify_password("anything", "malformed-hash") is False


def test_jwt_issuance_and_validation_and_rejection() -> None:
    uid = uuid.uuid4()
    tid = uuid.uuid4()
    token = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.REVIEWER, secret_key=TEST_SECRET
    )
    principal = decode_access_token(token, secret_key=TEST_SECRET)
    assert principal.user_id == uid
    assert principal.tenant_id == tid
    assert principal.role == Role.REVIEWER

    # Tampered token
    with pytest.raises(AuthenticationError):
        decode_access_token(token + "x", secret_key=TEST_SECRET)

    # Wrong issuer / audience
    with pytest.raises(AuthenticationError):
        decode_access_token(token, secret_key=TEST_SECRET, issuer="evil-iss")
    with pytest.raises(AuthenticationError):
        decode_access_token(token, secret_key=TEST_SECRET, audience="evil-aud")

    # alg:none rejected
    none_tok = jwt.encode(
        {
            "sub": str(uid),
            "tenant_id": str(tid),
            "role": "admin",
            "iss": DEFAULT_JWT_ISSUER,
            "aud": DEFAULT_JWT_AUDIENCE,
            "iat": int(datetime.now(UTC).timestamp()),
            "exp": int((datetime.now(UTC) + timedelta(minutes=5)).timestamp()),
        },
        "",
        algorithm="none",
    )
    with pytest.raises(AuthenticationError):
        decode_access_token(none_tok, secret_key=TEST_SECRET)


def test_rbac_and_baseline_approval_authorization() -> None:
    tid = uuid.uuid4()
    other_tid = uuid.uuid4()
    dev = decode_access_token(
        create_access_token(
            user_id=uuid.uuid4(), tenant_id=tid, role=Role.DEVELOPER, secret_key=TEST_SECRET
        ),
        secret_key=TEST_SECRET,
    )
    rev = decode_access_token(
        create_access_token(
            user_id=uuid.uuid4(), tenant_id=tid, role=Role.REVIEWER, secret_key=TEST_SECRET
        ),
        secret_key=TEST_SECRET,
    )

    authorize_baseline_approval(rev, tid)
    with pytest.raises(AuthorizationError):
        authorize_baseline_approval(dev, tid)
    with pytest.raises(AuthorizationError):
        authorize_baseline_approval(rev, other_tid)


def test_fastapi_deps_401_and_403() -> None:
    app = FastAPI()
    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret_key=TEST_SECRET)

    @app.get("/me")
    def me(p: Annotated[object, Depends(get_current_principal)]):
        return {"role": p.role.value}  # type: ignore[attr-defined]

    @app.post("/approve")
    def approve(p: Annotated[object, Depends(require_roles(Role.REVIEWER, Role.ADMIN))]):
        return {"ok": True}

    client = TestClient(app)
    r_no_auth = client.get("/me")
    assert r_no_auth.status_code == 401
    assert r_no_auth.headers.get("WWW-Authenticate") == "Bearer"

    dev_tok = create_access_token(
        user_id=uuid.uuid4(), tenant_id=uuid.uuid4(), role=Role.DEVELOPER, secret_key=TEST_SECRET
    )
    r_forbidden = client.post("/approve", headers={"Authorization": f"Bearer {dev_tok}"})
    assert r_forbidden.status_code == 403


def test_jwt_secret_minimum_32_bytes_boundary() -> None:
    uid = uuid.uuid4()
    tid = uuid.uuid4()

    for bad_secret in ("", "   ", "a" * 31):
        with pytest.raises(AuthenticationError):
            create_access_token(
                user_id=uid, tenant_id=tid, role=Role.DEVELOPER, secret_key=bad_secret
            )
        with pytest.raises(AuthenticationError):
            decode_access_token("dummy.jwt.token", secret_key=bad_secret)

    # 32 ASCII bytes accepted
    tok = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.DEVELOPER, secret_key="a" * 32
    )
    assert decode_access_token(tok, secret_key="a" * 32).user_id == uid

    # 16 2-byte UTF-8 chars == 32 bytes accepted
    utf8_secret = "é" * 16
    assert len(utf8_secret.encode("utf-8")) == 32
    tok_utf8 = create_access_token(
        user_id=uid, tenant_id=tid, role=Role.DEVELOPER, secret_key=utf8_secret
    )
    assert decode_access_token(tok_utf8, secret_key=utf8_secret).user_id == uid
