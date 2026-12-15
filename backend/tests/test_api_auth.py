"""Tests for Phase 9.1 Authentication Service and API Routes."""

import uuid
from typing import Any

from fastapi.testclient import TestClient

from trustgate.api.main import app
from trustgate.api.routes.auth import get_db_session
from trustgate.core.config import Settings, get_settings
from trustgate.persistence.models_db import TenantModel, UserModel
from trustgate.security.auth import Role, hash_password

TEST_SECRET = "phase9-test-jwt-secret-at-least-32-bytes"


class _FakeResult:
    def __init__(self, item: Any) -> None:
        self._item = item

    def scalar_one_or_none(self) -> Any:
        return self._item


class _FakeAuthSession:
    def __init__(self, results: list[Any]) -> None:
        self._results = list(results)

    def execute(self, stmt: Any) -> _FakeResult:
        return _FakeResult(self._results.pop(0) if self._results else None)


def test_login_me_and_error_envelope() -> None:
    tid = uuid.uuid4()
    uid = uuid.uuid4()
    pw_hash = hash_password("correct-password", iterations=10_000)
    tenant = TenantModel(id=tid, slug="logiclabs", name="LogicLabs")
    user = UserModel(
        id=uid, tenant_id=tid, email="vishwas@example.com", role="admin", password_hash=pw_hash
    )

    app.dependency_overrides[get_settings] = lambda: Settings(jwt_secret_key=TEST_SECRET)
    try:
        # 1. Successful login
        app.dependency_overrides[get_db_session] = lambda: _FakeAuthSession([tenant, user])
        client = TestClient(app)
        r_ok = client.post(
            "/api/auth/login",
            json={
                "tenant_slug": "logiclabs",
                "email": "vishwas@example.com",
                "password": "correct-password",
            },
            headers={"X-Request-ID": "req-login-1"},
        )
        assert r_ok.status_code == 200
        assert r_ok.headers["X-Request-ID"] == "req-login-1"
        body = r_ok.json()
        assert body["token_type"] == "bearer"
        assert "password_hash" not in str(body)
        token = body["access_token"]

        # 2. Valid /api/auth/me
        r_me = client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {token}", "X-Request-ID": "req-me-1"},
        )
        assert r_me.status_code == 200
        assert r_me.json() == {"user_id": str(uid), "tenant_id": str(tid), "role": Role.ADMIN.value}

        # 3. Invalid password -> generic 401 uniform error envelope
        app.dependency_overrides[get_db_session] = lambda: _FakeAuthSession([tenant, user])
        r_bad_pw = client.post(
            "/api/auth/login",
            json={
                "tenant_slug": "logiclabs",
                "email": "vishwas@example.com",
                "password": "wrong-password",
            },
            headers={"X-Request-ID": "req-bad-1"},
        )
        assert r_bad_pw.status_code == 401
        err = r_bad_pw.json()["error"]
        assert err["code"] == "AUTHENTICATION_FAILED"
        assert err["message"] == "Invalid email or password."
        assert err["request_id"] == "req-bad-1"

        # 4. Unknown user -> same generic 401
        app.dependency_overrides[get_db_session] = lambda: _FakeAuthSession([tenant, None])
        r_no_user = client.post(
            "/api/auth/login",
            json={
                "tenant_slug": "logiclabs",
                "email": "nobody@example.com",
                "password": "x",
            },
        )
        assert r_no_user.status_code == 401
        assert r_no_user.json()["error"]["message"] == "Invalid email or password."

        # 5. Missing JWT on /me -> 401 uniform envelope
        r_no_tok = client.get("/api/auth/me")
        assert r_no_tok.status_code == 401
        assert r_no_tok.headers.get("WWW-Authenticate") == "Bearer"
        assert "error" in r_no_tok.json()

        # 6. Malformed login request -> 422 uniform envelope
        r_malformed = client.post("/api/auth/login", json={"email": "x"})
        assert r_malformed.status_code == 422
        assert r_malformed.json()["error"]["code"] == "VALIDATION_ERROR"
    finally:
        app.dependency_overrides.clear()
