"""Unit tests for scripts/provision_demo.py."""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from scripts.provision_demo import (
    DEMO_DEVELOPER_EMAIL,
    DEMO_REVIEWER_EMAIL,
    DEMO_TENANT_SLUG,
    main,
    provision_demo_accounts,
)
from trustgate.security.auth import verify_password


def test_provision_demo_refuses_without_confirmation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TRUSTGATE_PROVISION_DEMO_CONFIRM", raising=False)
    assert main() == 1


def test_provision_demo_refuses_production(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTGATE_PROVISION_DEMO_CONFIRM", "YES")
    monkeypatch.setattr(
        "scripts.provision_demo.get_settings",
        lambda: SimpleNamespace(app_env="production", database_url=""),
    )
    assert main() == 1


def test_provision_demo_accounts_hashes_passwords_idempotently(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_id = uuid.uuid4()
    users: dict[str, SimpleNamespace] = {}

    class _FakeTenantRepo:
        def __init__(self, session) -> None:
            pass

        def get_tenant_by_slug(self, *, slug: str) -> SimpleNamespace:
            assert slug == DEMO_TENANT_SLUG
            return SimpleNamespace(id=tenant_id, slug=slug)

    class _FakeUserRepo:
        def __init__(self, session) -> None:
            pass

        def get_user_by_email(self, *, tenant_id: uuid.UUID, email: str):
            return users.get(email)

        def create_user(self, *, tenant_id: uuid.UUID, email: str, role: str) -> SimpleNamespace:
            u = SimpleNamespace(
                id=uuid.uuid4(), tenant_id=tenant_id, email=email, role=role, password_hash=None
            )
            users[email] = u
            return u

    def _fake_seed(s) -> None:
        assert s is not None

    monkeypatch.setattr("scripts.provision_demo.seed_github_mcp_demo", _fake_seed)
    monkeypatch.setattr("scripts.provision_demo.TenantRepository", _FakeTenantRepo)
    monkeypatch.setattr("scripts.provision_demo.UserRepository", _FakeUserRepo)

    session = MagicMock()
    res1 = provision_demo_accounts(
        session,
        developer_password="DevPassword123!",
        reviewer_password="RevPassword123!",
    )
    assert res1["tenant_slug"] == DEMO_TENANT_SLUG
    assert verify_password("DevPassword123!", users[DEMO_DEVELOPER_EMAIL].password_hash)
    assert verify_password("RevPassword123!", users[DEMO_REVIEWER_EMAIL].password_hash)

    # Repeated call updates hashes without creating duplicate users
    provision_demo_accounts(
        session,
        developer_password="DevPassword456!",
        reviewer_password="RevPassword456!",
    )
    assert len(users) == 2
    assert verify_password("DevPassword456!", users[DEMO_DEVELOPER_EMAIL].password_hash)
    assert verify_password("RevPassword456!", users[DEMO_REVIEWER_EMAIL].password_hash)
