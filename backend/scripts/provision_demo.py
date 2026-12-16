"""Idempotent, environment-guarded demo tenant and user provisioning script."""

from __future__ import annotations

import os
import sys

from sqlalchemy.orm import Session

from trustgate.cli.seed_demo import seed_github_mcp_demo
from trustgate.core.config import get_settings
from trustgate.persistence.db import create_db_engine, create_session_factory
from trustgate.persistence.repositories.tenants import TenantRepository, UserRepository
from trustgate.security.auth import hash_password

DEMO_TENANT_SLUG = "demo-trustgate"
DEMO_TENANT_NAME = "Demo TrustGate"
DEMO_DEVELOPER_EMAIL = "dev@demo-trustgate.local"
DEMO_REVIEWER_EMAIL = "reviewer@demo-trustgate.local"
MIN_PASSWORD_LENGTH = 12


def _validate_password(name: str, value: str | None) -> str:
    if not value or len(value) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"{name} must be set and at least {MIN_PASSWORD_LENGTH} characters long.")
    return value


def provision_demo_accounts(
    session: Session,
    *,
    developer_password: str,
    reviewer_password: str,
) -> dict[str, str]:
    """Idempotently seed demo-trustgate and set password hashes for demo users."""
    seed_github_mcp_demo(session)
    tenant = TenantRepository(session).get_tenant_by_slug(slug=DEMO_TENANT_SLUG)
    if tenant is None:
        raise RuntimeError("Demo tenant was not created by seed_github_mcp_demo.")

    user_repo = UserRepository(session)
    for email, role, raw_password in (
        (DEMO_DEVELOPER_EMAIL, "developer", developer_password),
        (DEMO_REVIEWER_EMAIL, "reviewer", reviewer_password),
    ):
        user = user_repo.get_user_by_email(tenant_id=tenant.id, email=email)
        if user is None:
            user = user_repo.create_user(tenant_id=tenant.id, email=email, role=role)
        user.password_hash = hash_password(raw_password)
    session.flush()
    return {
        "tenant_slug": DEMO_TENANT_SLUG,
        "developer_email": DEMO_DEVELOPER_EMAIL,
        "reviewer_email": DEMO_REVIEWER_EMAIL,
    }


def main() -> int:
    settings = get_settings()
    if settings.app_env.lower() == "production":
        print("Refusing to provision demo accounts in production.", file=sys.stderr)
        return 1
    if os.environ.get("TRUSTGATE_PROVISION_DEMO_CONFIRM") != "YES":
        print(
            "Set TRUSTGATE_PROVISION_DEMO_CONFIRM=YES to confirm demo provisioning.",
            file=sys.stderr,
        )
        return 1

    dev_pw = _validate_password(
        "TRUSTGATE_DEMO_DEVELOPER_PASSWORD",
        os.environ.get("TRUSTGATE_DEMO_DEVELOPER_PASSWORD"),
    )
    rev_pw = _validate_password(
        "TRUSTGATE_DEMO_REVIEWER_PASSWORD",
        os.environ.get("TRUSTGATE_DEMO_REVIEWER_PASSWORD"),
    )

    engine = create_db_engine(settings.database_url)
    if engine is None:
        print("DATABASE_URL is not configured.", file=sys.stderr)
        return 1
    factory = create_session_factory(engine)
    if factory is None:
        engine.dispose()
        print("Failed to create database session factory.", file=sys.stderr)
        return 1

    try:
        with factory.begin() as session:
            result = provision_demo_accounts(
                session,
                developer_password=dev_pw,
                reviewer_password=rev_pw,
            )
        print(
            f"Provisioned demo tenant '{result['tenant_slug']}' "
            f"with users {result['developer_email']} and {result['reviewer_email']}."
        )
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
