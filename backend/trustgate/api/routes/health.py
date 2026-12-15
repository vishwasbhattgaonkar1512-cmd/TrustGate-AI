"""Unauthenticated health endpoint."""

from fastapi import APIRouter

from trustgate.core.config import get_settings

router = APIRouter(tags=["health"])


@router.get("/api/health")
def health_check() -> dict[str, str]:
    """Return service liveness without claiming database connectivity."""
    settings = get_settings()
    return {
        "status": "ok",
        "service": settings.app_name,
        "environment": settings.app_env,
        "database": "not_checked",
    }
