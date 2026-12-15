"""Project ZIP import API routes."""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from trustgate.api.deps import get_current_principal
from trustgate.api.routes.auth import get_db_session
from trustgate.core.config import Settings, get_settings
from trustgate.security.auth import AuthenticatedPrincipal
from trustgate.services.import_service import (
    create_project_import,
    get_project_import_status,
)

router = APIRouter(prefix="/api/projects/imports", tags=["project-imports"])


_MAX_REQUEST_BYTES = 26 * 1024 * 1024  # 25 MiB archive + 1 MiB multipart envelope overhead


def _enforce_request_size_limit(request: Request) -> None:
    """Enforce _MAX_REQUEST_BYTES on Content-Length and actual ASGI body bytes."""
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > _MAX_REQUEST_BYTES:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail="Upload request exceeds maximum allowed size.",
                )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid Content-Length header.",
            ) from exc

    orig_receive = request._receive
    total_bytes = 0

    async def _bounded_receive() -> dict[str, Any]:
        nonlocal total_bytes
        message = await orig_receive()
        if message.get("type") == "http.request":
            total_bytes += len(message.get("body", b""))
            if total_bytes > _MAX_REQUEST_BYTES:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail="Upload request exceeds maximum allowed size.",
                )
        return message

    request._receive = _bounded_receive  # type: ignore[method-assign]


@router.post("", status_code=status.HTTP_202_ACCEPTED)
def upload_project_import(
    _size_guard: Annotated[None, Depends(_enforce_request_size_limit)],
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[Session, Depends(get_db_session, scope="function")],
    settings: Annotated[Settings, Depends(get_settings)],
    project_name: Annotated[str, Form(...)],
    file: Annotated[UploadFile, File(...)],
    project_id: Annotated[uuid.UUID | None, Form()] = None,
) -> dict[str, Any]:
    """Accept a project ZIP upload, stage it durably, and queue import processing."""
    return create_project_import(
        session=session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        project_name=project_name,
        file_obj=file.file,
        project_id=project_id,
        staging_dir=settings.import_staging_dir or None,
    )


@router.get("/{import_id}")
def get_import_status(
    import_id: uuid.UUID,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[Session, Depends(get_db_session, scope="function")],
) -> dict[str, Any]:
    """Retrieve persisted project import status and discovered inventory."""
    return get_project_import_status(
        session=session,
        tenant_id=principal.tenant_id,
        import_id=import_id,
    )
