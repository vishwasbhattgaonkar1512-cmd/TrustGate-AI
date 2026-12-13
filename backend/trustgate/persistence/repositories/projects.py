"""Tenant-scoped repositories for projects, project imports, and dependency edges."""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from trustgate.persistence.models_db import (
    DependencyEdgeModel,
    ProjectImportModel,
    ProjectModel,
)


class ProjectRepository:
    """Tenant-scoped persistence for projects, imports, and dependency edges."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_project(
        self, *, tenant_id: uuid.UUID, name: str, slug: str
    ) -> ProjectModel:
        proj = ProjectModel(tenant_id=tenant_id, name=name, slug=slug)
        self._session.add(proj)
        self._session.flush()
        return proj

    def get_project(
        self, *, tenant_id: uuid.UUID, project_id: uuid.UUID
    ) -> ProjectModel | None:
        return self._session.execute(
            select(ProjectModel).where(
                ProjectModel.tenant_id == tenant_id,
                ProjectModel.id == project_id,
            )
        ).scalar_one_or_none()

    def list_projects(self, *, tenant_id: uuid.UUID) -> list[ProjectModel]:
        return list(
            self._session.execute(
                select(ProjectModel)
                .where(ProjectModel.tenant_id == tenant_id)
                .order_by(ProjectModel.created_at.asc())
            )
            .scalars()
            .all()
        )

    def create_import(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        archive_sha256: str,
        created_by: uuid.UUID,
    ) -> ProjectImportModel:
        imp = ProjectImportModel(
            tenant_id=tenant_id,
            project_id=project_id,
            archive_sha256=archive_sha256,
            processing_state="QUEUED",
            result_status=None,
            file_inventory=[],
            warnings=[],
            created_by=created_by,
        )
        self._session.add(imp)
        self._session.flush()
        return imp

    def get_import(
        self, *, tenant_id: uuid.UUID, import_id: uuid.UUID
    ) -> ProjectImportModel | None:
        return self._session.execute(
            select(ProjectImportModel).where(
                ProjectImportModel.tenant_id == tenant_id,
                ProjectImportModel.id == import_id,
            )
        ).scalar_one_or_none()

    def update_import_state(
        self,
        *,
        tenant_id: uuid.UUID,
        import_id: uuid.UUID,
        processing_state: str,
        result_status: str | None = None,
        file_inventory: list[Any] | None = None,
        warnings: list[Any] | None = None,
        failure_reason: str | None = None,
    ) -> ProjectImportModel | None:
        imp = self.get_import(tenant_id=tenant_id, import_id=import_id)
        if imp is None:
            return None
        imp.processing_state = processing_state
        imp.result_status = result_status
        if file_inventory is not None:
            imp.file_inventory = file_inventory
        if warnings is not None:
            imp.warnings = warnings
        if failure_reason is not None:
            imp.failure_reason = failure_reason
        if processing_state in ("COMPLETED", "FAILED"):
            imp.completed_at = datetime.now(UTC)
        self._session.flush()
        return imp

    def add_dependency_edge(
        self,
        *,
        tenant_id: uuid.UUID,
        project_import_id: uuid.UUID,
        source_component_id: uuid.UUID,
        target_component_id: uuid.UUID,
        relationship_type: str,
        source_file: str,
        scope: str = "default",
        source_version_id: uuid.UUID | None = None,
        target_version_id: uuid.UUID | None = None,
    ) -> DependencyEdgeModel:
        edge = DependencyEdgeModel(
            tenant_id=tenant_id,
            project_import_id=project_import_id,
            source_component_id=source_component_id,
            target_component_id=target_component_id,
            source_version_id=source_version_id,
            target_version_id=target_version_id,
            relationship_type=relationship_type,
            scope=scope,
            source_file=source_file,
        )
        self._session.add(edge)
        self._session.flush()
        return edge

    def list_dependency_edges(
        self, *, tenant_id: uuid.UUID, project_import_id: uuid.UUID
    ) -> list[DependencyEdgeModel]:
        return list(
            self._session.execute(
                select(DependencyEdgeModel)
                .where(
                    DependencyEdgeModel.tenant_id == tenant_id,
                    DependencyEdgeModel.project_import_id == project_import_id,
                )
                .order_by(DependencyEdgeModel.created_at.asc())
            )
            .scalars()
            .all()
        )
