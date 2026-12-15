"""Tenant-scoped SQLAlchemy 2 repositories for TrustGate AI."""

from trustgate.persistence.repositories.assessments import (
    AssessmentRepository,
    DecisionRepository,
    EvidenceRepository,
    MaterialChangeRepository,
)
from trustgate.persistence.repositories.audit import AuditEventRepository
from trustgate.persistence.repositories.baselines import BaselineRepository
from trustgate.persistence.repositories.components import (
    ComponentRepository,
    ComponentVersionRepository,
)
from trustgate.persistence.repositories.idempotency import IdempotencyRepository
from trustgate.persistence.repositories.jobs import JobRepository
from trustgate.persistence.repositories.outbox import DomainEventRepository
from trustgate.persistence.repositories.projects import ProjectRepository
from trustgate.persistence.repositories.tenants import (
    RepositoryError,
    TenantRepository,
    UserRepository,
)

__all__ = [
    "AssessmentRepository",
    "AuditEventRepository",
    "BaselineRepository",
    "ComponentRepository",
    "ComponentVersionRepository",
    "DecisionRepository",
    "DomainEventRepository",
    "EvidenceRepository",
    "IdempotencyRepository",
    "JobRepository",
    "MaterialChangeRepository",
    "ProjectRepository",
    "RepositoryError",
    "TenantRepository",
    "UserRepository",
]
