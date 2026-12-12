"""Tenant-scoped SQLAlchemy 2 repositories for TrustGate AI."""

from trustgate.persistence.repositories.assessments import (
    AssessmentRepository,
    DecisionRepository,
    EvidenceRepository,
    MaterialChangeRepository,
)
from trustgate.persistence.repositories.components import (
    ComponentRepository,
    ComponentVersionRepository,
)
from trustgate.persistence.repositories.tenants import (
    RepositoryError,
    TenantRepository,
    UserRepository,
)

__all__ = [
    "AssessmentRepository",
    "ComponentRepository",
    "ComponentVersionRepository",
    "DecisionRepository",
    "EvidenceRepository",
    "MaterialChangeRepository",
    "RepositoryError",
    "TenantRepository",
    "UserRepository",
]
