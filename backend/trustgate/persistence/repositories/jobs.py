"""Tenant-scoped durable job repository supporting FOR UPDATE SKIP LOCKED.

Fencing Contract:
    JobModel.attempts acts as a monotonically increasing claim-generation
    counter. Every successful claim (including expired-lease reclaim)
    increments attempts. Callers must pass expected_attempts to mark_completed
    and mark_failed so stale workers cannot overwrite a newer claim.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, case, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from trustgate.persistence.models_db import JobModel
from trustgate.persistence.repositories.tenants import RepositoryError


class JobRepository:
    """Tenant-scoped repository for durable PostgreSQL jobs."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def enqueue_job(
        self,
        *,
        tenant_id: uuid.UUID,
        job_type: str,
        payload: dict[str, Any],
        dedup_key: str | None = None,
        max_attempts: int = 3,
    ) -> tuple[JobModel, bool]:
        """Enqueue a job, recovering idempotently on (tenant_id, dedup_key) conflict."""
        if dedup_key is not None:
            existing_stmt = select(JobModel).where(
                JobModel.tenant_id == tenant_id,
                JobModel.dedup_key == dedup_key,
            )
            existing = self._session.execute(existing_stmt).scalar_one_or_none()
            if existing is not None:
                return existing, False

        job = JobModel(
            tenant_id=tenant_id,
            job_type=job_type,
            dedup_key=dedup_key,
            status="PENDING",
            attempts=0,
            max_attempts=max_attempts,
            payload=payload,
        )
        try:
            with self._session.begin_nested():
                self._session.add(job)
                self._session.flush()
        except IntegrityError:
            if dedup_key is not None:
                existing_after = self._session.execute(
                    select(JobModel).where(
                        JobModel.tenant_id == tenant_id,
                        JobModel.dedup_key == dedup_key,
                    )
                ).scalar_one_or_none()
                if existing_after is not None:
                    return existing_after, False
            raise
        return job, True

    def get_job(self, *, tenant_id: uuid.UUID, job_id: uuid.UUID) -> JobModel | None:
        """Fetch a job only if it belongs to tenant_id."""
        stmt = select(JobModel).where(
            JobModel.tenant_id == tenant_id,
            JobModel.id == job_id,
        )
        return self._session.execute(stmt).scalar_one_or_none()

    def claim_next_job(
        self,
        *,
        tenant_id: uuid.UUID,
        lease_seconds: int = 60,
    ) -> JobModel | None:
        """Claim the next available PENDING or expired-lease job using SKIP LOCKED."""
        if lease_seconds <= 0:
            raise RepositoryError("lease_seconds must be positive.")

        now = datetime.now(UTC)
        expire_stmt = (
            update(JobModel)
            .where(
                JobModel.tenant_id == tenant_id,
                JobModel.status == "RUNNING",
                JobModel.attempts >= JobModel.max_attempts,
                JobModel.lease_expires_at.is_not(None),
                JobModel.lease_expires_at < now,
            )
            .values(status="FAILED", lease_expires_at=None)
        )
        self._session.execute(expire_stmt)

        stmt = (
            select(JobModel)
            .where(
                JobModel.tenant_id == tenant_id,
                JobModel.attempts < JobModel.max_attempts,
                JobModel.available_at <= now,
                or_(
                    JobModel.status == "PENDING",
                    and_(
                        JobModel.status == "RUNNING",
                        JobModel.lease_expires_at.is_not(None),
                        JobModel.lease_expires_at < now,
                    ),
                ),
            )
            .order_by(JobModel.available_at.asc())
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        job = self._session.execute(stmt).scalar_one_or_none()
        if job is None:
            return None

        job.status = "RUNNING"
        job.attempts += 1
        job.lease_expires_at = now + timedelta(seconds=lease_seconds)
        self._session.flush()
        return job

    def mark_completed(
        self,
        *,
        tenant_id: uuid.UUID,
        job_id: uuid.UUID,
        expected_attempts: int,
    ) -> JobModel:
        """Atomically mark a RUNNING job COMPLETED only if attempts == expected_attempts."""
        stmt = (
            update(JobModel)
            .where(
                JobModel.id == job_id,
                JobModel.tenant_id == tenant_id,
                JobModel.status == "RUNNING",
                JobModel.attempts == expected_attempts,
            )
            .values(status="COMPLETED", lease_expires_at=None)
            .returning(JobModel)
            .execution_options(synchronize_session="fetch")
        )
        job = self._session.execute(stmt).scalar_one_or_none()
        if job is None:
            raise RepositoryError("Stale worker or invalid job state for completion.")
        return job

    def mark_failed(
        self,
        *,
        tenant_id: uuid.UUID,
        job_id: uuid.UUID,
        expected_attempts: int,
        retry_delay_seconds: int = 10,
    ) -> JobModel:
        """Atomically schedule retry or mark FAILED only if attempts == expected_attempts."""
        retry_at = datetime.now(UTC) + timedelta(seconds=max(0, retry_delay_seconds))
        next_status = case(
            (JobModel.attempts < JobModel.max_attempts, "PENDING"),
            else_="FAILED",
        )
        next_available = case(
            (JobModel.attempts < JobModel.max_attempts, retry_at),
            else_=JobModel.available_at,
        )
        stmt = (
            update(JobModel)
            .where(
                JobModel.id == job_id,
                JobModel.tenant_id == tenant_id,
                JobModel.status == "RUNNING",
                JobModel.attempts == expected_attempts,
            )
            .values(
                status=next_status,
                available_at=next_available,
                lease_expires_at=None,
            )
            .returning(JobModel)
            .execution_options(synchronize_session="fetch")
        )
        job = self._session.execute(stmt).scalar_one_or_none()
        if job is None:
            raise RepositoryError("Stale worker or invalid job state for failure.")
        return job
