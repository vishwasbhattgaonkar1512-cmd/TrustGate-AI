"""Durable PostgreSQL assessment worker with SKIP LOCKED and attempt fencing."""

import logging
import threading
import uuid
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager

from sqlalchemy.orm import Session

from trustgate.analysis.pipeline import AssessmentPipelineInput, run_assessment
from trustgate.persistence.repositories import AssessmentRepository, JobRepository

logger = logging.getLogger(__name__)


def compute_retry_delay_seconds(
    attempts: int,
    *,
    base_seconds: int = 5,
    max_seconds: int = 300,
) -> int:
    """Compute bounded exponential backoff delay in seconds."""
    exponent = max(0, attempts - 1)
    return min(max_seconds, base_seconds * (2**exponent))


class AssessmentWorker:
    """Single-machine durable worker polling tenant-scoped PostgreSQL jobs."""

    def __init__(
        self,
        *,
        session_factory: Callable[[], AbstractContextManager[Session]],
        lease_seconds: int = 60,
        pipeline_runner: Callable[..., object] = run_assessment,
    ) -> None:
        self._session_factory = session_factory
        self._lease_seconds = lease_seconds
        self._pipeline_runner = pipeline_runner

    def _process_one_for_tenant(self, tenant_id: uuid.UUID) -> bool:
        with self._session_factory() as session:
            job = JobRepository(session).claim_next_job(
                tenant_id=tenant_id, lease_seconds=self._lease_seconds
            )
            if job is None:
                return False
            job_id = job.id
            expected_attempts = job.attempts
            job_type = job.job_type
            payload = dict(job.payload)

        try:
            if job_type == "run_project_import":
                from trustgate.services.import_service import run_project_import_job

                payload_tid = uuid.UUID(str(payload["tenant_id"]))
                if payload_tid != tenant_id:
                    raise ValueError("Job payload tenant_id mismatch.")
                run_project_import_job(
                    tenant_id=tenant_id,
                    import_id=uuid.UUID(str(payload["import_id"])),
                    session_factory=self._session_factory,
                )
            elif job_type == "run_assessment":
                input_data = AssessmentPipelineInput(**payload)
                if input_data.tenant_id != tenant_id:
                    raise ValueError("Job payload tenant_id mismatch.")

                with self._session_factory() as session:
                    existing = AssessmentRepository(session).get_assessment(
                        tenant_id=tenant_id, assessment_id=input_data.assessment_id
                    )
                    already_done = existing is not None and existing.status == "COMPLETED"

                if not already_done:
                    self._pipeline_runner(
                        input_data=input_data,
                        session_factory=self._session_factory,
                    )
            else:
                raise ValueError(f"Unsupported job_type: {job_type}")

            with self._session_factory() as session:
                JobRepository(session).mark_completed(
                    tenant_id=tenant_id,
                    job_id=job_id,
                    expected_attempts=expected_attempts,
                )
        except Exception as exc:
            logger.warning(
                "Job %s failed on attempt %s: %s", job_id, expected_attempts, type(exc).__name__
            )
            delay = compute_retry_delay_seconds(expected_attempts)
            with self._session_factory() as session:
                JobRepository(session).mark_failed(
                    tenant_id=tenant_id,
                    job_id=job_id,
                    expected_attempts=expected_attempts,
                    retry_delay_seconds=delay,
                )
        return True

    def run_once(
        self,
        *,
        tenant_ids: Sequence[uuid.UUID],
        max_jobs_per_tenant: int = 10,
    ) -> int:
        """Run one bounded polling cycle across tenant_ids."""
        processed = 0
        for tid in tenant_ids:
            for _ in range(max_jobs_per_tenant):
                try:
                    did_work = self._process_one_for_tenant(tid)
                except Exception as exc:
                    logger.warning("Worker tenant %s error: %s", tid, type(exc).__name__)
                    break
                if not did_work:
                    break
                processed += 1
        return processed

    def run_forever(
        self,
        *,
        tenant_ids_provider: Callable[[], Sequence[uuid.UUID]],
        stop_event: threading.Event,
        poll_interval_seconds: float = 1.0,
    ) -> None:
        """Poll until stop_event is set."""
        while not stop_event.is_set():
            processed = 0
            try:
                tenant_ids = tenant_ids_provider()
                if tenant_ids:
                    processed = self.run_once(tenant_ids=tenant_ids)
                    if processed > 0:
                        logger.info(
                            "Processed %d job(s) across %d tenant(s)", processed, len(tenant_ids)
                        )
            except Exception as exc:
                logger.warning("Worker poll cycle failed: %s", type(exc).__name__)
            if processed == 0:
                stop_event.wait(timeout=poll_interval_seconds)


def run_worker_loop(
    *,
    session_factory: Callable[[], AbstractContextManager[Session]],
    stop_event: threading.Event,
    poll_interval_seconds: float = 1.0,
    lease_seconds: int = 60,
) -> None:
    """Poll all tenants and process jobs until stop_event is set."""
    from trustgate.persistence.repositories.tenants import TenantRepository

    def _list_tenants() -> Sequence[uuid.UUID]:
        with session_factory() as session:
            return TenantRepository(session).list_tenant_ids()

    worker = AssessmentWorker(session_factory=session_factory, lease_seconds=lease_seconds)
    logger.info(
        "Starting worker polling loop (poll_interval=%.2fs, lease=%ds)",
        poll_interval_seconds,
        lease_seconds,
    )
    worker.run_forever(
        tenant_ids_provider=_list_tenants,
        stop_event=stop_event,
        poll_interval_seconds=poll_interval_seconds,
    )
    logger.info("Worker polling loop stopped")
