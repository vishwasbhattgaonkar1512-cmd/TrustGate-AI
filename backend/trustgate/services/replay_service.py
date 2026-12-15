"""Read-only historical trust decision replay service (context reconstruction)."""

import uuid
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from trustgate.persistence.models_db import (
    BaselineModel,
    ComponentVersionModel,
    PolicyVersionModel,
)
from trustgate.persistence.repositories import (
    AssessmentRepository,
    DecisionRepository,
    EvidenceRepository,
)


def get_assessment_replay(
    *,
    session: Session,
    tenant_id: uuid.UUID,
    assessment_id: uuid.UUID,
) -> dict[str, Any]:
    """Reconstruct historical assessment context without mutating any state."""
    assess = AssessmentRepository(session).get_assessment(
        tenant_id=tenant_id, assessment_id=assessment_id
    )
    if assess is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")

    ver = session.execute(
        select(ComponentVersionModel).where(
            ComponentVersionModel.tenant_id == tenant_id,
            ComponentVersionModel.component_id == assess.component_id,
            ComponentVersionModel.id == assess.component_version_id,
        )
    ).scalar_one_or_none()

    policy_obj: PolicyVersionModel | None = None
    if getattr(assess, "policy_version_id", None) is not None:
        candidate_pol = session.execute(
            select(PolicyVersionModel).where(PolicyVersionModel.id == assess.policy_version_id)
        ).scalar_one_or_none()
        if candidate_pol is not None and (
            (candidate_pol.policy_scope == "system" and candidate_pol.tenant_id is None)
            or candidate_pol.tenant_id == tenant_id
        ):
            policy_obj = candidate_pol

    decisions = sorted(
        DecisionRepository(session).list_for_assessment(
            tenant_id=tenant_id, assessment_id=assess.id
        ),
        key=lambda d: (d.created_at or 0, str(d.id)),
    )
    ev_rows = EvidenceRepository(session).list_for_assessment(
        tenant_id=tenant_id, assessment_id=assess.id
    )

    sys_decs = [d for d in decisions if not d.rule_id.startswith("HUMAN_REVIEW_")]
    hum_dec = next((d for d in reversed(decisions) if d.rule_id.startswith("HUMAN_REVIEW_")), None)

    _rank = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}
    if sys_decs:
        top_sys = max(sys_decs, key=lambda d: _rank.get(d.verdict.upper(), 1))
        assessment_verdict = top_sys.verdict.lower()
        latest_sys = sys_decs[-1]
        verdict_created_at = latest_sys.created_at.isoformat() if latest_sys.created_at else None
    else:
        assessment_verdict = None
        verdict_created_at = None

    review_decision: str | None = None
    if hum_dec is not None:
        review_decision = "approve" if hum_dec.verdict == "ALLOW" else "block"

    baseline_at_dec = None
    if hum_dec is not None:
        baseline_at_dec = session.execute(
            select(BaselineModel).where(
                BaselineModel.tenant_id == tenant_id,
                BaselineModel.decision_id == hum_dec.id,
            )
        ).scalar_one_or_none()

    active_bl = session.execute(
        select(BaselineModel).where(
            BaselineModel.tenant_id == tenant_id,
            BaselineModel.component_id == assess.component_id,
            BaselineModel.is_active.is_(True),
        )
    ).scalar_one_or_none()

    if baseline_at_dec is not None:
        is_same = active_bl is not None and active_bl.id == baseline_at_dec.id
        current_relation = "ACTIVE" if is_same else "SUPERSEDED"
    else:
        current_relation = "NONE"

    return {
        "mode": "replay",
        "replay_type": "CONTEXT_RECONSTRUCTION",
        "is_current_verdict": False,
        "policy_replay_status": "VERSIONED" if policy_obj is not None else "LEGACY_UNVERSIONED",
        "historical_result": {
            "assessment_id": str(assess.id),
            "component_id": str(assess.component_id),
            "component_version_id": str(assess.component_version_id),
            "fingerprint": ver.fingerprint if ver else None,
            "verdict": assessment_verdict,
            "verdict_created_at": verdict_created_at,
            "review_decision": review_decision,
            "reviewer_rationale": hum_dec.reason if hum_dec else None,
            "baseline_outcome_at_decision": (
                "ACTIVATED" if baseline_at_dec is not None else "NOT_ACTIVATED"
            ),
            "baseline_id": str(baseline_at_dec.id) if baseline_at_dec else None,
            "policy_version": (
                {
                    "id": str(policy_obj.id),
                    "policy_key": policy_obj.policy_key,
                    "version_tag": policy_obj.version_tag,
                    "policy_scope": policy_obj.policy_scope,
                    "ruleset_hash": policy_obj.ruleset_hash,
                    "ruleset_snapshot": policy_obj.ruleset_snapshot,
                    "canonical_version": policy_obj.canonical_version,
                    "evaluator_version": policy_obj.evaluator_version,
                    "evaluator_build_hash": policy_obj.evaluator_build_hash,
                }
                if policy_obj is not None
                else None
            ),
            "decisions": [
                {
                    "id": str(d.id),
                    "verdict": d.verdict.lower(),
                    "rule_id": d.rule_id,
                    "reason": d.reason,
                    "created_at": d.created_at.isoformat() if d.created_at else None,
                }
                for d in decisions
            ],
            "evidence": (
                [
                    {
                        "id": str(e.id),
                        "kind": e.kind,
                        "status": e.status,
                        "provenance": e.provenance,
                        "reason": e.reason,
                    }
                    for e in ev_rows
                ]
                if ev_rows
                else None
            ),
        },
        "current_component_status": {
            "current_baseline_relation": current_relation,
        },
    }
