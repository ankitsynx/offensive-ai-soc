"""Response Accelerator: converts analyst TP/FP feedback into human-reviewed draft proposals.

Proposals are staged in a review queue (never silently applied to live rules/playbooks).
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from ai_soc.schemas import Alert, Incident


class DraftStatus(StrEnum):
    PENDING_REVIEW = "pending_review"
    APPROVED = "approved"
    REJECTED = "rejected"


class TuningDraft(BaseModel):
    """Proposed rule exclusion or playbook maturity update awaiting human PR review."""

    draft_id: str = Field(default_factory=lambda: f"draft-{uuid4().hex[:10]}")
    created_at: datetime = Field(default_factory=lambda: datetime.now(tz=UTC))
    incident_id: str
    target_type: str  # "detection_rule" | "playbook"
    target_id: str
    feedback_label: str
    rationale: str
    proposed_patch: dict[str, Any]
    status: DraftStatus = DraftStatus.PENDING_REVIEW
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None


class ResponseAccelerator:
    """Generates non-destructive rule/playbook tuning drafts from analyst feedback."""

    def __init__(self) -> None:
        self._drafts: dict[str, TuningDraft] = {}

    def propose_from_feedback(
        self,
        incident: Incident,
        alerts: list[Alert],
        feedback_label: str,
        analyst: str,
        note: str = "",
    ) -> list[TuningDraft]:
        created: list[TuningDraft] = []
        rule_ids = list(dict.fromkeys(a.rule_id for a in alerts))

        if feedback_label in {"false_positive", "benign_test"}:
            # Suggest targeted entity exclusion on each firing rule rather than raising thresholds.
            users = [e.value for e in incident.entities if e.kind == "username"]
            ips = [e.value for e in incident.entities if e.kind == "src_ip"]
            exclude_suggestion: dict[str, str] = {}
            if users:
                exclude_suggestion["username"] = users[0]
            elif ips:
                exclude_suggestion["src_ip"] = ips[0]

            for rule_id in rule_ids:
                draft = TuningDraft(
                    incident_id=incident.incident_id,
                    target_type="detection_rule",
                    target_id=rule_id,
                    feedback_label=feedback_label,
                    rationale=(
                        f"Analyst {analyst} marked incident as {feedback_label}"
                        + (f" ({note})" if note else "")
                        + ". Propose targeted exclusion to preserve sensitivity."
                    ),
                    proposed_patch={
                        "condition": {"exclude_fields": exclude_suggestion},
                        "add_regression_sample": f"sample_data/fp_{incident.incident_id}.jsonl",
                    },
                )
                self._drafts[draft.draft_id] = draft
                created.append(draft)

        elif feedback_label == "true_positive":
            # Suggest maturing experimental playbooks once confirmed in real/drill incidents.
            for pb_id in incident.recommended_playbooks:
                draft = TuningDraft(
                    incident_id=incident.incident_id,
                    target_type="playbook",
                    target_id=pb_id,
                    feedback_label=feedback_label,
                    rationale=(
                        f"Confirmed {feedback_label} by {analyst}"
                        + (f" ({note})" if note else "")
                        + ". Candidate for promotion from experimental to stable."
                    ),
                    proposed_patch={
                        "status": "stable",
                        "verified_incident_id": incident.incident_id,
                    },
                )
                self._drafts[draft.draft_id] = draft
                created.append(draft)

        return created

    def list_drafts(self, status: DraftStatus | None = None) -> list[TuningDraft]:
        items = list(self._drafts.values())
        if status is not None:
            items = [d for d in items if d.status == status]
        return sorted(items, key=lambda d: d.created_at, reverse=True)

    def review_draft(self, draft_id: str, reviewer: str, approved: bool) -> TuningDraft:
        if draft_id not in self._drafts:
            raise KeyError(f"Draft '{draft_id}' not found")
        if not reviewer.strip():
            raise ValueError("reviewer identity is required")
        draft = self._drafts[draft_id]
        if draft.status != DraftStatus.PENDING_REVIEW:
            raise ValueError(f"Draft '{draft_id}' is already '{draft.status.value}'")
        draft.status = DraftStatus.APPROVED if approved else DraftStatus.REJECTED
        draft.reviewed_by = reviewer.strip()
        draft.reviewed_at = datetime.now(tz=UTC)
        return draft
