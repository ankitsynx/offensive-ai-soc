"""Policy, playbook, and response-action Pydantic v2 schemas for Phase 2."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from ai_soc.schemas.models import AutonomyTier


def _utc_now() -> datetime:
    return datetime.now(tz=UTC)


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid4().hex[:12]}"


class PlaybookRollback(BaseModel):
    action: str
    params: dict[str, Any] = Field(default_factory=dict)


class PlaybookStep(BaseModel):
    id: str
    action: str
    tier: AutonomyTier
    target_scope: str
    params: dict[str, Any] = Field(default_factory=dict)
    auto_rollback_window_minutes: int | None = None
    approval_timeout_minutes: int | None = None
    timeout_default: str | None = None
    rollback: PlaybookRollback | None = None


class Playbook(BaseModel):
    id: str
    name: str
    status: str = "experimental"
    description: str
    author: str | None = None
    detection_ids: list[str]
    steps: list[PlaybookStep]


class PolicyVerdict(StrEnum):
    AUTO_EXECUTE = "auto_execute"
    AUTO_EXECUTE_NOTIFY = "auto_execute_notify"
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"


class ActionStatus(StrEnum):
    PENDING_APPROVAL = "pending_approval"
    EXECUTED = "executed"
    SIMULATED = "simulated"
    DENIED = "denied"
    ROLLED_BACK = "rolled_back"
    FAILED = "failed"


class ActionRequest(BaseModel):
    """Concrete, resolved request submitted by a playbook or agent to the Policy Gate."""

    request_id: str = Field(default_factory=lambda: _new_id("actreq"))
    idempotency_key: str
    incident_id: str
    playbook_id: str
    step_id: str
    action: str
    requested_tier: AutonomyTier
    target_scope: str
    params: dict[str, Any] = Field(default_factory=dict)
    approval_timeout_minutes: int | None = None
    timeout_default: str | None = None
    auto_rollback_window_minutes: int | None = None
    rollback: PlaybookRollback | None = None
    created_at: datetime = Field(default_factory=_utc_now)


class PolicyDecision(BaseModel):
    """Deterministic verdict emitted by PolicyGate before any executor runs."""

    request_id: str
    verdict: PolicyVerdict
    effective_tier: AutonomyTier
    tier_upgraded: bool = False
    reasons: list[str] = Field(default_factory=list)
    decided_at: datetime = Field(default_factory=_utc_now)


class ApprovalRecord(BaseModel):
    """Explicit human decision authorizing or denying a T2/T3 ActionRequest."""

    request_id: str
    approver: str
    approved: bool
    note: str = ""
    decided_at: datetime = Field(default_factory=_utc_now)


class ActionRecord(BaseModel):
    """Ledger entry tracking execution, simulation, denial, approval, and rollback."""

    record_id: str = Field(default_factory=lambda: _new_id("act"))
    request: ActionRequest
    decision: PolicyDecision
    status: ActionStatus
    dry_run: bool = True
    result: dict[str, Any] = Field(default_factory=dict)
    approval: ApprovalRecord | None = None
    rollback_token: str | None = None
    rolled_back_at: datetime | None = None
    rollback_result: dict[str, Any] | None = None
    updated_at: datetime = Field(default_factory=_utc_now)
