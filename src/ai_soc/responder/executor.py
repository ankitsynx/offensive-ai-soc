"""Playbook loader, safe template resolver, ResponseExecutor, and rollback manager."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import yaml

from ai_soc.policy import PolicyGate
from ai_soc.policy.gate import rollback_error
from ai_soc.responder.sandbox import SandboxAdapters
from ai_soc.schemas import (
    ActionRecord,
    ActionRequest,
    ActionStatus,
    ApprovalRecord,
    AuditEntry,
    Incident,
    Playbook,
    PolicyVerdict,
)
from ai_soc.storage.protocols import EventStore

DEFAULT_APPROVAL_TIMEOUT_MINUTES = 60

_PLACEHOLDER_RE = re.compile(r"^\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}$")


def load_playbooks(playbooks_dir: Path) -> dict[str, Playbook]:
    """Load all YAML playbooks keyed by playbook id."""
    loaded: dict[str, Playbook] = {}
    for path in sorted(playbooks_dir.glob("*.yaml")):
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        pb = Playbook.model_validate(data)
        loaded[pb.id] = pb
    return loaded


def _incident_context(incident: Incident) -> dict[str, Any]:
    ctx: dict[str, Any] = {
        "incident_id": incident.incident_id,
        "event_ids": list(incident.event_ids),
    }
    for ref in incident.entities:
        # Preserve the first value encountered for each entity kind unless a later step
        # needs a specific host/user (deterministic ordering).
        ctx.setdefault(ref.kind, ref.value)
    return ctx


def _resolve_value(val: Any, incident_ctx: dict[str, Any], step_outputs: dict[str, Any]) -> Any:
    if not isinstance(val, str):
        return val
    match = _PLACEHOLDER_RE.match(val.strip())
    if not match:
        return val
    path = match.group(1).split(".")
    if len(path) == 2 and path[0] == "incident":
        return incident_ctx.get(path[1])
    if len(path) == 3 and path[0] == "steps":
        return step_outputs.get(path[1], {}).get(path[2])
    return None


def _resolve_params(
    params: dict[str, Any],
    incident_ctx: dict[str, Any],
    step_outputs: dict[str, Any],
) -> dict[str, Any]:
    return {k: _resolve_value(v, incident_ctx, step_outputs) for k, v in params.items()}


class ResponseExecutor:
    """Executes policy-approved playbook actions with idempotency, audit log, and rollback."""

    def __init__(
        self,
        policy_gate: PolicyGate,
        adapters: SandboxAdapters | None = None,
        store: EventStore | None = None,
        dry_run: bool = True,
    ) -> None:
        self.policy_gate = policy_gate
        self.adapters = adapters or SandboxAdapters()
        self.store = store
        self.dry_run = dry_run
        self._records_by_id: dict[str, ActionRecord] = {}
        self._records_by_idem: dict[str, ActionRecord] = {}

    def _audit(self, actor: str, action: str, target_id: str, details: dict[str, Any]) -> None:
        if self.store is not None:
            self.store.append_audit(
                AuditEntry(actor=actor, action=action, target_id=target_id, details=details)
            )

    def expire_pending(self, now: datetime | None = None) -> None:
        """Deny approvals past their deadline. Silence never counts as approval."""
        ts = now or datetime.now(tz=UTC)
        for record in self._records_by_id.values():
            if record.status != ActionStatus.PENDING_APPROVAL:
                continue
            minutes = record.request.approval_timeout_minutes or DEFAULT_APPROVAL_TIMEOUT_MINUTES
            if ts >= record.request.created_at + timedelta(minutes=minutes):
                record.status = ActionStatus.DENIED
                record.updated_at = ts
                self._audit(
                    "policy_gate",
                    "approval_expired",
                    record.record_id,
                    {"action": record.request.action, "timeout_minutes": minutes},
                )

    def submit(self, request: ActionRequest) -> ActionRecord:
        """Evaluate an ActionRequest via PolicyGate and execute, queue, or deny it."""
        if request.idempotency_key in self._records_by_idem:
            return self._records_by_idem[request.idempotency_key]

        decision = self.policy_gate.evaluate(request)
        self._audit(
            "policy_gate",
            f"decision:{decision.verdict.value}",
            request.request_id,
            {
                "action": request.action,
                "requested_tier": request.requested_tier.value,
                "effective_tier": decision.effective_tier.value,
                "tier_upgraded": decision.tier_upgraded,
                "reasons": decision.reasons,
            },
        )

        if decision.verdict == PolicyVerdict.DENY:
            record = ActionRecord(
                request=request,
                decision=decision,
                status=ActionStatus.DENIED,
                dry_run=self.dry_run,
            )
        elif decision.verdict == PolicyVerdict.REQUIRE_APPROVAL:
            record = ActionRecord(
                request=request,
                decision=decision,
                status=ActionStatus.PENDING_APPROVAL,
                dry_run=self.dry_run,
            )
        else:
            result = self.adapters.execute(request.action, request.params, request.incident_id)
            token = f"rb-{uuid4().hex[:10]}" if request.rollback is not None else None
            status = ActionStatus.SIMULATED if self.dry_run else ActionStatus.EXECUTED
            record = ActionRecord(
                request=request,
                decision=decision,
                status=status,
                dry_run=self.dry_run,
                result=result,
                rollback_token=token,
            )
            self._audit(
                "responder",
                f"executed:{status.value}",
                record.record_id,
                {
                    "action": request.action,
                    "tier": decision.effective_tier.value,
                    "notify_on_call": decision.verdict == PolicyVerdict.AUTO_EXECUTE_NOTIFY,
                    "rollback_token": token,
                    "result": result,
                },
            )

        self._records_by_id[record.record_id] = record
        self._records_by_idem[request.idempotency_key] = record
        return record

    def approve(
        self,
        record_id: str,
        approver: str,
        approved: bool,
        note: str = "",
    ) -> ActionRecord:
        """Record an explicit human approval/denial for a PENDING_APPROVAL action."""
        self.expire_pending()
        record = self._records_by_id[record_id]
        if record.status != ActionStatus.PENDING_APPROVAL:
            raise ValueError(
                f"Action '{record_id}' is in status '{record.status.value}', not pending_approval"
            )
        if not approver.strip():
            raise ValueError("Approver identity is required")

        approval = ApprovalRecord(
            request_id=record.request.request_id,
            approver=approver,
            approved=approved,
            note=note,
        )
        record.approval = approval
        record.updated_at = datetime.now(tz=UTC)

        if not approved:
            record.status = ActionStatus.DENIED
            self._audit(approver, "approval_denied", record.record_id, {"note": note})
            return record

        result = self.adapters.execute(
            record.request.action,
            record.request.params,
            record.request.incident_id,
        )
        record.result = result
        record.status = ActionStatus.SIMULATED if self.dry_run else ActionStatus.EXECUTED
        if record.request.rollback is not None:
            record.rollback_token = f"rb-{uuid4().hex[:10]}"
        self._audit(
            approver,
            "approval_granted_executed",
            record.record_id,
            {
                "action": record.request.action,
                "tier": record.decision.effective_tier.value,
                "result": result,
                "note": note,
            },
        )
        return record

    def rollback(self, record_id: str, actor: str) -> ActionRecord:
        """Execute a previously recorded rollback definition to undo a T0/T1/T2 action."""
        record = self._records_by_id[record_id]
        if record.status not in {ActionStatus.EXECUTED, ActionStatus.SIMULATED}:
            raise ValueError(f"Cannot roll back action in status '{record.status.value}'")
        if record.request.rollback is None:
            raise ValueError(f"Action '{record_id}' does not define a rollback path")

        rb = record.request.rollback
        error = rollback_error(record.request.action, record.request.params, rb)
        if error is not None:
            raise ValueError(error)
        rb_params = rb.params or record.request.params
        rb_result = self.adapters.execute(rb.action, rb_params, record.request.incident_id)
        record.status = ActionStatus.ROLLED_BACK
        record.rolled_back_at = datetime.now(tz=UTC)
        record.rollback_result = rb_result
        record.updated_at = record.rolled_back_at
        self._audit(
            actor,
            "action_rolled_back",
            record.record_id,
            {"rollback_action": rb.action, "rollback_result": rb_result},
        )
        return record

    def run_playbook(self, playbook: Playbook, incident: Incident) -> list[ActionRecord]:
        """Resolve and submit all steps of a playbook for an incident."""
        inc_ctx = _incident_context(incident)
        step_outputs: dict[str, dict[str, Any]] = {}
        records: list[ActionRecord] = []

        for step in playbook.steps:
            params = _resolve_params(step.params, inc_ctx, step_outputs)
            rollback = None
            if step.rollback is not None:
                rb_params = _resolve_params(step.rollback.params, inc_ctx, step_outputs)
                rollback = step.rollback.model_copy(update={"params": rb_params})

            req = ActionRequest(
                idempotency_key=f"{incident.incident_id}:{playbook.id}:{step.id}",
                incident_id=incident.incident_id,
                playbook_id=playbook.id,
                step_id=step.id,
                action=step.action,
                requested_tier=step.tier,
                target_scope=step.target_scope,
                params=params,
                approval_timeout_minutes=step.approval_timeout_minutes,
                timeout_default=step.timeout_default,
                auto_rollback_window_minutes=step.auto_rollback_window_minutes,
                rollback=rollback,
            )
            record = self.submit(req)
            records.append(record)
            if record.status in {ActionStatus.EXECUTED, ActionStatus.SIMULATED}:
                step_outputs[step.id] = record.result
            else:
                step_outputs[step.id] = {"report_id": f"pending:{record.record_id}"}

        return records

    def list_records(self) -> list[ActionRecord]:
        self.expire_pending()
        return list(self._records_by_id.values())
