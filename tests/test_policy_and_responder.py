"""Safety-invariant and integration tests for PolicyGate, ResponseExecutor, and Reporter."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from ai_soc.cli import run_replay
from ai_soc.policy import OwnedAssets, PolicyConfig, PolicyGate
from ai_soc.reporter import AbuseReportStore
from ai_soc.responder import ResponseExecutor, SandboxAdapters, SandboxState
from ai_soc.schemas import (
    ActionRequest,
    ActionStatus,
    AutonomyTier,
    PlaybookRollback,
    PolicyVerdict,
)
from ai_soc.storage import SQLiteEventStore

ROOT = Path(__file__).resolve().parent.parent
ASSETS_PATH = ROOT / "config" / "owned_assets.yaml"


def _make_gate(config: PolicyConfig | None = None) -> PolicyGate:
    return PolicyGate(OwnedAssets.from_yaml(ASSETS_PATH), config=config)


def test_tier_floor_cannot_be_downgraded_by_request() -> None:
    gate = _make_gate()
    req = ActionRequest(
        idempotency_key="k1",
        incident_id="inc-1",
        playbook_id="pb-test",
        step_id="seg",
        action="network.segment_subnet",
        requested_tier=AutonomyTier.T0,  # Attempted downgrade!
        target_scope="owned_network",
        params={"subnet": "10.20.4.0/24"},
    )
    decision = gate.evaluate(req)
    assert decision.verdict == PolicyVerdict.REQUIRE_APPROVAL
    assert decision.effective_tier == AutonomyTier.T2
    assert decision.tier_upgraded is True


def test_t3_cannot_override_timeout_to_allow() -> None:
    gate = _make_gate()
    req = ActionRequest(
        idempotency_key="k-t3",
        incident_id="inc-1",
        playbook_id="pb-test",
        step_id="term",
        action="cloud.terminate_production_instance",
        requested_tier=AutonomyTier.T3,
        target_scope="owned_cloud",
        params={"resource": "arn:aws:ec2:us-east-1:123456789012:instance/i-abc"},
        timeout_default="allow",
    )
    decision = gate.evaluate(req)
    assert decision.verdict == PolicyVerdict.DENY


def test_unowned_targets_and_unknown_actions_are_denied() -> None:
    gate = _make_gate()

    unowned_host = ActionRequest(
        idempotency_key="k-host",
        incident_id="inc-1",
        playbook_id="pb-test",
        step_id="iso",
        action="endpoint.isolate_host",
        requested_tier=AutonomyTier.T1,
        target_scope="owned_endpoint",
        params={"hostname": "external-victim.example.net"},
        rollback=PlaybookRollback(action="endpoint.unisolate_host"),
    )
    assert gate.evaluate(unowned_host).verdict == PolicyVerdict.DENY

    hack_back = ActionRequest(
        idempotency_key="k-hackback",
        incident_id="inc-1",
        playbook_id="pb-test",
        step_id="scan",
        action="offensive.counter_exploit",
        requested_tier=AutonomyTier.T0,
        target_scope="local_blocklist",
        params={"ip": "198.51.100.42"},
    )
    assert gate.evaluate(hack_back).verdict == PolicyVerdict.DENY


def test_t1_requires_rollback_and_executes_with_undo() -> None:
    gate = _make_gate()
    state = SandboxState()
    store = SQLiteEventStore(":memory:")
    executor = ResponseExecutor(gate, SandboxAdapters(state=state), store=store, dry_run=True)

    no_rb = ActionRequest(
        idempotency_key="k-norb",
        incident_id="inc-1",
        playbook_id="pb-test",
        step_id="iso-no-rb",
        action="endpoint.isolate_host",
        requested_tier=AutonomyTier.T1,
        target_scope="owned_endpoint",
        params={"hostname": "app-node-07"},
    )
    assert executor.submit(no_rb).status == ActionStatus.DENIED
    assert "app-node-07" not in state.isolated_hosts

    with_rb = ActionRequest(
        idempotency_key="k-with-rb",
        incident_id="inc-1",
        playbook_id="pb-test",
        step_id="iso-ok",
        action="endpoint.isolate_host",
        requested_tier=AutonomyTier.T1,
        target_scope="owned_endpoint",
        params={"hostname": "app-node-07"},
        rollback=PlaybookRollback(
            action="endpoint.unisolate_host",
            params={"hostname": "app-node-07"},
        ),
    )
    rec = executor.submit(with_rb)
    assert rec.status == ActionStatus.SIMULATED
    assert rec.rollback_token is not None
    assert "app-node-07" in state.isolated_hosts

    # Idempotency check returns identical record without re-executing.
    dup = executor.submit(with_rb)
    assert dup.record_id == rec.record_id

    # Rollback restores clean sandbox state.
    undone = executor.rollback(rec.record_id, actor="oncall-analyst")
    assert undone.status == ActionStatus.ROLLED_BACK
    assert "app-node-07" not in state.isolated_hosts
    store.close()


def test_t2_approval_workflow_and_abuse_report_export() -> None:
    gate = _make_gate()
    reporter = AbuseReportStore()
    state = SandboxState()
    executor = ResponseExecutor(
        gate,
        SandboxAdapters(state=state, reporter=reporter),
        dry_run=True,
    )

    draft_rec = executor.submit(
        ActionRequest(
            idempotency_key="k-draft",
            incident_id="inc-42",
            playbook_id="pb-ssh",
            step_id="draft",
            action="reporter.draft_abuse_report",
            requested_tier=AutonomyTier.T0,
            target_scope="provider_report_draft",
            params={"src_ip": "198.51.100.42", "evidence_ids": ["evt-1"]},
        )
    )
    assert draft_rec.status == ActionStatus.SIMULATED
    report_id = draft_rec.result["report_id"]
    assert reporter.reports[report_id].status == "draft"

    submit_rec = executor.submit(
        ActionRequest(
            idempotency_key="k-submit",
            incident_id="inc-42",
            playbook_id="pb-ssh",
            step_id="submit",
            action="reporter.submit_abuse_report",
            requested_tier=AutonomyTier.T2,
            target_scope="provider_report_submit",
            params={"report_id": report_id},
        )
    )
    assert submit_rec.status == ActionStatus.PENDING_APPROVAL
    assert reporter.reports[report_id].status == "draft"

    with pytest.raises(ValueError, match="Approver identity"):
        executor.approve(submit_rec.record_id, approver="  ", approved=True)

    approved = executor.approve(submit_rec.record_id, approver="secops-lead", approved=True)
    assert approved.status == ActionStatus.SIMULATED
    assert reporter.reports[report_id].status == "submitted_sandbox"

    bundle = reporter.export_ioc_bundle()
    assert bundle["type"] == "bundle"
    assert len(bundle["indicators"]) == 1
    assert "198.51.100.42" in bundle["indicators"][0]["pattern"]


def test_rate_limit_blocks_excess_actions() -> None:
    gate = _make_gate(PolicyConfig(max_actions_per_window=2, rate_window_seconds=60))
    ts = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
    verdicts = [
        gate.evaluate(
            ActionRequest(
                idempotency_key=f"k-{i}",
                incident_id="inc-rl",
                playbook_id="pb-test",
                step_id=f"blk-{i}",
                action="firewall.block_ip",
                requested_tier=AutonomyTier.T0,
                target_scope="local_blocklist",
                params={"ip": f"198.51.100.{10 + i}"},
            ),
            now=ts,
        ).verdict
        for i in range(3)
    ]
    assert verdicts == [
        PolicyVerdict.AUTO_EXECUTE,
        PolicyVerdict.AUTO_EXECUTE,
        PolicyVerdict.DENY,
    ]


def test_end_to_end_cli_replay_executes_t0_t1_and_gates_t2_t3() -> None:
    result = run_replay(
        ROOT / "sample_data" / "multi_stage_replay.jsonl",
        ROOT / "detections" / "rules",
        playbooks_dir=ROOT / "playbooks" / "flows",
        assets_path=ASSETS_PATH,
    )
    actions = result["actions"]
    assert len(actions) == 9

    for act in actions:
        tier = act["decision"]["effective_tier"]
        status = act["status"]
        if tier in {"T0", "T1"}:
            assert status == "simulated", f"Expected simulated for {tier}, got {status}"
        else:
            assert status == "pending_approval", f"Expected pending for {tier}, got {status}"

    assert result["ioc_bundle"] is not None
    assert len(result["ioc_bundle"]["indicators"]) == 1
    assert result["audit_entries"] > 10
