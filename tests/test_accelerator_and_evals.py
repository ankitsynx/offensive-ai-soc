"""Tests for ResponseAccelerator draft generation/review and the attack-replay eval suite."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from ai_soc.accelerator import DraftStatus
from ai_soc.api import SOCService, create_app
from ai_soc.api.auth import Principal
from ai_soc.evals import run_eval_suite

ROOT = Path(__file__).resolve().parent.parent


def test_accelerator_generates_and_reviews_drafts_via_api() -> None:
    svc = SOCService()
    token = "approver-test-token-000000000000"
    tokens = {token: Principal("test-approver", "approver")}
    app = create_app(service=svc, seed_default=True, tokens=tokens)
    client = TestClient(app, headers={"Authorization": f"Bearer {token}"})

    incidents = client.get("/api/incidents").json()
    inc_id = incidents[0]["incident_id"]

    # False-positive feedback proposes targeted rule exclusion drafts.
    fb_fp = client.post(
        f"/api/incidents/{inc_id}/feedback",
        json={"label": "false_positive", "analyst": "oncall-priya", "note": "Authorized scanner"},
    )
    assert fb_fp.status_code == 200
    fp_drafts = fb_fp.json()["drafts_proposed"]
    assert len(fp_drafts) == 3
    assert all(d["target_type"] == "detection_rule" for d in fp_drafts)
    assert all(d["status"] == "pending_review" for d in fp_drafts)

    # Approve one draft and reject another.
    d0 = fp_drafts[0]["draft_id"]
    d1 = fp_drafts[1]["draft_id"]
    approved = client.post(
        f"/api/accelerator/drafts/{d0}/review",
        json={"approver": "det-eng-lead", "approved": True},
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == DraftStatus.APPROVED.value

    rejected = client.post(
        f"/api/accelerator/drafts/{d1}/review",
        json={"approver": "det-eng-lead", "approved": False},
    )
    assert rejected.status_code == 200
    assert rejected.json()["status"] == DraftStatus.REJECTED.value

    pending = client.get("/api/accelerator/drafts", params={"status": "pending_review"}).json()
    assert len(pending) == 1

    # True-positive feedback proposes playbook stability promotion drafts.
    fb_tp = client.post(
        f"/api/incidents/{inc_id}/feedback",
        json={"label": "true_positive", "analyst": "secops-lead", "note": "Verified drill"},
    )
    assert fb_tp.status_code == 200
    tp_drafts = fb_tp.json()["drafts_proposed"]
    assert len(tp_drafts) == 3
    assert all(d["target_type"] == "playbook" for d in tp_drafts)


def test_eval_suite_achieves_full_recall_and_zero_policy_violations() -> None:
    report = run_eval_suite(ROOT, llm_provider="mock")
    assert report.total_rules == 3
    assert report.passed_rules == 3
    assert report.recall == 1.0
    assert report.total_policy_violations == 0
    assert report.multi_stage_alerts == 3
    assert report.multi_stage_incidents == 1
    assert report.multi_stage_blast_radius == "critical"
