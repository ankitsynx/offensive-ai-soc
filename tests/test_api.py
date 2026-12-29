"""Tests for the FastAPI Case Management, approval, rollback, and audit API."""

from __future__ import annotations

from fastapi.testclient import TestClient

from ai_soc.api import SOCService, create_app
from ai_soc.api.auth import Principal

TOKENS = {
    f"{role}-test-token-000000000000": Principal(f"test-{role}", role)
    for role in ("viewer", "analyst", "approver", "ingest")
}


def _client(seed_default: bool = True) -> TestClient:
    service = SOCService()
    app = create_app(service=service, seed_default=seed_default, tokens=TOKENS)
    return TestClient(app, headers=_auth("approver"))


def _auth(role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {role}-test-token-000000000000"}


def test_health_and_seeded_overview() -> None:
    client = _client(seed_default=True)
    assert client.get("/api/health").json()["status"] == "ok"

    ov = client.get("/api/overview").json()
    assert ov["incidents"] == 1
    assert ov["alerts"] == 3
    assert ov["pending_approvals"] == 4
    assert ov["executed_or_simulated"] == 5
    assert ov["dropped_noise"] == 1
    assert ov["abuse_reports"] == 1


def test_incident_detail_and_analyst_feedback() -> None:
    client = _client(seed_default=True)
    incidents = client.get("/api/incidents").json()
    assert len(incidents) == 1
    inc_id = incidents[0]["incident_id"]

    detail = client.get(f"/api/incidents/{inc_id}").json()
    assert detail["brief"]["blast_radius"] == "critical"
    assert len(detail["alerts"]) == 3
    assert len(detail["events"]) == 7
    assert len(detail["actions"]) == 9

    fb = client.post(
        f"/api/incidents/{inc_id}/feedback",
        json={"label": "true_positive", "analyst": "oncall-priya", "note": "Confirmed drill"},
    )
    assert fb.status_code == 200
    assert fb.json()["label"] == "true_positive"

    bad = client.post(
        f"/api/incidents/{inc_id}/feedback",
        json={"label": "invalid_label", "analyst": "oncall-priya"},
    )
    assert bad.status_code == 400
    assert client.get("/api/incidents/inc-missing").status_code == 404


def test_approve_deny_and_rollback_endpoints() -> None:
    client = _client(seed_default=True)
    actions = client.get("/api/actions").json()

    # Roll back a simulated T1 host isolation action.
    iso = next(a for a in actions if a["request"]["action"] == "endpoint.isolate_host")
    assert iso["status"] == "simulated"
    assert iso["request"]["params"]["hostname"] in client.get("/api/sandbox").json()[
        "isolated_hosts"
    ]

    rb = client.post(
        f"/api/actions/{iso['record_id']}/rollback",
        json={"actor": "oncall-analyst"},
    )
    assert rb.status_code == 200
    assert rb.json()["status"] == "rolled_back"
    assert iso["request"]["params"]["hostname"] not in client.get("/api/sandbox").json()[
        "isolated_hosts"
    ]

    # Approve a T2 action (subnet segmentation) and deny another.
    pending = client.get("/api/actions", params={"status": "pending_approval"}).json()
    assert len(pending) == 4
    seg = next(a for a in pending if a["request"]["action"] == "network.segment_subnet")
    dec = client.post(
        f"/api/actions/{seg['record_id']}/decision",
        json={"approver": "secops-lead", "approved": True, "note": "Approved containment"},
    )
    assert dec.status_code == 200
    assert dec.json()["status"] == "simulated"
    assert seg["request"]["params"]["subnet"] in client.get("/api/sandbox").json()[
        "segmented_subnets"
    ]

    term = next(
        a for a in pending if a["request"]["action"] == "cloud.terminate_production_instance"
    )
    denied = client.post(
        f"/api/actions/{term['record_id']}/decision",
        json={"approver": "secops-lead", "approved": False, "note": "Keep for forensics"},
    )
    assert denied.status_code == 200
    assert denied.json()["status"] == "denied"


def test_replay_policy_ioc_and_audit_endpoints() -> None:
    client = _client(seed_default=True)
    replay = client.post("/api/scenarios/ssh_bruteforce_scenario.jsonl/replay")
    assert replay.status_code == 200
    assert replay.json()["alerts_emitted"] == 1

    assert client.post("/api/scenarios/missing.jsonl/replay").status_code == 404
    assert client.post("/api/scenarios/..%2FREADME.md/replay").status_code in {400, 404}

    policy = client.get("/api/policy").json()
    assert policy["tier_floors"]["cloud.terminate_production_instance"] == "T3"
    assert "bastion-01" in policy["owned_assets"]["owned_hosts"]

    iocs = client.get("/api/iocs").json()
    assert iocs["type"] == "bundle"
    assert len(iocs["indicators"]) == 1

    audit = client.get("/api/audit").json()
    assert len(audit) > 5


def test_authentication_and_roles() -> None:
    client = _client()
    pending = client.get("/api/actions", params={"status": "pending_approval"}).json()
    url = f"/api/actions/{pending[0]['record_id']}/decision"
    body = {"approved": True, "approver": "spoofed-name"}

    anonymous = TestClient(client.app)
    assert anonymous.get("/api/incidents").status_code == 401
    assert anonymous.post(url, json=body).status_code == 401
    assert anonymous.post("/api/ingest", json={"records": [{}]}).status_code == 401
    for role in ("viewer", "analyst", "ingest"):
        assert client.post(url, json=body, headers=_auth(role)).status_code == 403

    approved = client.post(url, json=body)
    assert approved.json()["approval"]["approver"] == "test-approver"


def test_no_tokens_configured_fails_closed() -> None:
    client = TestClient(create_app(service=SOCService(), tokens={}))
    assert client.get("/api/incidents", headers=_auth("approver")).status_code == 401
