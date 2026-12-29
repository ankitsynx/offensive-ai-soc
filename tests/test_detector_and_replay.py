"""Tests for detection engine, scenario evidence, storage fakes, and CLI replay."""

from __future__ import annotations

from pathlib import Path

from ai_soc.cli import run_replay
from ai_soc.collector import CollectorPipeline
from ai_soc.detector import DetectionEngine, load_rules
from ai_soc.schemas import AuditEntry
from ai_soc.storage import InMemoryVectorStore, SQLiteEventStore

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "detections" / "rules"


def test_all_starter_detection_rules_match_their_expected_alerts() -> None:
    rules = load_rules(RULES_DIR)
    assert len(rules) == 3

    for rule in rules:
        scenario = ROOT / rule.test_evidence["sample_scenario"]
        expected = rule.test_evidence["expected_alerts"]
        result = run_replay(scenario, RULES_DIR)
        matching = [a for a in result["alerts"] if a["rule_id"] == rule.id]
        assert len(matching) == expected, f"{rule.id} expected {expected}, got {len(matching)}"


def test_multi_stage_replay_correlates_into_single_critical_incident() -> None:
    result = run_replay(ROOT / "sample_data" / "multi_stage_replay.jsonl", RULES_DIR)
    assert result["raw_records"] == 8
    assert result["dropped_noise"] == 1
    assert result["normalized_events"] == 7
    assert len(result["alerts"]) == 3
    assert len(result["incidents"]) == 1
    incident = result["incidents"][0]
    assert incident["severity"] == "critical"
    assert len(incident["alert_ids"]) == 3
    assert set(incident["recommended_playbooks"]) == {
        "pb-ssh-compromise-containment",
        "pb-cloud-iam-escalation",
        "pb-canary-rapid-containment",
    }


def test_sqlite_event_store_and_in_memory_vector_store() -> None:
    store = SQLiteEventStore(":memory:")
    pipeline = CollectorPipeline()
    evt = pipeline.normalize(
        "canary_honeytoken",
        {
            "timestamp": "2026-12-28T10:10:00Z",
            "canary_id": "canary-01",
            "src_ip": "198.51.100.42",
        },
    )
    assert evt is not None
    store.save_event(evt)
    store.append_audit(AuditEntry(actor="test", action="ingest", target_id=evt.event_id))
    assert len(store.list_events()) == 1
    assert len(store.list_audit()) == 1
    store.close()

    vec = InMemoryVectorStore()
    vec.upsert("doc-1", [1.0, 0.0, 0.0], {"kind": "ssh"})
    vec.upsert("doc-2", [0.0, 1.0, 0.0], {"kind": "iam"})
    hits = vec.search([0.9, 0.1, 0.0], limit=1)
    assert hits[0][0] == "doc-1"
    assert hits[0][2]["kind"] == "ssh"


def test_detection_engine_respects_exclusions() -> None:
    rules = load_rules(RULES_DIR)
    engine = DetectionEngine(rules)
    pipeline = CollectorPipeline()
    benign = pipeline.normalize(
        "cloud_audit",
        {
            "timestamp": "2026-12-28T10:05:00Z",
            "event_name": "AttachRolePolicy",
            "username": "ci-terraform-deployer",
            "resource": "arn:aws:iam::123456789012:role/app",
            "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
        },
    )
    assert benign is not None
    assert engine.evaluate([benign]) == []
