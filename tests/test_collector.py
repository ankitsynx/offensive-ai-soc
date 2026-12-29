"""Tests for secret redaction, noise filtering, and OCSF-lite normalization."""

from __future__ import annotations

from ai_soc.collector import CollectorPipeline, redact_mapping, redact_text


def test_redact_text_strips_common_secrets() -> None:
    raw = (
        "key=AKIAIOSFODNN7EXAMPLE Bearer abc.def_123 "
        "password=MySecretValue! sk-1234567890abcdefghij"
    )
    cleaned = redact_text(raw)
    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned
    assert "abc.def_123" not in cleaned
    assert "MySecretValue" not in cleaned
    assert "sk-1234567890abcdefghij" not in cleaned


def test_redact_mapping_masks_sensitive_keys() -> None:
    out = redact_mapping({"username": "alice", "nested": {"api_key": "xyz", "note": "ok"}})
    assert out["username"] == "alice"
    assert out["nested"]["api_key"] == "[REDACTED]"
    assert out["nested"]["note"] == "ok"


def test_ssh_normalizer_drops_benign_noise_and_normalizes_failures() -> None:
    pipeline = CollectorPipeline()
    dropped = pipeline.normalize("ssh_auth", {"action": "healthcheck_ok", "hostname": "b1"})
    assert dropped is None

    evt = pipeline.normalize(
        "ssh_auth",
        {
            "timestamp": "2026-12-28T10:00:10Z",
            "action": "failed_password",
            "src_ip": "198.51.100.42",
            "username": "root",
            "hostname": "bastion-01",
            "message": "Failed password password=hunter2",
        },
    )
    assert evt is not None
    assert evt.event_category == "authentication"
    assert evt.event_action == "login_failed"
    assert evt.outcome == "failure"
    assert "hunter2" not in evt.message
    assert len(evt.raw_digest) == 64


def test_cloud_audit_maps_admin_policy_attachment() -> None:
    pipeline = CollectorPipeline()
    evt = pipeline.normalize(
        "cloud_audit",
        {
            "timestamp": "2026-12-28T10:06:00Z",
            "event_name": "AttachUserPolicy",
            "username": "dev-bob",
            "resource": "arn:aws:iam::123456789012:user/dev-bob",
            "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
            "message": "Used AKIAIOSFODNN7EXAMPLE",
        },
    )
    assert evt is not None
    assert evt.event_category == "iam"
    assert evt.event_action == "attach_admin_policy"
    assert "AKIAIOSFODNN7EXAMPLE" not in evt.message
