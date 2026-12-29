"""Lightweight collector & normalizer pipeline producing OCSF-lite events."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from ai_soc.collector.redactor import redact_mapping, redact_text
from ai_soc.schemas import NormalizedEvent, Severity

NormalizerFn = Callable[[dict[str, Any]], NormalizedEvent | None]

_BENIGN_SSH_ACTIONS = frozenset({"keepalive", "healthcheck_ok"})


def _digest(raw: dict[str, Any]) -> str:
    payload = json.dumps(raw, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return datetime.now(tz=UTC)


def _summarize(event_category: str, event_action: str, **fields: Any) -> str:
    parts = [f"{event_category}:{event_action}"]
    for key, val in fields.items():
        if val:
            parts.append(f"{key}={val}")
    return " ".join(parts)


def normalize_ssh_auth(raw: dict[str, Any]) -> NormalizedEvent | None:
    action = str(raw.get("event_action") or raw.get("action") or "unknown").lower()
    if action in _BENIGN_SSH_ACTIONS:
        return None
    status = str(raw.get("outcome") or raw.get("status") or "").lower()
    if action in {"failed_password", "invalid_user", "login_failed"}:
        action = "login_failed"
        outcome = "failure"
        severity = Severity.MEDIUM
    elif action in {"accepted_password", "accepted_publickey", "login_success"}:
        action = "login_success"
        outcome = "success"
        severity = Severity.LOW
    else:
        outcome = status or "unknown"
        severity = Severity.LOW

    redacted = redact_mapping(raw)
    src_ip = redacted.get("src_ip") or redacted.get("source_ip")
    username = redacted.get("username") or redacted.get("user")
    hostname = redacted.get("hostname") or redacted.get("host")
    message = redact_text(str(redacted.get("message", "")))

    return NormalizedEvent(
        timestamp=_parse_timestamp(redacted.get("timestamp")),
        source_connector="ssh_auth",
        event_category="authentication",
        event_action=action,
        outcome=outcome,
        severity=severity,
        src_ip=src_ip,
        dst_ip=redacted.get("dst_ip"),
        username=username,
        hostname=hostname,
        subnet=redacted.get("subnet"),
        message=message,
        context_summary=_summarize(
            "authentication",
            action,
            outcome=outcome,
            user=username,
            src_ip=src_ip,
            host=hostname,
        ),
        raw_digest=_digest(raw),
        attributes={
            k: v
            for k, v in redacted.items()
            if k
            not in {
                "timestamp",
                "message",
                "src_ip",
                "source_ip",
                "dst_ip",
                "username",
                "user",
            }
        },
    )


def normalize_cloud_audit(raw: dict[str, Any]) -> NormalizedEvent | None:
    raw_action = str(raw.get("event_name") or raw.get("event_action") or "unknown")
    action_map = {
        "AttachUserPolicy": "attach_admin_policy"
        if "AdministratorAccess" in str(raw.get("policy_arn", ""))
        else "attach_policy",
        "AttachRolePolicy": "attach_admin_policy"
        if "AdministratorAccess" in str(raw.get("policy_arn", ""))
        else "attach_policy",
        "attach_admin_policy": "attach_admin_policy",
    }
    action = action_map.get(raw_action, raw_action.lower())
    outcome = "failure" if raw.get("error_code") else str(raw.get("outcome", "success")).lower()
    severity = Severity.CRITICAL if action == "attach_admin_policy" else Severity.LOW

    redacted = redact_mapping(raw)
    username = redacted.get("username") or redacted.get("actor")
    resource = redacted.get("resource") or redacted.get("target_arn")
    src_ip = redacted.get("src_ip") or redacted.get("source_ip")
    message = redact_text(str(redacted.get("message", f"{raw_action} on {resource or 'cloud'}")))

    return NormalizedEvent(
        timestamp=_parse_timestamp(redacted.get("timestamp")),
        source_connector="cloud_audit",
        event_category="iam",
        event_action=action,
        outcome=outcome,
        severity=severity,
        src_ip=src_ip,
        username=username,
        hostname=redacted.get("hostname"),
        resource=resource,
        message=message,
        context_summary=_summarize(
            "iam",
            action,
            outcome=outcome,
            user=username,
            resource=resource,
            src_ip=src_ip,
        ),
        raw_digest=_digest(raw),
        attributes={
            k: v
            for k, v in redacted.items()
            if k not in {"timestamp", "message", "src_ip", "source_ip", "username", "actor"}
        },
    )


def normalize_canary_honeytoken(raw: dict[str, Any]) -> NormalizedEvent | None:
    redacted = redact_mapping(raw)
    src_ip = redacted.get("src_ip") or redacted.get("source_ip")
    resource = redacted.get("resource") or redacted.get("canary_id")
    username = redacted.get("username") or redacted.get("decoy_user")
    hostname = redacted.get("hostname")
    subnet = redacted.get("subnet")
    message = redact_text(str(redacted.get("message", f"Canary triggered: {resource}")))

    return NormalizedEvent(
        timestamp=_parse_timestamp(redacted.get("timestamp")),
        source_connector="canary_honeytoken",
        event_category="deception",
        event_action="canary_triggered",
        outcome="success",
        severity=Severity.CRITICAL,
        src_ip=src_ip,
        username=username,
        hostname=hostname,
        resource=resource,
        subnet=subnet,
        message=message,
        context_summary=_summarize(
            "deception",
            "canary_triggered",
            resource=resource,
            src_ip=src_ip,
            host=hostname,
        ),
        raw_digest=_digest(raw),
        attributes={
            k: v
            for k, v in redacted.items()
            if k not in {"timestamp", "message", "src_ip", "source_ip", "resource", "canary_id"}
        },
    )


DEFAULT_NORMALIZERS: dict[str, NormalizerFn] = {
    "ssh_auth": normalize_ssh_auth,
    "cloud_audit": normalize_cloud_audit,
    "canary_honeytoken": normalize_canary_honeytoken,
}


class CollectorPipeline:
    """Dispatches raw records to connector normalizers and drops benign noise."""

    def __init__(self, normalizers: dict[str, NormalizerFn] | None = None) -> None:
        self._normalizers = dict(normalizers or DEFAULT_NORMALIZERS)

    def normalize(self, connector: str, raw: dict[str, Any]) -> NormalizedEvent | None:
        fn = self._normalizers.get(connector)
        if fn is None:
            raise ValueError(f"Unknown connector '{connector}'")
        return fn(raw)

    def normalize_batch(self, records: list[dict[str, Any]]) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        for record in records:
            connector = record.get("connector") or record.get("source_connector")
            if not isinstance(connector, str):
                raise ValueError("Each raw record must include a string 'connector' field")
            event = self.normalize(connector, record)
            if event is not None:
                events.append(event)
        return events
