"""Core OCSF-aligned Pydantic v2 data models for offensive-ai-soc."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


def _utc_now() -> datetime:
    return datetime.now(tz=UTC)


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid4().hex[:12]}"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AutonomyTier(StrEnum):
    T0 = "T0"
    T1 = "T1"
    T2 = "T2"
    T3 = "T3"


class EntityRef(BaseModel):
    """Typed entity extracted from telemetry (IP, host, user, resource)."""

    kind: str
    value: str


class NormalizedEvent(BaseModel):
    """Vendor-neutral OCSF-lite event produced by collector/normalizer agents."""

    event_id: str = Field(default_factory=lambda: _new_id("evt"))
    timestamp: datetime = Field(default_factory=_utc_now)
    source_connector: str
    event_category: str
    event_action: str
    outcome: str = "unknown"
    severity: Severity = Severity.LOW
    src_ip: str | None = None
    dst_ip: str | None = None
    username: str | None = None
    hostname: str | None = None
    resource: str | None = None
    subnet: str | None = None
    message: str = ""
    context_summary: str = ""
    raw_digest: str
    attributes: dict[str, Any] = Field(default_factory=dict)

    def entities(self) -> list[EntityRef]:
        refs: list[EntityRef] = []
        for kind, val in (
            ("src_ip", self.src_ip),
            ("dst_ip", self.dst_ip),
            ("username", self.username),
            ("hostname", self.hostname),
            ("resource", self.resource),
            ("subnet", self.subnet),
        ):
            if val:
                refs.append(EntityRef(kind=kind, value=val))
        return refs

    def field_value(self, key: str) -> Any:
        if hasattr(self, key) and key != "attributes":
            return getattr(self, key)
        return self.attributes.get(key)


class MitreMapping(BaseModel):
    tactic: str
    technique_id: str
    technique_name: str


class RuleCondition(BaseModel):
    event_category: str
    event_action: str
    fields: dict[str, Any] = Field(default_factory=dict)
    exclude_fields: dict[str, Any] = Field(default_factory=dict)
    group_by: list[str] = Field(default_factory=list)
    threshold: int = Field(ge=1)
    window_seconds: int = Field(ge=1)


class DetectionRule(BaseModel):
    id: str
    title: str
    status: str = "experimental"
    severity: Severity
    description: str
    author: str | None = None
    mitre: list[MitreMapping]
    data_sources: list[str]
    condition: RuleCondition
    false_positives: list[str]
    recommended_playbooks: list[str] = Field(default_factory=list)
    test_evidence: dict[str, Any] = Field(default_factory=dict)


class Alert(BaseModel):
    """Alert emitted when a detection rule crosses its threshold."""

    alert_id: str = Field(default_factory=lambda: _new_id("alrt"))
    rule_id: str
    rule_title: str
    severity: Severity
    created_at: datetime = Field(default_factory=_utc_now)
    first_seen: datetime
    last_seen: datetime
    match_count: int
    group_key: dict[str, str] = Field(default_factory=dict)
    event_ids: list[str]
    mitre: list[MitreMapping] = Field(default_factory=list)
    recommended_playbooks: list[str] = Field(default_factory=list)
    summary: str = ""


class Incident(BaseModel):
    """Correlated incident grouping one or more alerts for review/response."""

    incident_id: str = Field(default_factory=lambda: _new_id("inc"))
    title: str
    severity: Severity
    status: str = "new"
    created_at: datetime = Field(default_factory=_utc_now)
    updated_at: datetime = Field(default_factory=_utc_now)
    alert_ids: list[str] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list)
    entities: list[EntityRef] = Field(default_factory=list)
    recommended_playbooks: list[str] = Field(default_factory=list)
    summary: str = ""


class AuditEntry(BaseModel):
    """Append-only record of ingestion, detection, policy, or response actions."""

    entry_id: str = Field(default_factory=lambda: _new_id("aud"))
    timestamp: datetime = Field(default_factory=_utc_now)
    actor: str
    action: str
    target_id: str
    details: dict[str, Any] = Field(default_factory=dict)
