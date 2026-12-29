"""Deterministic YAML detection rule engine with sliding time-window grouping."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from pathlib import Path

import yaml

from ai_soc.schemas import Alert, DetectionRule, EntityRef, Incident, NormalizedEvent, Severity

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


def load_rules(rules_dir: Path) -> list[DetectionRule]:
    """Load all YAML detection rules from a directory."""
    rules: list[DetectionRule] = []
    for path in sorted(rules_dir.glob("*.yaml")):
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        rules.append(DetectionRule.model_validate(data))
    return rules


def _matches_rule(rule: DetectionRule, event: NormalizedEvent) -> bool:
    cond = rule.condition
    if event.event_category != cond.event_category:
        return False
    if event.event_action != cond.event_action:
        return False
    if rule.data_sources and event.source_connector not in rule.data_sources:
        return False
    for key, expected in cond.fields.items():
        if event.field_value(key) != expected:
            return False
    return all(
        event.field_value(key) != excluded for key, excluded in cond.exclude_fields.items()
    )


def _group_key_dict(rule: DetectionRule, event: NormalizedEvent) -> dict[str, str]:
    out: dict[str, str] = {}
    for field in rule.condition.group_by:
        val = event.field_value(field)
        out[field] = str(val) if val is not None else "unknown"
    return out


class DetectionEngine:
    """Evaluates declarative YAML rules against normalized events and groups alerts."""

    def __init__(self, rules: list[DetectionRule]) -> None:
        self.rules = list(rules)

    def evaluate(self, events: list[NormalizedEvent]) -> list[Alert]:
        """Run all rules over a chronologically sorted batch of normalized events."""
        ordered = sorted(events, key=lambda evt: evt.timestamp)
        alerts: list[Alert] = []

        for rule in self.rules:
            buckets: dict[tuple[tuple[str, str], ...], list[NormalizedEvent]] = defaultdict(list)
            for event in ordered:
                if _matches_rule(rule, event):
                    gdict = _group_key_dict(rule, event)
                    buckets[tuple(sorted(gdict.items()))].append(event)

            window = timedelta(seconds=rule.condition.window_seconds)
            for key_tuple, bucket_events in buckets.items():
                i = 0
                while i < len(bucket_events):
                    start_evt = bucket_events[i]
                    win_end = start_evt.timestamp + window
                    window_events = [
                        e
                        for e in bucket_events[i:]
                        if start_evt.timestamp <= e.timestamp <= win_end
                    ]
                    if len(window_events) >= rule.condition.threshold:
                        gdict = dict(key_tuple)
                        alerts.append(
                            Alert(
                                rule_id=rule.id,
                                rule_title=rule.title,
                                severity=rule.severity,
                                first_seen=window_events[0].timestamp,
                                last_seen=window_events[-1].timestamp,
                                match_count=len(window_events),
                                group_key=gdict,
                                event_ids=[e.event_id for e in window_events],
                                mitre=rule.mitre,
                                recommended_playbooks=rule.recommended_playbooks,
                                summary=(
                                    f"{rule.title}: {len(window_events)} matching events "
                                    f"for {gdict}"
                                ),
                            )
                        )
                        i += len(window_events)
                    else:
                        i += 1

        return alerts

    def group_incidents(
        self,
        alerts: list[Alert],
        events: list[NormalizedEvent],
    ) -> list[Incident]:
        """Group alerts sharing an entity (src_ip, username, hostname, resource) into incidents."""
        event_map = {e.event_id: e for e in events}
        incidents: list[Incident] = []
        entity_to_inc: dict[tuple[str, str], Incident] = {}

        for alert in sorted(alerts, key=lambda a: a.first_seen):
            alert_entities: dict[tuple[str, str], EntityRef] = {}
            for eid in alert.event_ids:
                evt = event_map.get(eid)
                if evt is None:
                    continue
                for ref in evt.entities():
                    alert_entities[(ref.kind, ref.value)] = ref

            # Correlate only on high-signal actor/target entities.
            match_keys = [
                k for k in alert_entities if k[0] in {"src_ip", "username", "hostname", "resource"}
            ]
            existing: Incident | None = None
            for k in match_keys:
                if k in entity_to_inc:
                    existing = entity_to_inc[k]
                    break

            if existing is None:
                inc = Incident(
                    title=alert.rule_title,
                    severity=alert.severity,
                    created_at=alert.first_seen,
                    updated_at=alert.last_seen,
                    alert_ids=[alert.alert_id],
                    event_ids=list(alert.event_ids),
                    entities=list(alert_entities.values()),
                    recommended_playbooks=list(alert.recommended_playbooks),
                    summary=alert.summary,
                )
                incidents.append(inc)
                for k in match_keys:
                    entity_to_inc[k] = inc
            else:
                existing.alert_ids.append(alert.alert_id)
                for eid in alert.event_ids:
                    if eid not in existing.event_ids:
                        existing.event_ids.append(eid)
                for pb in alert.recommended_playbooks:
                    if pb not in existing.recommended_playbooks:
                        existing.recommended_playbooks.append(pb)
                if _SEVERITY_RANK[alert.severity] > _SEVERITY_RANK[existing.severity]:
                    existing.severity = alert.severity
                if alert.last_seen > existing.updated_at:
                    existing.updated_at = alert.last_seen
                existing_keys = {(e.kind, e.value) for e in existing.entities}
                for k, ref in alert_entities.items():
                    if k not in existing_keys:
                        existing.entities.append(ref)
                existing.summary = f"{len(existing.alert_ids)} correlated alerts"
                for k in match_keys:
                    entity_to_inc[k] = existing

        return incidents
