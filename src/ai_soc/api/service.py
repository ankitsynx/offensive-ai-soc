"""Application service orchestrating the full Phase 1-3 SOC pipeline for FastAPI."""

from __future__ import annotations

import json
import os
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from ai_soc.accelerator import DraftStatus, ResponseAccelerator
from ai_soc.collector import CollectorPipeline
from ai_soc.detector import DetectionEngine, load_rules
from ai_soc.policy import ACTION_TIER_FLOORS, OwnedAssets, PolicyGate
from ai_soc.reporter import AbuseReportStore
from ai_soc.responder import ResponseExecutor, SandboxAdapters, SandboxState, load_playbooks
from ai_soc.schemas import (
    ActionRecord,
    ActionStatus,
    Alert,
    AuditEntry,
    Incident,
    NormalizedEvent,
)
from ai_soc.storage import InMemoryVectorStore, SQLiteEventStore
from ai_soc.supreme_agent import (
    HashingEmbedder,
    SupremeAgent,
    SupremeAgentBrief,
    build_llm_provider,
)

DEFAULT_ROOT = Path(os.getenv("AI_SOC_CONTENT_DIR") or Path(__file__).resolve().parents[3])


class AnalystFeedback(BaseModel):
    incident_id: str
    label: str
    note: str = ""
    analyst: str
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(tz=UTC))


class SOCService:
    """In-process stateful backend coordinating collector, detector, agent, policy, and sandbox."""

    def __init__(
        self,
        root_dir: Path | None = None,
        db_path: str | None = None,
        llm_provider: str | None = None,
        dry_run: bool = True,
    ) -> None:
        self.root_dir = root_dir or DEFAULT_ROOT
        self.rules_dir = self.root_dir / "detections" / "rules"
        self.playbooks_dir = self.root_dir / "playbooks" / "flows"
        self.assets_path = self.root_dir / "config" / "owned_assets.yaml"
        self.sample_dir = self.root_dir / "sample_data"
        self.dry_run = dry_run
        self.db_path = db_path or os.getenv("AI_SOC_DB_PATH") or ":memory:"
        self.llm_provider = llm_provider
        self._reset_state()

    def _reset_state(self) -> None:
        if hasattr(self, "store"):
            self.store.close()
        self.store = SQLiteEventStore(self.db_path)
        self.vector_store = InMemoryVectorStore()
        self.embedder = HashingEmbedder()
        self.pipeline = CollectorPipeline()
        self.rules = load_rules(self.rules_dir)
        self.engine = DetectionEngine(self.rules)
        self.playbooks = load_playbooks(self.playbooks_dir)
        self.owned_assets = OwnedAssets.from_yaml(self.assets_path)
        self.policy_gate = PolicyGate(self.owned_assets)
        self.reporter = AbuseReportStore()
        self.sandbox_state = SandboxState()
        self.adapters = SandboxAdapters(state=self.sandbox_state, reporter=self.reporter)
        self.executor = ResponseExecutor(
            policy_gate=self.policy_gate,
            adapters=self.adapters,
            store=self.store,
            dry_run=self.dry_run,
        )
        self.agent = SupremeAgent(
            llm=build_llm_provider(self.llm_provider),
            vector_store=self.vector_store,
            embedder=self.embedder,
            event_store=self.store,
        )
        self._events: dict[str, NormalizedEvent] = {}
        self._alerts: dict[str, Alert] = {}
        self._incidents: dict[str, Incident] = {}
        self._briefs: dict[str, SupremeAgentBrief] = {}
        self._feedback: dict[str, list[AnalystFeedback]] = {}
        self.accelerator = ResponseAccelerator()
        self._dropped_noise = 0
        self._raw_records = 0

    def list_scenarios(self) -> list[str]:
        if not self.sample_dir.is_dir():
            return []
        return sorted(p.name for p in self.sample_dir.glob("*.jsonl"))

    def replay_scenario(self, scenario_name: str, reset: bool = True) -> dict[str, Any]:
        if "/" in scenario_name or "\\" in scenario_name or ".." in scenario_name:
            raise ValueError("Invalid scenario filename")
        path = self.sample_dir / scenario_name
        if not path.is_file():
            raise FileNotFoundError(f"Scenario '{scenario_name}' not found")
        if reset:
            self._reset_state()

        raw_records: list[dict[str, Any]] = []
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped:
                    raw_records.append(json.loads(stripped))
        return self.ingest(raw_records, source_label=scenario_name)

    def ingest(
        self,
        raw_records: list[dict[str, Any]],
        source_label: str = "api_ingest",
    ) -> dict[str, Any]:
        events = self.pipeline.normalize_batch(raw_records)
        dropped = len(raw_records) - len(events)
        self._raw_records += len(raw_records)
        self._dropped_noise += dropped

        for evt in events:
            self._events[evt.event_id] = evt
            self.store.save_event(evt)

        alerts = self.engine.evaluate(events)
        for alert in alerts:
            self._alerts[alert.alert_id] = alert
            self.store.save_alert(alert)
            self.store.append_audit(
                AuditEntry(
                    actor="detector",
                    action="alert_emitted",
                    target_id=alert.alert_id,
                    details={
                        "rule_id": alert.rule_id,
                        "severity": alert.severity.value,
                        "source": source_label,
                    },
                )
            )

        incidents = self.engine.group_incidents(alerts, events)
        allowed_pbs = set(self.playbooks)
        new_actions: list[ActionRecord] = []
        new_briefs: list[SupremeAgentBrief] = []

        for inc in incidents:
            brief = self.agent.analyze_incident(
                incident=inc,
                alerts=alerts,
                events=events,
                allowed_playbooks=allowed_pbs,
            )
            self._briefs[inc.incident_id] = brief
            new_briefs.append(brief)
            if brief.recommended_playbooks:
                inc.recommended_playbooks = list(brief.recommended_playbooks)

            self._incidents[inc.incident_id] = inc
            self.store.save_incident(inc)
            self.store.append_audit(
                AuditEntry(
                    actor="detector",
                    action="incident_created",
                    target_id=inc.incident_id,
                    details={
                        "severity": inc.severity.value,
                        "alert_count": len(inc.alert_ids),
                        "recommended_playbooks": inc.recommended_playbooks,
                    },
                )
            )

            inc_actions: list[ActionRecord] = []
            for pb_id in inc.recommended_playbooks:
                pb = self.playbooks.get(pb_id)
                if pb is None:
                    continue
                inc_actions.extend(self.executor.run_playbook(pb, inc))
            new_actions.extend(inc_actions)

            if any(a.status == ActionStatus.PENDING_APPROVAL for a in inc_actions):
                inc.status = "awaiting_approval"
            elif any(
                a.status in {ActionStatus.SIMULATED, ActionStatus.EXECUTED}
                for a in inc_actions
            ):
                inc.status = "contained"
            inc.updated_at = datetime.now(tz=UTC)
            self.store.save_incident(inc)

        return {
            "source": source_label,
            "raw_records": len(raw_records),
            "normalized_events": len(events),
            "dropped_noise": dropped,
            "alerts_emitted": len(alerts),
            "incidents_created": len(incidents),
            "briefs_generated": len(new_briefs),
            "actions_evaluated": len(new_actions),
        }

    def overview(self) -> dict[str, Any]:
        actions = self.executor.list_records()
        pending = sum(1 for a in actions if a.status == ActionStatus.PENDING_APPROVAL)
        simulated = sum(
            1 for a in actions if a.status in {ActionStatus.SIMULATED, ActionStatus.EXECUTED}
        )
        rolled_back = sum(1 for a in actions if a.status == ActionStatus.ROLLED_BACK)
        denied = sum(1 for a in actions if a.status == ActionStatus.DENIED)
        return {
            "raw_records": self._raw_records,
            "normalized_events": len(self._events),
            "dropped_noise": self._dropped_noise,
            "alerts": len(self._alerts),
            "incidents": len(self._incidents),
            "pending_approvals": pending,
            "executed_or_simulated": simulated,
            "rolled_back": rolled_back,
            "denied_actions": denied,
            "audit_entries": len(self.store.list_audit()),
            "abuse_reports": len(self.reporter.reports),
            "dry_run": self.dry_run,
            "llm_provider": self.agent.llm.name,
            "scenarios": self.list_scenarios(),
        }

    def list_incidents(self) -> list[dict[str, Any]]:
        actions = self.executor.list_records()
        items: list[dict[str, Any]] = []
        for inc in sorted(self._incidents.values(), key=lambda i: i.updated_at, reverse=True):
            brief = self._briefs.get(inc.incident_id)
            inc_actions = [a for a in actions if a.request.incident_id == inc.incident_id]
            items.append(
                {
                    **inc.model_dump(mode="json"),
                    "display_title": brief.title if brief else inc.title,
                    "blast_radius": brief.blast_radius if brief else "unknown",
                    "blast_radius_score": brief.blast_radius_score if brief else 0,
                    "confidence": brief.confidence if brief else None,
                    "pending_approvals": sum(
                        1 for a in inc_actions if a.status == ActionStatus.PENDING_APPROVAL
                    ),
                    "action_count": len(inc_actions),
                    "feedback_count": len(self._feedback.get(inc.incident_id, [])),
                }
            )
        return items

    def get_incident(self, incident_id: str) -> dict[str, Any]:
        inc = self._incidents.get(incident_id)
        if inc is None:
            raise KeyError(f"Incident '{incident_id}' not found")
        brief = self._briefs.get(incident_id)
        inc_alerts = [
            self._alerts[aid].model_dump(mode="json")
            for aid in inc.alert_ids
            if aid in self._alerts
        ]
        inc_events = [
            self._events[eid].model_dump(mode="json")
            for eid in inc.event_ids
            if eid in self._events
        ]
        inc_actions = [
            a.model_dump(mode="json")
            for a in self.executor.list_records()
            if a.request.incident_id == incident_id
        ]
        return {
            "incident": inc.model_dump(mode="json"),
            "brief": brief.model_dump(mode="json") if brief else None,
            "alerts": inc_alerts,
            "events": inc_events,
            "actions": inc_actions,
            "feedback": [f.model_dump(mode="json") for f in self._feedback.get(incident_id, [])],
        }

    def record_feedback(
        self,
        incident_id: str,
        label: str,
        analyst: str,
        note: str = "",
    ) -> dict[str, Any]:
        if incident_id not in self._incidents:
            raise KeyError(f"Incident '{incident_id}' not found")
        if label not in {"true_positive", "false_positive", "benign_test"}:
            raise ValueError("label must be one of: true_positive, false_positive, benign_test")
        if not analyst.strip():
            raise ValueError("analyst identity is required")

        entry = AnalystFeedback(
            incident_id=incident_id,
            label=label,
            note=note,
            analyst=analyst.strip(),
        )
        self._feedback.setdefault(incident_id, []).append(entry)
        inc = self._incidents[incident_id]
        inc_alerts = [self._alerts[aid] for aid in inc.alert_ids if aid in self._alerts]
        drafts = self.accelerator.propose_from_feedback(
            incident=inc,
            alerts=inc_alerts,
            feedback_label=label,
            analyst=entry.analyst,
            note=note,
        )
        self.store.append_audit(
            AuditEntry(
                actor=entry.analyst,
                action="analyst_feedback",
                target_id=incident_id,
                details={
                    "label": label,
                    "note": note,
                    "drafts_proposed": [d.draft_id for d in drafts],
                },
            )
        )
        return {
            **entry.model_dump(mode="json"),
            "drafts_proposed": [d.model_dump(mode="json") for d in drafts],
        }

    def list_accelerator_drafts(self, status: str | None = None) -> list[dict[str, Any]]:
        parsed_status = DraftStatus(status) if status else None
        return [d.model_dump(mode="json") for d in self.accelerator.list_drafts(parsed_status)]

    def review_accelerator_draft(
        self,
        draft_id: str,
        reviewer: str,
        approved: bool,
    ) -> dict[str, Any]:
        draft = self.accelerator.review_draft(draft_id, reviewer=reviewer, approved=approved)
        self.store.append_audit(
            AuditEntry(
                actor=reviewer,
                action=f"accelerator_draft_{draft.status.value}",
                target_id=draft.draft_id,
                details={"target_id": draft.target_id, "target_type": draft.target_type},
            )
        )
        return draft.model_dump(mode="json")

    def list_actions(self, status: str | None = None) -> list[dict[str, Any]]:
        records = self.executor.list_records()
        if status:
            records = [r for r in records if r.status.value == status]
        return [r.model_dump(mode="json") for r in records]

    def decide_action(
        self,
        record_id: str,
        approver: str,
        approved: bool,
        note: str = "",
    ) -> dict[str, Any]:
        record = self.executor.approve(record_id, approver=approver, approved=approved, note=note)
        inc = self._incidents.get(record.request.incident_id)
        if inc is not None:
            still_pending = any(
                a.status == ActionStatus.PENDING_APPROVAL
                for a in self.executor.list_records()
                if a.request.incident_id == inc.incident_id
            )
            if not still_pending and inc.status == "awaiting_approval":
                inc.status = "contained"
                inc.updated_at = datetime.now(tz=UTC)
                self.store.save_incident(inc)
        return record.model_dump(mode="json")

    def action_tier(self, record_id: str) -> str:
        for record in self.executor.list_records():
            if record.record_id == record_id:
                return record.decision.effective_tier.value
        raise KeyError(f"Action '{record_id}' not found")

    def rollback_action(self, record_id: str, actor: str) -> dict[str, Any]:
        if not actor.strip():
            raise ValueError("actor identity is required")
        record = self.executor.rollback(record_id, actor=actor.strip())
        return record.model_dump(mode="json")

    def list_audit(self) -> list[dict[str, Any]]:
        return [e.model_dump(mode="json") for e in reversed(self.store.list_audit())]

    def get_policy(self) -> dict[str, Any]:
        return {
            "tier_floors": {k: v.value for k, v in sorted(ACTION_TIER_FLOORS.items())},
            "rate_limit": {
                "max_actions_per_window": self.policy_gate.config.max_actions_per_window,
                "rate_window_seconds": self.policy_gate.config.rate_window_seconds,
            },
            "owned_assets": {
                "organization": self.owned_assets.organization,
                "owned_hosts": sorted(self.owned_assets.owned_hosts),
                "owned_subnets": sorted(self.owned_assets.owned_subnets),
                "owned_identities": sorted(self.owned_assets.owned_identities),
                "owned_cloud_prefixes": sorted(self.owned_assets.owned_cloud_prefixes),
                "owned_email_domains": sorted(self.owned_assets.owned_email_domains),
            },
        }

    def get_sandbox_state(self) -> dict[str, Any]:
        raw = asdict(self.sandbox_state)
        return {
            key: sorted(val) if isinstance(val, set) else list(val)
            for key, val in raw.items()
        }

    def get_iocs(self) -> dict[str, Any]:
        return self.reporter.export_ioc_bundle()

    def close(self) -> None:
        self.store.close()
