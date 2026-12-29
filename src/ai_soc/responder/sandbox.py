"""Typed, sandboxed response adapters tracking reversible state for safe demos & CI."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ai_soc.reporter import AbuseReportStore


@dataclass
class SandboxState:
    """In-memory mock infrastructure state mutated only by sandbox adapters."""

    blocked_ips: set[str] = field(default_factory=set)
    isolated_hosts: set[str] = field(default_factory=set)
    revoked_sessions: set[str] = field(default_factory=set)
    disabled_accounts: set[str] = field(default_factory=set)
    segmented_subnets: set[str] = field(default_factory=set)
    terminated_resources: set[str] = field(default_factory=set)
    quarantined_messages: set[str] = field(default_factory=set)
    reauth_notifications: list[str] = field(default_factory=list)


class SandboxAdapters:
    """Typed, no-shell mock action handlers matching every registered playbook action."""

    def __init__(
        self,
        state: SandboxState | None = None,
        reporter: AbuseReportStore | None = None,
    ) -> None:
        self.state = state or SandboxState()
        self.reporter = reporter or AbuseReportStore()

    def execute(
        self,
        action: str,
        params: dict[str, Any],
        incident_id: str,
    ) -> dict[str, Any]:
        handler = getattr(self, f"_op_{action.replace('.', '_')}", None)
        if handler is None:
            raise ValueError(f"No sandbox adapter registered for action '{action}'")
        return handler(params, incident_id)

    def _op_firewall_block_ip(self, params: dict[str, Any], incident_id: str) -> dict[str, Any]:
        ip = str(params["ip"])
        self.state.blocked_ips.add(ip)
        return {"blocked_ip": ip, "ttl_minutes": params.get("ttl_minutes", 1440)}

    def _op_firewall_unblock_ip(self, params: dict[str, Any], incident_id: str) -> dict[str, Any]:
        ip = str(params["ip"])
        self.state.blocked_ips.discard(ip)
        return {"unblocked_ip": ip}

    def _op_endpoint_isolate_host(
        self, params: dict[str, Any], incident_id: str
    ) -> dict[str, Any]:
        host = str(params["hostname"])
        self.state.isolated_hosts.add(host)
        return {"isolated_host": host}

    def _op_endpoint_unisolate_host(
        self, params: dict[str, Any], incident_id: str
    ) -> dict[str, Any]:
        host = str(params["hostname"])
        self.state.isolated_hosts.discard(host)
        return {"unisolated_host": host}

    def _op_identity_revoke_sessions(
        self, params: dict[str, Any], incident_id: str
    ) -> dict[str, Any]:
        user = str(params["username"])
        self.state.revoked_sessions.add(user)
        return {"revoked_sessions_for": user}

    def _op_identity_notify_user_reauth(
        self, params: dict[str, Any], incident_id: str
    ) -> dict[str, Any]:
        user = str(params["username"])
        self.state.revoked_sessions.discard(user)
        self.state.reauth_notifications.append(user)
        return {"notified_reauth": user}

    def _op_identity_disable_privileged_account(
        self, params: dict[str, Any], incident_id: str
    ) -> dict[str, Any]:
        user = str(params["username"])
        self.state.disabled_accounts.add(user)
        return {"disabled_account": user}

    def _op_identity_enable_account(
        self, params: dict[str, Any], incident_id: str
    ) -> dict[str, Any]:
        user = str(params["username"])
        self.state.disabled_accounts.discard(user)
        return {"enabled_account": user}

    def _op_network_segment_subnet(
        self, params: dict[str, Any], incident_id: str
    ) -> dict[str, Any]:
        subnet = str(params["subnet"])
        self.state.segmented_subnets.add(subnet)
        return {"segmented_subnet": subnet}

    def _op_network_restore_subnet(
        self, params: dict[str, Any], incident_id: str
    ) -> dict[str, Any]:
        subnet = str(params["subnet"])
        self.state.segmented_subnets.discard(subnet)
        return {"restored_subnet": subnet}

    def _op_cloud_terminate_production_instance(
        self, params: dict[str, Any], incident_id: str
    ) -> dict[str, Any]:
        resource = str(params["resource"])
        self.state.terminated_resources.add(resource)
        return {"terminated_resource": resource}

    def _op_email_quarantine_message(
        self, params: dict[str, Any], incident_id: str
    ) -> dict[str, Any]:
        msg_id = str(params.get("message_id", incident_id))
        self.state.quarantined_messages.add(msg_id)
        return {"quarantined_message": msg_id}

    def _op_reporter_draft_abuse_report(
        self, params: dict[str, Any], incident_id: str
    ) -> dict[str, Any]:
        draft = self.reporter.create_draft(
            src_ip=str(params["src_ip"]),
            incident_id=incident_id,
            evidence_ids=list(params.get("evidence_ids") or []),
        )
        return {"report_id": draft.report_id, "status": draft.status, "src_ip": draft.src_ip}

    def _op_reporter_submit_abuse_report(
        self, params: dict[str, Any], incident_id: str
    ) -> dict[str, Any]:
        report_id = str(params["report_id"])
        report = self.reporter.mark_submitted(report_id)
        return {"report_id": report.report_id, "status": report.status}
