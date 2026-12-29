"""Passive abuse report drafting and IOC feed export (strictly defensive, no hack-back)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class AbuseReportDraft(BaseModel):
    """Structured report prepared for an ISP, hosting provider, or CERT."""

    report_id: str = Field(default_factory=lambda: f"rep-{uuid4().hex[:12]}")
    created_at: datetime = Field(default_factory=lambda: datetime.now(tz=UTC))
    src_ip: str
    incident_id: str
    evidence_ids: list[str] = Field(default_factory=list)
    summary: str
    status: str = "draft"


class AbuseReportStore:
    """In-memory store holding passive abuse report drafts and approved submissions."""

    def __init__(self) -> None:
        self.reports: dict[str, AbuseReportDraft] = {}

    def create_draft(
        self,
        src_ip: str,
        incident_id: str,
        evidence_ids: list[str] | None = None,
        summary: str | None = None,
    ) -> AbuseReportDraft:
        report = AbuseReportDraft(
            src_ip=src_ip,
            incident_id=incident_id,
            evidence_ids=list(evidence_ids or []),
            summary=(
                summary
                or f"Automated defensive abuse report draft for source IP {src_ip} "
                f"(incident {incident_id})."
            ),
        )
        self.reports[report.report_id] = report
        return report

    def mark_submitted(self, report_id: str) -> AbuseReportDraft:
        if report_id not in self.reports:
            raise KeyError(f"Unknown abuse report '{report_id}'")
        report = self.reports[report_id]
        report.status = "submitted_sandbox"
        return report

    def export_ioc_bundle(self) -> dict[str, Any]:
        """Export a minimal STIX-like indicator bundle from drafted/submitted reports."""
        return {
            "type": "bundle",
            "spec_version": "2.1",
            "generated_at": datetime.now(tz=UTC).isoformat(),
            "indicators": [
                {
                    "type": "indicator",
                    "id": f"indicator--{r.report_id}",
                    "pattern_type": "stix",
                    "pattern": f"[ipv4-addr:value = '{r.src_ip}']",
                    "description": r.summary,
                    "status": r.status,
                }
                for r in self.reports.values()
            ],
        }
