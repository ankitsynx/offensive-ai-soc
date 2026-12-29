"""Storage interfaces for the relational data lake and Qdrant vector store."""

from __future__ import annotations

from typing import Any, Protocol

from ai_soc.schemas import Alert, AuditEntry, Incident, NormalizedEvent


class EventStore(Protocol):
    """Relational store for normalized events, alerts, incidents, and append-only audit entries."""

    def save_event(self, event: NormalizedEvent) -> None: ...
    def list_events(self, limit: int = 100) -> list[NormalizedEvent]: ...
    def save_alert(self, alert: Alert) -> None: ...
    def list_alerts(self) -> list[Alert]: ...
    def save_incident(self, incident: Incident) -> None: ...
    def list_incidents(self) -> list[Incident]: ...
    def append_audit(self, entry: AuditEntry) -> None: ...
    def list_audit(self) -> list[AuditEntry]: ...


class VectorStore(Protocol):
    """Vector index interface (backed by Qdrant in deployment, in-memory fake in CI)."""

    def upsert(
        self,
        doc_id: str,
        vector: list[float],
        payload: dict[str, Any],
    ) -> None: ...

    def search(
        self,
        query_vector: list[float],
        limit: int = 5,
    ) -> list[tuple[str, float, dict[str, Any]]]: ...
