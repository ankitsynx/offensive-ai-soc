"""Zero-infra SQLite event store and in-memory vector store for local dev & CI tests."""

from __future__ import annotations

import math
import sqlite3
import threading
from pathlib import Path
from typing import Any

from ai_soc.schemas import Alert, AuditEntry, Incident, NormalizedEvent


class SQLiteEventStore:
    """Thread-safe lightweight SQLite implementation matching the EventStore protocol."""

    def __init__(self, path: str | Path = ":memory:") -> None:
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source_connector TEXT NOT NULL,
                    event_category TEXT NOT NULL,
                    event_action TEXT NOT NULL,
                    body_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    rule_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    body_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    body_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_log (
                    entry_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    body_json TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
                BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
                CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
                BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
                """
            )

    def save_event(self, event: NormalizedEvent) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO events VALUES (?, ?, ?, ?, ?, ?)",
                (
                    event.event_id,
                    event.timestamp.isoformat(),
                    event.source_connector,
                    event.event_category,
                    event.event_action,
                    event.model_dump_json(),
                ),
            )

    def list_events(self, limit: int = 100) -> list[NormalizedEvent]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT body_json FROM events ORDER BY timestamp ASC LIMIT ?",
                (limit,),
            ).fetchall()
        return [NormalizedEvent.model_validate_json(row[0]) for row in rows]

    def save_alert(self, alert: Alert) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO alerts VALUES (?, ?, ?, ?, ?)",
                (
                    alert.alert_id,
                    alert.rule_id,
                    alert.severity.value,
                    alert.created_at.isoformat(),
                    alert.model_dump_json(),
                ),
            )

    def list_alerts(self) -> list[Alert]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT body_json FROM alerts ORDER BY created_at ASC"
            ).fetchall()
        return [Alert.model_validate_json(row[0]) for row in rows]

    def save_incident(self, incident: Incident) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO incidents VALUES (?, ?, ?, ?, ?)",
                (
                    incident.incident_id,
                    incident.severity.value,
                    incident.status,
                    incident.created_at.isoformat(),
                    incident.model_dump_json(),
                ),
            )

    def list_incidents(self) -> list[Incident]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT body_json FROM incidents ORDER BY created_at ASC"
            ).fetchall()
        return [Incident.model_validate_json(row[0]) for row in rows]

    def append_audit(self, entry: AuditEntry) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO audit_log VALUES (?, ?, ?, ?, ?)",
                (
                    entry.entry_id,
                    entry.timestamp.isoformat(),
                    entry.actor,
                    entry.action,
                    entry.model_dump_json(),
                ),
            )

    def list_audit(self) -> list[AuditEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT body_json FROM audit_log ORDER BY timestamp ASC"
            ).fetchall()
        return [AuditEntry.model_validate_json(row[0]) for row in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class InMemoryVectorStore:
    """Cosine-similarity vector store fake mirroring Qdrant's interface for CI tests."""

    def __init__(self) -> None:
        self._items: dict[str, tuple[list[float], dict[str, Any]]] = {}

    def upsert(self, doc_id: str, vector: list[float], payload: dict[str, Any]) -> None:
        self._items[doc_id] = (list(vector), dict(payload))

    def search(
        self,
        query_vector: list[float],
        limit: int = 5,
    ) -> list[tuple[str, float, dict[str, Any]]]:
        q_norm = math.sqrt(sum(x * x for x in query_vector))
        if q_norm == 0:
            return []
        scored: list[tuple[str, float, dict[str, Any]]] = []
        for doc_id, (vec, payload) in self._items.items():
            if len(vec) != len(query_vector):
                continue
            v_norm = math.sqrt(sum(x * x for x in vec))
            if v_norm == 0:
                continue
            score = sum(a * b for a, b in zip(query_vector, vec, strict=True)) / (q_norm * v_norm)
            scored.append((doc_id, score, dict(payload)))
        scored.sort(key=lambda item: item[1], reverse=True)
        return scored[:limit]
