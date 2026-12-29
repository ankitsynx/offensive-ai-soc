"""PostgreSQL + pgvector relational data lake adapter.

Requires optional dependency group: `pip install "offensive-ai-soc[postgres]"`.
"""

from __future__ import annotations

from typing import Any

from ai_soc.schemas import Alert, AuditEntry, Incident, NormalizedEvent

POSTGRES_SCHEMA_SQL = """
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    source_connector TEXT NOT NULL,
    event_category TEXT NOT NULL,
    event_action TEXT NOT NULL,
    severity TEXT NOT NULL,
    src_ip TEXT,
    username TEXT,
    hostname TEXT,
    embedding vector(1536),
    body_json JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    body_json JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    body_json JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    entry_id TEXT PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_id TEXT NOT NULL,
    body_json JSONB NOT NULL
);
"""


class PostgresEventStore:
    """PostgreSQL + pgvector implementation of EventStore."""

    def __init__(self, dsn: str) -> None:
        try:
            import psycopg  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "PostgreSQL support requires: pip install 'offensive-ai-soc[postgres]'"
            ) from exc
        self._psycopg = psycopg
        self._dsn = dsn

    def ensure_schema(self) -> None:
        with self._psycopg.connect(self._dsn) as conn, conn.cursor() as cur:
            cur.execute(POSTGRES_SCHEMA_SQL)
            conn.commit()

    def _exec(self, sql: str, params: tuple[Any, ...]) -> None:
        with self._psycopg.connect(self._dsn) as conn, conn.cursor() as cur:
            cur.execute(sql, params)
            conn.commit()

    def save_event(self, event: NormalizedEvent) -> None:
        self._exec(
            """
            INSERT INTO events (
                event_id, timestamp, source_connector, event_category,
                event_action, severity, src_ip, username, hostname, body_json
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
            ON CONFLICT (event_id) DO UPDATE SET body_json = EXCLUDED.body_json
            """,
            (
                event.event_id,
                event.timestamp,
                event.source_connector,
                event.event_category,
                event.event_action,
                event.severity.value,
                event.src_ip,
                event.username,
                event.hostname,
                event.model_dump_json(),
            ),
        )

    def list_events(self, limit: int = 100) -> list[NormalizedEvent]:
        with self._psycopg.connect(self._dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT body_json::text FROM events ORDER BY timestamp ASC LIMIT %s",
                (limit,),
            )
            return [NormalizedEvent.model_validate_json(row[0]) for row in cur.fetchall()]

    def save_alert(self, alert: Alert) -> None:
        self._exec(
            """
            INSERT INTO alerts (alert_id, rule_id, severity, created_at, body_json)
            VALUES (%s, %s, %s, %s, %s::jsonb)
            ON CONFLICT (alert_id) DO UPDATE SET body_json = EXCLUDED.body_json
            """,
            (
                alert.alert_id,
                alert.rule_id,
                alert.severity.value,
                alert.created_at,
                alert.model_dump_json(),
            ),
        )

    def list_alerts(self) -> list[Alert]:
        with self._psycopg.connect(self._dsn) as conn, conn.cursor() as cur:
            cur.execute("SELECT body_json::text FROM alerts ORDER BY created_at ASC")
            return [Alert.model_validate_json(row[0]) for row in cur.fetchall()]

    def save_incident(self, incident: Incident) -> None:
        self._exec(
            """
            INSERT INTO incidents (incident_id, severity, status, created_at, updated_at, body_json)
            VALUES (%s, %s, %s, %s, %s, %s::jsonb)
            ON CONFLICT (incident_id) DO UPDATE SET
                status = EXCLUDED.status,
                updated_at = EXCLUDED.updated_at,
                body_json = EXCLUDED.body_json
            """,
            (
                incident.incident_id,
                incident.severity.value,
                incident.status,
                incident.created_at,
                incident.updated_at,
                incident.model_dump_json(),
            ),
        )

    def list_incidents(self) -> list[Incident]:
        with self._psycopg.connect(self._dsn) as conn, conn.cursor() as cur:
            cur.execute("SELECT body_json::text FROM incidents ORDER BY created_at ASC")
            return [Incident.model_validate_json(row[0]) for row in cur.fetchall()]

    def append_audit(self, entry: AuditEntry) -> None:
        self._exec(
            """
            INSERT INTO audit_log (entry_id, timestamp, actor, action, target_id, body_json)
            VALUES (%s, %s, %s, %s, %s, %s::jsonb)
            """,
            (
                entry.entry_id,
                entry.timestamp,
                entry.actor,
                entry.action,
                entry.target_id,
                entry.model_dump_json(),
            ),
        )

    def list_audit(self) -> list[AuditEntry]:
        with self._psycopg.connect(self._dsn) as conn, conn.cursor() as cur:
            cur.execute("SELECT body_json::text FROM audit_log ORDER BY timestamp ASC")
            return [AuditEntry.model_validate_json(row[0]) for row in cur.fetchall()]
