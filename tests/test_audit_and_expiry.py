"""Audit persistence, append-only enforcement and approval expiry."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ai_soc.api import SOCService
from ai_soc.schemas import ActionStatus


def test_audit_survives_restart_and_is_append_only(tmp_path: Path) -> None:
    db = str(tmp_path / "soc.db")
    first = SOCService(db_path=db)
    first.replay_scenario("ssh_bruteforce_scenario.jsonl")
    before = len(first.list_audit())
    first.store.close()

    second = SOCService(db_path=db)
    assert before > 0
    assert len(second.list_audit()) == before
    with pytest.raises(sqlite3.IntegrityError), second.store._conn as conn:
        conn.execute("DELETE FROM audit_log")


def test_stale_approvals_are_denied() -> None:
    service = SOCService()
    service.replay_scenario("ssh_bruteforce_scenario.jsonl")
    pending = service.list_actions(status="pending_approval")
    assert pending

    service.executor.expire_pending(now=datetime.now(tz=UTC) + timedelta(days=1))

    assert not service.list_actions(status="pending_approval")
    with pytest.raises(ValueError):
        service.decide_action(pending[0]["record_id"], approver="late", approved=True)
    record = service.executor._records_by_id[pending[0]["record_id"]]
    assert record.status == ActionStatus.DENIED
    assert any(e["action"] == "approval_expired" for e in service.list_audit())
