"""FastAPI application factory for the offensive-ai-soc Case Management API."""

from __future__ import annotations

from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from ai_soc.api.auth import Principal, load_tokens, role_guard
from ai_soc.api.service import SOCService


class IngestRequest(BaseModel):
    records: list[dict[str, Any]] = Field(min_length=1, max_length=1000)
    source_label: str = "api_ingest"


class ActionDecisionRequest(BaseModel):
    approved: bool
    note: str = ""


class FeedbackRequest(BaseModel):
    label: str
    note: str = ""


def create_app(
    service: SOCService | None = None,
    seed_default: bool = True,
    tokens: dict[str, Principal] | None = None,
) -> FastAPI:
    require = role_guard(load_tokens() if tokens is None else tokens)
    reader = [Depends(require("viewer", "analyst", "approver"))]
    svc = service or SOCService()
    if seed_default and not svc.list_incidents():
        scenarios = svc.list_scenarios()
        if "multi_stage_replay.jsonl" in scenarios:
            svc.replay_scenario("multi_stage_replay.jsonl")

    app = FastAPI(
        title="offensive-ai-soc API",
        version="0.1.0",
        description="Tiered-autonomy AI SOC Case Management & Policy-Gated Response API",
    )
    app.state.soc_service = svc

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:4173",
            "http://127.0.0.1:4173",
        ],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "offensive-ai-soc"}

    @app.get("/api/overview", dependencies=reader)
    def overview() -> dict[str, Any]:
        return svc.overview()

    @app.get("/api/scenarios", dependencies=reader)
    def list_scenarios() -> dict[str, list[str]]:
        return {"scenarios": svc.list_scenarios()}

    @app.post(
        "/api/scenarios/{scenario_name}/replay", dependencies=[Depends(require("approver"))]
    )
    def replay_scenario(scenario_name: str, reset: bool = Query(default=True)) -> dict[str, Any]:
        try:
            return svc.replay_scenario(scenario_name, reset=reset)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/ingest", dependencies=[Depends(require("ingest", "approver"))])
    def ingest(body: IngestRequest) -> dict[str, Any]:
        try:
            return svc.ingest(body.records, source_label=body.source_label)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/incidents", dependencies=reader)
    def list_incidents() -> list[dict[str, Any]]:
        return svc.list_incidents()

    @app.get("/api/incidents/{incident_id}", dependencies=reader)
    def get_incident(incident_id: str) -> dict[str, Any]:
        try:
            return svc.get_incident(incident_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/incidents/{incident_id}/feedback")
    def submit_feedback(
        incident_id: str,
        body: FeedbackRequest,
        who: Principal = Depends(require("analyst", "approver")),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            return svc.record_feedback(
                incident_id,
                label=body.label,
                analyst=who.name,
                note=body.note,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/actions", dependencies=reader)
    def list_actions(status: str | None = Query(default=None)) -> list[dict[str, Any]]:
        return svc.list_actions(status=status)

    @app.post("/api/actions/{record_id}/decision")
    def decide_action(
        record_id: str,
        body: ActionDecisionRequest,
        who: Principal = Depends(require("approver")),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            return svc.decide_action(
                record_id,
                approver=who.name,
                approved=body.approved,
                note=body.note,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/actions/{record_id}/rollback")
    def rollback_action(
        record_id: str,
        who: Principal = Depends(require("analyst", "approver")),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            # Undoing a human-gated action needs the same authority as approving it.
            if who.role != "approver" and svc.action_tier(record_id) in {"T2", "T3"}:
                raise HTTPException(status_code=403, detail="Approver role required")
            return svc.rollback_action(record_id, actor=who.name)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/audit", dependencies=reader)
    def list_audit() -> list[dict[str, Any]]:
        return svc.list_audit()

    @app.get("/api/policy", dependencies=reader)
    def get_policy() -> dict[str, Any]:
        return svc.get_policy()

    @app.get("/api/sandbox", dependencies=reader)
    def get_sandbox() -> dict[str, Any]:
        return svc.get_sandbox_state()

    @app.get("/api/iocs", dependencies=reader)
    def get_iocs() -> dict[str, Any]:
        return svc.get_iocs()

    @app.get("/api/accelerator/drafts", dependencies=reader)
    def list_accelerator_drafts(status: str | None = Query(default=None)) -> list[dict[str, Any]]:
        try:
            return svc.list_accelerator_drafts(status=status)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/accelerator/drafts/{draft_id}/review")
    def review_accelerator_draft(
        draft_id: str,
        body: ActionDecisionRequest,
        who: Principal = Depends(require("approver")),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            return svc.review_accelerator_draft(
                draft_id,
                reviewer=who.name,
                approved=body.approved,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    return app
