"""FastAPI application factory for the offensive-ai-soc Case Management API."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from ai_soc.api.service import SOCService


class IngestRequest(BaseModel):
    records: list[dict[str, Any]] = Field(min_length=1)
    source_label: str = "api_ingest"


class ActionDecisionRequest(BaseModel):
    approver: str = Field(min_length=1)
    approved: bool
    note: str = ""


class RollbackRequest(BaseModel):
    actor: str = Field(min_length=1)


class FeedbackRequest(BaseModel):
    label: str
    analyst: str = Field(min_length=1)
    note: str = ""


def create_app(
    service: SOCService | None = None,
    seed_default: bool = True,
) -> FastAPI:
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

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        return svc.overview()

    @app.get("/api/scenarios")
    def list_scenarios() -> dict[str, list[str]]:
        return {"scenarios": svc.list_scenarios()}

    @app.post("/api/scenarios/{scenario_name}/replay")
    def replay_scenario(scenario_name: str, reset: bool = Query(default=True)) -> dict[str, Any]:
        try:
            return svc.replay_scenario(scenario_name, reset=reset)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/ingest")
    def ingest(body: IngestRequest) -> dict[str, Any]:
        try:
            return svc.ingest(body.records, source_label=body.source_label)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/incidents")
    def list_incidents() -> list[dict[str, Any]]:
        return svc.list_incidents()

    @app.get("/api/incidents/{incident_id}")
    def get_incident(incident_id: str) -> dict[str, Any]:
        try:
            return svc.get_incident(incident_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/incidents/{incident_id}/feedback")
    def submit_feedback(incident_id: str, body: FeedbackRequest) -> dict[str, Any]:
        try:
            return svc.record_feedback(
                incident_id,
                label=body.label,
                analyst=body.analyst,
                note=body.note,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/actions")
    def list_actions(status: str | None = Query(default=None)) -> list[dict[str, Any]]:
        return svc.list_actions(status=status)

    @app.post("/api/actions/{record_id}/decision")
    def decide_action(record_id: str, body: ActionDecisionRequest) -> dict[str, Any]:
        try:
            return svc.decide_action(
                record_id,
                approver=body.approver,
                approved=body.approved,
                note=body.note,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/actions/{record_id}/rollback")
    def rollback_action(record_id: str, body: RollbackRequest) -> dict[str, Any]:
        try:
            return svc.rollback_action(record_id, actor=body.actor)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/audit")
    def list_audit() -> list[dict[str, Any]]:
        return svc.list_audit()

    @app.get("/api/policy")
    def get_policy() -> dict[str, Any]:
        return svc.get_policy()

    @app.get("/api/sandbox")
    def get_sandbox() -> dict[str, Any]:
        return svc.get_sandbox_state()

    @app.get("/api/iocs")
    def get_iocs() -> dict[str, Any]:
        return svc.get_iocs()

    @app.get("/api/accelerator/drafts")
    def list_accelerator_drafts(status: str | None = Query(default=None)) -> list[dict[str, Any]]:
        try:
            return svc.list_accelerator_drafts(status=status)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/accelerator/drafts/{draft_id}/review")
    def review_accelerator_draft(draft_id: str, body: ActionDecisionRequest) -> dict[str, Any]:
        try:
            return svc.review_accelerator_draft(
                draft_id,
                reviewer=body.approver,
                approved=body.approved,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    return app
