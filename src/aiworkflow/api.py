"""FastAPI service for aiworkflow (SHOULD tier): run, inspect, approve, and resume workflows."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from aiworkflow import PROVIDER_LABEL, __version__
from aiworkflow.approvals import ApprovalStore
from aiworkflow.checkpoint import CheckpointStore
from aiworkflow.engine import WorkflowEngine
from aiworkflow.graph import parse_workflow_yaml
from aiworkflow.providers import ScriptedPolicyLLM
from aiworkflow.tools import ToolContext, create_default_registry
from aiworkflow.tracing import TraceLogger


class CreateRunRequest(BaseModel):
    workflow_yaml: str = Field(min_length=10)
    initial_data: dict[str, Any] = Field(default_factory=dict)
    seed: int = 42
    auto_approve: bool = False


class ApproveRequest(BaseModel):
    node_id: str = Field(min_length=1)
    approved: bool = True
    decided_by: str = Field(default="api_operator", min_length=1, max_length=64)


def create_app(
    db_path: str | Path | None = None,
    workspace_dir: str | Path | None = None,
    trace_dir: str | Path | None = None,
) -> FastAPI:
    resolved_db = Path(db_path or os.getenv("AIWORKFLOW_DB_PATH", "runs/aiworkflow.db"))
    resolved_ws = Path(workspace_dir or "workspace")
    resolved_ws.mkdir(parents=True, exist_ok=True)
    resolved_traces = Path(trace_dir or resolved_db.parent / "traces")
    cors_env = os.getenv("AIWORKFLOW_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
    allowed_origins = [o.strip() for o in cors_env.split(",") if o.strip()]

    checkpoints = CheckpointStore(resolved_db)
    approvals = ApprovalStore(resolved_db)
    tracer = TraceLogger(resolved_traces)
    registry = create_default_registry()

    app = FastAPI(title="Python AI Agent Workflow API", version=__version__)
    app.state.checkpoints = checkpoints
    app.state.approvals = approvals
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "provider": PROVIDER_LABEL}

    @app.post("/api/runs", status_code=201)
    def create_run(body: CreateRunRequest) -> dict[str, Any]:
        try:
            wf = parse_workflow_yaml(body.workflow_yaml)
        except Exception as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        eng = WorkflowEngine(
            registry=registry,
            checkpoint_store=checkpoints,
            approval_store=approvals,
            trace_logger=tracer,
            provider=ScriptedPolicyLLM(seed=body.seed),
        )
        res = eng.start_run(
            wf,
            initial_data=body.initial_data,
            workflow_yaml=body.workflow_yaml,
            ctx=ToolContext(workspace_dir=resolved_ws),
            auto_approve=body.auto_approve,
        )
        return {
            "provider": PROVIDER_LABEL,
            "run_id": res.state.run_id,
            "status": res.state.status,
            "current_node": res.state.current_node,
            "data": res.state.data,
        }

    @app.get("/api/runs")
    def list_runs() -> dict[str, Any]:
        return {"provider": PROVIDER_LABEL, "runs": checkpoints.list_runs()}

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str) -> dict[str, Any]:
        loaded = checkpoints.load_latest_snapshot(run_id)
        if loaded is None:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")
        state, _ = loaded
        return {"provider": PROVIDER_LABEL, "state": state.model_dump()}

    @app.post("/api/runs/{run_id}/approve")
    def approve_run(run_id: str, body: ApproveRequest) -> dict[str, Any]:
        existing = approvals.get_approval(run_id, body.node_id)
        if existing is None:
            raise HTTPException(
                status_code=404, detail=f"Approval for '{run_id}/{body.node_id}' not found"
            )
        if existing.status != "pending":
            raise HTTPException(
                status_code=409,
                detail=f"Approval already resolved with status '{existing.status}'",
            )
        rec = approvals.decide(
            run_id, body.node_id, approved=body.approved, decided_by=body.decided_by
        )
        assert rec is not None
        return {
            "provider": PROVIDER_LABEL,
            "run_id": run_id,
            "node_id": body.node_id,
            "status": rec.status,
        }

    @app.post("/api/runs/{run_id}/resume")
    def resume_run(run_id: str) -> dict[str, Any]:
        loaded = checkpoints.load_latest_snapshot(run_id)
        if loaded is None:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")
        state, wf_yaml = loaded
        if state.status in ("completed", "denied", "aborted_budget"):
            raise HTTPException(
                status_code=409, detail=f"Run '{run_id}' is already terminal ({state.status})"
            )
        wf = parse_workflow_yaml(wf_yaml)
        eng = WorkflowEngine(
            registry=registry,
            checkpoint_store=checkpoints,
            approval_store=approvals,
            trace_logger=tracer,
            provider=ScriptedPolicyLLM(),
        )
        res = eng.resume_run(wf, run_id, ctx=ToolContext(workspace_dir=resolved_ws))
        return {
            "provider": PROVIDER_LABEL,
            "run_id": res.state.run_id,
            "status": res.state.status,
            "current_node": res.state.current_node,
            "data": res.state.data,
        }

    return app


app = create_app()
