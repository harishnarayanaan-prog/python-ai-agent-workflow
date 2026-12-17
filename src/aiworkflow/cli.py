"""Typer CLI for aiworkflow: run, resume, approve, deny, trace, list, eval."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from aiworkflow import PROVIDER_LABEL
from aiworkflow.approvals import ApprovalStore
from aiworkflow.checkpoint import CheckpointStore
from aiworkflow.engine import WorkflowEngine
from aiworkflow.eval import run_ablation, run_evaluation
from aiworkflow.graph import load_workflow_yaml
from aiworkflow.providers import ScriptedPolicyLLM
from aiworkflow.tools import ToolContext, create_default_registry
from aiworkflow.tracing import TraceLogger

app = typer.Typer(
    name="aiworkflow",
    help=f"Explicit state-graph AI-agent workflow CLI ({PROVIDER_LABEL}).",
    no_args_is_help=True,
)


def _build_engine(db_path: Path, trace_dir: Path) -> WorkflowEngine:
    return WorkflowEngine(
        registry=create_default_registry(),
        checkpoint_store=CheckpointStore(db_path),
        approval_store=ApprovalStore(db_path),
        trace_logger=TraceLogger(trace_dir),
        provider=ScriptedPolicyLLM(),
    )


@app.command()
def run(
    workflow_file: Path = typer.Argument(..., exists=True, readable=True),
    input_json: str = typer.Option("{}", "--input", help="Initial JSON state data"),
    db_path: Path = typer.Option(Path("runs/aiworkflow.db")),
    workspace: Path = typer.Option(Path("workspace")),
    sql_db: Path | None = typer.Option(None),
    auto_approve: bool = typer.Option(False),
) -> None:
    """Run a YAML workflow from its entry node."""
    workspace.mkdir(parents=True, exist_ok=True)
    wf_yaml = workflow_file.read_text(encoding="utf-8")
    wf = load_workflow_yaml(workflow_file)
    eng = _build_engine(db_path, db_path.parent / "traces")
    res = eng.start_run(
        wf,
        initial_data=json.loads(input_json),
        workflow_yaml=wf_yaml,
        ctx=ToolContext(workspace_dir=workspace, sql_db_path=sql_db),
        auto_approve=auto_approve,
    )
    typer.echo(
        json.dumps(
            {
                "provider": PROVIDER_LABEL,
                "run_id": res.state.run_id,
                "status": res.state.status,
                "current_node": res.state.current_node,
                "data": res.state.data,
            },
            indent=2,
        )
    )


@app.command()
def resume(
    run_id: str = typer.Argument(...),
    workflow_file: Path = typer.Argument(..., exists=True, readable=True),
    db_path: Path = typer.Option(Path("runs/aiworkflow.db")),
    workspace: Path = typer.Option(Path("workspace")),
    sql_db: Path | None = typer.Option(None),
) -> None:
    """Resume a checkpointed workflow run."""
    wf = load_workflow_yaml(workflow_file)
    eng = _build_engine(db_path, db_path.parent / "traces")
    res = eng.resume_run(wf, run_id, ctx=ToolContext(workspace_dir=workspace, sql_db_path=sql_db))
    typer.echo(
        json.dumps(
            {
                "run_id": res.state.run_id,
                "status": res.state.status,
                "current_node": res.state.current_node,
            },
            indent=2,
        )
    )


@app.command()
def approve(
    run_id: str = typer.Argument(...),
    step: str = typer.Argument(...),
    db_path: Path = typer.Option(Path("runs/aiworkflow.db")),
) -> None:
    """Approve a pending approval gate."""
    rec = ApprovalStore(db_path).decide(run_id, step, approved=True, decided_by="cli")
    if rec is None:
        typer.echo(f"Approval not found for {run_id}/{step}", err=True)
        raise typer.Exit(code=1)
    typer.echo(json.dumps({"run_id": run_id, "node_id": step, "status": rec.status}))


@app.command()
def deny(
    run_id: str = typer.Argument(...),
    step: str = typer.Argument(...),
    db_path: Path = typer.Option(Path("runs/aiworkflow.db")),
) -> None:
    """Deny a pending approval gate."""
    rec = ApprovalStore(db_path).decide(run_id, step, approved=False, decided_by="cli")
    if rec is None:
        typer.echo(f"Approval not found for {run_id}/{step}", err=True)
        raise typer.Exit(code=1)
    typer.echo(json.dumps({"run_id": run_id, "node_id": step, "status": rec.status}))


@app.command()
def trace(
    run_id: str = typer.Argument(...),
    trace_dir: Path = typer.Option(Path("runs/traces")),
) -> None:
    """Print JSONL trace events for a run."""
    events = TraceLogger(trace_dir).read_trace(run_id)
    typer.echo(json.dumps(events, indent=2))


@app.command("list")
def list_runs(
    db_path: Path = typer.Option(Path("runs/aiworkflow.db")),
) -> None:
    """List checkpointed workflow runs."""
    runs = CheckpointStore(db_path).list_runs()
    typer.echo(json.dumps(runs, indent=2))


@app.command("eval")
def evaluate(
    ablation: bool = typer.Option(False, help="Also run per-guardrail ablation"),
) -> None:
    """Run the pre-registered 42-scenario trajectory evaluation."""
    report = run_evaluation()
    if ablation:
        report["ablation"] = run_ablation()
    typer.echo(json.dumps(report, indent=2))
