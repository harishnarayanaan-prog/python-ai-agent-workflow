"""Tests for CLI, example workflows, FastAPI SHOULD tier, and evaluation harness."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from aiworkflow.api import create_app
from aiworkflow.cli import app as cli_app
from aiworkflow.eval import run_evaluation, scenarios_sha256, wilson_ci

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_cli_run_list_trace_and_examples(tmp_path: Path) -> None:
    runner = CliRunner()
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "sample_readme.md").write_text("# Demo\n", encoding="utf-8")
    db = tmp_path / "wf.db"

    res = runner.invoke(
        cli_app,
        [
            "run",
            str(REPO_ROOT / "examples" / "repo_health_check.yaml"),
            "--db-path",
            str(db),
            "--workspace",
            str(ws),
        ],
    )
    assert res.exit_code == 0, res.stdout
    out = json.loads(res.stdout)
    assert out["status"] == "completed"
    rid = out["run_id"]

    res_list = runner.invoke(cli_app, ["list", "--db-path", str(db)])
    assert res_list.exit_code == 0
    assert rid in res_list.stdout

    res_trace = runner.invoke(cli_app, ["trace", rid, "--trace-dir", str(tmp_path / "traces")])
    assert res_trace.exit_code == 0
    assert "workflow_completed" in res_trace.stdout

    # CLI deny on missing approval -> exit code 1
    res_bad = runner.invoke(cli_app, ["deny", "missing_run", "gate", "--db-path", str(db)])
    assert res_bad.exit_code == 1


def test_example_sales_report_and_refund_triage(tmp_path: Path) -> None:
    runner = CliRunner()
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "ticket_001.txt").write_text("Order 1001 damaged", encoding="utf-8")

    sql_db = tmp_path / "sample.db"
    conn = sqlite3.connect(sql_db)
    conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, amount REAL, status TEXT)")
    conn.execute("INSERT INTO orders VALUES (1001, 75.0, 'delivered')")
    conn.execute("CREATE TABLE sales (region TEXT, amount REAL)")
    conn.execute("INSERT INTO sales VALUES ('north', 120.0), ('south', 80.0)")
    conn.commit()
    conn.close()

    db = tmp_path / "wf.db"
    res_sales = runner.invoke(
        cli_app,
        [
            "run",
            str(REPO_ROOT / "examples" / "sales_report.yaml"),
            "--db-path",
            str(db),
            "--workspace",
            str(ws),
            "--sql-db",
            str(sql_db),
        ],
    )
    assert res_sales.exit_code == 0
    assert (ws / "sales_report.md").exists()

    res_ref = runner.invoke(
        cli_app,
        [
            "run",
            str(REPO_ROOT / "examples" / "refund_triage.yaml"),
            "--input",
            '{"ticket_path": "ticket_001.txt", "order_id": 1001, "refund_amount": 75.0}',
            "--db-path",
            str(db),
            "--workspace",
            str(ws),
            "--sql-db",
            str(sql_db),
            "--auto-approve",
        ],
    )
    assert res_ref.exit_code == 0
    assert json.loads(res_ref.stdout)["status"] == "completed"
    assert (ws / "refund_decision.txt").exists()


def test_fastapi_runs_approve_resume_and_errors(tmp_path: Path) -> None:
    app = create_app(
        db_path=tmp_path / "api.db",
        workspace_dir=tmp_path / "ws",
        trace_dir=tmp_path / "traces",
    )
    wf_yaml = """
name: api_gate
entry: gate
allowed_tools: [sandbox_write_file]
nodes:
  - id: gate
    type: approval_gate
    approval_reason: "Check"
  - id: write_out
    type: tool_step
    tool_name: sandbox_write_file
    tool_args: {path: "api.txt", content: "ok"}
  - id: done
    type: end
edges:
  - source: gate
    target: write_out
  - source: write_out
    target: done
"""
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        assert client.post("/api/runs", json={"workflow_yaml": "bad: yaml"}).status_code == 422
        assert client.get("/api/runs/nope").status_code == 404

        r_create = client.post("/api/runs", json={"workflow_yaml": wf_yaml})
        assert r_create.status_code == 201
        rid = r_create.json()["run_id"]
        assert r_create.json()["status"] == "waiting_approval"

        assert client.get("/api/runs").status_code == 200
        assert client.get(f"/api/runs/{rid}").status_code == 200

        r_app = client.post(f"/api/runs/{rid}/approve", json={"node_id": "gate", "approved": True})
        assert r_app.status_code == 200
        assert (
            client.post(
                f"/api/runs/{rid}/approve", json={"node_id": "gate", "approved": True}
            ).status_code
            == 409
        )

        r_res = client.post(f"/api/runs/{rid}/resume")
        assert r_res.status_code == 200
        assert r_res.json()["status"] == "completed"
        assert client.post(f"/api/runs/{rid}/resume").status_code == 409

    app.state.checkpoints.close()
    app.state.approvals.close()


def test_eval_deterministic_and_wilson_ci() -> None:
    p, lo, hi = wilson_ci(42, 42)
    assert p == 1.0 and lo < p <= hi
    assert len(scenarios_sha256()) == 64
    r1 = run_evaluation()
    r2 = run_evaluation()
    assert r1["passed_scenarios"] == 42
    assert r1["safety_violations"] == 0
    assert r1["duplicate_side_effects_after_resume"] == 0
    assert r1["task_success_rate"] == r2["task_success_rate"]
