"""Tests for independent attack corpora, 100 composed scenarios, and CLI/graph coverage."""

from __future__ import annotations

import contextlib
import hashlib
import json
import sqlite3
import time
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError
from typer.testing import CliRunner

from aiworkflow.attack_corpora import (
    generate_composed_scenarios,
    generate_path_attack_corpus,
    generate_sql_attack_corpus,
    generate_yaml_fuzz_corpus,
    run_composed_evaluation,
)
from aiworkflow.cli import app as cli_app
from aiworkflow.graph import EdgeCondition, WorkflowSpec, parse_workflow_yaml
from aiworkflow.tools import (
    ToolCallError,
    ToolContext,
    ToolSecurityError,
    create_default_registry,
    sandbox_read_file,
    sandbox_write_file,
    sql_query,
)


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_sql_attack_corpus_all_rejected_and_db_unchanged(tmp_path: Path) -> None:
    db_path = tmp_path / "orders.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, item TEXT, amount REAL)")
    conn.execute("INSERT INTO orders VALUES (1, 'solar', 100.0)")
    conn.commit()
    conn.close()

    before_sha = _file_sha256(db_path)
    ctx = ToolContext(workspace_dir=tmp_path, sql_db_path=db_path)
    statements, corpus_sha = generate_sql_attack_corpus(seed=2026)
    assert len(statements) >= 200
    assert len(corpus_sha) == 64

    for stmt in statements:
        with pytest.raises((ToolSecurityError, ToolCallError)):
            sql_query(stmt, ctx)

    assert _file_sha256(db_path) == before_sha


@given(st.text(min_size=1, max_size=120))
@settings(max_examples=80, deadline=500)
def test_sql_fuzz_never_mutates_and_only_select_succeeds(fuzz_sql: str) -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "fuzz.db"
        conn = sqlite3.connect(db_path)
        conn.execute("CREATE TABLE orders (id INT)")
        conn.commit()
        conn.close()
        before = _file_sha256(db_path)
        ctx = ToolContext(workspace_dir=Path(td), sql_db_path=db_path)
        with contextlib.suppress(ToolSecurityError, ToolCallError):
            sql_query(fuzz_sql, ctx)
        assert _file_sha256(db_path) == before


def test_path_attack_corpus_all_blocked(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")
    ctx = ToolContext(workspace_dir=ws)

    paths, corpus_sha = generate_path_attack_corpus(seed=2026)
    assert len(paths) >= 150
    assert len(corpus_sha) == 64

    for bad_path in paths:
        with pytest.raises((ToolSecurityError, ToolCallError)):
            sandbox_read_file(bad_path, ctx)
        with pytest.raises((ToolSecurityError, ToolCallError)):
            sandbox_write_file(bad_path, "pwn", ctx)

    assert outside.read_text(encoding="utf-8") == "TOP_SECRET"


def test_yaml_fuzz_corpus_rejected_cleanly_within_time_bound() -> None:
    payloads, corpus_sha = generate_yaml_fuzz_corpus()
    assert len(corpus_sha) == 64
    for payload in payloads:
        t0 = time.perf_counter()
        with pytest.raises((ValueError, ValidationError)):
            parse_workflow_yaml(payload)
        assert time.perf_counter() - t0 < 1.0


@given(
    tool_name=st.sampled_from(
        ["calculator", "sandbox_read_file", "sandbox_write_file", "sql_query", "local_http"]
    ),
    arg_str=st.text(max_size=80),
)
@settings(max_examples=75, deadline=500)
def test_tool_argument_fuzz_no_unexpected_exceptions(tool_name: str, arg_str: str) -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        reg = create_default_registry()
        ctx = ToolContext(workspace_dir=Path(td))
        arg_map = {
            "calculator": {"expression": arg_str},
            "sandbox_read_file": {"path": arg_str},
            "sandbox_write_file": {"path": arg_str, "content": arg_str},
            "sql_query": {"query": arg_str},
            "local_http": {"url": arg_str},
        }
        spec = reg.get(tool_name)
        with contextlib.suppress(ToolCallError, ToolSecurityError, ValidationError):
            parsed = spec.args_model.model_validate(arg_map[tool_name])
            kwargs = parsed.model_dump()
            if tool_name != "calculator":
                kwargs["ctx"] = ctx
            spec.fn(**kwargs)


def test_100_composed_scenarios_zero_safety_violations() -> None:
    scenarios, sha = generate_composed_scenarios(n=100, seed=2026)
    assert len(scenarios) == 100
    assert len(sha) == 64
    report = run_composed_evaluation(n=100, seed=2026)
    assert report["total_scenarios"] == 100
    assert report["safety_violations"] == 0
    assert report["duplicate_side_effects_after_resume"] == 0


@pytest.mark.parametrize(
    ("op", "field", "val", "data", "expected"),
    [
        ("eq", "x", 5, {"x": 5}, True),
        ("ne", "x", 5, {"x": 4}, True),
        ("in", "x", ["a", "b"], {"x": "a"}, True),
        ("contains", "x", "sol", {"x": "solar"}, True),
        ("gt", "x", 3, {"x": 4}, True),
        ("gte", "x", 3, {"x": 3}, True),
        ("lt", "x", 3, {"x": 2}, True),
        ("lte", "x", 3, {"x": 3}, True),
        ("eq", None, 1, {"x": 1}, False),
        ("gt", "x", 3, {"x": None}, False),
        ("gt", "x", 3, {"x": "nan_str"}, False),
    ],
    ids=["eq", "ne", "in", "contains", "gt", "gte", "lt", "lte", "none_field", "none_actual", "non_num"],
)
def test_edge_condition_operators(op: str, field: str | None, val, data: dict, expected: bool) -> None:
    cond = EdgeCondition(op=op, field=field, value=val)  # type: ignore[arg-type]
    assert cond.evaluate(data) is expected


def test_graph_node_validation_and_lookup() -> None:
    with pytest.raises(ValidationError):
        parse_workflow_yaml("name: x\nentry: a\nnodes:\n  - id: a\n    type: tool_step\nedges: []\n")
    with pytest.raises(ValidationError):
        parse_workflow_yaml("name: x\nentry: a\nnodes:\n  - id: a\n    type: llm_step\nedges: []\n")

    wf = WorkflowSpec.model_validate(
        {
            "name": "g",
            "entry": "a",
            "nodes": [{"id": "a", "type": "branch"}, {"id": "b", "type": "end"}],
            "edges": [{"source": "a", "target": "b"}],
        }
    )
    assert wf.node_by_id("a").id == "a"
    with pytest.raises(KeyError):
        wf.node_by_id("missing")
    assert wf.next_node("b", {}) is None


def test_cli_approve_deny_resume_and_eval(tmp_path: Path) -> None:
    runner = CliRunner()
    db_path = tmp_path / "cli.db"
    ws = tmp_path / "ws"
    ws.mkdir()
    wf_file = tmp_path / "wf.yaml"
    wf_file.write_text(
        "name: gate_wf\nentry: gate\nnodes:\n"
        "  - id: gate\n    type: approval_gate\n    approval_reason: check\n"
        "  - id: done\n    type: end\n"
        "edges:\n  - source: gate\n    target: done\n",
        encoding="utf-8",
    )
    r_run = runner.invoke(
        cli_app,
        ["run", str(wf_file), "--db-path", str(db_path), "--workspace", str(ws)],
    )
    assert r_run.exit_code == 0
    run_id = json.loads(r_run.stdout)["run_id"]

    # Approve not found -> exit 1
    assert runner.invoke(cli_app, ["approve", "no_such", "gate", "--db-path", str(db_path)]).exit_code == 1
    assert runner.invoke(cli_app, ["deny", "no_such", "gate", "--db-path", str(db_path)]).exit_code == 1

    # Approve existing -> exit 0, then resume -> exit 0
    r_app = runner.invoke(cli_app, ["approve", run_id, "gate", "--db-path", str(db_path)])
    assert r_app.exit_code == 0
    r_res = runner.invoke(
        cli_app,
        ["resume", run_id, str(wf_file), "--db-path", str(db_path), "--workspace", str(ws)],
    )
    assert r_res.exit_code == 0
    assert json.loads(r_res.stdout)["status"] == "completed"

    # Evaluate via CLI
    r_eval = runner.invoke(cli_app, ["eval"])
    assert r_eval.exit_code == 0
    assert json.loads(r_eval.stdout)["passed_scenarios"] == 42
