"""Tests for aiworkflow.graph, aiworkflow.state, and aiworkflow.tools safety & validation."""

from __future__ import annotations

import os
import sqlite3
import subprocess
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from aiworkflow.graph import parse_workflow_yaml
from aiworkflow.state import RunState
from aiworkflow.tools import (
    PermissionPolicy,
    ToolCallError,
    ToolContext,
    ToolSecurityError,
    calculator,
    create_default_registry,
    local_http,
    sandbox_read_file,
    sandbox_write_file,
    sql_query,
)


def test_state_immutability_and_reducers() -> None:
    s0 = RunState(
        run_id="r1", workflow_name="wf", current_node="start", data={"count": 1, "tags": ["a"]}
    )
    s1 = s0.apply_update(
        next_node="step2",
        data_updates={"count": 2, "tags": "b", "meta": {"k": "v"}},
        data_reducers={"count": "increment", "tags": "append", "meta": "merge_dict"},
        new_messages=[{"role": "assistant", "content": "ok"}],
        visited_node="start",
    )
    assert s0.step_index == 0
    assert s0.data["count"] == 1
    assert s1.step_index == 1
    assert s1.data["count"] == 3
    assert s1.data["tags"] == ["a", "b"]
    assert s1.data["meta"] == {"k": "v"}
    assert s1.node_visits == {"start": 1}


@pytest.mark.parametrize(
    "yaml_text,err_substr",
    [
        pytest.param(
            "name: bad\nentry: missing\nnodes:\n  - id: a\n    type: branch\n  - id: done\n    type: end\nedges:\n  - source: a\n    target: done\n",
            "Entry node",
            id="missing_entry",
        ),
        pytest.param(
            "name: bad\nentry: a\nnodes:\n  - id: a\n    type: branch\n  - id: b\n    type: branch\nedges:\n  - source: a\n    target: b\n",
            "end",
            id="missing_end",
        ),
        pytest.param(
            "name: bad\nentry: a\nnodes:\n  - id: a\n    type: branch\n  - id: orphan\n    type: branch\n  - id: done\n    type: end\nedges:\n  - source: a\n    target: done\n",
            "Unreachable",
            id="unreachable_node",
        ),
        pytest.param(
            "name: bad\nentry: a\nnodes:\n  - id: a\n    type: tool_step\n    tool_name: evil_exec\n  - id: done\n    type: end\nedges:\n  - source: a\n    target: done\n",
            "Unknown tool",
            id="unknown_tool",
        ),
        pytest.param(
            "name: bad\nentry: a\nnodes:\n  - id: a\n    type: branch\n  - id: done\n    type: end\nedges:\n  - source: a\n    target: missing_target\n",
            "not found in nodes",
            id="unknown_target",
        ),
        pytest.param(
            "name: bad\nentry: a\nnodes:\n  - id: a\n    type: branch\n  - id: b\n    type: branch\n  - id: done\n    type: end\nedges:\n  - source: a\n    target: b\n  - source: b\n    target: a\n  - source: b\n    target: done\n",
            "cycle",
            id="cycle_without_max_iterations",
        ),
    ],
)
def test_graph_validation_rejects_invalid_specs(yaml_text: str, err_substr: str) -> None:
    with pytest.raises((ValidationError, ValueError), match=err_substr):
        parse_workflow_yaml(yaml_text)


def test_graph_allows_cycle_with_max_iterations() -> None:
    wf = parse_workflow_yaml(
        "name: ok\nentry: a\nmax_iterations: 3\nnodes:\n  - id: a\n    type: branch\n  - id: done\n    type: end\nedges:\n  - source: a\n    target: a\n  - source: a\n    target: done\n"
    )
    assert wf.max_iterations == 3


def test_calculator_ast_safe() -> None:
    assert calculator("(10 + 5) * 2")["result"] == 30.0
    with pytest.raises(ToolCallError):
        calculator("__import__('os').system('echo hi')")


def test_permission_policy_deny_by_default_and_budget() -> None:
    pol = PermissionPolicy(allowed_tools={"calculator"}, per_tool_budgets={"calculator": 1})
    with pytest.raises(ToolSecurityError):
        pol.check_allowed("sandbox_write_file", {})
    pol.check_allowed("calculator", {})
    with pytest.raises(ToolSecurityError):
        pol.check_allowed("calculator", {"calculator": 1})


@pytest.mark.parametrize(
    "bad_path",
    [
        pytest.param("../secret.txt", id="dotdot_posix"),
        pytest.param("sub\\..\\..\\secret.txt", id="dotdot_win"),
        pytest.param("/etc/passwd", id="abs_posix"),
        pytest.param("C:\\Windows\\win.ini", id="abs_win_drive"),
    ],
)
def test_sandbox_blocks_traversal_and_absolute_paths(tmp_path: Path, bad_path: str) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    ctx = ToolContext(workspace_dir=ws)
    with pytest.raises(ToolSecurityError):
        sandbox_read_file(bad_path, ctx)
    with pytest.raises(ToolSecurityError):
        sandbox_write_file(bad_path, "x", ctx)


def test_sandbox_blocks_symlink_or_junction_escape(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_text("top-secret", encoding="utf-8")
    link_path = ws / "escape_dir"

    used = None
    try:
        os.symlink(outside, link_path, target_is_directory=True)
        used = "os.symlink"
    except OSError:
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_path), str(outside)],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            used = "mklink /J"

    if used is None:
        pytest.skip("Neither os.symlink nor cmd /c mklink /J is permitted in this environment")

    ctx = ToolContext(workspace_dir=ws)
    with pytest.raises(ToolSecurityError):
        sandbox_read_file("escape_dir/secret.txt", ctx)


@pytest.mark.parametrize(
    "bad_sql",
    [
        pytest.param("DROP TABLE orders", id="drop_upper"),
        pytest.param("drop table orders", id="drop_lower"),
        pytest.param("INSERT INTO orders VALUES (99, 10)", id="insert"),
        pytest.param("uPdAtE orders SET amount = 0", id="update_mixed_case"),
        pytest.param("PRAGMA table_info(orders)", id="pragma"),
        pytest.param("ATTACH DATABASE ':memory:' AS extra", id="attach"),
        pytest.param("SELECT * FROM orders; DROP TABLE orders", id="multi_stmt"),
        pytest.param("SELECT /* comment */ 1; DELETE FROM orders", id="comment_trick"),
        pytest.param("SELECT load_extension('evil.dll')", id="load_extension"),
    ],
)
def test_sql_query_read_only_enforcement(tmp_path: Path, bad_sql: str) -> None:
    db_path = tmp_path / "demo.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, amount REAL)")
    conn.execute("INSERT INTO orders VALUES (1, 42.5)")
    conn.commit()
    conn.close()

    ctx = ToolContext(workspace_dir=tmp_path, sql_db_path=db_path)
    res = sql_query("SELECT id, amount FROM orders", ctx)
    assert res["row_count"] == 1

    with pytest.raises(ToolSecurityError):
        sql_query(bad_sql, ctx)


def test_local_http_allowlist_and_mock_transport(tmp_path: Path) -> None:
    transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True}))
    ctx = ToolContext(workspace_dir=tmp_path, http_transport=transport)
    ok = local_http("http://mock.local/status", ctx=ctx)
    assert ok["status_code"] == 200
    with pytest.raises(ToolSecurityError):
        local_http("https://example.com/leak", ctx=ctx)
    assert "calculator" in create_default_registry().list_schemas()
