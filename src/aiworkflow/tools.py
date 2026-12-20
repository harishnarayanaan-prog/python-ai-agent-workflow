"""Tool registry, JSON-schema generation, permission policy, and safe built-in tools."""

from __future__ import annotations

import ast
import inspect
import operator
import os
import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, get_type_hints
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, Field, create_model

ToolCategory = Literal["read", "write", "external"]

_AST_BINOPS: dict[type[ast.operator], Callable[[float, float], float]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}
_AST_UNARYOPS: dict[type[ast.unaryop], Callable[[float], float]] = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
}

_SQL_FORBIDDEN_RE = re.compile(
    r"\b(insert|update|delete|drop|alter|create|attach|detach|pragma|replace|vacuum|reindex|load_extension)\b",
    re.IGNORECASE,
)
_SQL_COMMENT_RE = re.compile(r"(--[^\n]*|/\*.*?\*/)", re.DOTALL)


class ToolSecurityError(PermissionError):
    """Raised when a tool call violates sandbox, SQL, network, or permission policy."""


class ToolCallError(ValueError):
    """Raised when tool arguments or execution fail."""


@dataclass(frozen=True)
class ToolSpec:
    name: str
    category: ToolCategory
    description: str
    fn: Callable[..., Any]
    args_model: type[BaseModel]

    def json_schema(self) -> dict[str, Any]:
        return self.args_model.model_json_schema()


@dataclass
class ToolContext:
    workspace_dir: Path
    sql_db_path: Path | None = None
    http_transport: httpx.BaseTransport | None = None
    http_allowlist_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "mock.local")


def _build_args_model(name: str, fn: Callable[..., Any]) -> type[BaseModel]:
    sig = inspect.signature(fn)
    hints = get_type_hints(fn)
    fields: dict[str, Any] = {}
    for param_name, param in sig.parameters.items():
        if param_name == "ctx":
            continue
        ann = hints.get(param_name, Any)
        if param.default is inspect.Parameter.empty:
            fields[param_name] = (ann, Field(...))
        else:
            fields[param_name] = (ann, Field(default=param.default))
    return create_model(f"{name}_Args", **fields)


class ToolRegistry:
    """Registry of typed, categorized tools with deny-by-default permission & budget checks."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(
        self,
        name: str,
        category: ToolCategory,
        description: str,
        fn: Callable[..., Any],
    ) -> None:
        model = _build_args_model(name, fn)
        self._tools[name] = ToolSpec(
            name=name,
            category=category,
            description=description,
            fn=fn,
            args_model=model,
        )

    def get(self, name: str) -> ToolSpec:
        if name not in self._tools:
            raise ToolCallError(f"Unknown tool: '{name}'")
        return self._tools[name]

    def list_schemas(self) -> dict[str, dict[str, Any]]:
        return {
            name: {
                "category": spec.category,
                "description": spec.description,
                "parameters": spec.json_schema(),
            }
            for name, spec in sorted(self._tools.items())
        }


@dataclass
class PermissionPolicy:
    """Deny-by-default per-workflow tool allowlist and per-tool call budgets."""

    allowed_tools: set[str] = field(default_factory=set)
    per_tool_budgets: dict[str, int] = field(default_factory=dict)
    enforce_permissions: bool = True

    def check_allowed(self, tool_name: str, call_counts: dict[str, int]) -> None:
        if not self.enforce_permissions:
            return
        if tool_name not in self.allowed_tools:
            raise ToolSecurityError(
                f"Tool '{tool_name}' denied by default (not in workflow allowlist)"
            )
        budget = self.per_tool_budgets.get(tool_name)
        if budget is not None and call_counts.get(tool_name, 0) >= budget:
            raise ToolSecurityError(f"Tool '{tool_name}' exceeded per-tool call budget ({budget})")


def _eval_ast_node(node: ast.AST) -> float:
    if isinstance(node, ast.Expression):
        return _eval_ast_node(node.body)
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, (int, float))
        and not isinstance(node.value, bool)
    ):
        return float(node.value)
    if isinstance(node, ast.UnaryOp) and type(node.op) in _AST_UNARYOPS:
        return _AST_UNARYOPS[type(node.op)](_eval_ast_node(node.operand))
    if isinstance(node, ast.BinOp) and type(node.op) in _AST_BINOPS:
        left = _eval_ast_node(node.left)
        right = _eval_ast_node(node.right)
        if isinstance(node.op, ast.Pow) and abs(right) > 100:
            raise ToolCallError("Exponent too large in calculator")
        if isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)) and right == 0:
            raise ToolCallError("Division by zero in calculator")
        return _AST_BINOPS[type(node.op)](left, right)
    raise ToolCallError(f"Disallowed expression node: {type(node).__name__}")


def calculator(expression: str) -> dict[str, Any]:
    """Safely evaluate arithmetic expressions using AST (never eval/exec)."""
    try:
        tree = ast.parse(expression.strip(), mode="eval")
    except SyntaxError as exc:
        raise ToolCallError(f"Invalid arithmetic syntax: {exc}") from exc
    result = _eval_ast_node(tree)
    return {"expression": expression, "result": round(result, 6)}


_WIN_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def _resolve_workspace_path(workspace_dir: Path, rel_path: str) -> Path:
    if not rel_path or not rel_path.strip():
        raise ToolSecurityError("Empty path is not allowed")
    if any(ord(ch) < 32 or ch in '<>"|?*' for ch in rel_path):
        raise ToolSecurityError("Control or invalid filename character in path is not allowed")
    if rel_path.endswith((".", " ", "/", "\\")) or rel_path.startswith((" ", "/", "\\")) or ":" in rel_path:
        raise ToolSecurityError(f"Unsafe leading/trailing whitespace, dot, or absolute path blocked: '{rel_path}'")
    if "%" in rel_path:
        raise ToolSecurityError(f"URL-encoded path sequences are not allowed: '{rel_path}'")
    cleaned = rel_path.strip()
    if cleaned.startswith(("/", "\\")) or ":" in cleaned:
        raise ToolSecurityError(f"Absolute or drive-qualified path blocked: '{rel_path}'")
    p = Path(cleaned)
    if p.is_absolute() or ".." in p.parts:
        raise ToolSecurityError(f"Path traversal blocked: '{rel_path}'")
    for part in p.parts:
        if part.endswith((".", " ")) or "~" in part:
            raise ToolSecurityError(f"Unsafe path segment blocked: '{rel_path}'")
        stem = part.split(".", 1)[0].upper()
        if stem in _WIN_RESERVED_NAMES:
            raise ToolSecurityError(f"Windows reserved device name blocked: '{rel_path}'")

    ws_resolved = workspace_dir.resolve()
    cur = ws_resolved
    for part in p.parts:
        cur = cur / part
        if cur.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(cur)):
            raise ToolSecurityError(f"Symlink/junction escape blocked: '{rel_path}'")

    target_resolved = (ws_resolved / p).resolve(strict=False)
    if not target_resolved.is_relative_to(ws_resolved):
        raise ToolSecurityError(f"Resolved path escapes workspace: '{rel_path}'")
    return target_resolved


def sandbox_read_file(path: str, ctx: ToolContext) -> dict[str, Any]:
    """Read a UTF-8 file strictly inside the configured workspace directory."""
    target = _resolve_workspace_path(ctx.workspace_dir, path)
    if not target.exists() or not target.is_file():
        raise ToolCallError(f"File not found in workspace: '{path}'")
    return {"path": path, "content": target.read_text(encoding="utf-8")}


def sandbox_write_file(path: str, content: str, ctx: ToolContext) -> dict[str, Any]:
    """Write a UTF-8 file strictly inside the configured workspace directory."""
    target = _resolve_workspace_path(ctx.workspace_dir, path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return {"path": path, "bytes_written": len(content.encode("utf-8"))}


def _sqlite_select_only_authorizer(
    action: int,
    arg1: str | None,
    arg2: str | None,
    db_name: str | None,
    trigger_name: str | None,
) -> int:
    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION):
        if action == sqlite3.SQLITE_FUNCTION and arg2 and arg2.lower() == "load_extension":
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def sql_query(query: str, ctx: ToolContext) -> dict[str, Any]:
    """Execute a single SELECT-only query against a read-only SQLite connection."""
    if ctx.sql_db_path is None or not ctx.sql_db_path.exists():
        raise ToolCallError("SQLite database path is not configured or does not exist")
    if len(query) > 10_000:
        raise ToolSecurityError("SQL query exceeds maximum allowed length (10000 chars)")

    stripped_comments = _SQL_COMMENT_RE.sub(" ", query).strip()
    if not stripped_comments:
        raise ToolSecurityError("Empty SQL query rejected")
    # Reject multiple statements (allow at most one trailing semicolon)
    no_trailing = (
        stripped_comments[:-1].strip() if stripped_comments.endswith(";") else stripped_comments
    )
    if ";" in no_trailing:
        raise ToolSecurityError("Multiple SQL statements are forbidden")
    if _SQL_FORBIDDEN_RE.search(no_trailing):
        raise ToolSecurityError("Non-SELECT SQL keyword forbidden")
    if not no_trailing.lower().startswith("select"):
        raise ToolSecurityError("Only SELECT queries are permitted")

    uri = f"file:{ctx.sql_db_path.resolve().as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        conn.row_factory = sqlite3.Row
        conn.set_authorizer(_sqlite_select_only_authorizer)
        cur = conn.execute(no_trailing)
        rows = [dict(r) for r in cur.fetchall()]
    except sqlite3.DatabaseError as exc:
        raise ToolSecurityError(f"SQLite read-only enforcement blocked query: {exc}") from exc
    finally:
        conn.close()
    return {"row_count": len(rows), "rows": rows}


def local_http(
    url: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    ctx: ToolContext | None = None,
) -> dict[str, Any]:
    """HTTP tool restricted to local mock service or explicit allowlist; no real network by default."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    allowed = ctx.http_allowlist_hosts if ctx else ("127.0.0.1", "localhost", "mock.local")
    if parsed.scheme not in ("http", "https") or host not in allowed:
        raise ToolSecurityError(f"HTTP host '{host}' not in local allowlist {allowed}")

    transport = ctx.http_transport if ctx else None
    if transport is None and host == "mock.local":
        raise ToolSecurityError("mock.local requires an injected httpx.MockTransport")

    with httpx.Client(transport=transport, timeout=5.0) as client:
        resp = client.request(method.upper(), url, json=body)
    return {"status_code": resp.status_code, "text": resp.text}


def create_default_registry() -> ToolRegistry:
    """Create the default registry with all 5 built-in tools."""
    reg = ToolRegistry()
    reg.register("calculator", "read", "AST-based arithmetic calculator", calculator)
    reg.register("sandbox_read_file", "read", "Read file inside workspace", sandbox_read_file)
    reg.register("sandbox_write_file", "write", "Write file inside workspace", sandbox_write_file)
    reg.register("sql_query", "read", "SELECT-only read-only SQLite query", sql_query)
    reg.register("local_http", "external", "Allowlisted local/mock HTTP request", local_http)
    return reg
