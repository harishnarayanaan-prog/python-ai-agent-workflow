"""Explicit state-graph workflow definition, YAML loader, and structural validator."""

from __future__ import annotations

from collections import deque
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

NodeType = Literal["llm_step", "tool_step", "typed_extract", "branch", "approval_gate", "end"]
ConditionOp = Literal["always", "eq", "ne", "gt", "gte", "lt", "lte", "in", "contains"]


class EdgeCondition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    op: ConditionOp = "always"
    field: str | None = None
    value: Any = None

    def evaluate(self, data: dict[str, Any]) -> bool:
        if self.op == "always":
            return True
        if self.field is None:
            return False
        actual = data.get(self.field)
        if self.op == "eq":
            return actual == self.value
        if self.op == "ne":
            return actual != self.value
        if self.op == "in":
            return isinstance(self.value, (list, tuple, set)) and actual in self.value
        if self.op == "contains":
            return isinstance(actual, (str, list, dict)) and self.value in actual
        if actual is None or self.value is None:
            return False
        try:
            a_num = float(actual)
            b_num = float(self.value)
        except (TypeError, ValueError):
            return False
        if self.op == "gt":
            return a_num > b_num
        if self.op == "gte":
            return a_num >= b_num
        if self.op == "lt":
            return a_num < b_num
        if self.op == "lte":
            return a_num <= b_num
        return False


class EdgeSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(min_length=1)
    target: str = Field(min_length=1)
    condition: EdgeCondition = Field(default_factory=EdgeCondition)


class NodeSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    type: NodeType
    prompt: str | None = None
    output_schema: dict[str, str] | None = None
    tool_name: str | None = None
    tool_args: dict[str, Any] = Field(default_factory=dict)
    output_key: str | None = None
    extract_source_key: str | None = None
    extract_schema: dict[str, dict[str, Any]] | None = None
    approval_reason: str | None = None
    approval_threshold_field: str | None = None
    approval_threshold_value: float | None = None
    timeout_s: float = Field(default=300.0, gt=0.0)

    @model_validator(mode="after")
    def _validate_node_fields(self) -> NodeSpec:
        if self.type == "tool_step" and not self.tool_name:
            raise ValueError(f"tool_step node '{self.id}' requires tool_name")
        if self.type == "llm_step" and not self.prompt:
            raise ValueError(f"llm_step node '{self.id}' requires prompt")
        return self


class BudgetSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_steps: int = Field(default=25, ge=1, le=500)
    max_tool_calls: int = Field(default=20, ge=0, le=500)
    max_tokens_estimate: int = Field(default=8000, ge=10, le=500_000)
    max_wall_time_s: float = Field(default=30.0, gt=0.0, le=600.0)
    max_repeated_actions: int = Field(default=3, ge=2, le=20)
    max_repair_retries: int = Field(default=2, ge=0, le=10)


class WorkflowSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    version: str = "1.0"
    entry: str = Field(min_length=1)
    max_iterations: int | None = Field(default=None, ge=1, le=100)
    allowed_tools: list[str] = Field(default_factory=list)
    tool_call_budgets: dict[str, int] = Field(default_factory=dict)
    budgets: BudgetSpec = Field(default_factory=BudgetSpec)
    final_output_schema: dict[str, dict[str, Any]] | None = None
    nodes: list[NodeSpec] = Field(min_length=2)
    edges: list[EdgeSpec] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_graph(self) -> WorkflowSpec:
        node_map: dict[str, NodeSpec] = {}
        for n in self.nodes:
            if n.id in node_map:
                raise ValueError(f"Duplicate node id: '{n.id}'")
            node_map[n.id] = n

        if self.entry not in node_map:
            raise ValueError(f"Entry node '{self.entry}' not found in nodes")

        end_nodes = [n.id for n in self.nodes if n.type == "end"]
        if not end_nodes:
            raise ValueError("Workflow must define at least one 'end' node")

        adj: dict[str, list[str]] = {nid: [] for nid in node_map}
        for e in self.edges:
            if e.source not in node_map:
                raise ValueError(f"Edge source '{e.source}' not found in nodes")
            if e.target not in node_map:
                raise ValueError(f"Edge target '{e.target}' not found in nodes")
            if node_map[e.source].type == "end":
                raise ValueError(f"end node '{e.source}' cannot have outgoing edges")
            adj[e.source].append(e.target)

        # Check tool_step references against known built-in/registered tools if allowlist provided
        for n in self.nodes:
            if n.type == "tool_step" and n.tool_name and n.tool_name not in KNOWN_TOOLS:
                raise ValueError(f"Unknown tool '{n.tool_name}' on node '{n.id}'")

        # Reachability check from entry
        visited: set[str] = set()
        q: deque[str] = deque([self.entry])
        while q:
            cur = q.popleft()
            if cur in visited:
                continue
            visited.add(cur)
            for nxt in adj[cur]:
                if nxt not in visited:
                    q.append(nxt)

        unreachable = sorted(set(node_map) - visited)
        if unreachable:
            raise ValueError(f"Unreachable nodes from entry '{self.entry}': {unreachable}")

        if not any(eid in visited for eid in end_nodes):
            raise ValueError("No 'end' node is reachable from entry")

        # Cycle detection: cycles allowed ONLY when max_iterations is explicitly set
        color: dict[str, int] = {nid: 0 for nid in node_map}  # 0=white, 1=gray, 2=black
        has_cycle = False

        def dfs(u: str) -> None:
            nonlocal has_cycle
            color[u] = 1
            for v in adj[u]:
                if color[v] == 1:
                    has_cycle = True
                elif color[v] == 0:
                    dfs(v)
            color[u] = 2

        dfs(self.entry)
        if has_cycle and self.max_iterations is None:
            raise ValueError("Workflow contains a cycle but does not specify max_iterations")

        return self

    def node_by_id(self, node_id: str) -> NodeSpec:
        for n in self.nodes:
            if n.id == node_id:
                return n
        raise KeyError(f"Node '{node_id}' not found")

    def next_node(self, source_id: str, data: dict[str, Any]) -> str | None:
        for e in self.edges:
            if e.source == source_id and e.condition.evaluate(data):
                return e.target
        return None


KNOWN_TOOLS: set[str] = {
    "calculator",
    "sandbox_read_file",
    "sandbox_write_file",
    "sql_query",
    "local_http",
}


MAX_YAML_BYTES = 262_144
MAX_YAML_DEPTH = 32
MAX_YAML_NODES = 10_000


def _check_yaml_node_safety(node: yaml.Node | None, depth: int = 0, counter: list[int] | None = None) -> None:
    if node is None:
        return
    if counter is None:
        counter = [0]
    counter[0] += 1
    if counter[0] > MAX_YAML_NODES:
        raise ValueError(f"Workflow YAML exceeds maximum node count ({MAX_YAML_NODES})")
    if depth > MAX_YAML_DEPTH:
        raise ValueError(f"Workflow YAML exceeds maximum nesting depth ({MAX_YAML_DEPTH})")
    if isinstance(node, yaml.SequenceNode):
        for child in node.value:
            _check_yaml_node_safety(child, depth + 1, counter)
    elif isinstance(node, yaml.MappingNode):
        seen_keys: set[str] = set()
        for k_node, v_node in node.value:
            if isinstance(k_node, yaml.ScalarNode):
                if k_node.value in seen_keys:
                    raise ValueError(f"Duplicate YAML key '{k_node.value}' is forbidden")
                seen_keys.add(k_node.value)
            _check_yaml_node_safety(k_node, depth + 1, counter)
            _check_yaml_node_safety(v_node, depth + 1, counter)


def parse_workflow_yaml(yaml_text: str) -> WorkflowSpec:
    """Parse and validate a workflow specification from YAML text with size/depth/alias limits."""
    if len(yaml_text.encode("utf-8")) > MAX_YAML_BYTES:
        raise ValueError(f"Workflow YAML exceeds maximum size ({MAX_YAML_BYTES} bytes)")
    try:
        for event in yaml.parse(yaml_text, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
                raise ValueError("YAML anchors and aliases are forbidden in workflow definitions")
        composed = yaml.compose(yaml_text, Loader=yaml.SafeLoader)
        _check_yaml_node_safety(composed)
        raw = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Malformed workflow YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError("Workflow YAML must deserialize to a mapping")
    return WorkflowSpec.model_validate(raw)


def load_workflow_yaml(path: str | Path) -> WorkflowSpec:
    """Load and validate a workflow specification from a YAML file."""
    return parse_workflow_yaml(Path(path).read_text(encoding="utf-8"))
