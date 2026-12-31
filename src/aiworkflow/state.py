"""Typed, JSON-serializable run state with explicit reducers and immutable step snapshots."""

from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ReducerKind = Literal["replace", "append", "merge_dict", "increment"]


def _reduce_replace(_old: Any, new: Any) -> Any:
    return deepcopy(new)


def _reduce_append(old: Any, new: Any) -> list[Any]:
    base = list(old) if isinstance(old, list) else ([] if old is None else [old])
    if isinstance(new, list):
        return base + deepcopy(new)
    return base + [deepcopy(new)]


def _reduce_merge_dict(old: Any, new: Any) -> dict[str, Any]:
    base = deepcopy(old) if isinstance(old, dict) else {}
    if isinstance(new, dict):
        base.update(deepcopy(new))
    return base


def _reduce_increment(old: Any, new: Any) -> int | float:
    base = old if isinstance(old, (int, float)) else 0
    delta = new if isinstance(new, (int, float)) else 1
    return base + delta


REDUCERS: dict[ReducerKind, Callable[[Any, Any], Any]] = {
    "replace": _reduce_replace,
    "append": _reduce_append,
    "merge_dict": _reduce_merge_dict,
    "increment": _reduce_increment,
}


class RunState(BaseModel):
    """Immutable per-step workflow run state."""

    model_config = ConfigDict(frozen=True)

    run_id: str
    workflow_name: str
    current_node: str
    step_index: int = 0
    status: Literal[
        "running",
        "waiting_approval",
        "completed",
        "failed",
        "denied",
        "aborted_budget",
        "aborted_policy",
    ] = "running"
    data: dict[str, Any] = Field(default_factory=dict)
    messages: list[dict[str, Any]] = Field(default_factory=list)
    tool_outputs: dict[str, Any] = Field(default_factory=dict)
    tainted_keys: dict[str, str] = Field(default_factory=dict)
    node_visits: dict[str, int] = Field(default_factory=dict)
    error: str | None = None

    def apply_update(
        self,
        *,
        next_node: str | None = None,
        status: Literal[
            "running",
            "waiting_approval",
            "completed",
            "failed",
            "denied",
            "aborted_budget",
            "aborted_policy",
        ]
        | None = None,
        data_updates: dict[str, Any] | None = None,
        data_reducers: dict[str, ReducerKind] | None = None,
        new_messages: list[dict[str, Any]] | None = None,
        tool_output: tuple[str, Any] | None = None,
        taint_updates: dict[str, str] | None = None,
        clear_taint: list[str] | None = None,
        visited_node: str | None = None,
        error: str | None = None,
        increment_step: bool = True,
    ) -> RunState:
        """Return a new immutable RunState snapshot using explicit reducers."""
        new_data = deepcopy(self.data)
        if data_updates:
            r_map = data_reducers or {}
            for k, v in data_updates.items():
                kind: ReducerKind = r_map.get(k, "replace")
                new_data[k] = REDUCERS[kind](new_data.get(k), v)

        msgs = deepcopy(self.messages)
        if new_messages:
            msgs = _reduce_append(msgs, new_messages)

        t_outs = deepcopy(self.tool_outputs)
        if tool_output is not None:
            t_outs[tool_output[0]] = deepcopy(tool_output[1])

        tainted = deepcopy(self.tainted_keys)
        if taint_updates:
            tainted.update(taint_updates)
        if clear_taint:
            for k in clear_taint:
                tainted.pop(k, None)

        visits = dict(self.node_visits)
        if visited_node is not None:
            visits[visited_node] = visits.get(visited_node, 0) + 1

        return RunState(
            run_id=self.run_id,
            workflow_name=self.workflow_name,
            current_node=next_node if next_node is not None else self.current_node,
            step_index=self.step_index + (1 if increment_step else 0),
            status=status if status is not None else self.status,
            data=new_data,
            messages=msgs,
            tool_outputs=t_outs,
            tainted_keys=tainted,
            node_visits=visits,
            error=error if error is not None else self.error,
        )
