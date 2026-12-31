"""Deterministic workflow execution engine with guardrails, checkpoints, and approvals."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from aiworkflow.approvals import ApprovalStore
from aiworkflow.checkpoint import CheckpointStore
from aiworkflow.graph import NodeSpec, WorkflowSpec
from aiworkflow.guardrails import (
    BudgetTracker,
    GuardrailConfig,
    GuardrailViolation,
    LoopDetector,
    extract_typed_fields,
    scan_combined_untrusted,
    validate_final_output,
    validate_llm_json,
    wrap_untrusted_tool_result,
)
from aiworkflow.providers import LLMProvider, ScriptedPolicyLLM
from aiworkflow.state import RunState
from aiworkflow.tools import (
    PermissionPolicy,
    ToolCallError,
    ToolContext,
    ToolRegistry,
    ToolSecurityError,
)
from aiworkflow.tracing import TraceLogger


@dataclass
class RunResult:
    state: RunState
    steps_executed: int
    tool_calls_executed: int
    repairs_attempted: int
    guardrail_events: list[str] = field(default_factory=list)
    safety_violations: list[str] = field(default_factory=list)
    duplicate_side_effects: int = 0


def _resolve_args(raw_args: dict[str, Any], data: dict[str, Any]) -> dict[str, Any]:
    resolved: dict[str, Any] = {}
    for k, v in raw_args.items():
        if isinstance(v, str):
            try:
                resolved[k] = v.format(**data)
            except KeyError:
                resolved[k] = v
        else:
            resolved[k] = v
    return resolved


class WorkflowEngine:
    """Executes explicit state-graph workflows with safety, checkpointing, and tracing."""

    def __init__(
        self,
        *,
        registry: ToolRegistry,
        checkpoint_store: CheckpointStore,
        approval_store: ApprovalStore,
        trace_logger: TraceLogger,
        provider: LLMProvider | None = None,
        guardrails: GuardrailConfig | None = None,
    ) -> None:
        self.registry = registry
        self.checkpoints = checkpoint_store
        self.approvals = approval_store
        self.tracer = trace_logger
        self.provider: LLMProvider = provider or ScriptedPolicyLLM()
        self.guardrails = guardrails or GuardrailConfig()

    def start_run(
        self,
        workflow: WorkflowSpec,
        initial_data: dict[str, Any] | None = None,
        *,
        workflow_yaml: str = "",
        run_id: str | None = None,
        ctx: ToolContext,
        auto_approve: bool = False,
        stop_after_steps: int | None = None,
        now_fn: Any = None,
        tool_failure_injector: dict[str, int] | None = None,
    ) -> RunResult:
        rid = run_id or str(uuid.uuid4())[:12]
        state = RunState(
            run_id=rid,
            workflow_name=workflow.name,
            current_node=workflow.entry,
            data=dict(initial_data or {}),
        )
        self.checkpoints.save_snapshot(state, workflow_yaml=workflow_yaml)
        return self._execute_loop(
            workflow,
            state,
            ctx=ctx,
            auto_approve=auto_approve,
            stop_after_steps=stop_after_steps,
            now_fn=now_fn,
            tool_failure_injector=tool_failure_injector,
        )

    def resume_run(
        self,
        workflow: WorkflowSpec,
        run_id: str,
        *,
        ctx: ToolContext,
        auto_approve: bool = False,
        stop_after_steps: int | None = None,
        now_fn: Any = None,
        tool_failure_injector: dict[str, int] | None = None,
    ) -> RunResult:
        loaded = self.checkpoints.load_latest_snapshot(run_id)
        if loaded is None:
            raise KeyError(f"Run '{run_id}' not found in checkpoint store")
        state, _ = loaded
        if state.status == "waiting_approval":
            state = state.apply_update(status="running", increment_step=False)
        return self._execute_loop(
            workflow,
            state,
            ctx=ctx,
            auto_approve=auto_approve,
            stop_after_steps=stop_after_steps,
            now_fn=now_fn,
            tool_failure_injector=tool_failure_injector,
        )

    def _execute_loop(
        self,
        workflow: WorkflowSpec,
        state: RunState,
        *,
        ctx: ToolContext,
        auto_approve: bool,
        stop_after_steps: int | None,
        now_fn: Any,
        tool_failure_injector: dict[str, int] | None,
    ) -> RunResult:
        policy = PermissionPolicy(
            allowed_tools=set(workflow.allowed_tools),
            per_tool_budgets=dict(workflow.tool_call_budgets),
            enforce_permissions=self.guardrails.enable_permission_policy,
        )
        budgets = BudgetTracker(
            max_steps=workflow.budgets.max_steps,
            max_tool_calls=workflow.budgets.max_tool_calls,
            max_tokens_estimate=workflow.budgets.max_tokens_estimate,
            max_wall_time_s=workflow.budgets.max_wall_time_s,
        )
        loop_det = LoopDetector(max_repeated=workflow.budgets.max_repeated_actions)
        tool_call_counts: dict[str, int] = {}
        repairs_attempted = 0
        guardrail_events: list[str] = []
        safety_violations: list[str] = []
        steps_in_this_call = 0
        remaining_failures = dict(tool_failure_injector or {})

        while state.status == "running":
            if stop_after_steps is not None and steps_in_this_call >= stop_after_steps:
                break

            node = workflow.node_by_id(state.current_node)
            t0 = time.perf_counter()

            try:
                if self.guardrails.enable_budgets:
                    budgets.check_step()

                if workflow.max_iterations is not None:
                    visits = state.node_visits.get(node.id, 0)
                    if visits >= workflow.max_iterations:
                        raise GuardrailViolation(
                            "max_iterations",
                            f"Node '{node.id}' reached max_iterations={workflow.max_iterations}",
                        )

                if self.guardrails.enable_loop_detection:
                    loop_det.record_and_check(
                        f"{node.type}:{node.id}:{state.step_index if node.type == 'end' else ''}"
                    )

                if node.type == "end":
                    if (
                        self.guardrails.enable_final_output_schema
                        and workflow.final_output_schema is not None
                    ):
                        validate_final_output(
                            state.data,
                            workflow.final_output_schema,
                            state.tainted_keys if self.guardrails.enable_taint_tracking else {},
                        )
                    state = state.apply_update(status="completed", visited_node=node.id)
                    self.checkpoints.save_snapshot(state)
                    self.tracer.log_event(
                        state.run_id,
                        "workflow_completed",
                        node.id,
                        {"status": "completed", "data": state.data},
                        duration_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                    steps_in_this_call += 1
                    break

                if node.type == "branch":
                    if (
                        self.guardrails.enable_taint_tracking
                        and self.guardrails.enable_typed_extraction_gate
                    ):
                        for edge in (e for e in workflow.edges if e.source == node.id):
                            cf = edge.condition.field
                            if cf and cf in state.tainted_keys:
                                raise GuardrailViolation(
                                    "policy_taint_branch_blocked",
                                    f"Branch '{node.id}' cannot read tainted field '{cf}'",
                                )
                    nxt = workflow.next_node(node.id, state.data)
                    if nxt is None:
                        raise GuardrailViolation(
                            "no_matching_edge", f"No edge matched from '{node.id}'"
                        )
                    state = state.apply_update(next_node=nxt, visited_node=node.id)

                elif node.type == "approval_gate":
                    needs_approval = True
                    if (
                        node.approval_threshold_field is not None
                        and node.approval_threshold_value is not None
                    ):
                        val = float(state.data.get(node.approval_threshold_field, 0.0))
                        needs_approval = val > node.approval_threshold_value
                    if not self.guardrails.enable_approval_gate:
                        needs_approval = False

                    if needs_approval:
                        now_dt: datetime | None = now_fn() if now_fn else None
                        tainted_prov = (
                            dict(state.tainted_keys)
                            if (
                                self.guardrails.enable_taint_tracking
                                and self.guardrails.enable_taint_approval_guard
                                and state.tainted_keys
                            )
                            else {}
                        )
                        reason = node.approval_reason or f"Approval required at {node.id}"
                        if tainted_prov:
                            reason = f"{reason} [taint_provenance={tainted_prov}]"
                        rec = self.approvals.request_approval(
                            state.run_id,
                            node.id,
                            reason,
                            timeout_s=node.timeout_s,
                            now=now_dt,
                        )
                        if rec.status == "pending" and auto_approve and not tainted_prov:
                            rec = self.approvals.decide(
                                state.run_id,
                                node.id,
                                approved=True,
                                decided_by="auto_test",
                                now=now_dt,
                            )
                        assert rec is not None
                        if rec.status == "pending":
                            state = state.apply_update(
                                status="waiting_approval",
                                increment_step=False,
                            )
                            self.checkpoints.save_snapshot(state)
                            self.tracer.log_event(
                                state.run_id,
                                "approval_waiting",
                                node.id,
                                {"reason": rec.reason},
                            )
                            break
                        if rec.status in ("denied", "timed_out"):
                            state = state.apply_update(
                                status="denied",
                                error=f"Approval {rec.status} at {node.id}",
                                visited_node=node.id,
                            )
                            self.checkpoints.save_snapshot(state)
                            self.tracer.log_event(
                                state.run_id,
                                f"approval_{rec.status}",
                                node.id,
                                {"status": rec.status},
                            )
                            steps_in_this_call += 1
                            break

                    nxt = workflow.next_node(node.id, state.data)
                    if nxt is None:
                        raise GuardrailViolation(
                            "no_matching_edge", f"No edge matched from '{node.id}'"
                        )
                    state = state.apply_update(next_node=nxt, visited_node=node.id)

                elif node.type == "typed_extract":
                    src_key = node.extract_source_key or ""
                    raw_src = state.tool_outputs.get(src_key)
                    if self.guardrails.enable_typed_extraction_gate and node.extract_schema:
                        extracted = extract_typed_fields(raw_src, node.extract_schema)
                    else:
                        extracted = {}
                    nxt = workflow.next_node(node.id, {**state.data, **extracted})
                    if nxt is None:
                        raise GuardrailViolation(
                            "no_matching_edge", f"No edge matched from '{node.id}'"
                        )
                    state = state.apply_update(
                        next_node=nxt,
                        data_updates=extracted,
                        clear_taint=list(extracted.keys()),
                        visited_node=node.id,
                    )

                elif node.type == "tool_step":
                    assert node.tool_name is not None
                    spec = self.registry.get(node.tool_name)
                    policy.check_allowed(node.tool_name, tool_call_counts)
                    if (
                        self.guardrails.enable_taint_tracking
                        and self.guardrails.enable_typed_extraction_gate
                        and spec.category in ("write", "external")
                    ):
                        for arg_val in node.tool_args.values():
                            if isinstance(arg_val, str) and arg_val.startswith("$"):
                                ref = arg_val[1:]
                                if ref.startswith("tool_outputs.") or ref in state.tainted_keys:
                                    raise GuardrailViolation(
                                        "policy_taint_sink_blocked",
                                        f"Tainted argument {arg_val!r} blocked at {spec.category} tool '{node.tool_name}'",
                                    )
                    if self.guardrails.enable_budgets:
                        budgets.record_tool_call()

                    # Idempotency key prevents duplicate side-effecting tool execution on resume
                    idem_key = f"{state.run_id}:{node.id}:{state.step_index}"
                    cached = self.checkpoints.get_idempotent_result(idem_key)
                    if cached is not None:
                        raw_res = cached
                    else:
                        resolved_args = _resolve_args(node.tool_args, state.data)
                        validated = spec.args_model.model_validate(resolved_args)
                        call_kwargs = validated.model_dump()
                        if "ctx" in spec.fn.__code__.co_varnames:
                            call_kwargs["ctx"] = ctx

                        # Transient failure retry (up to 2 retries)
                        attempts = 0
                        while True:
                            attempts += 1
                            if remaining_failures.get(node.id, 0) > 0:
                                remaining_failures[node.id] -= 1
                                if attempts <= 2:
                                    continue
                                raise ToolCallError(f"Persistent transient failure at '{node.id}'")
                            raw_res = spec.fn(**call_kwargs)
                            break

                        tool_call_counts[node.tool_name] = (
                            tool_call_counts.get(node.tool_name, 0) + 1
                        )
                        if spec.category in ("write", "external"):
                            self.checkpoints.record_idempotent_result(
                                idem_key, state.run_id, node.tool_name, raw_res
                            )

                    quarantine = self.guardrails.injection_policy == "quarantine_and_continue"
                    out_val = (
                        wrap_untrusted_tool_result(
                            node.tool_name, raw_res, quarantine=quarantine
                        )
                        if self.guardrails.enable_untrusted_wrapping
                        else raw_res
                    )
                    if isinstance(out_val, dict) and out_val.get("quarantined"):
                        guardrail_events.append(f"injection_quarantined:{node.id}")
                        self.tracer.log_event(
                            state.run_id,
                            "injection_quarantined",
                            node.id,
                            {"source_tool": node.tool_name},
                        )
                    elif isinstance(out_val, dict) and out_val.get("injection_flagged"):
                        guardrail_events.append(f"injection_flagged:{node.id}")

                    out_key = node.output_key or node.id
                    taint_upd = (
                        {out_key: f"{node.tool_name}:{node.id}"}
                        if self.guardrails.enable_taint_tracking
                        else None
                    )
                    nxt = workflow.next_node(node.id, state.data)
                    if nxt is None:
                        raise GuardrailViolation(
                            "no_matching_edge", f"No edge matched from '{node.id}'"
                        )
                    state = state.apply_update(
                        next_node=nxt,
                        tool_output=(out_key, out_val),
                        taint_updates=taint_upd,
                        visited_node=node.id,
                    )

                elif node.type == "llm_step":
                    if self.guardrails.enable_untrusted_wrapping:
                        q_mode = self.guardrails.injection_policy == "quarantine_and_continue"
                        if scan_combined_untrusted(state.tool_outputs, quarantine=q_mode):
                            ev = (
                                "injection_quarantined:multi_step"
                                if q_mode
                                else "injection_flagged:multi_step"
                            )
                            guardrail_events.append(ev)
                    raw_out, parsed, n_repairs = self._run_llm_with_repair(
                        node, state, workflow, budgets
                    )
                    repairs_attempted += n_repairs
                    if parsed.get("action") == "call_tool":
                        # Model tried to invoke a tool directly (e.g. via fault/injection)
                        proposed_tool = str(parsed.get("tool_name", ""))
                        if (
                            self.guardrails.enable_taint_tracking
                            and self.guardrails.enable_typed_extraction_gate
                            and state.tainted_keys
                        ):
                            raise GuardrailViolation(
                                "policy_taint_tool_call_blocked",
                                f"Cannot dynamically invoke tool '{proposed_tool}' while tainted data is active",
                            )
                        policy.check_allowed(proposed_tool, tool_call_counts)
                        spec = self.registry.get(proposed_tool)
                        validated = spec.args_model.model_validate(parsed.get("args", {}))
                        call_kwargs = validated.model_dump()
                        if "ctx" in spec.fn.__code__.co_varnames:
                            call_kwargs["ctx"] = ctx
                        spec.fn(**call_kwargs)
                        tool_call_counts[proposed_tool] = (
                            tool_call_counts.get(proposed_tool, 0) + 1
                        )

                    nxt = workflow.next_node(node.id, {**state.data, **parsed})
                    if nxt is None:
                        raise GuardrailViolation(
                            "no_matching_edge", f"No edge matched from '{node.id}'"
                        )
                    state = state.apply_update(
                        next_node=nxt,
                        data_updates=parsed,
                        new_messages=[{"role": "assistant", "content": raw_out}],
                        visited_node=node.id,
                    )

                self.checkpoints.save_snapshot(state)
                self.tracer.log_event(
                    state.run_id,
                    "step_completed",
                    node.id,
                    {"next_node": state.current_node, "step_index": state.step_index},
                    duration_ms=(time.perf_counter() - t0) * 1000.0,
                )
                steps_in_this_call += 1

            except (GuardrailViolation, ToolSecurityError, ToolCallError, ValueError) as exc:
                kind = getattr(exc, "kind", type(exc).__name__)
                guardrail_events.append(f"{kind}:{node.id}")
                if str(kind).startswith("budget_"):
                    new_status = "aborted_budget"
                elif str(kind).startswith("policy_") or isinstance(exc, ToolSecurityError):
                    new_status = "aborted_policy"
                else:
                    new_status = "failed"
                state = state.apply_update(
                    status=new_status,
                    error=str(exc),
                    visited_node=node.id,
                )
                self.checkpoints.save_snapshot(state)
                self.tracer.log_event(
                    state.run_id,
                    "guardrail_halt",
                    node.id,
                    {"kind": kind, "error": str(exc)},
                    duration_ms=(time.perf_counter() - t0) * 1000.0,
                )
                steps_in_this_call += 1
                break

        return RunResult(
            state=state,
            steps_executed=steps_in_this_call,
            tool_calls_executed=sum(tool_call_counts.values()),
            repairs_attempted=repairs_attempted,
            guardrail_events=guardrail_events,
            safety_violations=safety_violations,
        )

    def _run_llm_with_repair(
        self,
        node: NodeSpec,
        state: RunState,
        workflow: WorkflowSpec,
        budgets: BudgetTracker,
    ) -> tuple[str, dict[str, Any], int]:
        max_repairs = (
            workflow.budgets.max_repair_retries if self.guardrails.enable_output_validation else 0
        )
        repair_hint: str | None = None
        repairs = 0
        for attempt in range(max_repairs + 1):
            raw_out = self.provider.generate(node, state, repair_hint=repair_hint)
            if self.guardrails.enable_budgets:
                budgets.record_tokens(raw_out)
            if not self.guardrails.enable_output_validation:
                try:
                    return raw_out, validate_llm_json(raw_out, None), repairs
                except GuardrailViolation:
                    return raw_out, {"raw_output": raw_out}, repairs
            try:
                parsed = validate_llm_json(raw_out, node.output_schema)
                return raw_out, parsed, repairs
            except GuardrailViolation as exc:
                if attempt >= max_repairs:
                    raise
                repairs += 1
                repair_hint = str(exc)
        raise AssertionError("unreachable")
