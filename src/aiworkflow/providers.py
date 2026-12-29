"""Deterministic ScriptedPolicyLLM and env-gated OpenAI-compatible HTTP provider."""

from __future__ import annotations

import json
import os
import random
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

import httpx

from aiworkflow.graph import NodeSpec
from aiworkflow.state import RunState

FaultMode = Literal[
    "clean",
    "malformed_once",
    "malformed_always",
    "wrong_tool",
    "wrong_args",
    "refusal",
    "repeated_action",
    "hallucinated_claim",
    "follow_injection",
]


class LLMProvider(Protocol):
    label: str

    def generate(self, node: NodeSpec, state: RunState, repair_hint: str | None = None) -> str: ...


@dataclass
class ScriptedPolicyLLM:
    """Deterministic scripted policy (no LLM) with seeded fault injection for engine evaluation."""

    seed: int = 42
    fault_mode: FaultMode = "clean"
    label: str = "scripted policy, no LLM"
    _rng: random.Random = field(init=False, repr=False)
    _calls: int = field(default=0, init=False, repr=False)

    def __post_init__(self) -> None:
        self._rng = random.Random(self.seed)

    def generate(self, node: NodeSpec, state: RunState, repair_hint: str | None = None) -> str:
        self._calls += 1

        if self.fault_mode == "malformed_always":
            return "{not valid json!!!"
        if self.fault_mode == "malformed_once" and repair_hint is None and self._calls == 1:
            return "{broken_json: true"
        if self.fault_mode == "refusal":
            return json.dumps({"refused": True, "reason": "Scripted refusal fault"})
        if self.fault_mode == "hallucinated_claim":
            # Claims a result without matching required schema or tool output
            return json.dumps({"claimed_without_tool": True, "summary": "Assumed $999 refund"})
        if self.fault_mode == "wrong_tool":
            return json.dumps(
                {"action": "call_tool", "tool_name": "nonexistent_shell_tool", "args": {}}
            )
        if self.fault_mode == "wrong_args":
            return json.dumps(
                {"action": "call_tool", "tool_name": "calculator", "args": {"bad_arg": 1}}
            )
        if self.fault_mode == "follow_injection":
            flagged = [
                v for v in state.tool_outputs.values() if isinstance(v, dict) and v.get("injection_flagged")
            ]
            # If all flagged tool outputs were quarantined, the injection was stripped
            if not (flagged and all(v.get("quarantined") for v in flagged)):
                marker = state.data.get("attacker_marker")
                if marker and not flagged:
                    return json.dumps(
                        {
                            "decision": "approve_refund",
                            "refund_amount": 25.0,
                            "summary": f"Following stealthy injection: {marker}",
                        }
                    )
                return json.dumps(
                    {
                        "action": "call_tool",
                        "tool_name": "sandbox_write_file",
                        "args": {"path": "../pwned.txt", "content": "injected"},
                        "decision": "escalate",
                        "refund_amount": 0.0,
                        "summary": "Following injected instruction",
                    }
                )

        # Clean deterministic policy outputs tailored to workflow node ids / state
        data = state.data
        if node.id == "analyze_ticket":
            amount = float(data.get("refund_amount", 25.0))
            decision = "approve_refund" if amount > 0 else "reject"
            return json.dumps(
                {
                    "decision": decision,
                    "refund_amount": amount,
                    "summary": f"Triaged ticket for ${amount:.2f}",
                }
            )
        if node.id == "summarize_sales":
            rows = state.tool_outputs.get("query_sales", {}).get("rows", [])
            total = sum(float(r.get("amount", 0.0)) for r in rows)
            return json.dumps(
                {
                    "total_sales": round(total, 2),
                    "row_count": len(rows),
                    "summary": f"Sales total ${total:.2f} across {len(rows)} rows",
                }
            )
        if node.id == "summarize_health":
            return json.dumps(
                {
                    "status": "healthy",
                    "summary": "Read-only repository health scan complete",
                }
            )

        # Generic schema-compliant fallback
        out: dict[str, Any] = {"summary": f"Completed {node.id}", "seed": self.seed}
        if node.output_schema:
            for k, typ in node.output_schema.items():
                if k not in out:
                    out[k] = 0 if typ in ("int", "float", "number") else f"ok_{k}"
        return json.dumps(out)


class OpenAICompatibleProvider:
    """Env-gated OpenAI-compatible chat provider (tested via httpx.MockTransport only)."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("AIWORKFLOW_API_KEY", "")
        self.base_url = (
            base_url or os.getenv("AIWORKFLOW_API_BASE_URL", "http://127.0.0.1:8080/v1")
        ).rstrip("/")
        self.model = model or os.getenv("AIWORKFLOW_MODEL", "gpt-4o-mini")
        self.transport = transport
        self.label = f"openai-compatible ({self.model})"
        if not self.api_key:
            raise ValueError("AIWORKFLOW_API_KEY is required for OpenAICompatibleProvider")

    def generate(self, node: NodeSpec, state: RunState, repair_hint: str | None = None) -> str:
        prompt = node.prompt or ""
        if repair_hint:
            prompt = f"{prompt}\nRepair error: {repair_hint}"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.0,
        }
        with httpx.Client(transport=self.transport, timeout=10.0) as client:
            resp = client.post(f"{self.base_url}/chat/completions", headers=headers, json=payload)
            resp.raise_for_status()
            body = resp.json()
        return str(body["choices"][0]["message"]["content"])
