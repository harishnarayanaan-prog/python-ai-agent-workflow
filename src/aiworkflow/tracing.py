"""JSONL step tracing with secret/PII redaction and word-count token estimates."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aiworkflow.guardrails import redact_value


class TraceLogger:
    """Appends structured JSONL trace events per workflow run."""

    def __init__(self, trace_dir: str | Path, enable_redaction: bool = True) -> None:
        self.trace_dir = Path(trace_dir)
        self.trace_dir.mkdir(parents=True, exist_ok=True)
        self.enable_redaction = enable_redaction

    def trace_path(self, run_id: str) -> Path:
        return self.trace_dir / f"{run_id}.jsonl"

    def log_event(
        self,
        run_id: str,
        event_type: str,
        node_id: str,
        payload: dict[str, Any],
        duration_ms: float = 0.0,
        token_estimate: int | None = None,
    ) -> None:
        clean_payload = redact_value(payload) if self.enable_redaction else payload
        record: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "run_id": run_id,
            "event_type": event_type,
            "node_id": node_id,
            "duration_ms": round(duration_ms, 3),
            "token_estimate": token_estimate,
            "token_estimate_note": "estimate" if token_estimate is not None else None,
            "payload": clean_payload,
        }
        with self.trace_path(run_id).open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, default=str) + "\n")

    def read_trace(self, run_id: str) -> list[dict[str, Any]]:
        p = self.trace_path(run_id)
        if not p.exists():
            return []
        return [
            json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()
        ]
