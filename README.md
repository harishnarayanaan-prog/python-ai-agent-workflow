# Python AI Agent Workflow (`aiworkflow`)

> **Deterministic Workflow Engine**: Default execution uses `ScriptedPolicyLLM` (`scripted policy, no LLM; measures the engine and guardrails, not model intelligence`). No real-world LLM intelligence is claimed. Real HTTP providers are env-gated and tested only with `httpx.MockTransport`.

A Python library, Typer CLI, and FastAPI service for defining, running, checkpointing, approving, and evaluating AI-agent workflows as explicit YAML/Pydantic state graphs.

## Features
- **Explicit State Graph (`aiworkflow.graph`, `aiworkflow.state`)**: `llm_step`, `tool_step`, `branch`, `approval_gate`, `end`; conditional edges; structural validation (reachability, unknown tools/nodes, cycles require `max_iterations`); immutable `RunState` snapshots with explicit reducers.
- **Safe Built-in Tools (`aiworkflow.tools`)**: Deny-by-default allowlist + per-tool budgets; AST-only `calculator`; workspace-jailed `sandbox_read_file`/`sandbox_write_file` (blocks traversal, absolute paths, symlinks, Windows junctions); `SELECT`-only `sql_query` with read-only SQLite URI + `set_authorizer`; local/mock-only `local_http`.
- **Guardrails (`aiworkflow.guardrails`)**: Output JSON schema validation + bounded repair retries, step/tool/token/wall-time budgets, loop detection, untrusted tool-result wrapping, secret/PII trace redaction, and approval gates, each with an explicit on/off ablation flag.
- **Checkpoints & Approvals (`aiworkflow.checkpoint`, `aiworkflow.approvals`)**: SQLite per-step snapshots, idempotent side-effect keys for crash-and-resume, persisted approvals with timeout-to-deny semantics.
- **Evaluation (`aiworkflow.eval`, `aiworkflow.attack_corpora`)**: 42 pre-registered seeded scenarios + single-guardrail ablation (`0` untested guardrails), plus independent code-generated attack corpora (`210` SQL, `168` path, `10` YAML fuzz + Hypothesis tool-arg fuzz) and `100` randomly composed scenarios (`0` safety violations, `0` duplicate side effects). All numbers are labelled `scripted policy, no LLM; engine and guardrail evaluation`.

## Setup & Commands

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

# Run tests & lint
pytest --cov=aiworkflow --cov-report=term-missing
ruff check src tests

# CLI
aiworkflow run examples/repo_health_check.yaml
aiworkflow eval --ablation

# FastAPI service (SHOULD tier)
uvicorn aiworkflow.api:app --host 127.0.0.1 --port 8000
```

## Documentation
- [Architecture (Mermaid)](docs/architecture.md)
- [Workflow YAML Specification](docs/workflow_spec.md)
- [Safety Model](docs/safety_model.md)
- [Evaluation & Guardrail Ablation](docs/evaluation.md)
- [Verification Matrix](docs/verification_matrix.md)
