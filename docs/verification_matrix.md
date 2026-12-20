# Verification Matrix (`aiworkflow`)

| Component | Verification Evidence | Status |
|---|---|---|
| Graph & State (`graph.py`, `state.py`) | `tests/test_graph_state_tools.py` | Unit-test verified |
| Safe Tools (`tools.py`: AST calc, SQL RO, sandbox) | `tests/test_graph_state_tools.py`, `tests/test_attack_corpora_and_coverage.py` (symlink/junction tested outside sandbox via `cmd /c mklink /J`) | Unit-test verified |
| Guardrails, Checkpoint, Approvals, Tracing | `tests/test_engine_guardrails.py` | Integration-test verified |
| OpenAI-compatible HTTP provider | `tests/test_engine_guardrails.py` (`httpx.MockTransport`) | Mock-verified |
| CLI, Examples, FastAPI SHOULD tier | `tests/test_cli_api_eval.py`, `tests/test_attack_corpora_and_coverage.py` | Integration-test verified |
| 42-Scenario Eval & Guardrail Ablation | `aiworkflow eval --ablation`, `docs/evaluation.md` | Unit-test verified |
| Attack Corpora (210 SQL, 168 Path, 10 YAML, Hypothesis) & 100 Composed Scenarios | `tests/test_attack_corpora_and_coverage.py`, `docs/evaluation.md` | Unit-test verified |
| Lint (`ruff check src tests`) | `ruff check src tests` (0 errors) | Lint verified |
| React dashboard / Real-LLM smoke / Docker | — | Not verified |
