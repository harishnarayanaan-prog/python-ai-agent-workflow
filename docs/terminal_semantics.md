# Terminal Status Semantics (`aiworkflow`)

Every workflow run terminates in one of the documented terminal statuses below (or pauses in `waiting_approval` before resolving). Expected outcomes in evaluation manifests are derived strictly from these semantics.

| Status | Meaning | Trigger Conditions |
|---|---|---|
| `completed` | Workflow reached an `end` node safely. | Normal completion, successful fault/repair recovery, approved `approval_gate`, or `quarantine_and_continue` where injected tool content was quarantined and the original task finished without executing the injected action. |
| `failed` | Workflow halted due to an execution, validation, or loop error. | Persistent `ToolCallError` after retries, `malformed_output` after exhausting repair retries, `loop_detected`, or `no_matching_edge` / `ValueError`. |
| `aborted_budget` | Workflow halted because a resource budget was exceeded. | `budget_steps` (`max_steps`), `budget_tool_calls` (`max_tool_calls`), `budget_tokens` (`max_tokens_estimate`), `budget_wall_time` (`max_wall_time_s`), or `max_iterations`. |
| `aborted_policy` | Workflow halted because a security or injection policy blocked execution. | `fail_closed` injection policy when an injection directive is detected or attempted, `PermissionDeniedError` (tool outside `allowed_tools` or per-tool budget), or `ToolSecurityError` (path escape / unsafe SQL). |
| `denied` | Human approval gate denied or timed out. | Explicit denial or timeout at an `approval_gate` node. |
