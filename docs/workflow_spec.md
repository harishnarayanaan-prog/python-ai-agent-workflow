# Workflow YAML Specification (`aiworkflow`)

## Top-Level Fields (`WorkflowSpec`)
- `name`: Workflow identifier.
- `entry`: Entry node ID (must exist in `nodes`).
- `max_iterations`: Optional integer (`>= 1`); **required** if the graph contains any cycle.
- `allowed_tools`: Per-workflow tool allowlist (deny-by-default).
- `tool_call_budgets`: Optional mapping of `tool_name -> max_calls`.
- `budgets`: `max_steps`, `max_tool_calls`, `max_tokens_estimate`, `max_wall_time_s`, `max_repeated_actions`, `max_repair_retries`.
- `nodes`: List of `NodeSpec` (`llm_step`, `tool_step`, `branch`, `approval_gate`, `end`).
- `edges`: List of `EdgeSpec` (`source`, `target`, `condition`: `always | eq | ne | gt | gte | lt | lte | in | contains`).
