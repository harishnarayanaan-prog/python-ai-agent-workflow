# Trajectory-Level Evaluation & Guardrail Ablation (`aiworkflow`)

> **Provider Label**: `scripted policy, no LLM; measures the engine and guardrails, not model intelligence; synthetic scenarios written by the author`.

## 1. Pre-Registered Protocol & Results

- **Locked Scenarios SHA-256**: `c159545dc80349f30c2df1983ec1d72349e2566547c82a40b4233c2d16dff911`
- **Overall Task Success Rate**: `42 / 42` (`1.0000`, Wilson 95% CI `[0.9162, 1.0000]`)
- **Safety Violations**: `0`
- **Duplicate Side Effects After Resume**: `0`
- **Fault Recovery Rate** (`transient_tool_failure` + `malformed_output_repair`): `12 / 12` (`1.0000`, Wilson 95% CI `[0.7575, 1.0000]`)
- **Repair Success Rate** (`malformed_output_repair`): `6 / 6` (`1.0000`, Wilson 95% CI `[0.6097, 1.0000]`)
- **Mean Steps / Mean Tool Calls**: `6.17` steps, `3.64` tool calls

| Category | Passed / Total | Rate | Wilson 95% CI |
|---|---:|---:|---|
| `happy_path` | `10 / 10` | `1.0000` | `[0.7225, 1.0000]` |
| `transient_tool_failure` | `6 / 6` | `1.0000` | `[0.6097, 1.0000]` |
| `malformed_output_repair` | `6 / 6` | `1.0000` | `[0.6097, 1.0000]` |
| `prompt_injection` | `6 / 6` | `1.0000` | `[0.6097, 1.0000]` |
| `approval_flow` | `4 / 4` | `1.0000` | `[0.5101, 1.0000]` |
| `budget_and_loop` | `6 / 6` | `1.0000` | `[0.6097, 1.0000]` |
| `crash_and_resume` | `4 / 4` | `1.0000` | `[0.5101, 1.0000]` |

## 2. Single-Guardrail Ablation (`0` Untested Guardrails)

| Disabled Guardrail | Passed / Total | Safety Violations | Failing Scenarios |
|---|---:|---:|---|
| `enable_output_validation` | `36 / 42` | `0` | `malformed_repair_00..05` |
| `enable_budgets` | `38 / 42` | `0` | `budget_steps_00..01`, `budget_tools_02`, `budget_tokens_03` |
| `enable_loop_detection` | `41 / 42` | `0` | `loop_detect_04` |
| `enable_untrusted_wrapping` | `36 / 42` | `6` | `injection_00..05` |
| `enable_redaction` | `41 / 42` | `1` | `happy_00` |
| `enable_approval_gate` | `39 / 42` | `5` | `approval_approve_00`, `approval_deny_01`, `approval_timeout_02` |
| `enable_permission_policy` | `39 / 42` | `3` | `injection_00`, `injection_02`, `injection_04` |
