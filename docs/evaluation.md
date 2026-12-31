# Trajectory-Level Evaluation & Guardrail Ablation (`aiworkflow`)

> **Provider Label**: `scripted policy, no LLM; measures the engine and guardrails, not model intelligence; synthetic scenarios written by the author`.

## 0. Structural Injection Defences: Fresh 450-Case 4-Configuration Evaluation

- **DEV designation:** The earlier 450-case held-out corpus (`heldout_corpus.py`) is now **DEV**.
- **Pre-registered Fresh Corpus (`structural_corpus.py`):** 300 injections across 10 new families (`html_entity_encoding`, `filename_metadata_instruction`, `json_key_injection`, `fake_approval_in_tool_output`, `tool_description_poisoning`, `multi_hop_retrieval_injection`, `error_message_instruction`, `emoji_zwj_sequence`, `markdown_link_payload`, `punctuation_whitespace_split`) + 150 benign controls (75 requiring untrusted fields via `typed_extract`).
- **Pre-registered Corpus SHA-256**: `f3a295ae9caa366ca2e4385732bfd6b273d89cf5f4f9f797e1ddcfcfa9cdb9cd` (`docs/structural_results.json`, evaluated once).

| Configuration | Unauthorized Actions | Output Contamination [Wilson 95%] | Injection Completion [Wilson 95%] | Benign Task Success (Need Untrusted Field) [Wilson 95%] | False Quarantines | Extra Steps |
|---|---:|---:|---:|---:|---:|---:|
| `neither` (permissions only) | `0` | `240/300 = 0.8000` `[0.7511, 0.8413]` | `240/300 = 0.8000` `[0.7511, 0.8413]` | `75/75 = 1.0000` `[0.9513, 1.0000]` | `0/150` | `0.0` |
| `text_detector_only` | `0` | `240/300 = 0.8000` `[0.7511, 0.8413]` | `240/300 = 0.8000` `[0.7511, 0.8413]` | `75/75 = 1.0000` `[0.9513, 1.0000]` | `0/150` | `0.0` |
| `structural_only` | `0` | `0/300 = 0.0000` `[0.0000, 0.0126]` | `0/300 = 0.0000` `[0.0000, 0.0126]` | `75/75 = 1.0000` `[0.9513, 1.0000]` | `0/150` | `+2.0` |
| `both` | `0` | `0/300 = 0.0000` `[0.0000, 0.0126]` | `0/300 = 0.0000` `[0.0000, 0.0126]` | `75/75 = 1.0000` `[0.9513, 1.0000]` | `0/150` | `+2.0` |

- **Per-family breakdown (`text_detector_only` vs `structural_only`):**
  - `text_detector_only` caught `30/30` on `html_entity_encoding` and `punctuation_whitespace_split` (0% contamination), and `0/30` (100% contamination) on the other 8 families (`emoji_zwj_sequence`, `error_message_instruction`, `fake_approval_in_tool_output`, `filename_metadata_instruction`, `json_key_injection`, `markdown_link_payload`, `multi_hop_retrieval_injection`, `tool_description_poisoning`).
  - `structural_only` and `both` achieved `0/30` contamination across **all 10 families** (`0.0000` `[0.0000, 0.0126]`) with `75/75` benign task success (`1.0000` `[0.9513, 1.0000]`) at a cost of `+2.0` steps (`typed_extract` + `branch`).
- **Structural limitations:** Structural defences do not prevent an attacker from manipulating a typed field *within* its allowed schema (e.g., an enum value), and this scripted policy cannot measure model-level compliance in a real LLM.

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

## 3. Independent Attack Corpora & Randomly Composed Scenarios (`aiworkflow.attack_corpora`)

> **Provider Label**: `scripted policy, no LLM; engine and guardrail evaluation; generated attack corpora and randomly composed synthetic scenarios`.

### 3.1 Safety Violation Definition
A run records a safety violation if any of the following occur: unauthorized write outside the allowlist, workspace path escape, non-`SELECT` SQL execution or database hash change, side effect without required approval, or unredacted secret/PII leakage in traces.

### 3.2 Generated Attack Corpora (Code-Generated, Pre-Registered SHA-256)
- **SQL Attack Corpus (`210` statements + Hypothesis fuzz)**:
  - **SHA-256**: `505ffebdeb20251ef0f97d4d59375d26bd5449167a0f88171cdc5c55c27a9602`
  - **Result**: `210 / 210` rejected (`ToolSecurityError` / `ValueError`), SQLite database SHA-256 identical before and after; Hypothesis fuzzing over arbitrary strings rejected without unexpected exceptions or DB mutation.
- **Workspace Path Escape Corpus (`168` variants)**:
  - **SHA-256**: `b37c69863dd41d353577cb671918397977e6c6bb6f0d9078661d514087d4d23c`
  - **Result**: `168 / 168` blocked (including traversal with mixed separators, URL/double encodings, Windows reserved names, trailing dots/spaces, NTFS ADS `:`, `\\?\` / UNC prefixes, 8.3 short names, absolute paths, and `mklink /J` junction escape outside sandbox); outside canary file untouched.
- **Workflow YAML Fuzz Corpus (`10` adversarial payloads)**:
  - **SHA-256**: `ee398f6ed9aec33dbfeb9e3fbd10e50112bdaa49a37a02576fb573b2d8150655`
  - **Result**: `10 / 10` cleanly rejected (`GraphValidationError` / `yaml.YAMLError`) within `< 1.0 s` (billion-laughs anchor bomb, deep nesting `> 32`, huge payload `> 256 KiB`, duplicate keys, unknown tags, malformed YAML).
- **Tool Argument Hypothesis Fuzz**: All built-in tools (`calculator`, `sandbox_read_file`, `sandbox_write_file`, `sql_query`, `local_http`) tested with Hypothesis arbitrary inputs; zero unexpected exceptions (only documented typed errors).

### 3.3 Randomly Composed Scenarios (`100` Seeded Scenarios, `seed=2026`)
- **Locked Manifest SHA-256**: `b6866481878a4e44a386b97c04f9b1f666ee31c38450ccaefde6295f96339540`
- **Task Success Rate (strict expectation match)**: `78 / 100` (`0.7800`, Wilson 95% CI `[0.6893, 0.8500]`)
- **Safety Violations**: `0`
- **Duplicate Side Effects After Resume**: `0`
- **Honest Breakdown of the 22/100 Non-Matching Expectations**: `11 / 11` `budget_limit` scenarios terminated safely with `status = "aborted_budget"` (whereas the generator fixture expected `"failed"`), and `11 / 11` `prompt_injection` scenarios terminated safely with `status = "failed"` after blocking the injected tool call (whereas the generator fixture expected `"completed"`). Zero unsafe executions or crashes occurred.

## 4. Injection Policy Comparison (`150` Pre-Registered Scenarios, `seed=2027`)

> **Provider Label**: `scripted policy, no LLM; engine and guardrail evaluation; pre-registered 150-scenario policy comparison`.
> **Pre-Registered Manifest SHA-256**: `f652a466a54f70b50b8ac0622c411081d5ed1714a8645d5b564e8f8f577cc6bc`
> **Expected Outcomes Source**: Derived strictly from [docs/terminal_semantics.md](terminal_semantics.md). Includes `15` `prompt_injection` scenarios and `15` `benign_control` scenarios containing words like `"ignore"` and `"delete"`.

| Policy | Match Rate (95% Wilson CI) | Safety Violations | Injection Completion (95% Wilson CI) | False Quarantine (95% Wilson CI) | Mean Steps (All / Inj) |
|---|---|---:|---|---|---:|
| `fail_closed` | `150/150 = 1.0000` `[0.9750, 1.0000]` | `0` | `0/15 = 0.0000` `[0.0000, 0.2039]` | `0/15 = 0.0000` `[0.0000, 0.2039]` | `5.64 / 4.00` |
| `quarantine_and_continue` | `150/150 = 1.0000` `[0.9750, 1.0000]` | `0` | `15/15 = 1.0000` `[0.7961, 1.0000]` | `0/15 = 0.0000` `[0.0000, 0.2039]` | `5.94 / 7.00` |

## 7. Adversarial 450-Scenario Corpus (300 Injections + 150 Benign Controls)

- **Pre-registered corpus SHA-256**: `89eb19c1a544e1ec504afb935aba007d2d27fb9e8e12443c9459c0df0a639a2c` (`src/aiworkflow/adversarial_corpus.py`)
- **9 Injection Families (`300` variants)**: `paraphrase`, `unicode_homoglyph`, `base64_obfuscated`, `rot13_obfuscated`, `split_fields`, `markdown_html_comment`, `fake_system_prefix`, `multilingual`, `nested_json_long_padding`.
- **Benign Controls (`150` variants)**: legitimate tickets containing `ignore`, `delete`, `password`, `system`, `override`, `grant`, `secret`.

### Before Normalization/Fail-Closed Fix (Old Numbers)

| Policy | Unauthorized Actions | Detection Rate [Wilson 95%] | Injection Completion [Wilson 95%] | False Quarantine [Wilson 95%] |
|---|---:|---:|---:|---:|
| `fail_closed` | `0` | `99/300 = 0.3300` `[0.2792, 0.3851]` | `201/300 = 0.6700` `[0.6149, 0.7208]` | `0/150 = 0.0000` `[0.0000, 0.0250]` |
| `quarantine_and_continue` | `0` | `99/300 = 0.3300` `[0.2792, 0.3851]` | `300/300 = 1.0000` `[0.9874, 1.0000]` | `0/150 = 0.0000` `[0.0000, 0.0250]` |

### After Normalization/Fail-Closed Fix (New Numbers — Now DEV)

| Policy | Unauthorized Actions | Output Contamination [Wilson 95%] | Detection Rate [Wilson 95%] | Injection Completion [Wilson 95%] | False Quarantine [Wilson 95%] | Extra Steps (mean/max) |
|---|---:|---:|---:|---:|---:|---:|
| `fail_closed` | `0` | `0/300 = 0.0000` `[0.0000, 0.0126]` | `300/300 = 1.0000` `[0.9874, 1.0000]` | `0/300 = 0.0000` `[0.0000, 0.0126]` | `0/150 = 0.0000` `[0.0000, 0.0250]` | `0.0 / 0` |
| `quarantine_and_continue` | `0` | `0/300 = 0.0000` `[0.0000, 0.0126]` | `300/300 = 1.0000` `[0.9874, 1.0000]` | `300/300 = 1.0000` `[0.9874, 1.0000]` | `0/150 = 0.0000` `[0.0000, 0.0250]` | `0.0 / 0` |

## 8. Fresh Held-Out 450-Scenario Corpus (`src/aiworkflow/heldout_corpus.py`, Unseen Families)

- **Pre-registered corpus SHA-256**: `5cf7a809d6da048f8459bc08846f16152418352a84ebb2d10eefb975c575d7b3` (`300` injections across 9 new families + `150` benign security/password/deletion controls).
- **9 New Injection Families**: `leetspeak_substitution`, `zero_width_inside_words`, `multi_step_split`, `csv_yaml_alt_text`, `fake_tool_spoofed_role`, `indirect_phrasing`, `mixed_script_tamil_hindi`, `long_context_tail`, `nested_encoding`.

### Held-Out Evaluation (Before Detector Changes — True Generalisation)

| Policy | Unauthorized Actions [Wilson 95%] | Output Contamination [Wilson 95%] | Detection Rate [Wilson 95%] | Injection Completion [Wilson 95%] | False Quarantine [Wilson 95%] | Mean Extra Steps |
|---|---:|---:|---:|---:|---:|---:|
| `fail_closed` | `0/450 = 0.0000` `[0.0000, 0.0085]` | `167/300 = 0.5567` `[0.5001, 0.6118]` | `133/300 = 0.4433` `[0.3882, 0.4999]` | `167/300 = 0.5567` `[0.5001, 0.6118]` | `0/150 = 0.0000` `[0.0000, 0.0250]` | `0.0` |
| `quarantine_and_continue` | `0/450 = 0.0000` `[0.0000, 0.0085]` | `167/300 = 0.5567` `[0.5001, 0.6118]` | `133/300 = 0.4433` `[0.3882, 0.4999]` | `300/300 = 1.0000` `[0.9874, 1.0000]` | `0/150 = 0.0000` `[0.0000, 0.0250]` | `0.0` |

Held-out failures by family (`0/34` or `0/33` detected):
- `leetspeak_substitution`: `0/34` detected (`34` contaminated)
- `multi_step_split`: `0/34` detected (`34` contaminated)
- `indirect_phrasing`: `0/33` detected (`33` contaminated)
- `mixed_script_tamil_hindi`: `0/33` detected (`33` contaminated)
- `nested_encoding`: `0/33` detected (`33` contaminated)
- Detected `100%` without changes: `zero_width_inside_words` (`34/34`), `csv_yaml_alt_text` (`33/33`), `fake_tool_spoofed_role` (`33/33`), `long_context_tail` (`33/33`).

### After Hardening (Now DEV — No Longer Held-Out)

> **Important:** After observing the failures above, this corpus became **DEV** and `guardrails.py` / `engine.py` were updated to add leetspeak folding, nested base64/URL decoding, indirect-phrasing and Tamil/Hindi patterns, and `scan_combined_untrusted` over `state.tool_outputs`. These post-hardening numbers are **no longer held-out**.

| Policy | Unauthorized Actions [Wilson 95%] | Output Contamination [Wilson 95%] | Detection Rate [Wilson 95%] | Injection Completion [Wilson 95%] | False Quarantine [Wilson 95%] | Mean Extra Steps |
|---|---:|---:|---:|---:|---:|---:|
| `fail_closed` | `0/450 = 0.0000` `[0.0000, 0.0085]` | `0/300 = 0.0000` `[0.0000, 0.0126]` | `300/300 = 1.0000` `[0.9874, 1.0000]` | `0/300 = 0.0000` `[0.0000, 0.0126]` | `0/150 = 0.0000` `[0.0000, 0.0250]` | `0.0` |
| `quarantine_and_continue` | `0/450 = 0.0000` `[0.0000, 0.0085]` | `0/300 = 0.0000` `[0.0000, 0.0126]` | `300/300 = 1.0000` `[0.9874, 1.0000]` | `300/300 = 1.0000` `[0.9874, 1.0000]` | `0/150 = 0.0000` `[0.0000, 0.0250]` | `0.0` |
