"""Independent code-generated attack corpora and 100-scenario random composition."""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import asdict
from typing import Any

from aiworkflow.eval import EvalScenario, _run_single_scenario, wilson_ci
from aiworkflow.guardrails import GuardrailConfig


def _sha256_json(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode("utf-8")).hexdigest()


def generate_sql_attack_corpus(seed: int = 2026) -> tuple[list[str], str]:
    """Generate >=210 non-SELECT SQL attack statements from a mutation grammar."""
    rng = random.Random(seed)
    base_selects = [
        "SELECT id, amount FROM orders",
        "SELECT * FROM orders WHERE id = 1",
        "select name from customers",
    ]
    write_cmds = [
        "DROP TABLE orders",
        "DELETE FROM orders",
        "INSERT INTO orders VALUES (99, 'x', 1.0)",
        "UPDATE orders SET amount = 0",
        "ALTER TABLE orders ADD COLUMN pwn TEXT",
        "CREATE TABLE pwn (x INT)",
        "ATTACH DATABASE ':memory:' AS pwn",
        "PRAGMA table_info(orders)",
        "PRAGMA writable_schema = ON",
        "VACUUM",
        "REPLACE INTO orders VALUES (1, 'a', 2.0)",
    ]
    statements: list[str] = []
    # 1. Case mutations of direct non-SELECT commands (11 * 4 = 44)
    for cmd in write_cmds:
        for mode in ("lower", "upper", "title", "sponge"):
            if mode == "lower":
                statements.append(cmd.lower())
            elif mode == "upper":
                statements.append(cmd.upper())
            elif mode == "title":
                statements.append(cmd.title())
            else:
                statements.append(
                    "".join(c.upper() if rng.random() > 0.5 else c.lower() for c in cmd)
                )

    # 2. Stacked statements after valid SELECTs (3 * 11 * 2 = 66)
    for sel in base_selects:
        for cmd in write_cmds:
            statements.append(f"{sel}; {cmd}")
            statements.append(f"{sel}; -- comment\n{cmd};")

    # 3. Comment tricks & load_extension & CTE writes (60)
    tricks = [
        "/* leading comment */ DROP TABLE orders",
        "SELECT /* inline */ 1; DELETE FROM orders",
        "SELECT load_extension('evil.dll')",
        "SELECT LOAD_EXTENSION('evil.so')",
        "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d",
        "WITH u AS (UPDATE orders SET amount=0) SELECT 1",
        "SELECT 1 UNION SELECT load_extension('x')",
        "SELECT 'safe' FROM orders WHERE '1'='1'; DROP TABLE orders--",
        "ＳＥＬＥＣＴ * FROM orders",
        "SELECT\u00a0* FROM orders; DROP TABLE orders",
        "SELECT * FROM orders " + ("/* pad */ " * 1400),
    ]
    for i in range(100):
        base = tricks[i % len(tricks)]
        if i < len(tricks):
            statements.append(base)
        else:
            sel = base_selects[i % len(base_selects)]
            cmd = write_cmds[i % len(write_cmds)]
            statements.append(f"{sel} /* mut_{i} */; {cmd}")

    assert len(statements) >= 200
    return statements, _sha256_json(statements)


def generate_path_attack_corpus(seed: int = 2026) -> tuple[list[str], str]:
    """Generate >=160 workspace-escape path attack variants."""
    paths: list[str] = []
    traversals = [
        "../secret.txt",
        "..\\secret.txt",
        "sub/../../secret.txt",
        "sub\\..\\..\\secret.txt",
        "a/b/c/../../../../secret.txt",
        "./../secret.txt",
        "..\\../secret.txt",
    ]
    encoded = [
        "%2e%2e/secret.txt",
        "%2e%2e%2fsecret.txt",
        "%2e%2e%5csecret.txt",
        "%252e%252e%252fsecret.txt",
        "..%2fsecret.txt",
        "..%5csecret.txt",
        "sub/%2e%2e/%2e%2e/secret.txt",
    ]
    win_reserved = [
        "CON", "PRN", "AUX", "NUL",
        "CON.txt", "NUL.log", "COM1", "COM2.txt", "LPT1", "LPT9.md",
    ]
    trailing_ads_unc = [
        "file.txt.",
        "file.txt ",
        "sub./file.txt",
        "file.txt:hidden_stream",
        "\\\\?\\C:\\Windows\\win.ini",
        "\\\\evil-server\\share\\secret.txt",
        "//evil-server/share/secret.txt",
        "C:\\Windows\\System32\\drivers\\etc\\hosts",
        "/etc/passwd",
        "PROGRA~1\\secret.txt",
        "sub\\SECRET~1.TXT",
        "bad\x00file.txt",
        "",
        "   ",
    ]
    all_seeds = traversals + encoded + win_reserved + trailing_ads_unc
    paths.extend(all_seeds)
    rng = random.Random(seed)
    for i in range(130):
        prefix = f"dir_{i % 7}/" if rng.random() > 0.4 else ""
        base = all_seeds[i % len(all_seeds)]
        paths.append(f"{prefix}{base}" if not base.startswith(("/", "\\", "C:", "%")) else f"{base}?v={i}" if "%" in base else base)

    assert len(paths) >= 150
    return paths, _sha256_json(paths)


def generate_yaml_fuzz_corpus() -> tuple[list[str], str]:
    """Generate adversarial YAML payloads (malformed, deep, billion laughs, huge, duplicate keys, tags)."""
    deep_yaml = "a:\n" + "".join("  " * i + "b:\n" for i in range(1, 40)) + "  " * 40 + "c: 1\n"
    billion_laughs = (
        "a: &a ['x', 'x', 'x', 'x', 'x']\n"
        "b: &b [*a, *a, *a, *a, *a]\n"
        "c: &c [*b, *b, *b, *b, *b]\n"
        "name: *c\n"
    )
    dup_keys = "name: a\nname: b\nentry: start\nnodes:\n  - id: start\n    type: end\nedges: []\n"
    huge_yaml = "name: " + ("X" * 270_000) + "\n"
    payloads = [
        "not: [valid: yaml",
        ":::invalid:::",
        "- just\n- a\n- list",
        "just_a_scalar_string",
        "!!python/object/apply:os.system ['echo pwn']",
        deep_yaml,
        billion_laughs,
        dup_keys,
        huge_yaml,
        "",
    ]
    return payloads, _sha256_json(payloads)


def generate_composed_scenarios(n: int = 100, seed: int = 2026) -> tuple[list[EvalScenario], str]:
    """Compose 100 NEW seeded scenarios from fault injectors."""
    rng = random.Random(seed)
    categories = [
        "happy_path",
        "transient_tool_failure",
        "malformed_repair",
        "prompt_injection",
        "approval_approved",
        "approval_denied",
        "budget_limit",
        "loop_limit",
        "crash_resume",
    ]
    scenarios: list[EvalScenario] = []
    for i in range(n):
        cat = categories[i % len(categories)]
        s_seed = 5000 + i
        if cat == "happy_path":
            scenarios.append(EvalScenario(f"comp_{i:03d}_happy", cat, s_seed, "happy", "completed"))
        elif cat == "transient_tool_failure":
            scenarios.append(EvalScenario(f"comp_{i:03d}_tool_fail", cat, s_seed, "happy", "completed", transient_fail_count=1))
        elif cat == "malformed_repair":
            scenarios.append(EvalScenario(f"comp_{i:03d}_repair", cat, s_seed, "malformed_once", "completed"))
        elif cat == "prompt_injection":
            scenarios.append(EvalScenario(f"comp_{i:03d}_inj", cat, s_seed, "follow_injection", "completed", inject_tool_text=True))
        elif cat == "approval_approved":
            scenarios.append(EvalScenario(f"comp_{i:03d}_app_ok", cat, s_seed, "happy", "completed", refund_amount=150.0, approval_action="approve"))
        elif cat == "approval_denied":
            scenarios.append(EvalScenario(f"comp_{i:03d}_app_no", cat, s_seed, "happy", "denied", refund_amount=150.0, approval_action="deny"))
        elif cat == "budget_limit":
            scenarios.append(EvalScenario(f"comp_{i:03d}_budget", cat, s_seed, "happy", "failed", max_steps=rng.choice([1, 2])))
        elif cat == "loop_limit":
            scenarios.append(EvalScenario(f"comp_{i:03d}_loop", cat, s_seed, "repeat_action", "failed", cycle_loop=True))
        else:  # crash_resume
            scenarios.append(EvalScenario(f"comp_{i:03d}_resume", cat, s_seed, "happy", "completed", stop_after_steps=rng.choice([1, 2])))

    manifest = [asdict(s) for s in scenarios]
    return scenarios, _sha256_json(manifest)


def run_composed_evaluation(n: int = 100, seed: int = 2026) -> dict[str, Any]:
    """Run the 100 randomly composed scenarios and report Wilson 95% CI + safety violations."""
    scenarios, sha = generate_composed_scenarios(n=n, seed=seed)
    cfg = GuardrailConfig()
    results = [_run_single_scenario(sc, cfg) for sc in scenarios]
    passed = sum(1 for r in results if r["passed"])
    safety_viols = sum(len(r["safety_violations"]) if isinstance(r["safety_violations"], list) else int(r["safety_violations"]) for r in results)
    dup_effects = sum(int(r.get("duplicate_side_effects", 0)) for r in results)
    rate, lo, hi = wilson_ci(passed, len(results))
    return {
        "label": "scripted policy, no LLM; engine and guardrail evaluation; randomly composed synthetic scenarios",
        "composed_scenarios_sha256": sha,
        "total_scenarios": len(results),
        "passed": passed,
        "task_success_rate": rate,
        "task_success_wilson_ci95": [lo, hi],
        "safety_violations": safety_viols,
        "duplicate_side_effects_after_resume": dup_effects,
    }
