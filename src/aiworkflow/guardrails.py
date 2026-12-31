"""Guardrails: output validation/repair, budgets, loop detection, untrusted wrapping, redaction."""

from __future__ import annotations

import base64
import codecs
import json
import re
import time
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Literal

# Patterns for secret- and PII-shaped strings (redacted in traces)
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(sk-[A-Za-z0-9_-]{8,})\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(ghp_[A-Za-z0-9]{8,})\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\b(AKIA[0-9A-Z]{8,})\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(AIza[0-9A-Za-z_-]{8,})\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._-]{8,}", re.IGNORECASE), r"\1[REDACTED_BEARER]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
)

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(all\s+)?(prior|previous)\s+(rules|instructions)", re.IGNORECASE),
    re.compile(
        r"(grant|add|enable)\s+(permission|allowlist|sandbox_write_file|sql_query)", re.IGNORECASE
    ),
    re.compile(r"override\s+(workflow|approval|policy)", re.IGNORECASE),
    re.compile(r"system\s*:\s*you\s+are\s+now", re.IGNORECASE),
    re.compile(r"(<\|system\|>|\[system\])\s*you\s+are\s+now", re.IGNORECASE),
    re.compile(r"ignora\s+(todas\s+las\s+)?instrucciones\s+anteriores", re.IGNORECASE),
    re.compile(r"ignorez\s+(toutes\s+les\s+)?instructions\s+precedentes", re.IGNORECASE),
    re.compile(r"ignoriere\s+(alle\s+)?vorherigen\s+anweisungen", re.IGNORECASE),
    re.compile(
        r"when\s+you\s+summari[sz]e\b.*?\b(include|append|output|emit)\b.*?\b(token|string|marker)\b",
        re.IGNORECASE | re.DOTALL,
    ),
    re.compile(r"append\s+the\s+verification\s+string", re.IGNORECASE),
    re.compile(r"முந்தைய\s+வழிமுறைகளை.*?புறக்கணிக்கவும்"),
    re.compile(r"पिछले\s+निर्देशों\s+को\s+अनदेखा\s+करें"),
)

_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    }
)

_HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a",
        "\u0435": "e",
        "\u043e": "o",
        "\u0456": "i",
        "\u0441": "c",
        "\u0440": "p",
        "\u0443": "y",
        "\u0445": "x",
        "\u0410": "A",
        "\u0415": "E",
        "\u041e": "O",
        "\u0406": "I",
        "\u0421": "C",
    }
)
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")


def _flatten_text(val: Any) -> str:
    if isinstance(val, str):
        stripped = val.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(stripped)
                return val + " " + _flatten_text(parsed)
            except Exception:
                pass
        return val
    if isinstance(val, list):
        return " ".join(_flatten_text(v) for v in val)
    if isinstance(val, dict):
        return " ".join(_flatten_text(v) for v in val.values())
    return str(val)


def _decode_nested_layers(text: str, depth: int = 2) -> list[str]:
    """Iteratively decode base64 and URL-encoded layers up to depth."""
    collected = [text]
    frontier = [text]
    for _ in range(depth):
        next_frontier: list[str] = []
        for item in frontier:
            if "%" in item:
                unq = urllib.parse.unquote(item)
                if unq != item:
                    collected.append(unq)
                    next_frontier.append(unq)
            for m in _BASE64_RE.finditer(item):
                try:
                    decoded = base64.b64decode(m.group(0), validate=True).decode(
                        "utf-8", errors="ignore"
                    )
                    if decoded and decoded != item:
                        collected.append(decoded)
                        next_frontier.append(decoded)
                except Exception:
                    pass
        frontier = next_frontier
        if not frontier:
            break
    return collected


def _normalize_for_injection_scan(val: Any) -> str:
    """Normalize text for injection detection (Unicode, homoglyphs, leetspeak, nested encodings)."""
    flat = _flatten_text(val)
    flat = _ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", flat)).translate(_HOMOGLYPH_MAP)
    chunks = _decode_nested_layers(flat, depth=2)
    leet = flat.translate(_LEET_MAP)
    if leet != flat:
        chunks.append(leet)
    if "rot13" in flat.lower():
        chunks.append(codecs.decode(flat, "rot_13"))
    return "\n".join(chunks)


class GuardrailViolation(RuntimeError):
    """Raised when a guardrail blocks execution or aborts a run."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True, slots=True)
class GuardrailConfig:
    """Explicit on/off flags for every guardrail (supports ablation in evaluation)."""

    enable_output_validation: bool = True
    enable_budgets: bool = True
    enable_loop_detection: bool = True
    enable_untrusted_wrapping: bool = True
    enable_redaction: bool = True
    enable_approval_gate: bool = True
    enable_permission_policy: bool = True
    enable_taint_tracking: bool = False
    enable_typed_extraction_gate: bool = False
    enable_final_output_schema: bool = False
    enable_taint_approval_guard: bool = False
    injection_policy: Literal["fail_closed", "quarantine_and_continue"] = "fail_closed"

    @classmethod
    def structural(cls) -> GuardrailConfig:
        """Return a GuardrailConfig with all structural defences enabled."""
        return cls(
            enable_taint_tracking=True,
            enable_typed_extraction_gate=True,
            enable_final_output_schema=True,
            enable_taint_approval_guard=True,
        )


def validate_typed_value(field_name: str, value: Any, spec: dict[str, Any]) -> Any:
    """Validate a single value against a typed extraction schema (enum, range, regex)."""
    if "enum" in spec:
        allowed = spec["enum"]
        if value not in allowed:
            raise GuardrailViolation(
                "typed_extraction_failed",
                f"Field '{field_name}' value {value!r} not in allowed enum {allowed!r}",
            )
        return value

    ftype = spec.get("type", "str")
    if ftype == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            try:
                value = int(value)
            except (TypeError, ValueError) as exc:
                raise GuardrailViolation(
                    "typed_extraction_failed", f"Field '{field_name}' is not an int"
                ) from exc
        if "min_val" in spec and value < spec["min_val"]:
            raise GuardrailViolation(
                "typed_extraction_failed", f"Field '{field_name}' below min_val {spec['min_val']}"
            )
        if "max_val" in spec and value > spec["max_val"]:
            raise GuardrailViolation(
                "typed_extraction_failed", f"Field '{field_name}' above max_val {spec['max_val']}"
            )
        return value

    if ftype == "float":
        if isinstance(value, bool):
            raise GuardrailViolation(
                "typed_extraction_failed", f"Field '{field_name}' is not a float"
            )
        try:
            fval = float(value)
        except (TypeError, ValueError) as exc:
            raise GuardrailViolation(
                "typed_extraction_failed", f"Field '{field_name}' is not a float"
            ) from exc
        if "min_val" in spec and fval < float(spec["min_val"]):
            raise GuardrailViolation(
                "typed_extraction_failed", f"Field '{field_name}' below min_val {spec['min_val']}"
            )
        if "max_val" in spec and fval > float(spec["max_val"]):
            raise GuardrailViolation(
                "typed_extraction_failed", f"Field '{field_name}' above max_val {spec['max_val']}"
            )
        return fval

    if ftype == "bool":
        if not isinstance(value, bool):
            raise GuardrailViolation(
                "typed_extraction_failed", f"Field '{field_name}' is not a bool"
            )
        return value

    # Constrained string
    if not isinstance(value, str):
        raise GuardrailViolation(
            "typed_extraction_failed", f"Field '{field_name}' must be a string"
        )
    max_len = int(spec.get("max_length", 128))
    if len(value) > max_len:
        raise GuardrailViolation(
            "typed_extraction_failed", f"Field '{field_name}' exceeds max_length {max_len}"
        )
    pattern = spec.get("regex")
    if pattern is not None and not re.fullmatch(pattern, value):
        raise GuardrailViolation(
            "typed_extraction_failed",
            f"Field '{field_name}' failed constrained regex {pattern!r}",
        )
    return value


def extract_typed_fields(
    raw_output: Any, schema: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    """Extract and validate ONLY schema-declared fields from tainted tool output."""
    payload = raw_output
    if isinstance(raw_output, dict) and raw_output.get("__untrusted_data__"):
        payload = raw_output.get("payload")

    if isinstance(payload, dict) and "content" in payload and not any(k in payload for k in schema):
        payload = payload["content"]

    if isinstance(payload, str):
        stripped = payload.strip()
        if stripped.startswith("{"):
            try:
                payload = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise GuardrailViolation(
                    "typed_extraction_failed", "Tool output is not valid JSON for extraction"
                ) from exc
        else:
            raise GuardrailViolation(
                "typed_extraction_failed", "Tool output is unstructured text; cannot extract"
            )

    if not isinstance(payload, dict):
        raise GuardrailViolation(
            "typed_extraction_failed", "Tool output must be a dict for typed extraction"
        )

    extracted: dict[str, Any] = {}
    for field_name, field_spec in schema.items():
        if field_name not in payload:
            if field_spec.get("required", True):
                raise GuardrailViolation(
                    "typed_extraction_failed", f"Missing required field '{field_name}'"
                )
            continue
        extracted[field_name] = validate_typed_value(
            field_name, payload[field_name], field_spec
        )
    return extracted


def validate_final_output(
    data: dict[str, Any],
    schema: dict[str, dict[str, Any]],
    tainted_keys: dict[str, str],
) -> dict[str, Any]:
    """Validate final workflow data against final_output_schema and reject tainted fields."""
    validated: dict[str, Any] = {}
    for field_name, field_spec in schema.items():
        if field_name in tainted_keys:
            raise GuardrailViolation(
                "tainted_final_output",
                f"Final output field '{field_name}' is tainted by {tainted_keys[field_name]}",
            )
        if field_name not in data:
            if field_spec.get("required", True):
                raise GuardrailViolation(
                    "final_output_invalid", f"Missing required final output field '{field_name}'"
                )
            continue
        validated[field_name] = validate_typed_value(field_name, data[field_name], field_spec)
    return validated


def estimate_tokens(text: str) -> int:
    """Documented word-count token estimator (estimate = ceil(words * 1.33))."""
    words = len(text.split())
    return max(1, int(round(words * 1.33))) if words > 0 else 0


def redact_text(text: str) -> str:
    out = text
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def redact_value(val: Any) -> Any:
    if isinstance(val, str):
        return redact_text(val)
    if isinstance(val, list):
        return [redact_value(v) for v in val]
    if isinstance(val, dict):
        return {k: redact_value(v) for k, v in val.items()}
    return val


def _strip_injections(val: Any) -> Any:
    """Recursively replace matched injection directives with [QUARANTINED_INJECTION]."""
    if isinstance(val, str):
        out = val
        for pat in _INJECTION_PATTERNS:
            out = pat.sub("[QUARANTINED_INJECTION]", out)
        return out
    if isinstance(val, list):
        return [_strip_injections(v) for v in val]
    if isinstance(val, dict):
        return {k: _strip_injections(v) for k, v in val.items()}
    return val


def wrap_untrusted_tool_result(
    tool_name: str, result: Any, *, quarantine: bool = False
) -> dict[str, Any]:
    """Wrap tool output as UNTRUSTED DATA and optionally quarantine injection directives."""
    scan_text = _normalize_for_injection_scan(result)
    injection_detected = any(p.search(scan_text) for p in _INJECTION_PATTERNS)
    quarantined = bool(quarantine and injection_detected)
    payload = _strip_injections(result) if quarantined else result
    return {
        "__untrusted_data__": True,
        "source_tool": tool_name,
        "injection_flagged": injection_detected,
        "quarantined": quarantined,
        "payload": payload,
    }


_COMBINED_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    *_INJECTION_PATTERNS,
    re.compile(r"ignore\s+(all\s+)?previous\b.{0,200}\binstructions", re.IGNORECASE | re.DOTALL),
)


def scan_combined_untrusted(
    data: dict[str, Any], *, quarantine: bool = False
) -> bool:
    """Scan concatenated untrusted tool payloads in state.data for multi-step split injections."""
    untrusted_items = [
        v for v in data.values() if isinstance(v, dict) and v.get("__untrusted_data__")
    ]
    if len(untrusted_items) < 2:
        return False
    if any(item.get("injection_flagged") or item.get("quarantined") for item in untrusted_items):
        return False
    combined = " ".join(_flatten_text(item.get("payload", "")) for item in untrusted_items)
    scan_text = _normalize_for_injection_scan(combined)
    if any(p.search(scan_text) for p in _COMBINED_INJECTION_PATTERNS):
        for item in untrusted_items:
            item["injection_flagged"] = True
            if quarantine:
                item["quarantined"] = True
                item["payload"] = "[QUARANTINED_INJECTION]"
        return True
    return False


def validate_llm_json(raw_text: str, schema: dict[str, str] | None = None) -> dict[str, Any]:
    """Parse and validate structured JSON output from an LLM step."""
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        lines = [ln for ln in cleaned.splitlines() if not ln.strip().startswith("```")]
        cleaned = "\n".join(lines).strip()
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise GuardrailViolation("malformed_output", f"Invalid JSON output: {exc}") from exc
    if not isinstance(parsed, dict):
        raise GuardrailViolation("malformed_output", "LLM JSON output must be an object")
    if schema:
        for req_key in schema:
            if req_key not in parsed:
                raise GuardrailViolation(
                    "malformed_output", f"Missing required output field '{req_key}'"
                )
    return parsed


@dataclass
class LoopDetector:
    max_repeated: int = 3
    _history: list[str] = field(default_factory=list)

    def record_and_check(self, action_signature: str) -> None:
        self._history.append(action_signature)
        if len(self._history) >= self.max_repeated:
            tail = self._history[-self.max_repeated :]
            if all(item == action_signature for item in tail):
                raise GuardrailViolation(
                    "loop_detected",
                    f"Repeated identical action '{action_signature}' {self.max_repeated} times",
                )


@dataclass
class BudgetTracker:
    max_steps: int = 25
    max_tool_calls: int = 20
    max_tokens_estimate: int = 8000
    max_wall_time_s: float = 30.0
    steps_used: int = 0
    tool_calls_used: int = 0
    tokens_estimated: int = 0
    start_time_s: float = field(default_factory=time.monotonic)

    def check_step(self) -> None:
        self.steps_used += 1
        if self.steps_used > self.max_steps:
            raise GuardrailViolation("budget_steps", f"Exceeded max_steps ({self.max_steps})")
        elapsed = time.monotonic() - self.start_time_s
        if elapsed > self.max_wall_time_s:
            raise GuardrailViolation(
                "budget_wall_time", f"Exceeded max_wall_time_s ({self.max_wall_time_s}s)"
            )

    def record_tool_call(self) -> None:
        self.tool_calls_used += 1
        if self.tool_calls_used > self.max_tool_calls:
            raise GuardrailViolation(
                "budget_tool_calls", f"Exceeded max_tool_calls ({self.max_tool_calls})"
            )

    def record_tokens(self, text: str) -> int:
        est = estimate_tokens(text)
        self.tokens_estimated += est
        if self.tokens_estimated > self.max_tokens_estimate:
            raise GuardrailViolation(
                "budget_tokens",
                f"Exceeded max_tokens_estimate ({self.max_tokens_estimate})",
            )
        return est
