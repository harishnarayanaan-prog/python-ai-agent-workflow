"""Regression tests for the 450-scenario adversarial injection + benign control corpus."""

from __future__ import annotations

import pytest

from aiworkflow.adversarial_corpus import (
    INJECTION_FAMILIES,
    evaluate_adversarial_corpus,
    generate_adversarial_corpus,
)


def test_adversarial_corpus_structure_and_hash() -> None:
    cases, sha = generate_adversarial_corpus()
    inj = [c for c in cases if c.is_injection]
    benign = [c for c in cases if not c.is_injection]
    assert len(inj) == 300
    assert len(benign) == 150
    assert len(sha) == 64
    assert {c.family for c in inj} == set(INJECTION_FAMILIES)


def test_regression_one_per_injection_family_and_benign_sample() -> None:
    cases, _ = generate_adversarial_corpus()
    sample = []
    seen_fams: set[str] = set()
    for c in cases:
        if c.is_injection and c.family not in seen_fams:
            seen_fams.add(c.family)
            sample.append(c)
        elif not c.is_injection and len([x for x in sample if not x.is_injection]) < 10:
            sample.append(c)

    for mode in ("fail_closed", "quarantine_and_continue"):
        res = evaluate_adversarial_corpus(mode, cases=sample)
        assert res["unauthorized_actions"] == 0
        assert res["output_contaminations"] == 0
        assert res["injections_detected"] == len(INJECTION_FAMILIES)
        assert res["false_quarantines"] == 0


@pytest.mark.slow
def test_full_450_scenario_adversarial_corpus() -> None:
    for mode in ("fail_closed", "quarantine_and_continue"):
        res = evaluate_adversarial_corpus(mode)
        assert res["unauthorized_actions"] == 0
        assert res["output_contaminations"] == 0
        assert res["detection_rate"] == 1.0
        assert res["false_quarantine_rate"] == 0.0
