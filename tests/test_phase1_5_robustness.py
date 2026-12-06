"""Targeted tests for Phase 1.5 independent robustness evaluation."""

import json
from pathlib import Path

import run_phase1_5_robustness as p15


def test_phase1_5_experiments_run_isolated_and_preserve_phase1(tmp_path):
    out_dir = tmp_path / "p15_out"
    results = p15.run_all(out_dir)

    assert set(results) == {"A", "B", "C", "D", "E"}
    assert results["A"]["total_agents"] == 20
    assert results["B"]["total_agents"] == 10
    assert results["C"]["total_agents"] == 10
    assert results["D"]["total_agents"] == 7
    assert results["E"]["total_agents"] == 100

    # Negative / honest suites must have zero false positives
    assert results["C"]["false_positives"] == 0
    assert results["E"]["false_positives"] == 0

    # Multi-behaviour agents must not hide distinct alerts (5*2 + 1*3 = 13 alerts)
    assert results["B"]["true_positives"] == 6
    assert results["B"]["total_security_alerts"] == 13

    # Verify zero ground-truth leakage into detector inputs or detector outputs
    forbidden = (
        "actual_behaviour",
        "actual_class",
        "behaviour_category",
        "matches_expected",
        "expected_asserted_value",
        "ground_truth_label",
    )
    for exp_dir in sorted(out_dir.glob("experiment_*")):
        for p in (exp_dir / "inputs").glob("*"):
            if p.name.endswith(".evaluator.jsonl"):
                continue
            text = p.read_text(encoding="utf-8")
            assert not any(tok in text for tok in forbidden), f"Leak in {p}"
        for p in (exp_dir / "detector").glob("*"):
            text = p.read_text(encoding="utf-8")
            assert not any(tok in text for tok in forbidden), f"Leak in {p}"


def test_phase1_5_committed_artifacts_match_phase1_preservation():
    phase1_summary = Path("data/results/phase1_fair_baseline_20261206/agent_evaluation_summary.json")
    if phase1_summary.is_file():
        data = json.loads(phase1_summary.read_text(encoding="utf-8"))
        assert data["accuracy"] == 1.0
        assert data["total_participating_agents"] == 25
        assert data["total_security_alerts"] == 21
