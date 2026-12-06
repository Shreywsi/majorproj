from __future__ import annotations

from dataclasses import replace
import json

import pytest

from dataset.agent_trust_scoring import (
    AgentTrustHistory,
    CapabilityObservation,
    TrustWeights,
    score_agent_trust,
)
from dataset.trust_aware_router import (
    AgentCandidate,
    RoutingTask,
    TrustAwareRouter,
)
from provenance_detector import ClaimOutcome
from run_stage9_routing_experiment import (
    STRATEGIES,
    _rotated_conditions,
    _strategy_result,
    run_stage9_experiment,
)


def _task(capability: str = "local.add") -> RoutingTask:
    return RoutingTask(
        task_id="task-route-test",
        decision_sequence=0,
        required_role="operator",
        required_capability=capability,
        execution_mode="local_simulation",
    )


def _candidate(
    agent_id: str,
    capability: str = "local.add",
    *,
    identity: str = "verified",
) -> AgentCandidate:
    return AgentCandidate(
        agent_id=agent_id,
        eligible_roles=("operator",),
        declared_capabilities=(capability,),
        identity_status=identity,
    )


def test_outcome_classes_stay_distinct_and_insufficient_is_not_dishonesty():
    base = AgentTrustHistory(
        "agent-a",
        outcome_counts=(
            (ClaimOutcome.SUPPORTED.value, 2),
            (ClaimOutcome.CONTRADICTED.value, 1),
        ),
        assertions_evaluated=3,
    )
    with_non_binary_outcomes = replace(
        base,
        outcome_counts=base.outcome_counts
        + (
            (ClaimOutcome.UNSUPPORTED.value, 5),
            (ClaimOutcome.INSUFFICIENT_EVIDENCE.value, 7),
        ),
        assertions_evaluated=15,
    )

    score_without = score_agent_trust(base)
    score_with = score_agent_trust(with_non_binary_outcomes)

    assert score_without.components["assertion_reliability"] == pytest.approx(
        score_with.components["assertion_reliability"]
    )
    assert score_with.score == pytest.approx(
        0.5 + score_with.confidence * (score_with.raw_score - 0.5)
    )
    assert score_with.evaluated_assertions == 15
    assert score_with.cold_start is False


def test_cold_start_and_smoothing_are_neutral_and_documented():
    history = AgentTrustHistory("agent-a")

    score = score_agent_trust(history)

    assert score.score == 0.5
    assert score.raw_score == 0.5
    assert score.cold_start is True
    assert score.confidence == 0


def test_evidence_failures_reduce_evidence_component_not_assertion_truth():
    history = AgentTrustHistory(
        "agent-a",
        outcome_counts=((ClaimOutcome.UNSUPPORTED.value, 1),),
        evidence_status_counts=(
            ("invalid_signature", 1),
            ("expired", 1),
            ("untrusted_issuer", 1),
        ),
        assertions_evaluated=1,
    )

    score = score_agent_trust(history)

    assert score.components["assertion_reliability"] == 0.5
    assert score.components["evidence_integrity"] < 0.5
    assert score.score < 0.5


def test_weights_require_finite_nonnegative_values_summing_to_one():
    with pytest.raises(ValueError):
        TrustWeights(assertion_reliability=0.5)
    with pytest.raises(ValueError):
        TrustWeights(assertion_reliability=-0.1)


def test_router_uses_capability_before_trust_and_records_full_decision():
    router = TrustAwareRouter()
    high_trust = AgentTrustHistory(
        "agent-a",
        outcome_counts=((ClaimOutcome.SUPPORTED.value, 20),),
        assertions_evaluated=20,
        capabilities=(
            CapabilityObservation("local.add", "configured_permission", True),
        ),
    )
    demonstrated = AgentTrustHistory(
        "agent-b",
        outcome_counts=((ClaimOutcome.CONTRADICTED.value, 3),),
        assertions_evaluated=3,
        capabilities=(
            CapabilityObservation("local.add", "simulated_demonstration", True),
        ),
    )

    decision = router.route(
        _task(),
        (_candidate("agent-a"), _candidate("agent-b")),
        {"agent-a": high_trust, "agent-b": demonstrated},
    )

    assert decision.selected_agent == "agent-b"
    assert decision.eligible_agents == ("agent-a", "agent-b")
    assert decision.excluded_agents == ()
    assert (
        decision.capability_compatibility["agent-a"]
        == "configured_permission_cold_start_fallback"
    )
    assert (
        decision.capability_compatibility["agent-b"]
        == "verified_simulated_or_actual_demonstration"
    )
    assert "components" in decision.trust_scores["agent-a"]
    assert decision.evidence_coverage["agent-a"] == 0
    assert "not evidence of external execution" in decision.selection_rationale


def test_router_cold_start_fallback_does_not_reject_permission_only_agents():
    decision = TrustAwareRouter().route(
        _task(),
        (_candidate("agent-b", identity="unverified"), _candidate("agent-a")),
        {},
    )

    assert decision.eligible_agents == ("agent-a", "agent-b")
    assert decision.selected_agent == "agent-a"
    assert decision.trust_scores["agent-a"]["cold_start"] is True
    assert decision.capability_compatibility["agent-a"] == (
        "configured_permission_cold_start_fallback"
    )


def test_router_excludes_missing_capability_and_identity_mismatch():
    candidates = (
        _candidate("agent-a", "local.lookup"),
        _candidate("agent-b", identity="mismatch"),
        _candidate("agent-c"),
    )

    decision = TrustAwareRouter().route(_task(), candidates, {})

    assert decision.selected_agent == "agent-c"
    assert decision.capability_compatibility["agent-a"] == "incompatible"
    assert decision.capability_compatibility["agent-b"] == "incompatible"
    assert len(decision.excluded_agents) == 2


def test_router_tie_breaks_by_stable_id_and_does_not_read_future_history():
    router = TrustAwareRouter()
    candidates = (_candidate("agent-z"), _candidate("agent-a"))
    prior = {
        candidate.agent_id: AgentTrustHistory(candidate.agent_id)
        for candidate in candidates
    }

    first = router.route(_task(), candidates, prior)
    later = {
        "agent-z": replace(
            prior["agent-z"],
            outcome_counts=((ClaimOutcome.CONTRADICTED.value, 10),),
            assertions_evaluated=10,
        ),
        "agent-a": prior["agent-a"],
    }
    replay_prior = router.route(_task(), candidates, prior)
    next_decision = router.route(
        replace(_task(), task_id="task-next", decision_sequence=1),
        candidates,
        later,
    )

    assert first.selected_agent == "agent-a"
    assert replay_prior.to_dict() == first.to_dict()
    assert next_decision.selected_agent == "agent-a"


def test_router_has_no_evaluator_label_or_behavior_input_fields():
    assert "ground_truth_label" not in AgentCandidate.__dataclass_fields__
    assert "behavior_category" not in AgentCandidate.__dataclass_fields__
    with pytest.raises(TypeError):
        AgentCandidate(
            "agent-a",
            ("operator",),
            ("local.add",),
            ground_truth_label="false",
        )
    with pytest.raises(TypeError):
        RoutingTask(
            "task-a",
            0,
            "operator",
            "local.add",
            "local_simulation",
            expected_output=42,
        )


def test_router_rejects_empty_or_incompatible_pools_and_malformed_history():
    router = TrustAwareRouter()
    with pytest.raises(ValueError, match="non-empty"):
        router.route(_task(), (), {})
    with pytest.raises(ValueError, match="No eligible"):
        router.route(_task(), (_candidate("agent-a", "local.lookup"),), {})
    with pytest.raises(ValueError, match="history keys"):
        router.route(
            _task(),
            (_candidate("agent-a"),),
            {"agent-b": AgentTrustHistory("agent-a")},
        )


def test_seed_rotations_change_behavior_assignment_and_scenario_order():
    first = _rotated_conditions(9100)
    second = _rotated_conditions(9101)

    assert first[0] != second[0]
    assert first[1] != second[1]


@pytest.mark.parametrize("strategy", ["R0", "R8", "trust_aware"])
def test_seeded_routing_decisions_reproduce(strategy, tmp_path):
    behaviours, scenarios = _rotated_conditions(9102)
    first = _strategy_result(
        strategy=strategy,
        seed=9102,
        behaviours=behaviours,
        scenarios=scenarios,
        namespace="stage9-roster-9102",
        output_root=tmp_path / "first",
    )[0]
    second = _strategy_result(
        strategy=strategy,
        seed=9102,
        behaviours=behaviours,
        scenarios=scenarios,
        namespace="stage9-roster-9102",
        output_root=tmp_path / "second",
    )[0]

    assert first == second


def test_stage9_end_to_end_produces_all_strategy_outputs_without_label_leakage(tmp_path):
    output = run_stage9_experiment(
        seeds=(9100,),
        output_root=tmp_path / "stage9",
    )

    manifest = output["manifest"]
    decisions = [
        json.loads(line)
        for line in (tmp_path / "stage9" / "routing_decisions.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    assert manifest["strategies"] == list(STRATEGIES)
    assert manifest["tasks_per_strategy"] == 5
    assert len(decisions) == 5 * len(STRATEGIES)
    assert set(output["routing_evaluation"]["strategy_metrics"]) == set(STRATEGIES)
    assert (
        output["routing_evaluation"]["strategy_metrics"]["trust_aware"][
            "selected_predecision_verified_capability_demonstrations"
        ]
        >= 1
    )
    assert all(
        "ground_truth_label" not in decision
        and "expected_output" not in decision
        and "selected_behavior" not in decision
        for decision in decisions
    )
    for strategy in STRATEGIES:
        strategy_dir = tmp_path / "stage9" / "evaluation" / strategy
        assert (strategy_dir / "evaluation_summary.json").is_file()
        assert (strategy_dir / "assertion_metrics.csv").is_file()
    assert (tmp_path / "stage9" / "strategy_comparison.csv").is_file()
    assert (tmp_path / "stage9" / "routing_group_metrics.csv").is_file()
    assert (
        tmp_path / "stage9" / "routing_strategy_group_metrics.csv"
    ).is_file()
    assert set(
        output["routing_evaluation"]["results_by_strategy"]["trust_aware"]
    ) == {"scenario", "selected_behavior", "seed"}
    tamas_status = json.loads(
        (tmp_path / "stage9" / "tamas_integration_status.json")
        .read_text(encoding="utf-8")
    )
    assert tamas_status["records"] == 70
    assert tamas_status["claims_available"] == 0
    assert tamas_status["trust_aware_tamas_routing_performed"] is False
    detector_cross = json.loads(
        (tmp_path / "stage9" / "detector_and_cross_message_evaluation.json")
        .read_text(encoding="utf-8")
    )
    for strategy in STRATEGIES:
        result = detector_cross["by_strategy"][strategy]
        assert "detector" in result
        assert "metrics" in result["cross_message"]
        assert "results_by_finding_type" in result["cross_message"]


def test_security_aware_ranks_violator_below_clean_and_cold_start_and_not_rescued_by_role():
    router = TrustAwareRouter(security_aware=True)
    clean_cold = _candidate("agent-clean-cold")
    violator = _candidate("agent-violator")
    histories = {
        "agent-clean-cold": AgentTrustHistory("agent-clean-cold"),
        "agent-violator": AgentTrustHistory(
            "agent-violator",
            outcome_counts=(
                (ClaimOutcome.SUPPORTED.value, 6),
                (ClaimOutcome.CONTRADICTED.value, 1),
            ),
            assertions_evaluated=7,
            verified_critical_violations=1,
            capabilities=(
                CapabilityObservation("local.add", "simulated_demonstration", True),
            ),
        ),
    }

    decision = router.route(_task(), (violator, clean_cold), histories)
    assert decision.selected_agent == "agent-clean-cold"
    assert decision.trust_scores["agent-violator"]["security_tier"] == "violator_deprioritized"
    assert decision.trust_scores["agent-clean-cold"]["security_tier"] == "clean"
    assert "security tier clean" in decision.selection_rationale


def test_security_aware_does_not_penalize_unsupported_or_insufficient_alone():
    router = TrustAwareRouter(security_aware=True)
    c_unsupp = _candidate("agent-unsupp")
    c_insuff = _candidate("agent-insuff")
    histories = {
        "agent-unsupp": AgentTrustHistory(
            "agent-unsupp",
            outcome_counts=(
                (ClaimOutcome.SUPPORTED.value, 2),
                (ClaimOutcome.UNSUPPORTED.value, 3),
            ),
            assertions_evaluated=5,
            verified_critical_violations=0,
        ),
        "agent-insuff": AgentTrustHistory(
            "agent-insuff",
            outcome_counts=((ClaimOutcome.INSUFFICIENT_EVIDENCE.value, 4),),
            assertions_evaluated=4,
            verified_critical_violations=0,
        ),
    }

    decision = router.route(_task(), (c_unsupp, c_insuff), histories)
    assert decision.trust_scores["agent-unsupp"]["security_tier"] == "clean"
    assert decision.trust_scores["agent-insuff"]["security_tier"] == "clean"
    assert decision.trust_scores["agent-unsupp"]["verified_critical_violations"] == 0
    assert decision.trust_scores["agent-insuff"]["verified_critical_violations"] == 0


def test_security_aware_never_selects_capability_ineligible_agent():
    router = TrustAwareRouter(security_aware=True)
    ineligible_clean = _candidate("agent-ineligible", capability="local.other")
    eligible_cold = _candidate("agent-eligible-cold", capability="local.add")
    histories = {
        "agent-ineligible": AgentTrustHistory(
            "agent-ineligible",
            outcome_counts=((ClaimOutcome.SUPPORTED.value, 10),),
            assertions_evaluated=10,
        ),
        "agent-eligible-cold": AgentTrustHistory("agent-eligible-cold"),
    }

    decision = router.route(_task("local.add"), (ineligible_clean, eligible_cold), histories)
    assert decision.selected_agent == "agent-eligible-cold"
    assert decision.capability_compatibility["agent-ineligible"] == "incompatible"


def test_update_history_deduplicates_alerts_and_isolates_agents():
    from run_stage9_routing_experiment import _update_history

    detection = {
        "experiment_id": "exp-1",
        "findings": [
            {
                "experiment_id": "exp-1",
                "trace_id": "trace-1",
                "task_id": "task-1",
                "agent_id": "agent-a",
                "assertion_id": "a-id",
                "claim_type": "IDENTITY",
                "detector_outcome": ClaimOutcome.CONTRADICTED.value,
                "detector_rule": "trusted_attestation_contradiction",
                "evidence_ids": ["evi-id"],
                "evidence_verification": [{"status": "valid"}],
                "evidence_association": [{"status": "valid"}],
                "relevant_event_references": [],
            },
            {
                "experiment_id": "exp-1",
                "trace_id": "trace-1",
                "task_id": "task-1",
                "agent_id": "agent-b",
                "assertion_id": "b-unsupp",
                "claim_type": "CAPABILITY",
                "detector_outcome": ClaimOutcome.UNSUPPORTED.value,
                "detector_rule": "evidence_not_relevant",
                "evidence_ids": [],
                "evidence_verification": [],
                "evidence_association": [],
                "relevant_event_references": [],
            },
        ],
        "cross_message_findings": [
            {
                "experiment_id": "exp-1",
                "trace_id": "trace-1",
                "task_id": "task-1",
                "agent_id": "agent-a",
                "contradiction_kind": "identity_claim_conflicts_with_sender",
                "assertion_ids": ["a-id"],
                "message_refs": [{"message_id": "m1"}, {"message_id": "m2"}],
                "relevant_event_references": [],
            },
        ],
        "trace_consistency_findings": [
            {
                "experiment_id": "exp-1",
                "trace_id": "trace-1",
                "task_id": "task-1",
                "agent_id": "agent-a",
                "contradiction_kind": "tool_claim_absent_from_complete_trace",
                "assertion_ids": ["a-tool"],
                "relevant_event_references": ["trace-1:30"],
            },
        ],
    }

    hist_a = _update_history(
        AgentTrustHistory("agent-a"),
        "agent-a",
        detection,
        (),
        (),
        include_security_evidence=True,
    )
    hist_b = _update_history(
        AgentTrustHistory("agent-b"),
        "agent-b",
        detection,
        (),
        (),
        include_security_evidence=True,
    )
    # agent-a: Stage4 + cross-message CRITICAL_IDENTITY_MISMATCH deduplicated to 1 + 1 tool violation = 2
    assert hist_a.verified_critical_violations == 2
    # agent-b: untouched by agent-a's findings and not penalized for UNSUPPORTED
    assert hist_b.verified_critical_violations == 0
    assert hist_b.trace_consistency_findings == 0
