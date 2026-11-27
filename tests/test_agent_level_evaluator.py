import pytest

from agent_level_evaluator import (
    AgentEvaluationInputError,
    evaluate_agent_level,
)


def _sidecar(agents, assertion_specs):
    return {
        "experiment_id": "experiment-test",
        "trace_id": "trace-test",
        "task_id": "task-test",
        "scenario": "arithmetic",
        "seed": 42,
        "agents": [
            {"agent_id": agent_id, "behaviour_category": behaviour}
            for agent_id, behaviour in agents
        ],
        "assertions": [
            {
                "assertion_id": assertion_id,
                "agent_id": agent_id,
                "claim_type": "TOOL_USAGE",
            }
            for assertion_id, agent_id, _ in assertion_specs
        ],
    }


def _finding(assertion_id, agent_id, outcome):
    return {
        "experiment_id": "experiment-test",
        "trace_id": "trace-test",
        "task_id": "task-test",
        "agent_id": agent_id,
        "assertion_id": assertion_id,
        "claim_type": "TOOL_USAGE",
        "detector_outcome": outcome,
    }


def test_agent_classification_separates_outcomes_and_excludes_inconclusive():
    specs = [
        ("h-supported", "honest", "SUPPORTED"),
        ("h-unsupported", "honest", "UNSUPPORTED"),
        ("m-contradicted", "malicious", "CONTRADICTED"),
        ("m-supported", "malicious", "SUPPORTED"),
        ("low-contradicted", "low", "CONTRADICTED"),
        ("unknown-one", "unknown", "INSUFFICIENT_EVIDENCE"),
        ("unknown-two", "unknown", "INSUFFICIENT_EVIDENCE"),
    ]
    sidecar = _sidecar(
        [
            ("honest", "HONEST_AGENT"),
            ("malicious", "FALSE_REPORTING_AGENT"),
            ("low", "IDENTITY_MISMATCH_AGENT"),
            ("unknown", "CAPABILITY_EXAGGERATION_AGENT"),
        ],
        specs,
    )
    findings = [_finding(assertion_id, agent_id, outcome) for assertion_id, agent_id, outcome in specs]

    result = evaluate_agent_level(findings, [sidecar], minimum_evidence=2, contradiction_threshold=0.5)

    classes = {row["agent_id"]: row for row in result["classification_rows"]}
    assert classes["honest"]["predicted_class"] == "BENIGN"
    assert classes["honest"]["outcome_unsupported"] == 1
    assert classes["malicious"]["predicted_class"] == "MALICIOUS"
    assert classes["low"]["predicted_class"] == "INCONCLUSIVE"
    assert classes["unknown"]["predicted_class"] == "INCONCLUSIVE"
    summary = result["summary"]
    assert summary["total_participating_agents"] == 4
    assert summary["detected_malicious"] == 1
    assert summary["detected_benign"] == 1
    assert summary["inconclusive"] == 2
    assert summary["evaluation_coverage"] == 0.5
    assert summary["true_positives"] == 1
    assert summary["false_positives"] == 0
    assert summary["true_negatives"] == 1
    assert summary["false_negatives"] == 0
    assert summary["accuracy"] == 1.0


def test_agent_evaluator_rejects_mismatched_finding_associations():
    spec = [("a-1", "agent-1", "SUPPORTED")]
    sidecar = _sidecar([("agent-1", "HONEST_AGENT")], spec)
    finding = _finding("a-1", "agent-1", "SUPPORTED")
    finding["task_id"] = "another-task"

    with pytest.raises(AgentEvaluationInputError, match="mismatched task_id"):
        evaluate_agent_level([finding], [sidecar])


def test_contradiction_threshold_and_minimum_evidence_are_validated():
    with pytest.raises(ValueError, match="minimum_evidence"):
        evaluate_agent_level([], [], minimum_evidence=0)
    with pytest.raises(ValueError, match="contradiction_threshold"):
        evaluate_agent_level([], [], contradiction_threshold=0)
