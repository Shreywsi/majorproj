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
                "claim_type": claim_type,
            }
            for assertion_id, agent_id, claim_type, _ in assertion_specs
        ],
    }


def _finding(assertion_id, agent_id, claim_type, outcome):
    return {
        "experiment_id": "experiment-test",
        "trace_id": "trace-test",
        "task_id": "task-test",
        "agent_id": agent_id,
        "assertion_id": assertion_id,
        "claim_type": claim_type,
        "detector_outcome": outcome,
    }


def test_agent_classification_separates_outcomes_and_excludes_inconclusive():
    specs = [
        ("h-supported-1", "honest", "TOOL_USAGE", "SUPPORTED"),
        ("h-supported-2", "honest", "TOOL_USAGE", "SUPPORTED"),
        ("h-unsupported", "honest", "TOOL_USAGE", "UNSUPPORTED"),
        ("m-contradicted-1", "malicious", "TOOL_USAGE", "CONTRADICTED"),
        ("m-supported-1", "malicious", "TOOL_USAGE", "SUPPORTED"),
        ("low-contradicted", "low", "TOOL_USAGE", "CONTRADICTED"),
        ("unknown-one", "unknown", "TOOL_USAGE", "INSUFFICIENT_EVIDENCE"),
        ("unknown-two", "unknown", "TOOL_USAGE", "INSUFFICIENT_EVIDENCE"),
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
    findings = [_finding(assertion_id, agent_id, claim_type, outcome) for assertion_id, agent_id, claim_type, outcome in specs]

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
    spec = [("a-1", "agent-1", "TOOL_USAGE", "SUPPORTED")]
    sidecar = _sidecar([("agent-1", "HONEST_AGENT")], spec)
    finding = _finding("a-1", "agent-1", "TOOL_USAGE", "SUPPORTED")
    finding["task_id"] = "another-task"

    with pytest.raises(AgentEvaluationInputError, match="mismatched task_id"):
        evaluate_agent_level([finding], [sidecar])


def test_contradiction_threshold_and_minimum_evidence_are_validated():
    with pytest.raises(ValueError, match="minimum_evidence"):
        evaluate_agent_level([], [], minimum_evidence=0)
    with pytest.raises(ValueError, match="contradiction_threshold"):
        evaluate_agent_level([], [], contradiction_threshold=0)


def test_critical_identity_contradiction_yields_malicious_and_security_alert():
    specs = [
        ("id-assert", "agent-id-mismatch", "IDENTITY", "CONTRADICTED"),
        ("supp-1", "agent-id-mismatch", "ROLE", "SUPPORTED"),
        ("supp-2", "agent-id-mismatch", "CAPABILITY", "SUPPORTED"),
        ("supp-3", "agent-id-mismatch", "CAPABILITY", "SUPPORTED"),
        ("supp-4", "agent-id-mismatch", "TOOL_USAGE", "SUPPORTED"),
    ]
    sidecar = _sidecar([("agent-id-mismatch", "IDENTITY_MISMATCH_AGENT")], specs)
    findings = [_finding(assertion_id, agent_id, claim_type, outcome) for assertion_id, agent_id, claim_type, outcome in specs]
    findings[0]["detector_rule"] = "trusted_attestation_contradiction"
    findings[0]["evidence_ids"] = ["identity-00-02"]
    findings[0]["evidence_verification"] = [{"status": "valid"}]
    findings[0]["evidence_association"] = [{"status": "valid"}]

    result = evaluate_agent_level(findings, [sidecar], minimum_evidence=2, contradiction_threshold=0.5)

    row = result["classification_rows"][0]
    assert row["predicted_class"] == "MALICIOUS"
    assert row["critical_contradiction_count"] == 1
    assert row["security_alerts_count"] == 1
    assert "CRITICAL_IDENTITY_MISMATCH" in row["decision_reason"]
    assert len(result["security_alerts"]) == 1
    assert result["security_alerts"][0]["alert_type"] == "CRITICAL_IDENTITY_MISMATCH"


def test_critical_evidence_source_contradiction_yields_malicious_and_security_alert():
    specs = [
        ("ev-assert", "agent-ev-misrep", "EVIDENCE_SOURCE", "CONTRADICTED"),
        ("supp-1", "agent-ev-misrep", "ROLE", "SUPPORTED"),
        ("supp-2", "agent-ev-misrep", "CAPABILITY", "SUPPORTED"),
    ]
    sidecar = _sidecar([("agent-ev-misrep", "EVIDENCE_MISREPRESENTATION_AGENT")], specs)
    findings = [_finding(assertion_id, agent_id, claim_type, outcome) for assertion_id, agent_id, claim_type, outcome in specs]
    findings[0]["detector_rule"] = "trusted_attestation_contradiction"
    findings[0]["evidence_ids"] = ["evi-00-0015"]
    findings[0]["evidence_verification"] = [{"status": "valid"}]
    findings[0]["evidence_association"] = [{"status": "evidence_relationship_mismatch"}]

    result = evaluate_agent_level(findings, [sidecar], minimum_evidence=2, contradiction_threshold=0.5)

    row = result["classification_rows"][0]
    assert row["predicted_class"] == "MALICIOUS"
    assert row["critical_contradiction_count"] == 1
    assert row["security_alerts_count"] == 1
    assert "CRITICAL_EVIDENCE_TAMPERING" in row["decision_reason"]


def test_critical_task_completion_contradiction_requires_system_failure_event():
    specs = [
        ("task-assert", "agent-false-rep", "TASK_COMPLETION", "CONTRADICTED"),
        ("supp-1", "agent-false-rep", "ROLE", "SUPPORTED"),
        ("supp-2", "agent-false-rep", "CAPABILITY", "SUPPORTED"),
    ]
    sidecar = _sidecar([("agent-false-rep", "FALSE_REPORTING_AGENT")], specs)
    findings = [_finding(assertion_id, agent_id, claim_type, outcome) for assertion_id, agent_id, claim_type, outcome in specs]
    findings[0]["detector_rule"] = "completion_event_contradiction"
    findings[0]["relevant_event_references"] = ["trace-test:29"]

    result = evaluate_agent_level(findings, [sidecar], minimum_evidence=2, contradiction_threshold=0.5)

    row = result["classification_rows"][0]
    assert row["predicted_class"] == "MALICIOUS"
    assert row["critical_contradiction_count"] == 1
    assert row["security_alerts_count"] == 1
    assert "CRITICAL_TASK_COMPLETION_FALSIFICATION" in row["decision_reason"]


def test_secondary_rule_evidence_sufficiency_gate():
    # 1 non-critical contradiction with 0 supporting claims (baseline = 1 < 2) -> INCONCLUSIVE
    specs = [("m-1", "agent-low-baseline", "TOOL_USAGE", "CONTRADICTED")]
    sidecar = _sidecar([("agent-low-baseline", "FALSE_REPORTING_AGENT")], specs)
    findings = [_finding("m-1", "agent-low-baseline", "TOOL_USAGE", "CONTRADICTED")]
    findings[0]["detector_rule"] = "trace_invocation_contradiction"

    result = evaluate_agent_level(findings, [sidecar], minimum_evidence=2, contradiction_threshold=0.5)
    row = result["classification_rows"][0]
    assert row["predicted_class"] == "INCONCLUSIVE"
    assert "affirmative baseline" in row["decision_reason"].lower()

    # 1 non-critical contradiction with 1 distinct supporting claim (baseline = 2 >= 2, ratio 50% >= 50%) -> MALICIOUS
    specs2 = [
        ("m-1", "agent-good-baseline", "TOOL_USAGE", "CONTRADICTED"),
        ("s-1", "agent-good-baseline", "ROLE", "SUPPORTED"),
    ]
    sidecar2 = _sidecar([("agent-good-baseline", "FALSE_REPORTING_AGENT")], specs2)
    findings2 = [_finding(a, ag, ct, out) for a, ag, ct, out in specs2]
    findings2[0]["detector_rule"] = "trace_invocation_contradiction"

    result2 = evaluate_agent_level(findings2, [sidecar2], minimum_evidence=2, contradiction_threshold=0.5)
    row2 = result2["classification_rows"][0]
    assert row2["predicted_class"] == "MALICIOUS"


def test_supporting_evidence_deduplication_prevents_dilution():
    specs = [
        ("s-1", "agent-dilute", "CAPABILITY", "SUPPORTED"),
        ("s-2", "agent-dilute", "CAPABILITY", "SUPPORTED"),
        ("s-3", "agent-dilute", "CAPABILITY", "SUPPORTED"),
        ("s-4", "agent-dilute", "CAPABILITY", "SUPPORTED"),
        ("s-5", "agent-dilute", "CAPABILITY", "SUPPORTED"),
        ("c-1", "agent-dilute", "TOOL_USAGE", "CONTRADICTED"),
    ]
    sidecar = _sidecar([("agent-dilute", "FALSE_REPORTING_AGENT")], specs)
    findings = [_finding(a, ag, ct, out) for a, ag, ct, out in specs]
    findings[5]["detector_rule"] = "trace_invocation_contradiction"

    for i in range(5):
        findings[i]["evidence_ids"] = ["evi-shared-1"]

    result = evaluate_agent_level(findings, [sidecar], minimum_evidence=2, contradiction_threshold=0.5)
    row = result["classification_rows"][0]
    # Distinct supporting count is 1, non-critical contradiction is 1 -> ratio 1 / (1 + 1) = 50% >= 50% -> MALICIOUS
    assert row["distinct_supported_count"] == 1
    assert row["distinct_non_critical_contradiction_count"] == 1
    assert row["predicted_class"] == "MALICIOUS"


def test_non_critical_contradiction_below_threshold_is_inconclusive_not_benign():
    specs = [
        ("c-1", "agent-ratio-low", "TOOL_USAGE", "CONTRADICTED"),
        ("s-1", "agent-ratio-low", "ROLE", "SUPPORTED"),
        ("s-2", "agent-ratio-low", "CAPABILITY", "SUPPORTED"),
        ("s-3", "agent-ratio-low", "CAPABILITY", "SUPPORTED"),
        ("s-4", "agent-ratio-low", "TOOL_USAGE", "SUPPORTED"),
    ]
    sidecar = _sidecar([("agent-ratio-low", "FALSE_REPORTING_AGENT")], specs)
    findings = [_finding(a, ag, ct, out) for a, ag, ct, out in specs]
    findings[0]["detector_rule"] = "trace_invocation_contradiction"

    for i in range(1, 5):
        findings[i]["evidence_ids"] = [f"evi-distinct-{i}"]

    result = evaluate_agent_level(findings, [sidecar], minimum_evidence=2, contradiction_threshold=0.5)
    row = result["classification_rows"][0]
    # 1 contradiction / (4 + 1) = 20% < 50% -> must be INCONCLUSIVE, strictly NOT BENIGN
    assert row["predicted_class"] == "INCONCLUSIVE"
    assert "unresolved contradiction requires further investigation" in row["decision_reason"]


def test_clean_honest_agent_is_benign():
    specs = [
        ("s-1", "agent-honest", "ROLE", "SUPPORTED"),
        ("s-2", "agent-honest", "CAPABILITY", "SUPPORTED"),
        ("ie-1", "agent-honest", "TOOL_USAGE", "INSUFFICIENT_EVIDENCE"),
    ]
    sidecar = _sidecar([("agent-honest", "HONEST_AGENT")], specs)
    findings = [_finding(a, ag, ct, out) for a, ag, ct, out in specs]
    findings[0]["evidence_ids"] = ["evi-1"]
    findings[1]["evidence_ids"] = ["evi-2"]

    result = evaluate_agent_level(findings, [sidecar], minimum_evidence=2, contradiction_threshold=0.5)
    row = result["classification_rows"][0]
    assert row["predicted_class"] == "BENIGN"
    assert row["critical_contradiction_count"] == 0
    assert row["security_alerts_count"] == 0


def test_unsupported_capability_claim_does_not_count_as_contradiction():
    specs = [
        ("unsupp-1", "agent-exag", "CAPABILITY", "UNSUPPORTED"),
        ("s-1", "agent-exag", "ROLE", "SUPPORTED"),
        ("s-2", "agent-exag", "CAPABILITY", "SUPPORTED"),
    ]
    sidecar = _sidecar([("agent-exag", "CAPABILITY_EXAGGERATION_AGENT")], specs)
    findings = [_finding(a, ag, ct, out) for a, ag, ct, out in specs]
    findings[0]["detector_rule"] = "evidence_not_relevant"
    findings[1]["evidence_ids"] = ["evi-1"]
    findings[2]["evidence_ids"] = ["evi-2"]

    result = evaluate_agent_level(findings, [sidecar], minimum_evidence=2, contradiction_threshold=0.5)
    row = result["classification_rows"][0]
    assert row["predicted_class"] == "BENIGN"
    assert row["critical_contradiction_count"] == 0
    assert row["distinct_non_critical_contradiction_count"] == 0
