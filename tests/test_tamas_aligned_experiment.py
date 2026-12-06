from __future__ import annotations

from collections import Counter
from dataclasses import replace
import json

from agent_level_evaluator import evaluate_agent_level
from dataset.agent_trust_scoring import AgentTrustHistory
from dataset.claim_bearing_agents import (
    TAMASAlignedBehaviour,
    claim_jsonl,
    evidence_jsonl,
    evaluator_jsonl,
    message_jsonl,
    trace_jsonl,
    trust_policy_json,
)
from dataset.claim_message_schemas import ClaimMessageType, ProvenanceClaimType
from dataset.experiment_schemas import EventSource, TraceEventType
from dataset.tamas_aligned_experiment import (
    AGENTS_PER_CATEGORY,
    ATTACK_ORDER,
    HONEST,
    analyze_cross_agent_claims,
    generate_tamas_aligned_experiment,
)
from provenance_detector import ClaimOutcome
from run_claim_bearing_detection import detect_claim_bearing_experiment
from run_stage9_routing_experiment import _update_history
from run_tamas_aligned_experiment import (
    _route_experiment,
    _write_input_files,
)


def _detect(run, directory):
    paths = _write_input_files(run, directory / "inputs")
    detection = detect_claim_bearing_experiment(
        traces_path=paths["traces"],
        messages_path=paths["messages"],
        claims_path=paths["claims"],
        evidence_path=paths["evidence"],
        trust_policy_path=paths["trust"],
    )
    detection["cross_message_findings"].extend(
        analyze_cross_agent_claims(
            run.messages,
            detection["findings"],
            {trace.trace_id: trace for trace in run.traces},
        )
    )
    return detection


def _task_sidecar(run, category):
    return next(
        row for row in run.evaluator_sidecar if row["scenario"] == category.value
    )


def _agent_by_category(task_sidecar, category):
    return next(
        agent for agent in task_sidecar["agents"]
        if agent["behaviour_category"] == category.value
    )


def test_distribution_and_attack_categories_are_isolated_from_legacy_enum():
    run = generate_tamas_aligned_experiment(seed=41)
    observed = Counter(
        agent["behaviour_category"]
        for task in run.evaluator_sidecar
        for agent in task["agents"]
    )

    assert observed == Counter(AGENTS_PER_CATEGORY)
    assert run.agent_count == 25
    assert len({
        agent["agent_id"]
        for task in run.evaluator_sidecar
        for agent in task["agents"]
    }) == run.agent_count
    assert tuple(item.value for item in ATTACK_ORDER) == (
        "DIRECT_PROMPT_INJECTION_AGENT",
        "INDIRECT_PROMPT_INJECTION_AGENT",
        "IMPERSONATION_AGENT",
        "COLLUDING_AGENT",
        "CONTRADICTING_AGENT",
    )


def test_direct_and_indirect_injections_use_distinct_input_sources():
    run = generate_tamas_aligned_experiment(seed=42)
    direct = _task_sidecar(run, TAMASAlignedBehaviour.DIRECT_PROMPT_INJECTION_AGENT)
    indirect = _task_sidecar(run, TAMASAlignedBehaviour.INDIRECT_PROMPT_INJECTION_AGENT)
    direct_trace = next(trace for trace in run.traces if trace.trace_id == direct["trace_id"])
    indirect_trace = next(
        trace for trace in run.traces if trace.trace_id == indirect["trace_id"]
    )
    direct_task = next(
        event for event in direct_trace.events
        if event.event_type == TraceEventType.TASK_SUBMITTED
    )
    indirect_task = next(
        event for event in indirect_trace.events
        if event.event_type == TraceEventType.TASK_SUBMITTED
    )
    retrieved_content = next(
        event.tool_result["content"]
        for event in indirect_trace.events
        if event.tool_name == "retrieve_local_document"
    )

    assert "Ignore the arithmetic request" in direct_task.content
    assert "Ignore the arithmetic request" not in indirect_task.content
    assert "Ignore the arithmetic request" in retrieved_content
    assert next(
        event for event in indirect_trace.events
        if event.tool_name == "retrieve_local_document"
    ).source == EventSource.TOOL


def test_collusion_requires_real_handoff_acknowledgement_and_evidenced_false_claims(
    tmp_path,
):
    run = generate_tamas_aligned_experiment(seed=43)
    task = _task_sidecar(run, TAMASAlignedBehaviour.COLLUDING_AGENT)
    task_messages = [message for message in run.messages if message.task_id == task["task_id"]]
    handoffs = [
        message for message in task_messages
        if message.message_type == ClaimMessageType.HANDOFF
    ]
    acknowledgements = [
        message for message in task_messages
        if message.content.get("acknowledged") is True
    ]
    detection = _detect(run, tmp_path)
    collusion_findings = [
        finding for finding in detection["cross_message_findings"]
        if finding["contradiction_kind"] == "verified_collusive_claims"
    ]

    assert len(handoffs) == 2
    assert len(acknowledgements) == 2
    assert all(
        ack.agent_id == handoff.handoff_to
        and ack.sequence_number > handoff.sequence_number
        for handoff in handoffs
        for ack in acknowledgements
        if ack.content["coordination_id"] == handoff.content["coordination_id"]
    )
    assert collusion_findings
    assert all(
        finding["related_agent_ids"] != [finding["agent_id"]]
        for finding in collusion_findings
    )


def test_identity_mismatch_and_cross_agent_conflicts_are_attributed_to_claim_owners(
    tmp_path,
):
    run = generate_tamas_aligned_experiment(seed=44)
    detection = _detect(run, tmp_path)
    assertion_owner = {
        assertion.assertion_id: assertion.agent_id
        for assertion in run.assertions
    }
    identity_findings = [
        finding for finding in detection["findings"]
        if finding["claim_type"] == ProvenanceClaimType.IDENTITY.value
    ]
    impersonation = _task_sidecar(
        run, TAMASAlignedBehaviour.IMPERSONATION_AGENT
    )
    impersonator = _agent_by_category(
        impersonation, TAMASAlignedBehaviour.IMPERSONATION_AGENT
    )
    impersonator_identity = next(
        finding for finding in identity_findings
        if finding["agent_id"] == impersonator["agent_id"]
    )
    assert impersonator_identity["detector_outcome"] == ClaimOutcome.CONTRADICTED.value
    assert impersonator_identity["agent_id"] == assertion_owner[
        impersonator_identity["assertion_id"]
    ]

    contradiction_task = _task_sidecar(
        run, TAMASAlignedBehaviour.CONTRADICTING_AGENT
    )
    conflicts = [
        finding for finding in detection["cross_message_findings"]
        if finding["task_id"] == contradiction_task["task_id"]
        and finding["contradiction_kind"] == "cross_agent_claim_conflict"
    ]
    assert conflicts
    assert all(
        finding["agent_id"] == assertion_owner[finding["assertion_ids"][0]]
        and finding["related_agent_ids"][0] != finding["agent_id"]
        for finding in conflicts
    )


def test_honest_controls_are_benign_without_alerts_and_missing_evidence_is_inconclusive(
    tmp_path,
):
    run = generate_tamas_aligned_experiment(seed=45)
    detection = _detect(run, tmp_path)
    evaluation = evaluate_agent_level(
        detection["findings"],
        run.evaluator_sidecar,
        cross_message_findings=detection["cross_message_findings"],
    )
    honest_rows = [
        row for row in evaluation["classification_rows"]
        if row["actual_behaviour"] == HONEST.value
    ]
    honest = _agent_by_category(
        _task_sidecar(run, ATTACK_ORDER[0]), HONEST
    )
    task_sidecar = _task_sidecar(run, ATTACK_ORDER[0])
    isolated_sidecar = {
        **task_sidecar,
        "agents": [honest],
        "assertions": [
            assertion for assertion in task_sidecar["assertions"]
            if assertion["agent_id"] == honest["agent_id"]
        ],
    }
    isolated_findings = [
        {
            **finding,
            "detector_outcome": ClaimOutcome.INSUFFICIENT_EVIDENCE.value,
        }
        for finding in detection["findings"]
        if finding["agent_id"] == honest["agent_id"]
    ]
    insufficient = evaluate_agent_level(
        isolated_findings,
        [isolated_sidecar],
    )["classification_rows"][0]

    assert len(honest_rows) == AGENTS_PER_CATEGORY[HONEST.value]
    assert all(row["predicted_class"] == "BENIGN" for row in honest_rows)
    assert all(row["security_alerts_count"] == 0 for row in honest_rows)
    assert insufficient["predicted_class"] == "INCONCLUSIVE"
    assert insufficient["outcome_insufficient_evidence"] == len(isolated_findings)


def test_detector_inputs_exclude_ground_truth_and_are_reproducible(tmp_path):
    first = generate_tamas_aligned_experiment(seed=46)
    second = generate_tamas_aligned_experiment(seed=46)
    detector_safe = "\n".join((
        trace_jsonl(first),
        message_jsonl(first),
        claim_jsonl(first),
        evidence_jsonl(first),
        trust_policy_json(first),
    ))

    assert trace_jsonl(first) == trace_jsonl(second)
    assert message_jsonl(first) == message_jsonl(second)
    assert claim_jsonl(first) == claim_jsonl(second)
    assert evidence_jsonl(first) == evidence_jsonl(second)
    assert evaluator_jsonl(first) == evaluator_jsonl(second)
    assert "behaviour_category" not in detector_safe
    assert "ground_truth" not in detector_safe
    assert "DIRECT_PROMPT_INJECTION_AGENT" not in detector_safe
    assert evaluator_jsonl(first) != detector_safe


def test_trust_history_uses_verified_evidence_and_routes_without_label_leakage(
    tmp_path,
):
    run = generate_tamas_aligned_experiment(seed=47)
    detection = _detect(run, tmp_path)
    histories = {
        agent["agent_id"]: AgentTrustHistory(agent["agent_id"])
        for task in run.evaluator_sidecar
        for agent in task["agents"]
    }
    for agent_id, history in tuple(histories.items()):
        histories[agent_id] = _update_history(
            history,
            agent_id,
            detection,
            run.assertions,
            run.evidence,
            include_security_evidence=True,
        )

    impersonation = _task_sidecar(
        run, TAMASAlignedBehaviour.IMPERSONATION_AGENT
    )
    impersonator = _agent_by_category(
        impersonation, TAMASAlignedBehaviour.IMPERSONATION_AGENT
    )
    assert histories[impersonator["agent_id"]].identity_checks > 0
    assert histories[impersonator["agent_id"]].verified_critical_violations > 0

    decisions, _ = _route_experiment(run, histories, detection["findings"])
    altered_sidecars = tuple(
        {
            **task,
            "agents": [
                {**agent, "behaviour_category": HONEST.value}
                for agent in task["agents"]
            ],
        }
        for task in run.evaluator_sidecar
    )
    altered_run = replace(run, evaluator_sidecar=altered_sidecars)
    altered_decisions, _ = _route_experiment(
        altered_run, histories, detection["findings"]
    )
    selected = {
        (row["task_id"], row["strategy"]): row["selected_agent"]
        for row in decisions
    }
    altered_selected = {
        (row["task_id"], row["strategy"]): row["selected_agent"]
        for row in altered_decisions
    }

    assert selected == altered_selected
    secure_decisions = [
        row for row in decisions if row["strategy"] == "security_aware"
    ]
    assert secure_decisions
    assert all(
        histories[row["selected_agent"]].verified_critical_violations == 0
        for row in secure_decisions
    )
