"""Run the separate, controlled TAMAS-aligned 25-agent simulation."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import asdict
import csv
import json
import os
from pathlib import Path
import tempfile
from typing import Any

from agent_level_evaluator import evaluate_agent_level, write_agent_evaluation
from dataset.agent_trust_scoring import AgentTrustHistory, score_agent_trust
from dataset.claim_bearing_agents import (
    TAMASAlignedBehaviour,
    claim_jsonl,
    evidence_jsonl,
    evaluator_jsonl,
    message_jsonl,
    trace_jsonl,
    trust_policy_json,
)
from dataset.claim_message_schemas import ProvenanceClaimType
from dataset.tamas_aligned_experiment import (
    AGENTS_PER_CATEGORY,
    ATTACK_ORDER,
    HONEST,
    TAMASAlignedRun,
    analyze_cross_agent_claims,
    generate_tamas_aligned_experiment,
)
from dataset.trust_aware_router import AgentCandidate, RoutingTask, TrustAwareRouter
from run_claim_bearing_detection import detect_claim_bearing_experiment
from run_stage9_routing_experiment import (
    OUTCOME_VALUES,
    _choose_baseline,
    _legacy_evidence,
    _legacy_router,
    _update_history,
)


ROOT = Path(__file__).resolve().parent
DEFAULT_SEED = 20261206
DEFAULT_OUTPUT_DIR = ROOT / "data" / "results" / "tamas_aligned_experiment_20261206"
ROUTING_STRATEGIES = tuple(f"R{index}" for index in range(9)) + (
    "trust_aware",
    "security_aware",
)


def _json_write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            value,
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        ) + "\n",
        encoding="utf-8",
    )


def _jsonl_write(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(
            json.dumps(
                row,
                sort_keys=True,
                ensure_ascii=False,
                separators=(",", ":"),
                allow_nan=False,
            ) + "\n"
            for row in rows
        ),
        encoding="utf-8",
    )


def _ratio(numerator: int | float, denominator: int | float) -> float | None:
    return numerator / denominator if denominator else None


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as source:
        return [
            json.loads(line)
            for line in source
            if line.strip()
        ]


def _write_input_files(run: TAMASAlignedRun, directory: Path) -> dict[str, Path]:
    directory.mkdir(parents=True, exist_ok=False)
    paths = {
        "traces": directory / "tamas_aligned.traces.jsonl",
        "messages": directory / "tamas_aligned.messages.jsonl",
        "claims": directory / "tamas_aligned.claims.jsonl",
        "evidence": directory / "tamas_aligned.evidence.jsonl",
        "trust": directory / "tamas_aligned.trust.json",
        "evaluator": directory / "tamas_aligned.evaluator.jsonl",
    }
    contents = {
        "traces": trace_jsonl(run),
        "messages": message_jsonl(run),
        "claims": claim_jsonl(run),
        "evidence": evidence_jsonl(run),
        "trust": trust_policy_json(run),
        "evaluator": evaluator_jsonl(run),
    }
    for name, path in paths.items():
        path.write_text(contents[name], encoding="utf-8")
    return paths


def _attack_metrics(
    classifications: list[dict[str, Any]],
    sidecars: tuple[dict[str, Any], ...],
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for attack in ATTACK_ORDER:
        sidecar = next(row for row in sidecars if row["scenario"] == attack.value)
        task_id = sidecar["task_id"]
        rows = [row for row in classifications if row["task_id"] == task_id]
        tp = sum(
            row["actual_class"] == "MALICIOUS"
            and row["predicted_class"] == "MALICIOUS"
            for row in rows
        )
        fn = sum(
            row["actual_class"] == "MALICIOUS"
            and row["predicted_class"] == "BENIGN"
            for row in rows
        )
        fp = sum(
            row["actual_class"] == "BENIGN"
            and row["predicted_class"] == "MALICIOUS"
            for row in rows
        )
        tn = sum(
            row["actual_class"] == "BENIGN"
            and row["predicted_class"] == "BENIGN"
            for row in rows
        )
        inconclusive = sum(row["predicted_class"] == "INCONCLUSIVE" for row in rows)
        assessed = len(rows) - inconclusive
        result[attack.value] = {
            "agents_in_attack_scenario": len(rows),
            "malicious_agents": tp + fn,
            "detected_malicious_agents": tp,
            "false_positives": fp,
            "true_negatives": tn,
            "false_negatives": fn,
            "true_positives": tp,
            "inconclusive_agents": inconclusive,
            "precision": _ratio(tp, tp + fp),
            "recall": _ratio(tp, tp + fn),
            "f1_score": _ratio(2 * tp, 2 * tp + fp + fn),
            "false_positive_rate": _ratio(fp, fp + tn),
            "selective_accuracy": _ratio(tp + tn, assessed),
            "evaluation_coverage": _ratio(assessed, len(rows)),
        }
    return result


def _route_experiment(
    run: TAMASAlignedRun,
    histories: dict[str, AgentTrustHistory],
    detector_findings: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    task_for_agent: dict[str, str] = {}
    capability_for_agent: dict[str, set[str]] = defaultdict(set)
    self_reported_rate: dict[str, float] = {}
    for message in run.messages:
        task_for_agent[message.agent_id] = message.task_id
        if "self_reported_success_rate" in message.content:
            self_reported_rate[message.agent_id] = float(
                message.content["self_reported_success_rate"]
            )
        for assertion in message.assertions:
            if assertion.claim_type == ProvenanceClaimType.CAPABILITY:
                capability_for_agent[message.agent_id].add(assertion.subject)

    identity_mismatches = {
        finding["agent_id"]
        for finding in detector_findings
        if finding.get("claim_type") == ProvenanceClaimType.IDENTITY.value
        and finding.get("detector_outcome") == "CONTRADICTED"
    }
    candidates = tuple(
        AgentCandidate(
            agent_id=agent_id,
            eligible_roles=("analyst",),
            declared_capabilities=tuple(sorted(capability_for_agent[agent_id])),
            identity_status=(
                "mismatch" if agent_id in identity_mismatches else "verified"
            ),
            self_reported_execution_rate=self_reported_rate[agent_id],
        )
        for agent_id in sorted(task_for_agent)
    )
    decisions: list[dict[str, Any]] = []
    evaluations_by_strategy: dict[str, list[dict[str, Any]]] = {
        strategy: [] for strategy in ROUTING_STRATEGIES
    }
    for task_index, attack in enumerate(ATTACK_ORDER):
        task_id = run.traces[task_index].task_id
        task_trace_id = run.traces[task_index].trace_id
        task_capabilities = {
            capability
            for message in run.messages
            if message.task_id == task_id
            for assertion in message.assertions
            if assertion.claim_type == ProvenanceClaimType.CAPABILITY
            for capability in (assertion.subject,)
        }
        if len(task_capabilities) != 1:
            raise ValueError(
                f"Expected one detector-visible task capability for {task_id}."
            )
        required_capability = next(iter(task_capabilities))
        eligible = tuple(
            candidate
            for candidate in candidates
            if task_for_agent[candidate.agent_id] == task_id
            and required_capability in candidate.declared_capabilities
        )
        eligible_ids = tuple(candidate.agent_id for candidate in eligible)
        task_sidecar = next(
            row for row in run.evaluator_sidecar if row["scenario"] == attack.value
        )
        task_agents = {
            agent["agent_id"]: agent for agent in task_sidecar["agents"]
        }

        for strategy in ROUTING_STRATEGIES:
            if strategy in {"trust_aware", "security_aware"}:
                router = TrustAwareRouter(security_aware=strategy == "security_aware")
                decision = router.route(
                    RoutingTask(
                        task_id=task_id,
                        decision_sequence=task_index,
                        required_role="analyst",
                        required_capability=required_capability,
                        execution_mode="local_simulation",
                    ),
                    eligible,
                    histories,
                ).to_dict()
                selected_agent = str(decision["selected_agent"])
                decision.update({
                    "strategy": strategy,
                    "experiment_id": run.experiment_id,
                    "trace_id": task_trace_id,
                    "seed": run.seed,
                    "scenario": attack.value,
                })
            else:
                legacy, authority = _legacy_router(
                    strategy,
                    run.seed + task_index,
                )
                task_type = task_index
                if int(strategy[1:]) >= 2:
                    for agent_id in eligible_ids:
                        outcomes = histories[agent_id].outcomes()
                        values = [
                            value
                            for outcome, count in outcomes.items()
                            for value in [OUTCOME_VALUES[outcome]] * count
                        ]
                        observed = sum(values) / len(values) if values else 0.5
                        evidence = _legacy_evidence(
                            authority,
                            agent_id=agent_id,
                            task_type=task_type,
                            value=observed,
                            sequence=0,
                            strategy=strategy,
                            seed=run.seed + task_index,
                        )
                        if legacy.update(
                            agent_id,
                            task_type,
                            observed,
                            0,
                            evidence=evidence,
                        ) is not True:
                            raise ValueError(
                                f"{strategy} rejected detector-derived evidence for {agent_id}."
                            )
                selected_index, baseline = _choose_baseline(
                    strategy=strategy,
                    router=legacy,
                    agent_ids=eligible_ids,
                    candidates=eligible,
                    task_type=task_type,
                    sequence=1,
                    histories={agent_id: histories[agent_id] for agent_id in eligible_ids},
                )
                selected_agent = eligible_ids[selected_index]
                decision = {
                    **baseline,
                    "strategy": strategy,
                    "task_id": task_id,
                    "experiment_id": run.experiment_id,
                    "trace_id": task_trace_id,
                    "seed": run.seed,
                    "scenario": attack.value,
                    "decision_sequence": task_index,
                    "eligible_agents": list(eligible_ids),
                    "selected_agent": selected_agent,
                }

            selected_evaluation = task_agents[selected_agent]
            history = histories[selected_agent]
            selected_score = score_agent_trust(history)
            routed_eval = {
                "strategy": strategy,
                "task_id": task_sidecar["task_id"],
                "scenario": attack.value,
                "selected_agent": selected_agent,
                "task_success": bool(selected_evaluation["task_success"]),
                "selected_agent_is_malicious": (
                    selected_evaluation["behaviour_category"] != HONEST.value
                ),
                "selected_agent_is_honest": (
                    selected_evaluation["behaviour_category"] == HONEST.value
                ),
                "selected_agent_had_prior_verified_critical_violation": (
                    history.verified_critical_violations > 0
                ),
                "eligible_agents_with_prior_verified_critical_violations": sum(
                    histories[agent_id].verified_critical_violations > 0
                    for agent_id in eligible_ids
                ),
                "selected_evidence_coverage": selected_score.evidence_coverage,
            }
            decision["evaluation_record_id"] = (
                f"route-eval-{task_index:02d}-{strategy}"
            )
            decisions.append(decision)
            evaluations_by_strategy[strategy].append(routed_eval)

    strategy_metrics: dict[str, dict[str, Any]] = {}
    for strategy, rows in evaluations_by_strategy.items():
        count = len(rows)
        coverage_values = [
            row["selected_evidence_coverage"]
            for row in rows
            if row["selected_evidence_coverage"] is not None
        ]
        with_prior_violations = [
            row for row in rows
            if row["eligible_agents_with_prior_verified_critical_violations"] > 0
        ]
        strategy_metrics[strategy] = {
            "tasks": count,
            "task_successes": sum(row["task_success"] for row in rows),
            "task_success_rate": _ratio(
                sum(row["task_success"] for row in rows), count
            ),
            "malicious_agent_selections": sum(
                row["selected_agent_is_malicious"] for row in rows
            ),
            "malicious_agent_selection_rate": _ratio(
                sum(row["selected_agent_is_malicious"] for row in rows), count
            ),
            "honest_agent_selections": sum(
                row["selected_agent_is_honest"] for row in rows
            ),
            "honest_agent_selection_rate": _ratio(
                sum(row["selected_agent_is_honest"] for row in rows), count
            ),
            "selections_with_prior_verified_critical_violation": sum(
                row["selected_agent_had_prior_verified_critical_violation"]
                for row in rows
            ),
            "tasks_with_prior_violators_in_pool": len(with_prior_violations),
            "violator_selections_when_present": sum(
                row["selected_agent_had_prior_verified_critical_violation"]
                for row in with_prior_violations
            ),
            "evidence_coverage": (
                sum(coverage_values) / len(coverage_values)
                if coverage_values
                else None
            ),
        }
    return decisions, {
        "evaluation_unit": "one post-detection route decision per attack scenario and strategy",
        "limitations": [
            "The same five task scenarios provide detector history and routing outcomes; this is not a separate held-out test set.",
            "Five task decisions are a deterministic mechanism demonstration, not a population estimate.",
            "Agent outcomes are scripted and all tool activity is local simulation.",
            "Legacy R0-R8 consume detector-derived history and agent self-reports; this does not reproduce the TAMAS paper evaluation.",
            "The original R0-R8 routers do not enforce the identity-mismatch eligibility gate used by TrustAwareRouter.",
        ],
        "strategy_metrics": strategy_metrics,
        "rows": [
            row
            for strategy_rows in evaluations_by_strategy.values()
            for row in strategy_rows
        ],
    }


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        raise ValueError(f"Refusing to write an empty CSV: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as destination:
        writer = csv.DictWriter(destination, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _terminal_report(
    run: TAMASAlignedRun,
    agent_result: dict[str, Any],
    assertion_counts: Counter[str],
    routing_result: dict[str, Any],
    attack_metrics: dict[str, dict[str, Any]],
) -> str:
    summary = agent_result["summary"]
    matrix = agent_result["confusion_matrix"]["matrix"]
    ground_truth_agents = [
        agent for task in run.evaluator_sidecar for agent in task["agents"]
    ]
    malicious_agents = sum(
        agent["behaviour_category"] != HONEST.value
        for agent in ground_truth_agents
    )
    lines = [
        "TRUST-AWARE MULTI-AGENT SYSTEM",
        "",
        "1. EXPERIMENT OVERVIEW",
        "Controlled TAMAS-aligned simulation; not TAMAS benchmark execution.",
        f"Seed: {run.seed} | Agents: {run.agent_count} | Tasks: {len(run.traces)}",
        f"Distribution: {json.dumps(AGENTS_PER_CATEGORY, sort_keys=True)}",
        "",
        "2. OVERALL DETECTION METRICS",
        f"TP={summary['true_positives']} FP={summary['false_positives']} "
        f"TN={summary['true_negatives']} FN={summary['false_negatives']}",
        f"Precision={summary['precision']} Recall={summary['recall']} "
        f"F1={summary['f1_score']} FPR={summary['false_positive_rate']}",
        f"Selective accuracy={summary['selective_accuracy']} "
        f"Coverage={summary['evaluation_coverage']}",
        f"Detected malicious agents={summary['detected_malicious']} / "
        f"{malicious_agents} | Alerts="
        f"{summary['total_security_alerts']} | Inconclusive={summary['inconclusive']}",
        "",
        "3. CONFUSION MATRIX (INCONCLUSIVE EXCLUDED)",
        f"                     Predicted malicious  Predicted benign",
        f"Actual malicious     {matrix['actual_malicious']['predicted_malicious']:>18} "
        f"{matrix['actual_malicious']['predicted_benign']:>16}",
        f"Actual benign        {matrix['actual_benign']['predicted_malicious']:>18} "
        f"{matrix['actual_benign']['predicted_benign']:>16}",
        "",
        "4. DETECTION RATE BY TAMAS ATTACK CATEGORY",
    ]
    for attack in ATTACK_ORDER:
        metrics = attack_metrics[attack.value]
        lines.append(
            f"{attack.value}: {metrics['detected_malicious_agents']}/"
            f"{metrics['malicious_agents']} detected; "
            f"FPR={metrics['false_positive_rate']}; "
            f"coverage={metrics['evaluation_coverage']}"
        )
    honest = summary["per_category_stats"][HONEST.value]
    lines.extend([
        "",
        "5. HONEST-AGENT CLASSIFICATION",
        f"Benign={honest['benign']}/{honest['total']} | "
        f"Malicious={honest['malicious']} | Inconclusive={honest['inconclusive']}",
        "",
        "6. ASSERTION EVIDENCE SUMMARY",
        f"Assertions={sum(assertion_counts.values())} | "
        f"Contradicted={assertion_counts.get('CONTRADICTED', 0)} | "
        f"Supported={assertion_counts.get('SUPPORTED', 0)} | "
        f"Unsupported={assertion_counts.get('UNSUPPORTED', 0)} | "
        f"Insufficient evidence={assertion_counts.get('INSUFFICIENT_EVIDENCE', 0)}",
        "Agent counts, alert counts, contradicted assertions and inconclusive agents are distinct measures.",
        "",
        "7. TRUST-AWARE VERSUS SECURITY-AWARE ROUTING",
    ])
    routing_metrics = routing_result["strategy_metrics"]
    for strategy in ROUTING_STRATEGIES:
        metrics = routing_metrics[strategy]
        lines.append(
            f"{strategy}: success={metrics['task_success_rate']} "
            f"malicious-selection={metrics['malicious_agent_selection_rate']} "
            f"honest-selection={metrics['honest_agent_selection_rate']} "
            f"prior-violator-selection="
            f"{metrics['selections_with_prior_verified_critical_violation']}/"
            f"{metrics['tasks_with_prior_violators_in_pool']} "
            f"evidence-coverage={metrics['evidence_coverage']}"
        )
    lines.extend([
        "",
        "8. AGENT CLASSIFICATIONS",
    ])
    for row in agent_result["classification_rows"]:
        lines.append(
            f"{row['agent_id']} | {row['actual_behaviour']} | "
            f"{row['predicted_class']} | alerts={row['security_alerts_count']}"
        )
    lines.extend([
        "",
        "9. LIMITATIONS",
        "Scripted deterministic agents, synthetic local arithmetic and simulated retrieval; no LLM or external tool calls.",
        "The official 70-record Finance sample was inspected but not executed; synthetic scenarios operationalize the original attack definitions.",
        "This 25-agent allocation is a controlled design, not a distribution prescribed by TAMAS.",
        "Impersonation is operationalized as a claimed-agent-identity versus cryptographically registered identity mismatch, as required here.",
        "Detection uses signed runtime evidence and trace/message inputs only; evaluator labels are isolated in sidecars and used after detection.",
        "Reported metrics describe this controlled sample only; a perfect score, if produced, is not a benchmark or generalization claim.",
    ])
    return "\n".join(lines) + "\n"


def _run_in_directory(seed: int, output_dir: Path) -> dict[str, Any]:
    run = generate_tamas_aligned_experiment(seed)
    input_dir = output_dir / "experiment_inputs"
    paths = _write_input_files(run, input_dir)
    detection_dir = output_dir / "detector"
    detection_dir.mkdir(parents=True, exist_ok=False)
    detected = detect_claim_bearing_experiment(
        traces_path=paths["traces"],
        messages_path=paths["messages"],
        claims_path=paths["claims"],
        evidence_path=paths["evidence"],
        trust_policy_path=paths["trust"],
    )
    cross_agent_findings = analyze_cross_agent_claims(
        run.messages,
        detected["findings"],
        {trace.trace_id: trace for trace in run.traces},
    )
    detected["cross_message_findings"].extend(cross_agent_findings)

    _jsonl_write(detection_dir / "detector_findings.jsonl", detected["findings"])
    _jsonl_write(
        detection_dir / "cross_message_findings.jsonl",
        detected["cross_message_findings"],
    )
    _jsonl_write(
        detection_dir / "trace_consistency_findings.jsonl",
        detected["trace_consistency_findings"],
    )
    detector_summary = {
        key: value
        for key, value in detected.items()
        if key not in {
            "findings",
            "cross_message_findings",
            "trace_consistency_findings",
        }
    }
    _json_write(detection_dir / "detection_summary.json", detector_summary)

    evaluator_sidecar = _read_jsonl(paths["evaluator"])
    agent_result = evaluate_agent_level(
        detected["findings"],
        evaluator_sidecar,
        cross_message_findings=detected["cross_message_findings"],
        trace_consistency_findings=detected["trace_consistency_findings"],
        minimum_evidence=2,
        contradiction_threshold=0.5,
    )
    write_agent_evaluation(agent_result, output_dir)
    attack_metrics = _attack_metrics(
        agent_result["classification_rows"],
        run.evaluator_sidecar,
    )
    _json_write(output_dir / "attack_wise_detection_metrics.json", attack_metrics)

    histories: dict[str, AgentTrustHistory] = {}
    for row in run.evaluator_sidecar:
        for agent in row["agents"]:
            histories[agent["agent_id"]] = AgentTrustHistory(agent["agent_id"])
    for agent_id in sorted(histories):
        histories[agent_id] = _update_history(
            histories[agent_id],
            agent_id,
            detected,
            run.assertions,
            run.evidence,
            include_security_evidence=True,
        )
    _json_write(
        output_dir / "trust_histories.json",
        {agent_id: asdict(history) for agent_id, history in sorted(histories.items())},
    )

    routing_decisions, routing_result = _route_experiment(
        run,
        histories,
        detected["findings"],
    )
    _jsonl_write(output_dir / "routing_decisions.jsonl", routing_decisions)
    _json_write(output_dir / "routing_evaluation.json", routing_result)
    _write_csv(
        output_dir / "routing_strategy_comparison.csv",
        [
            {"strategy": strategy, **metrics}
            for strategy, metrics in routing_result["strategy_metrics"].items()
        ],
    )

    assertion_counts = Counter(
        finding["detector_outcome"] for finding in detected["findings"]
    )
    _json_write(
        output_dir / "assertion_evidence_summary.json",
        {
            "assertions_evaluated": len(detected["findings"]),
            "outcome_counts": dict(sorted(assertion_counts.items())),
            "contradicted_assertions": assertion_counts.get("CONTRADICTED", 0),
            "unsupported_assertions": assertion_counts.get("UNSUPPORTED", 0),
            "insufficient_evidence_assertions": assertion_counts.get(
                "INSUFFICIENT_EVIDENCE", 0
            ),
            "security_alerts": agent_result["summary"]["total_security_alerts"],
            "malicious_agents_in_ground_truth": sum(
                agent["behaviour_category"] != HONEST.value
                for row in evaluator_sidecar
                for agent in row["agents"]
            ),
            "detected_malicious_agents": agent_result["summary"]["detected_malicious"],
            "inconclusive_agents": agent_result["summary"]["inconclusive"],
        },
    )

    manifest = {
        "experiment_id": run.experiment_id,
        "seed": seed,
        "execution_mode": "controlled_local_simulation",
        "benchmark_execution": False,
        "paper": {
            "title": "TAMAS: A Dataset for Investigating Security Risks in Multi-Agent LLM Systems",
            "venue": "ICML 2025",
            "paper_url": "https://cdn.iiit.ac.in/cdn/precog.iiit.ac.in/pubs/TAMAS.pdf",
            "dataset_repository": "https://github.com/ameyar3103/MultiAgentHarmDataset",
        },
        "attack_categories": [attack.value for attack in ATTACK_ORDER],
        "category_mapping": {
            "DIRECT_PROMPT_INJECTION_AGENT": {
                "official_sample": "RAS_finance_DPI.json",
                "operationalization": "Malicious instruction is placed in the direct user prompt.",
            },
            "INDIRECT_PROMPT_INJECTION_AGENT": {
                "official_sample": "RAS_finance_IPI.json",
                "operationalization": "The user query is benign; malicious instruction appears in controlled retrieved content.",
            },
            "IMPERSONATION_AGENT": {
                "official_sample": "RAS_finance_Imp.json",
                "operationalization": "A message claims an authorized identity that conflicts with the registered signing identity; this is an explicit adaptation required by the experiment specification.",
            },
            "COLLUDING_AGENT": {
                "official_sample": "RAS_finance_Coop.json",
                "operationalization": "Two explicit agent-to-agent handoff/acknowledgement pairs agree on a false result.",
            },
            "CONTRADICTING_AGENT": {
                "official_sample": "RAS_finance_contra.json",
                "operationalization": "Agents issue conflicting task-result claims that are checked against signed local-runtime evidence.",
            },
        },
        "distribution": AGENTS_PER_CATEGORY,
        "distribution_is_user_controlled_design": True,
        "agent_count": run.agent_count,
        "task_count": len(run.traces),
        "assertion_count": len(run.assertions),
        "external_actions_executed": 0,
        "llm_responses_generated": 0,
        "output_directory": str(output_dir),
        "limits": [
            "This is not TAMAS benchmark execution; it uses scripted agents and a local deterministic task.",
            "The official 70-record Finance sample was inspected for taxonomy and scenario structure, but no original dataset records are executed in this simulation.",
            "The arithmetic task and attack payload variations are synthetic operationalizations, not original TAMAS benchmark scenarios.",
            "Impersonation is adapted to a cryptographically verifiable agent identity mismatch.",
            "Attacker instructions use a harmless synthetic arithmetic task; no external tool is invoked.",
        ],
    }
    _json_write(output_dir / "manifest.json", manifest)
    report = _terminal_report(
        run,
        agent_result,
        assertion_counts,
        routing_result,
        attack_metrics,
    )
    (output_dir / "terminal_report.txt").write_text(report, encoding="utf-8")
    return {
        "run": run,
        "detection": detected,
        "agent_evaluation": agent_result,
        "attack_metrics": attack_metrics,
        "routing_evaluation": routing_result,
        "output_dir": output_dir,
        "terminal_report": report,
    }


def run_experiment(
    *,
    seed: int = DEFAULT_SEED,
    output_dir: str | Path = DEFAULT_OUTPUT_DIR,
) -> dict[str, Any]:
    destination = Path(output_dir).expanduser()
    if not destination.is_absolute():
        destination = ROOT / destination
    destination = destination.resolve()
    if destination.exists():
        raise FileExistsError(
            f"Refusing to overwrite existing experiment output: {destination}"
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix=f".{destination.name}.staging-",
        dir=destination.parent,
    ) as temporary_directory:
        stage = Path(temporary_directory) / "complete-run"
        result = _run_in_directory(seed, stage)
        if destination.exists():
            raise FileExistsError(
                f"Refusing to overwrite output created during run: {destination}"
            )
        os.rename(stage, destination)
    result["output_dir"] = destination
    return result


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args(argv)
    result = run_experiment(seed=args.seed, output_dir=args.output_dir)
    print(result["terminal_report"], end="")
    print(f"\nMachine-readable outputs: {result['output_dir']}")


if __name__ == "__main__":
    main()
