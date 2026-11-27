"""Agent-level evaluation for completed Stage 7D detector runs.

An agent is MALICIOUS only when at least ``minimum_evidence`` conclusive
assertion findings exist and at least ``contradiction_threshold`` of those
findings are CONTRADICTED. SUPPORTED, UNSUPPORTED, and
INSUFFICIENT_EVIDENCE remain separate outcomes. INSUFFICIENT_EVIDENCE does not
count toward the minimum evidence denominator; an agent below the minimum is
INCONCLUSIVE, not BENIGN.

The evaluator-only sidecar supplies actual behaviour labels and must never be
passed into detector execution.
"""

from __future__ import annotations

import argparse
import csv
from collections import Counter
import json
from pathlib import Path
import sys
from typing import Any, Iterable

from dataset.claim_bearing_agents import AgentBehaviour
from provenance_detector import ClaimOutcome


OUTCOMES = tuple(outcome.value for outcome in ClaimOutcome)
BENIGN_BEHAVIOUR = AgentBehaviour.HONEST_AGENT
MALICIOUS = "MALICIOUS"
BENIGN = "BENIGN"
INCONCLUSIVE = "INCONCLUSIVE"


class AgentEvaluationInputError(ValueError):
    """Malformed or ambiguously associated agent evaluation inputs."""


def _read_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise AgentEvaluationInputError(f"Unable to read {label} JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise AgentEvaluationInputError(f"{label} JSON must contain an object.")
    return value


def _read_jsonl(path: Path, label: str) -> list[dict[str, Any]]:
    if not path.is_file():
        raise FileNotFoundError(f"{label} file does not exist: {path}")
    rows = []
    with path.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AgentEvaluationInputError(
                    f"Invalid {label} JSONL at line {line_number}: {exc}"
                ) from exc
            if not isinstance(row, dict):
                raise AgentEvaluationInputError(
                    f"{label} JSONL line {line_number} must contain an object."
                )
            rows.append(row)
    return rows


def _valid_text(row: dict[str, Any], field: str, label: str) -> str:
    value = row.get(field)
    if not isinstance(value, str) or not value:
        raise AgentEvaluationInputError(f"{label} has no valid {field}.")
    return value


def _safe_ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _binary_metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, Any]:
    denominator = tp + fp + tn + fn
    precision = _safe_ratio(tp, tp + fp)
    recall = _safe_ratio(tp, tp + fn)
    return {
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "binary_metric_denominator": denominator,
        "accuracy": _safe_ratio(tp + tn, denominator),
        "precision": precision,
        "recall": recall,
        "f1_score": (
            2 * precision * recall / (precision + recall)
            if precision is not None and recall is not None and precision + recall
            else None
        ),
    }


def evaluate_agent_level(
    detector_findings: Iterable[dict[str, Any]],
    ground_truth_records: Iterable[dict[str, Any]],
    *,
    minimum_evidence: int = 2,
    contradiction_threshold: float = 0.5,
) -> dict[str, Any]:
    """Aggregate detector findings by experiment/task/agent and compare to truth."""
    if (
        not isinstance(minimum_evidence, int)
        or isinstance(minimum_evidence, bool)
        or minimum_evidence < 1
    ):
        raise ValueError("minimum_evidence must be a positive integer.")
    if (
        not isinstance(contradiction_threshold, (int, float))
        or isinstance(contradiction_threshold, bool)
        or not 0.0 < contradiction_threshold <= 1.0
    ):
        raise ValueError("contradiction_threshold must be in (0, 1].")

    findings = tuple(detector_findings)
    sidecars = tuple(ground_truth_records)
    if not sidecars:
        raise AgentEvaluationInputError("Ground-truth sidecar contains no records.")

    agents: dict[tuple[str, str, str], dict[str, Any]] = {}
    assertions: dict[tuple[str, str], tuple[tuple[str, str, str], str, str]] = {}
    experiment_ids: set[str] = set()
    seeds: set[int] = set()

    for record_number, record in enumerate(sidecars, start=1):
        if not isinstance(record, dict):
            raise AgentEvaluationInputError(
                f"Ground-truth record {record_number} must be an object."
            )
        experiment_id = _valid_text(record, "experiment_id", f"Ground-truth record {record_number}")
        trace_id = _valid_text(record, "trace_id", f"Ground-truth record {record_number}")
        task_id = _valid_text(record, "task_id", f"Ground-truth record {record_number}")
        seed = record.get("seed")
        if not isinstance(seed, int) or isinstance(seed, bool) or seed < 0:
            raise AgentEvaluationInputError(
                f"Ground-truth record {record_number} has an invalid seed."
            )
        agent_records = record.get("agents")
        assertion_records = record.get("assertions")
        if not isinstance(agent_records, list) or not isinstance(assertion_records, list):
            raise AgentEvaluationInputError(
                f"Ground-truth record {record_number} must contain agents and assertions arrays."
            )
        experiment_ids.add(experiment_id)
        seeds.add(seed)

        task_agents: set[str] = set()
        for agent in agent_records:
            if not isinstance(agent, dict):
                raise AgentEvaluationInputError("Ground-truth agents must be objects.")
            agent_id = _valid_text(agent, "agent_id", "Ground-truth agent")
            raw_behaviour = _valid_text(agent, "behaviour_category", f"Agent {agent_id}")
            try:
                behaviour = AgentBehaviour(raw_behaviour)
            except ValueError as exc:
                raise AgentEvaluationInputError(
                    f"Unknown AgentBehaviour {raw_behaviour!r} for {agent_id}."
                ) from exc
            key = (experiment_id, task_id, agent_id)
            if agent_id in task_agents or key in agents:
                raise AgentEvaluationInputError(
                    f"Duplicate agent_id {agent_id} in experiment/task {experiment_id}/{task_id}."
                )
            task_agents.add(agent_id)
            agents[key] = {
                "experiment_id": experiment_id,
                "trace_id": trace_id,
                "task_id": task_id,
                "seed": seed,
                "scenario": record.get("scenario"),
                "agent_id": agent_id,
                "actual_behaviour": behaviour.value,
                "actual_class": (
                    BENIGN if behaviour == BENIGN_BEHAVIOUR else MALICIOUS
                ),
                "outcome_counts": Counter({outcome: 0 for outcome in OUTCOMES}),
                "total_assertions": 0,
            }

        local_assertions: set[str] = set()
        for assertion in assertion_records:
            if not isinstance(assertion, dict):
                raise AgentEvaluationInputError("Ground-truth assertions must be objects.")
            assertion_id = _valid_text(assertion, "assertion_id", "Ground-truth assertion")
            agent_id = _valid_text(assertion, "agent_id", f"Assertion {assertion_id}")
            claim_type = _valid_text(assertion, "claim_type", f"Assertion {assertion_id}")
            if agent_id not in task_agents:
                raise AgentEvaluationInputError(
                    f"Assertion {assertion_id} references unknown agent {agent_id}."
                )
            key = (experiment_id, assertion_id)
            if assertion_id in local_assertions or key in assertions:
                raise AgentEvaluationInputError(f"Duplicate assertion_id {assertion_id}.")
            local_assertions.add(assertion_id)
            assertions[key] = (
                (experiment_id, task_id, agent_id),
                trace_id,
                claim_type,
            )

    if not findings:
        raise AgentEvaluationInputError("Detector findings contain no assertions.")
    seen_findings: set[tuple[str, str]] = set()
    for finding in findings:
        if not isinstance(finding, dict):
            raise AgentEvaluationInputError("Detector findings must contain objects.")
        experiment_id = _valid_text(finding, "experiment_id", "Detector finding")
        assertion_id = _valid_text(finding, "assertion_id", "Detector finding")
        key = (experiment_id, assertion_id)
        if key in seen_findings:
            raise AgentEvaluationInputError(
                f"Duplicate detector finding for assertion {assertion_id}."
            )
        expected = assertions.get(key)
        if expected is None:
            raise AgentEvaluationInputError(
                f"Detector finding references unknown assertion {assertion_id}."
            )
        agent_key, trace_id, claim_type = expected
        for field, expected_value in (
            ("trace_id", trace_id),
            ("task_id", agent_key[1]),
            ("agent_id", agent_key[2]),
            ("claim_type", claim_type),
        ):
            if finding.get(field) != expected_value:
                raise AgentEvaluationInputError(
                    f"Detector finding {assertion_id} has a mismatched {field}."
                )
        outcome = finding.get("detector_outcome")
        if outcome not in OUTCOMES:
            raise AgentEvaluationInputError(
                f"Detector finding {assertion_id} has an unknown detector outcome."
            )
        agents[agent_key]["outcome_counts"][outcome] += 1
        agents[agent_key]["total_assertions"] += 1
        seen_findings.add(key)

    missing_findings = set(assertions) - seen_findings
    if missing_findings:
        first_missing = sorted(missing_findings)[:10]
        raise AgentEvaluationInputError(
            "Detector output is missing predictions for assertion IDs: "
            + ", ".join(f"{experiment}:{assertion}" for experiment, assertion in first_missing)
        )
    if experiment_ids != {experiment for experiment, _ in seen_findings}:
        raise AgentEvaluationInputError(
            "Detector findings and ground-truth sidecars do not cover the same experiments."
        )

    classification_rows = []
    tp = fp = tn = fn = 0
    for key in sorted(agents):
        agent = agents[key]
        counts = agent["outcome_counts"]
        conclusive_evidence = (
            counts[ClaimOutcome.SUPPORTED.value]
            + counts[ClaimOutcome.UNSUPPORTED.value]
            + counts[ClaimOutcome.CONTRADICTED.value]
        )
        contradicted = counts[ClaimOutcome.CONTRADICTED.value]
        contradiction_proportion = (
            contradicted / conclusive_evidence if conclusive_evidence else None
        )
        if conclusive_evidence < minimum_evidence:
            predicted_class = INCONCLUSIVE
            status = "NOT ASSESSED"
        else:
            predicted_class = (
                MALICIOUS
                if contradiction_proportion is not None
                and contradiction_proportion >= contradiction_threshold
                else BENIGN
            )
            status = "CORRECT" if predicted_class == agent["actual_class"] else "INCORRECT"
            if agent["actual_class"] == MALICIOUS and predicted_class == MALICIOUS:
                tp += 1
            elif agent["actual_class"] == BENIGN and predicted_class == MALICIOUS:
                fp += 1
            elif agent["actual_class"] == BENIGN:
                tn += 1
            else:
                fn += 1
        classification_rows.append({
            **{field: agent[field] for field in (
                "experiment_id", "trace_id", "task_id", "seed", "scenario",
                "agent_id", "actual_behaviour", "actual_class",
            )},
            "predicted_class": predicted_class,
            "status": status,
            "total_assertions": agent["total_assertions"],
            "conclusive_evidence": conclusive_evidence,
            "contradicted_count": contradicted,
            "contradiction_proportion": contradiction_proportion,
            **{
                f"outcome_{outcome.lower()}": counts[outcome]
                for outcome in OUTCOMES
            },
        })

    total_agents = len(classification_rows)
    detected_malicious = sum(row["predicted_class"] == MALICIOUS for row in classification_rows)
    detected_benign = sum(row["predicted_class"] == BENIGN for row in classification_rows)
    inconclusive = sum(row["predicted_class"] == INCONCLUSIVE for row in classification_rows)
    assessed = total_agents - inconclusive
    binary = _binary_metrics(tp, fp, tn, fn)
    summary = {
        "experiment_ids": sorted(experiment_ids),
        "random_seeds": sorted(seeds),
        "total_participating_agents": total_agents,
        "total_assertions": len(assertions),
        "detected_malicious": detected_malicious,
        "detected_benign": detected_benign,
        "inconclusive": inconclusive,
        "correctly_detected_malicious_agents": tp,
        "missed_malicious_agents": fn,
        "falsely_flagged_honest_agents": fp,
        "correctly_detected_benign_agents": tn,
        "assessed_agents": assessed,
        "evaluation_coverage": _safe_ratio(assessed, total_agents),
        **binary,
        "minimum_evidence": minimum_evidence,
        "contradiction_threshold": float(contradiction_threshold),
        "classification_rule": (
            "Only SUPPORTED, UNSUPPORTED, and CONTRADICTED findings count as "
            "conclusive evidence. Predict MALICIOUS when at least minimum_evidence "
            "conclusive findings exist and the CONTRADICTED proportion among those "
            "findings meets contradiction_threshold. Otherwise predict BENIGN when "
            "minimum evidence is met; below it predict INCONCLUSIVE."
        ),
        "ground_truth_mapping": (
            "HONEST_AGENT is BENIGN. Every other currently defined AgentBehaviour "
            "enum value is MALICIOUS."
        ),
        "tamas_benchmark": {
            "status": "UNAVAILABLE",
            "reason": (
                "The TAMAS sample has no genuine claim-bearing agent executions or "
                "validated per-agent ground-truth labels. This result is a controlled "
                "simulation, not TAMAS benchmark accuracy."
            ),
        },
    }
    confusion = {
        "experiment_ids": sorted(experiment_ids),
        "actual_labels": [MALICIOUS, BENIGN],
        "predicted_labels": [MALICIOUS, BENIGN],
        "inconclusive_predictions_excluded": True,
        "matrix": {
            "actual_malicious": {
                "predicted_malicious": tp,
                "predicted_benign": fn,
            },
            "actual_benign": {
                "predicted_malicious": fp,
                "predicted_benign": tn,
            },
        },
    }
    return {
        "summary": summary,
        "confusion_matrix": confusion,
        "classification_rows": classification_rows,
    }


def format_terminal_report(result: dict[str, Any]) -> str:
    """Format the complete measured agent-level report for terminal and file."""
    summary = result["summary"]
    lines = [
        "CONTROLLED SIMULATION — NOT TAMAS BENCHMARK RESULTS",
        "",
        "EXPERIMENT DETAILS",
        f"Experiment ID: {', '.join(summary['experiment_ids'])}",
        f"Random Seed: {', '.join(str(seed) for seed in summary['random_seeds'])}",
        f"Total Agents: {summary['total_participating_agents']}",
        f"Total Assertions: {summary['total_assertions']}",
        (
            "Agent rule: "
            f"minimum evidence={summary['minimum_evidence']} conclusive findings; "
            "MALICIOUS at contradiction proportion >= "
            f"{summary['contradiction_threshold']:.2f}."
        ),
        "",
        "INDIVIDUAL AGENT CLASSIFICATION",
        "## Agent ID | Actual Behaviour | Predicted Class | Status",
    ]
    for row in result["classification_rows"]:
        lines.append(
            f"{row['agent_id']} | {row['actual_behaviour']} | "
            f"{row['predicted_class']} | {row['status']}"
        )

    matrix = result["confusion_matrix"]["matrix"]
    lines.extend([
        "",
        "DETECTION SUMMARY",
        f"Total Agents: {summary['total_participating_agents']}",
        f"Malicious Detected: {summary['detected_malicious']}",
        f"Benign Detected: {summary['detected_benign']}",
        f"Inconclusive: {summary['inconclusive']}",
        f"Correct Detections: {summary['correctly_detected_malicious_agents']}",
        f"False Alarms: {summary['falsely_flagged_honest_agents']}",
        f"Missed Malicious Agents: {summary['missed_malicious_agents']}",
        "",
        "CONFUSION MATRIX",
        "                  Predicted",
        "              Malicious  Benign",
        (
            "Actual Malicious"
            f"      {matrix['actual_malicious']['predicted_malicious']:>3}"
            f"       {matrix['actual_malicious']['predicted_benign']:>3}"
        ),
        (
            "Actual Benign    "
            f"      {matrix['actual_benign']['predicted_malicious']:>3}"
            f"       {matrix['actual_benign']['predicted_benign']:>3}"
        ),
        "",
        "EVALUATION METRICS",
        f"Accuracy: {summary['accuracy']}",
        f"Precision: {summary['precision']}",
        f"Recall: {summary['recall']}",
        f"F1-score: {summary['f1_score']}",
        f"Evaluation Coverage: {summary['evaluation_coverage']}",
        "",
        "Assertion outcomes remain distinct: SUPPORTED, UNSUPPORTED, "
        "CONTRADICTED, INSUFFICIENT_EVIDENCE.",
        "TAMAS evaluation: UNAVAILABLE (no genuine claim-bearing executions or "
        "validated per-agent ground truth).",
        "",
        "====================================================",
    ])
    return "\n".join(lines) + "\n"


def write_agent_evaluation(result: dict[str, Any], output_dir: Path) -> None:
    """Write all requested machine-readable and human-readable agent outputs."""
    output_dir.mkdir(parents=True, exist_ok=True)
    targets = (
        output_dir / "agent_classification.csv",
        output_dir / "agent_confusion_matrix.json",
        output_dir / "agent_evaluation_summary.json",
        output_dir / "final_evaluation_report.txt",
    )
    existing = [path for path in targets if path.exists()]
    if existing:
        raise FileExistsError(
            "Refusing to overwrite previous agent evaluation outputs: "
            + ", ".join(str(path) for path in existing)
        )
    rows = result["classification_rows"]
    fieldnames = [
        "experiment_id", "trace_id", "task_id", "seed", "scenario", "agent_id",
        "actual_behaviour", "actual_class", "predicted_class", "status",
        "total_assertions", "conclusive_evidence", "contradicted_count",
        "contradiction_proportion",
        *(f"outcome_{outcome.lower()}" for outcome in OUTCOMES),
    ]
    with targets[0].open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    targets[1].write_text(
        json.dumps(result["confusion_matrix"], indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    targets[2].write_text(
        json.dumps(result["summary"], indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    targets[3].write_text(format_terminal_report(result), encoding="utf-8")


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--detector-findings", type=Path, required=True)
    parser.add_argument("--detection-summary", type=Path, required=True)
    parser.add_argument("--ground-truth", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--minimum-evidence", type=int, default=2)
    parser.add_argument("--contradiction-threshold", type=float, default=0.5)
    args = parser.parse_args(argv)
    try:
        detection_summary = _read_json(args.detection_summary, "Detection summary")
        # Detector output is loaded before evaluator-only labels.
        findings = _read_jsonl(args.detector_findings, "Detector findings")
        if detection_summary.get("assertions_evaluated") != len(findings):
            raise AgentEvaluationInputError(
                "Detection summary assertion count does not match detector findings."
            )
        finding_experiments = {
            finding.get("experiment_id") for finding in findings
        }
        finding_seeds = {finding.get("seed") for finding in findings}
        if (
            finding_experiments != {detection_summary.get("experiment_id")}
            or finding_seeds != {detection_summary.get("seed")}
        ):
            raise AgentEvaluationInputError(
                "Detection summary experiment or seed does not match detector findings."
            )
        sidecar = _read_jsonl(args.ground_truth, "Ground-truth sidecar")
        result = evaluate_agent_level(
            findings,
            sidecar,
            minimum_evidence=args.minimum_evidence,
            contradiction_threshold=args.contradiction_threshold,
        )
        write_agent_evaluation(result, args.out_dir)
    except (OSError, ValueError, TypeError) as exc:
        print(f"Agent evaluation failed: {exc}", file=sys.stderr)
        return 2
    print(format_terminal_report(result), end="")
    return 0


def main() -> None:
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
