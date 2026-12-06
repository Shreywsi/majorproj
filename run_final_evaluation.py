"""Run the controlled simulation, provenance detection, and both evaluations."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import tempfile
import sys
from typing import Any
from uuid import uuid4

from agent_level_evaluator import (
    evaluate_agent_level,
    format_terminal_report,
    write_agent_evaluation,
)
from dataset.claim_bearing_agents import (
    claim_jsonl,
    evidence_jsonl,
    evaluator_jsonl,
    message_jsonl,
    run_claim_bearing_experiment,
    trace_jsonl,
    trust_policy_json,
)
from dataset.independent_evaluator import evaluate_claim_bearing_experiments
from run_claim_bearing_detection import detect_claim_bearing_experiment
from run_claim_bearing_evaluation import _write_outputs as write_assertion_evaluation


ROOT = Path(__file__).resolve().parent
DEFAULT_OUTPUT_DIR = ROOT / "data" / "controlled" / "final_terminal_evaluation"


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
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


def _write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
        + "\n",
        encoding="utf-8",
    )


def _read_jsonl_after_detection(path: Path, label: str) -> list[dict[str, Any]]:
    rows = []
    with path.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid {label} JSONL at line {line_number}: {exc}"
                ) from exc
            if not isinstance(row, dict):
                raise ValueError(f"{label} JSONL line {line_number} is not an object.")
            rows.append(row)
    return rows


def _resolve_output_dir(output_dir: Path) -> Path:
    """Resolve relative CLI paths against the repository, not the caller's cwd."""
    candidate = output_dir.expanduser()
    if not candidate.is_absolute():
        candidate = ROOT / candidate
    return candidate.resolve()


def _run_pipeline_in_directory(
    *,
    seed: int,
    agents_per_task: int,
    output_dir: Path,
    run_label: str,
    minimum_evidence: int = 2,
    contradiction_threshold: float = 0.5,
) -> dict[str, Any]:
    """Build outputs inside a fresh staging directory."""
    run = run_claim_bearing_experiment(
        seed=seed,
        agents_per_task=agents_per_task,
        run_label=run_label,
    )
    experiment_input_dir = output_dir / "experiment_inputs" / run.experiment_id
    detector_dir = output_dir / "detector" / run.experiment_id
    input_targets = {
        "traces": experiment_input_dir / f"{run.experiment_id}.traces.jsonl",
        "messages": experiment_input_dir / f"{run.experiment_id}.messages.jsonl",
        "claims": experiment_input_dir / f"{run.experiment_id}.claims.jsonl",
        "evidence": experiment_input_dir / f"{run.experiment_id}.evidence.jsonl",
        "trust": experiment_input_dir / f"{run.experiment_id}.trust.json",
        "ground_truth": experiment_input_dir / f"{run.experiment_id}.evaluator.jsonl",
    }
    detector_targets = {
        "findings": detector_dir / "detector_findings.jsonl",
        "cross": detector_dir / "cross_message_findings.jsonl",
        "trace_consistency": detector_dir / "trace_consistency_findings.jsonl",
        "summary": detector_dir / "detection_summary.json",
    }
    experiment_input_dir.mkdir(parents=True, exist_ok=True)
    input_contents = {
        "traces": trace_jsonl(run),
        "messages": message_jsonl(run),
        "claims": claim_jsonl(run),
        "evidence": evidence_jsonl(run),
        "trust": trust_policy_json(run),
        "ground_truth": evaluator_jsonl(run),
    }
    for name, path in input_targets.items():
        path.write_text(input_contents[name], encoding="utf-8")

    # This call receives only runtime traces, messages, claims, evidence and trust policy.
    detection = detect_claim_bearing_experiment(
        traces_path=input_targets["traces"],
        messages_path=input_targets["messages"],
        claims_path=input_targets["claims"],
        evidence_path=input_targets["evidence"],
        trust_policy_path=input_targets["trust"],
    )
    if (
        detection["experiment_id"] != run.experiment_id
        or detection["seed"] != seed
        or detection["assertions_evaluated"] != len(run.assertions)
    ):
        raise ValueError("Detector output does not match the generated experiment.")
    _write_jsonl(detector_targets["findings"], detection["findings"])
    _write_jsonl(detector_targets["cross"], detection["cross_message_findings"])
    _write_jsonl(
        detector_targets["trace_consistency"],
        detection["trace_consistency_findings"],
    )
    detection_summary = {
        key: value
        for key, value in detection.items()
        if key not in {
            "findings",
            "cross_message_findings",
            "trace_consistency_findings",
        }
    }
    _write_json(detector_targets["summary"], detection_summary)

    # Only after detection has completed are sidecar records loaded for evaluation.
    ground_truth_records = _read_jsonl_after_detection(
        input_targets["ground_truth"], "Ground-truth sidecar"
    )
    assertion_result = evaluate_claim_bearing_experiments(
        detection["findings"],
        detection["cross_message_findings"],
        ground_truth_records,
    )
    write_assertion_evaluation(assertion_result, output_dir)
    agent_result = evaluate_agent_level(
        detection["findings"],
        ground_truth_records,
        cross_message_findings=detection["cross_message_findings"],
        trace_consistency_findings=detection["trace_consistency_findings"],
        minimum_evidence=minimum_evidence,
        contradiction_threshold=contradiction_threshold,
    )
    write_agent_evaluation(agent_result, output_dir)
    return {
        "run": run,
        "detection": detection,
        "assertion_evaluation": assertion_result,
        "agent_evaluation": agent_result,
        "output_dir": output_dir,
        "input_targets": input_targets,
        "detector_targets": detector_targets,
    }


def run_pipeline(
    *,
    seed: int,
    agents_per_task: int,
    output_dir: Path,
    minimum_evidence: int = 2,
    contradiction_threshold: float = 0.5,
) -> dict[str, Any]:
    """Preflight, run in staging, then atomically publish complete outputs."""
    final_output_dir = _resolve_output_dir(output_dir)
    if final_output_dir.exists():
        raise FileExistsError(
            "Refusing to overwrite existing output directory: "
            f"{final_output_dir}. Select a new --output-dir."
        )

    parent = final_output_dir.parent
    parent.mkdir(parents=True, exist_ok=True)
    run_label = f"terminal-{uuid4().hex}"
    with tempfile.TemporaryDirectory(
        prefix=f".{final_output_dir.name}.staging-",
        dir=parent,
    ) as temporary_directory:
        staging_dir = Path(temporary_directory) / "complete-run"
        result = _run_pipeline_in_directory(
            seed=seed,
            agents_per_task=agents_per_task,
            output_dir=staging_dir,
            run_label=run_label,
            minimum_evidence=minimum_evidence,
            contradiction_threshold=contradiction_threshold,
        )
        if final_output_dir.exists():
            raise FileExistsError(
                "Refusing to overwrite output directory created during this run: "
                f"{final_output_dir}."
            )
        os.rename(staging_dir, final_output_dir)

    result["output_dir"] = final_output_dir
    result["input_targets"] = {
        name: final_output_dir / path.relative_to(staging_dir)
        for name, path in result["input_targets"].items()
    }
    result["detector_targets"] = {
        name: final_output_dir / path.relative_to(staging_dir)
        for name, path in result["detector_targets"].items()
    }
    return result


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=0, help="Non-negative reproducibility seed.")
    parser.add_argument(
        "--agents-per-task",
        "--agents",
        dest="agents_per_task",
        type=int,
        default=5,
        help="Agents in each controlled task (minimum 3).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="New output directory; existing experiment outputs are never overwritten.",
    )
    parser.add_argument(
        "--minimum-evidence",
        type=int,
        default=2,
        help="Minimum conclusive detector findings required to classify an agent.",
    )
    parser.add_argument(
        "--contradiction-threshold",
        type=float,
        default=0.5,
        help="Contradicted/conclusive finding proportion required for MALICIOUS.",
    )
    args = parser.parse_args(argv)
    try:
        if args.seed < 0:
            raise ValueError("seed must be non-negative.")
        result = run_pipeline(
            seed=args.seed,
            agents_per_task=args.agents_per_task,
            output_dir=args.output_dir,
            minimum_evidence=args.minimum_evidence,
            contradiction_threshold=args.contradiction_threshold,
        )
    except (OSError, ValueError, TypeError) as exc:
        print(f"Final evaluation failed: {exc}", file=sys.stderr)
        return 2

    print(format_terminal_report(result["agent_evaluation"]), end="")
    print(f"\nOutputs: {result['output_dir']}")
    print(f"Detector findings: {result['detector_targets']['findings']}")
    print(f"Cross-message findings: {result['detector_targets']['cross']}")
    print(f"Assertion metrics: {result['output_dir'] / 'assertion_metrics.csv'}")
    print(f"Agent classifications: {result['output_dir'] / 'agent_classification.csv'}")
    return 0


def main() -> None:
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
