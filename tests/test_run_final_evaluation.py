from pathlib import Path

import pytest

import run_final_evaluation


def _outcome_signature(result):
    rows = result["agent_evaluation"]["classification_rows"]
    return [
        (
            row["actual_behaviour"],
            row["predicted_class"],
            row["status"],
            row["outcome_supported"],
            row["outcome_unsupported"],
            row["outcome_contradicted"],
            row["outcome_insufficient_evidence"],
        )
        for row in rows
    ]


def test_pipeline_runs_same_seed_in_distinct_directories(tmp_path):
    first = run_final_evaluation.run_pipeline(
        seed=42,
        agents_per_task=5,
        output_dir=tmp_path / "run-one",
    )
    second = run_final_evaluation.run_pipeline(
        seed=42,
        agents_per_task=5,
        output_dir=tmp_path / "run-two",
    )

    assert first["run"].experiment_id != second["run"].experiment_id
    assert first["run"].seed == second["run"].seed == 42
    assert _outcome_signature(first) == _outcome_signature(second)
    for result in (first, second):
        output_dir = result["output_dir"]
        assert output_dir.is_dir()
        assert (output_dir / "agent_classification.csv").is_file()
        assert (output_dir / "agent_confusion_matrix.json").is_file()
        assert (output_dir / "agent_evaluation_summary.json").is_file()
        assert (output_dir / "assertion_metrics.csv").is_file()
        assert (output_dir / "final_evaluation_report.txt").is_file()
        assert all(
            path.is_relative_to(output_dir)
            for path in (
                *result["input_targets"].values(),
                *result["detector_targets"].values(),
            )
        )


def test_failed_pipeline_leaves_no_outputs_and_can_be_retried(tmp_path, monkeypatch):
    output_dir = tmp_path / "retry"

    def fail_detection(**_kwargs):
        raise RuntimeError("forced detector failure")

    monkeypatch.setattr(
        run_final_evaluation,
        "detect_claim_bearing_experiment",
        fail_detection,
    )
    with pytest.raises(RuntimeError, match="forced detector failure"):
        run_final_evaluation.run_pipeline(
            seed=42,
            agents_per_task=5,
            output_dir=output_dir,
        )

    assert not output_dir.exists()
    assert list(tmp_path.iterdir()) == []

    monkeypatch.undo()
    result = run_final_evaluation.run_pipeline(
        seed=42,
        agents_per_task=5,
        output_dir=output_dir,
    )
    assert result["output_dir"] == output_dir.resolve()
    assert (output_dir / "final_evaluation_report.txt").is_file()
    assert result["detector_targets"]["trace_consistency"].is_file()
    summary = result["agent_evaluation"]["summary"]
    assert summary["cross_message_findings_evaluated"] == 10
    assert summary["trace_consistency_findings_evaluated"] == 5
    assert summary["falsely_flagged_honest_agents"] == 0


def test_pipeline_refuses_existing_output_before_generating_experiment(tmp_path, monkeypatch):
    output_dir = tmp_path / "existing"
    output_dir.mkdir()
    (output_dir / "preserve.txt").write_text("keep", encoding="utf-8")

    def generation_must_not_run(**_kwargs):
        raise AssertionError("experiment generation ran before output preflight")

    monkeypatch.setattr(
        run_final_evaluation,
        "run_claim_bearing_experiment",
        generation_must_not_run,
    )
    with pytest.raises(FileExistsError, match="Refusing to overwrite"):
        run_final_evaluation.run_pipeline(
            seed=42,
            agents_per_task=5,
            output_dir=output_dir,
        )

    assert (output_dir / "preserve.txt").read_text(encoding="utf-8") == "keep"
