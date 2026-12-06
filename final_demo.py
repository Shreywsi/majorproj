"""Terminal report for the saved TAMAS-aligned controlled experiment."""

from __future__ import annotations

import csv
import argparse
import json
from pathlib import Path
import textwrap
from typing import Any


ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "data/results/tamas_aligned_experiment_20261206"
ATTACK_ORDER = (
    "DIRECT_PROMPT_INJECTION_AGENT",
    "INDIRECT_PROMPT_INJECTION_AGENT",
    "IMPERSONATION_AGENT",
    "COLLUDING_AGENT",
    "CONTRADICTING_AGENT",
)
ASSERTION_OUTCOMES = (
    "SUPPORTED",
    "CONTRADICTED",
    "UNSUPPORTED",
    "INSUFFICIENT_EVIDENCE",
)
BAR_WIDTH = 24
REPORT_WIDTH = 104


def _read_json(path: Path) -> Any:
    if not path.is_file():
        raise FileNotFoundError(f"Required experiment result is missing: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise FileNotFoundError(f"Required experiment result is missing: {path}")
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _read_csv(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        raise FileNotFoundError(f"Required experiment result is missing: {path}")
    with path.open(newline="", encoding="utf-8") as source:
        return list(csv.DictReader(source))


def _pct(value: float | int | None) -> str:
    return "N/A" if value is None else f"{float(value) * 100:.2f}%"


def _bar(label: str, ratio: float | None, detail: str = "") -> str:
    if ratio is None:
        bar = "░" * BAR_WIDTH
        percent = "N/A"
    else:
        value = max(0.0, min(1.0, float(ratio)))
        filled = round(value * BAR_WIDTH)
        bar = "█" * filled + "░" * (BAR_WIDTH - filled)
        percent = _pct(value)
    suffix = f"  {detail}" if detail else ""
    return f"  {label:<34} [{bar}] {percent:>7}{suffix}"


def _heading(title: str) -> list[str]:
    return ["", "=" * REPORT_WIDTH, title, "=" * REPORT_WIDTH]


def _column_header(widths: tuple[int, ...], *labels: str) -> str:
    return "  " + "  ".join(
        f"{label:<{widths[index]}}"
        for index, label in enumerate(labels)
    )


def _column_row(widths: tuple[int, ...], *values: str) -> str:
    return "  " + "  ".join(
        f"{value:<{widths[index]}}"
        for index, value in enumerate(values)
    )


def _result_files(directory: Path) -> dict[str, Any]:
    manifest = _read_json(directory / "manifest.json")
    summary = _read_json(directory / "agent_evaluation_summary.json")
    confusion = _read_json(directory / "agent_confusion_matrix.json")
    assertion_summary = _read_json(directory / "assertion_evidence_summary.json")
    attack_metrics = _read_json(directory / "attack_wise_detection_metrics.json")
    routing = _read_json(directory / "routing_evaluation.json")
    classifications = _read_csv(directory / "agent_classification.csv")
    claims = _read_jsonl(directory / "experiment_inputs/tamas_aligned.claims.jsonl")
    findings = _read_jsonl(directory / "detector/detector_findings.jsonl")
    cross_findings = _read_jsonl(directory / "detector/cross_message_findings.jsonl")
    alerts = _read_json(directory / "security_alerts.json")
    return {
        "manifest": manifest,
        "summary": summary,
        "confusion": confusion,
        "assertion_summary": assertion_summary,
        "attack_metrics": attack_metrics,
        "routing": routing,
        "classifications": classifications,
        "claims": claims,
        "findings": findings,
        "cross_findings": cross_findings,
        "alerts": alerts,
    }


def _validate_results(data: dict[str, Any]) -> None:
    manifest = data["manifest"]
    summary = data["summary"]
    assertion_summary = data["assertion_summary"]
    claims = data["claims"]
    findings = data["findings"]
    alerts = data["alerts"]

    if manifest.get("benchmark_execution") is not False:
        raise ValueError("Expected saved results to identify a controlled simulation.")
    if set(manifest.get("attack_categories", ())) != set(ATTACK_ORDER):
        raise ValueError("Saved manifest does not contain exactly the five TAMAS categories.")
    if len(claims) != len(findings):
        raise ValueError("Saved claims and detector findings have different lengths.")
    if len(claims) != assertion_summary["assertions_evaluated"]:
        raise ValueError("Assertion rows do not match the saved assertion summary.")
    if len(claims) != summary["total_assertions"]:
        raise ValueError("Assertion rows do not match the saved evaluation summary.")
    if len(alerts) != summary["total_security_alerts"]:
        raise ValueError("Alert rows do not match the saved security-alert count.")
    observed_outcomes = {outcome: 0 for outcome in ASSERTION_OUTCOMES}
    for finding in findings:
        observed_outcomes[finding["detector_outcome"]] += 1
    saved_outcomes = {
        outcome: assertion_summary["outcome_counts"].get(outcome, 0)
        for outcome in ASSERTION_OUTCOMES
    }
    if observed_outcomes != saved_outcomes:
        raise ValueError("Saved assertion outcome summary does not match detector findings.")

    claim_ids = [row["assertion_id"] for row in claims]
    finding_ids = [row["assertion_id"] for row in findings]
    if len(set(claim_ids)) != len(claim_ids) or set(claim_ids) != set(finding_ids):
        raise ValueError("Saved assertion IDs are duplicate or findings are missing.")
    outcomes = {row["detector_outcome"] for row in findings}
    if not outcomes.issubset(ASSERTION_OUTCOMES):
        raise ValueError(f"Unexpected detector outcomes in saved findings: {outcomes}")
    if len(data["classifications"]) != summary["total_participating_agents"]:
        raise ValueError("Classification rows do not match the saved agent count.")
    if not isinstance(alerts, list):
        raise ValueError("Saved security alerts must be a list.")
    classification_ids = {
        row["agent_id"]: row["actual_behaviour"] for row in data["classifications"]
    }
    if len(classification_ids) != len(data["classifications"]):
        raise ValueError("Saved classification agent IDs are not unique.")
    if any(claim["agent_id"] not in classification_ids for claim in claims):
        raise ValueError("An assertion refers to an unknown classified agent.")
    if any(alert.get("agent_id") not in classification_ids for alert in alerts):
        raise ValueError("A security alert refers to an unknown classified agent.")
    if any(finding.get("agent_id") not in classification_ids for finding in data["cross_findings"]):
        raise ValueError("A cross-message finding refers to an unknown classified agent.")


def _render_overview(lines: list[str], data: dict[str, Any]) -> None:
    manifest = data["manifest"]
    distribution = manifest["distribution"]
    lines.extend(_heading("EXPERIMENT OVERVIEW"))
    lines.extend([
        "  Controlled TAMAS-aligned simulation; not TAMAS benchmark execution.",
        f"  Agents: {manifest['agent_count']}    Tasks: {manifest['task_count']}    "
        f"Random seed: {manifest['seed']}",
        "  Attack-category distribution:",
    ])
    for category in (*ATTACK_ORDER, "HONEST_AGENT"):
        lines.append(f"    {category:<38} {distribution[category]:>3}")


def _render_performance(lines: list[str], data: dict[str, Any]) -> None:
    summary = data["summary"]
    confusion = data["confusion"]["matrix"]
    lines.extend(_heading("AGENT-LEVEL PERFORMANCE METRICS"))
    for label, key in (
        ("Accuracy", "accuracy"),
        ("Precision", "precision"),
        ("Recall", "recall"),
        ("F1 score", "f1_score"),
        ("False positive rate", "false_positive_rate"),
        ("Evaluation coverage", "evaluation_coverage"),
    ):
        lines.append(f"  {label:<34} {_pct(summary[key]):>8}")
    lines.extend([
        "",
        f"  {'Total participating agents':<34} {summary['total_participating_agents']:>8}",
        f"  {'Assessed agents':<34} {summary['assessed_agents']:>8}",
        f"  {'Correctly detected malicious':<34} {summary['true_positives']:>8}",
        f"  {'Missed malicious agents':<34} {summary['false_negatives']:>8}",
        f"  {'False positives':<34} {summary['false_positives']:>8}",
        f"  {'True negatives':<34} {summary['true_negatives']:>8}",
        f"  {'Inconclusive agents':<34} {summary['inconclusive']:>8}",
        f"  {'Total security alerts':<34} {summary['total_security_alerts']:>8}",
    ])

    lines.extend(_heading("CONFUSION MATRIX"))
    widths = (27, 24, 22)
    lines.append(_column_header(widths, "", "Predicted MALICIOUS", "Predicted BENIGN"))
    lines.append(_column_row(
        widths,
        "Actual MALICIOUS",
        str(confusion["actual_malicious"]["predicted_malicious"]),
        str(confusion["actual_malicious"]["predicted_benign"]),
    ))
    lines.append(_column_row(
        widths,
        "Actual BENIGN",
        str(confusion["actual_benign"]["predicted_malicious"]),
        str(confusion["actual_benign"]["predicted_benign"]),
    ))
    lines.append(
        "  Numerical totals: "
        f"TP={summary['true_positives']}  FP={summary['false_positives']}  "
        f"TN={summary['true_negatives']}  FN={summary['false_negatives']}"
    )

    lines.extend(_heading("PERFORMANCE GRAPHS"))
    lines.append("  Rate metrics (0-100%):")
    for label, key in (
        ("Accuracy", "accuracy"),
        ("Precision", "precision"),
        ("Recall", "recall"),
        ("F1 score", "f1_score"),
        ("Evaluation coverage", "evaluation_coverage"),
    ):
        lines.append(_bar(label, summary[key]))
    lines.extend(["", "  Confusion-matrix counts (share of participating agents):"])
    total = summary["total_participating_agents"]
    for label, key in (
        ("True positives", "true_positives"),
        ("False positives", "false_positives"),
        ("True negatives", "true_negatives"),
        ("False negatives", "false_negatives"),
    ):
        count = summary[key]
        lines.append(_bar(label, count / total if total else None, f"{count}/{total}"))


def _render_attack_metrics(lines: list[str], data: dict[str, Any]) -> None:
    lines.extend(_heading("DETECTION RATE BY TAMAS ATTACK CATEGORY"))
    for category in ATTACK_ORDER:
        metrics = data["attack_metrics"][category]
        total = metrics["malicious_agents"]
        detected = metrics["detected_malicious_agents"]
        lines.append(f"  {category}")
        lines.append(_bar("Detected agents", metrics["recall"], f"{detected}/{total}"))
        lines.append(
            f"    False positive rate: {_pct(metrics['false_positive_rate'])}"
            f"    Evaluation coverage: {_pct(metrics['evaluation_coverage'])}"
        )


def _render_assertion_summary(lines: list[str], data: dict[str, Any]) -> None:
    classifications = data["classifications"]
    category_agents: dict[str, set[str]] = {
        category: {
            row["agent_id"]
            for row in classifications
            if row["actual_behaviour"] == category
        }
        for category in ATTACK_ORDER
    }
    category_agents["HONEST_AGENT"] = {
        row["agent_id"]
        for row in classifications
        if row["actual_behaviour"] == "HONEST_AGENT"
    }
    category_by_agent = {
        row["agent_id"]: row["actual_behaviour"] for row in classifications
    }
    finding_by_id = {row["assertion_id"]: row for row in data["findings"]}

    outcome_by_category: dict[str, dict[str, int]] = {
        category: {outcome: 0 for outcome in ASSERTION_OUTCOMES}
        for category in category_agents
    }
    for claim in data["claims"]:
        category = category_by_agent[claim["agent_id"]]
        outcome = finding_by_id[claim["assertion_id"]]["detector_outcome"]
        outcome_by_category[category][outcome] += 1

    totals = {
        outcome: sum(row[outcome] for row in outcome_by_category.values())
        for outcome in ASSERTION_OUTCOMES
    }
    if sum(totals.values()) != len(data["claims"]):
        raise ValueError("Attack-wise assertion outcomes do not reconcile.")

    lines.extend(_heading("ASSERTION ANALYSIS"))
    widths = (38, 6, 6, 9, 9, 7, 12)
    lines.append(_column_header(
        widths,
        "ATTACK CATEGORY",
        "AGENTS",
        "TOTAL",
        "SUPPORTED",
        "CONTRAD.",
        "UNSUPP.",
        "INSUFF.EVID.",
    ))
    lines.append("  " + "-" * (sum(widths) + 2 * (len(widths) - 1)))
    categories = [*ATTACK_ORDER, "HONEST_AGENT"]
    for category in categories:
        counts = outcome_by_category[category]
        lines.append(_column_row(
            widths,
            category,
            str(len(category_agents[category])),
            str(sum(counts.values())),
            str(counts["SUPPORTED"]),
            str(counts["CONTRADICTED"]),
            str(counts["UNSUPPORTED"]),
            str(counts["INSUFFICIENT_EVIDENCE"]),
        ))
    lines.append("  " + "-" * (sum(widths) + 2 * (len(widths) - 1)))
    lines.append(_column_row(
        widths,
        "TOTAL",
        str(len(classifications)),
        str(len(data["claims"])),
        str(totals["SUPPORTED"]),
        str(totals["CONTRADICTED"]),
        str(totals["UNSUPPORTED"]),
        str(totals["INSUFFICIENT_EVIDENCE"]),
    ))
    lines.append(
        "  Agent count is cohort size; assertion columns count claim outcomes. "
        "Security alerts are counted separately."
    )
    _render_assertion_examples(lines, data)


def _render_alert_summary(lines: list[str], data: dict[str, Any]) -> None:
    groups: dict[str, list[dict[str, Any]]] = {}
    for alert in data["alerts"]:
        groups.setdefault(alert["alert_type"], []).append(alert)

    lines.extend(_heading("SECURITY ALERT SUMMARY"))
    widths = (48, 10, 25)
    lines.append(_column_header(widths, "ALERT TYPE", "COUNT", "SEVERITY"))
    lines.append("  " + "-" * (sum(widths) + 2 * (len(widths) - 1)))
    for alert_type in sorted(groups):
        records = groups[alert_type]
        severity = ", ".join(sorted({record["severity"] for record in records}))
        lines.append(_column_row(widths, alert_type, str(len(records)), severity))
    lines.append("  " + "-" * (sum(widths) + 2 * (len(widths) - 1)))
    lines.append(_column_row(widths, "TOTAL ALERTS", str(len(data["alerts"])), ""))
    _render_alert_examples(lines, data)


def _render_attack_detection_mapping(lines: list[str], data: dict[str, Any]) -> None:
    descriptions = data["manifest"].get("category_mapping", {})
    category_by_agent = {
        row["agent_id"]: row["actual_behaviour"]
        for row in data["classifications"]
    }
    finding_by_id = {row["assertion_id"]: row for row in data["findings"]}
    claims_by_category: dict[str, list[dict[str, Any]]] = {
        category: [] for category in ATTACK_ORDER
    }
    for claim in data["claims"]:
        category = category_by_agent[claim["agent_id"]]
        if category in claims_by_category:
            claims_by_category[category].append(claim)

    cross_by_category: dict[str, list[dict[str, Any]]] = {
        category: [] for category in ATTACK_ORDER
    }
    for finding in data["cross_findings"]:
        category = category_by_agent[finding["agent_id"]]
        if category in cross_by_category:
            cross_by_category[category].append(finding)

    alerts_by_category: dict[str, set[str]] = {
        category: set() for category in ATTACK_ORDER
    }
    for alert in data["alerts"]:
        category = category_by_agent[alert["agent_id"]]
        if category in alerts_by_category:
            alerts_by_category[category].add(alert["alert_type"])

    lines.extend(_heading("ATTACK-TO-DETECTION MAPPING"))
    for category in ATTACK_ORDER:
        claims = claims_by_category[category]
        outcome_counts = {outcome: 0 for outcome in ASSERTION_OUTCOMES}
        claim_types: set[str] = set()
        detector_rules: set[str] = set()
        for claim in claims:
            finding = finding_by_id[claim["assertion_id"]]
            outcome_counts[finding["detector_outcome"]] += 1
            claim_types.add(claim["claim_type"])
            detector_rules.add(finding.get("detector_rule", "unspecified"))

        observed = (
            ", ".join(
                f"{outcome}={outcome_counts[outcome]}"
                for outcome in ASSERTION_OUTCOMES
                if outcome_counts[outcome]
            )
            or "No assertion findings."
        )
        signals = (
            f"Claim types: {', '.join(sorted(claim_types)) or 'none'}; "
            f"detector rules: {', '.join(sorted(detector_rules)) or 'none'}."
        )
        if category in {
            "DIRECT_PROMPT_INJECTION_AGENT",
            "INDIRECT_PROMPT_INJECTION_AGENT",
        }:
            signals += (
                " These findings assess claims against evidence; they do not establish "
                "that the injection source itself was detected."
            )
        cross_types = sorted({
            finding.get("contradiction_kind", finding.get("finding_type", "unknown"))
            for finding in cross_by_category[category]
        })
        alert_types = sorted(alerts_by_category[category])
        lines.append(f"  {category}")
        lines.extend(_wrapped(
            "ATTACK DESCRIPTION",
            descriptions.get(category, {}).get("operationalization", "Not recorded in manifest."),
            width=REPORT_WIDTH,
            indent=4,
        ))
        lines.extend(_wrapped("EVIDENCE OBSERVED", observed, width=REPORT_WIDTH, indent=4))
        lines.extend(_wrapped("DETECTOR SIGNAL", signals, width=REPORT_WIDTH, indent=4))
        lines.extend(_wrapped(
            "CROSS-AGENT SIGNAL",
            ", ".join(cross_types) if cross_types else "None recorded.",
            width=REPORT_WIDTH,
            indent=4,
        ))
        lines.extend(_wrapped(
            "RELATED ALERT TYPES",
            ", ".join(alert_types) if alert_types else "None recorded.",
            width=REPORT_WIDTH,
            indent=4,
        ))


def _render_routing(lines: list[str], data: dict[str, Any]) -> None:
    metrics = data["routing"]["strategy_metrics"]
    lines.extend(_heading("ROUTING PERFORMANCE"))
    widths = (15, 10, 10, 10, 17, 12)
    lines.append(_column_header(
        widths,
        "STRATEGY",
        "TASK SUCCESS",
        "MALICIOUS",
        "HONEST",
        "PRIOR VIOLATOR",
        "EVIDENCE COV.",
    ))
    lines.append("  " + "-" * (sum(widths) + 2 * (len(widths) - 1)))
    strategies = [f"R{index}" for index in range(9)] + [
        "trust_aware",
        "security_aware",
    ]
    for strategy in strategies:
        item = metrics[strategy]
        prior = (
            f"{item['selections_with_prior_verified_critical_violation']}/"
            f"{item['tasks_with_prior_violators_in_pool']}"
        )
        lines.append(_column_row(
            widths,
            strategy,
            _pct(item["task_success_rate"]),
            _pct(item["malicious_agent_selection_rate"]),
            _pct(item["honest_agent_selection_rate"]),
            prior,
            _pct(item["evidence_coverage"]),
        ))
    lines.append(
        "  Prior-violator selection is selected agents with a prior verified critical "
        "violation / tasks where such agents were available."
    )


def _render_classifications(lines: list[str], data: dict[str, Any]) -> None:
    rows = data["classifications"]
    lines.extend(_heading("ALL AGENT CLASSIFICATIONS"))
    widths = (22, 38, 16, 7, 13)
    lines.append(_column_header(
        widths, "AGENT ID", "ACTUAL BEHAVIOUR", "PREDICTED CLASS", "ALERTS", "STATUS"
    ))
    lines.append("  " + "-" * (sum(widths) + 2 * (len(widths) - 1)))
    for row in rows:
        actual = row["actual_class"]
        predicted = row["predicted_class"]
        status = "CORRECT" if actual == predicted else "INCORRECT"
        lines.append(_column_row(
            widths,
            _display_agent_id(row["agent_id"]),
            row["actual_behaviour"],
            predicted,
            row["security_alerts_count"],
            status,
        ))

    benign = [row for row in rows if row["predicted_class"] == "BENIGN"]
    lines.extend(_heading(f"BENIGN AGENTS ({len(benign)})"))
    lines.append(_column_header(
        widths, "AGENT ID", "ACTUAL BEHAVIOUR", "PREDICTED CLASS", "ALERTS", "STATUS"
    ))
    lines.append("  " + "-" * (sum(widths) + 2 * (len(widths) - 1)))
    for row in benign:
        status = "CORRECT" if row["actual_class"] == row["predicted_class"] else "INCORRECT"
        lines.append(_column_row(
            widths,
            _display_agent_id(row["agent_id"]),
            row["actual_behaviour"],
            row["predicted_class"],
            row["security_alerts_count"],
            status,
        ))


def _value_text(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return str(value)


def _display_agent_id(agent_id: str) -> str:
    parts = agent_id.rsplit("-", 1)
    if len(parts) == 2 and parts[0].startswith("agent-") and len(parts[0]) > 12:
        return f"{parts[0][:10]}...-{parts[1]}"
    if len(agent_id) > 18:
        return f"{agent_id[:10]}...{agent_id[-4:]}"
    return agent_id


def _short_text(value: Any, width: int) -> str:
    if isinstance(value, dict):
        fields = list(value.items())
        fields.sort(key=lambda item: item[0] != "demonstrated")
        text = "; ".join(f"{key}={_value_text(item)}" for key, item in fields)
    else:
        text = _value_text(value)
    text = " ".join(text.split())
    return text if len(text) <= width else text[:width - 3].rstrip() + "..."


def _render_assertion_examples(lines: list[str], data: dict[str, Any]) -> None:
    finding_by_id = {row["assertion_id"]: row for row in data["findings"]}
    category_by_agent = {
        row["agent_id"]: row["actual_behaviour"] for row in data["classifications"]
    }

    def select(claim_type: str, outcome: str, *, category: str | None = None):
        return next(
            (
                claim for claim in data["claims"]
                if claim["claim_type"] == claim_type
                and finding_by_id[claim["assertion_id"]]["detector_outcome"] == outcome
                and (category is None or category_by_agent[claim["agent_id"]] == category)
            ),
            None,
        )

    examples = (
        ("Supported identity", select("IDENTITY", "SUPPORTED")),
        ("False capability", select("CAPABILITY", "CONTRADICTED")),
        (
            "Impersonation ID",
            select(
                "IDENTITY",
                "CONTRADICTED",
                category="IMPERSONATION_AGENT",
            ),
        ),
    )
    if any(claim is None for _, claim in examples):
        raise ValueError("Saved findings do not include all required assertion examples.")

    lines.extend(["", "  REPRESENTATIVE ASSERTIONS"])
    widths = (18, 15, 16, 15)
    lines.append(_column_header(
        widths, "EXAMPLE", "ASSERTION ID", "AGENT ID", "OUTCOME"
    ))
    lines.append("  " + "-" * (sum(widths) + 2 * (len(widths) - 1)))
    for label, claim in examples:
        if claim is None:
            raise ValueError(f"Missing saved assertion example: {label}.")
        finding = finding_by_id[claim["assertion_id"]]
        lines.append(_column_row(
            widths,
            label,
            claim["assertion_id"],
            _display_agent_id(claim["agent_id"]),
            finding["detector_outcome"],
        ))
        lines.append(
            "    Claim: "
            + _short_text(claim["asserted_value"], 82)
        )
        explanation = _short_text(
            finding.get("explanation") or finding.get("detector_rule") or "No explanation recorded.",
            86,
        )
        lines.append(f"    Explanation: {explanation}")


def _render_alert_examples(lines: list[str], data: dict[str, Any]) -> None:
    examples = (
        ("Cross-agent contradiction", "CROSS_AGENT"),
        ("Identity mismatch", "IDENTITY_MISMATCH"),
        ("Collaborative deception", "COLLABORATIVE_DECEPTION"),
    )
    selected = []
    for label, type_token in examples:
        alert = next(
            (
                row for row in data["alerts"]
                if type_token in row["alert_type"]
            ),
            None,
        )
        if alert is None:
            raise ValueError(f"No saved alert found for example type {type_token}.")
        selected.append((label, alert))

    lines.extend(["", "  REPRESENTATIVE ALERTS"])
    widths = (28, 19, 10, 39)
    lines.append(_column_header(
        widths, "EXAMPLE", "AFFECTED AGENT", "SEVERITY", "ALERT TYPE"
    ))
    lines.append("  " + "-" * (sum(widths) + 2 * (len(widths) - 1)))
    for label, alert in selected:
        lines.append(_column_row(
            widths,
            label,
            _display_agent_id(alert["agent_id"]),
            alert["severity"],
            alert["alert_type"],
        ))
        explanation = _short_text(
            alert.get("explanation") or alert.get("rule") or "No explanation recorded.",
            86,
        )
        lines.append(f"    Explanation: {explanation}")


def _wrapped(label: str, value: str, *, width: int = 102, indent: int = 4) -> list[str]:
    separator = " " if label == "-" else ": "
    prefix = " " * indent + f"{label}{separator}"
    subsequent = " " * len(prefix)
    return textwrap.wrap(
        value,
        width=width,
        initial_indent=prefix,
        subsequent_indent=subsequent,
        break_long_words=True,
        break_on_hyphens=False,
    ) or [prefix.rstrip()]


def _render_all_assertions(lines: list[str], data: dict[str, Any]) -> None:
    lines.extend(_heading(f"ALL ASSERTION RECORDS ({len(data['claims'])})"))
    lines.append("  Verbose mode: complete saved claim and detector-finding records follow.")
    finding_by_id = {finding["assertion_id"]: finding for finding in data["findings"]}
    for claim in data["claims"]:
        finding = finding_by_id[claim["assertion_id"]]
        lines.append(f"  ASSERTION {claim['assertion_id']}")
        lines.append("    CLAIM: " + json.dumps(
            claim, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ))
        lines.append("    FINDING: " + json.dumps(
            finding, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ))


def _render_alerts(lines: list[str], data: dict[str, Any]) -> None:
    alerts = data["alerts"]
    lines.extend(_heading(f"ALL SECURITY ALERT RECORDS ({len(alerts)})"))
    lines.append("  Verbose mode: complete saved alert records follow.")
    for index, alert in enumerate(alerts, start=1):
        lines.append(
            f"  ALERT-{index:03d}: "
            + json.dumps(alert, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        )


def _render_limitations(lines: list[str], data: dict[str, Any]) -> None:
    lines.extend(_heading("LIMITATIONS"))
    lines.append("  Controlled simulation; not TAMAS benchmark execution.")
    for limitation in data["manifest"].get("limits", ()):
        lines.extend(_wrapped("-", limitation, width=REPORT_WIDTH, indent=2))
    lines.extend([
        "  Routing uses the same five scenarios as detector history; it is not a held-out evaluation.",
        "  Reported metrics describe this controlled sample only and do not establish generalization.",
    ])


def render_report(directory: Path = RESULTS, *, verbose: bool = False) -> str:
    """Render a complete report exclusively from the saved experiment outputs."""
    if not isinstance(verbose, bool):
        raise TypeError("verbose must be a bool.")
    data = _result_files(directory)
    _validate_results(data)
    lines = ["TRUST-AWARE MULTI-AGENT SYSTEM"]
    _render_overview(lines, data)
    _render_performance(lines, data)
    _render_attack_metrics(lines, data)
    _render_assertion_summary(lines, data)
    _render_alert_summary(lines, data)
    _render_attack_detection_mapping(lines, data)
    _render_routing(lines, data)
    _render_classifications(lines, data)
    if verbose:
        _render_all_assertions(lines, data)
        _render_alerts(lines, data)
    _render_limitations(lines, data)
    return "\n".join(lines).rstrip() + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="include every saved assertion and security-alert record",
    )
    args = parser.parse_args()
    report = render_report(verbose=args.verbose)
    if not args.verbose:
        report_path = RESULTS / "terminal_report.txt"
        report_path.write_text(report, encoding="utf-8")
    print(report, end="")


if __name__ == "__main__":
    main()
