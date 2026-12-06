# Final Phase 1 Audit Report (Pre-Phase 2)

**Note on Scope:** The 25-agent legacy experiment and Phase 1.5/1.6 robustness suites are **controlled simulations**, not TAMAS benchmark results, and do not establish general real-world detection accuracy.

---

## 1. Audit Results Summary

| Audit Area | Status | Summary |
|---|---|---|
| **Audit 1: Evaluation Metric Correctness** | **PASS (with minimal label fix applied)** | `_binary_metrics` excludes `INCONCLUSIVE` agents from the denominator (`selective_accuracy = (TP + TN) / (TP + FP + TN + FN)`), while `evaluation_coverage = assessed / total`. Fixed `format_terminal_report` in `agent_level_evaluator.py` and `final_demo.py` to label **Selective Accuracy** explicitly and note that `INCONCLUSIVE` is excluded from binary denominators. |
| **Audit 2: Tool Execution Status Semantics** | **PASS (with documented trace-schema boundary)** | Positive claims do not prove external execution. `local_simulation` events are distinguished from `recorded` external execution in Stage 4 (`TRACE_INVOCATION_SIMULATED` → `INSUFFICIENT_EVIDENCE`). Cross-agent invocations never validate another agent's claim, and `not_executed`/`not_invoked`/`unexecuted`/`failed` never trigger false malicious alerts. |
| **Audit 3: New Status & Predicate Vocabulary** | **PASS** | `executed`, `completed`, `ran` and `action_performed`, `tool_executed`, `executed` are strictly gated on `claim_type == ProvenanceClaimType.TOOL_USAGE` and structured/boolean values; non-`TOOL_USAGE` claims and negative statuses are safely ignored. |

---

## 2. Files & Functions Inspected

- [agent_level_evaluator.py](file:///Users/shreyasisoumya/Desktop/router_testbed/agent_level_evaluator.py): `_binary_metrics`, `evaluate_agent_level`, `classify_agent`, `format_terminal_report`
- [final_demo.py](file:///Users/shreyasisoumya/Desktop/router_testbed/final_demo.py): `show_metrics`
- [dataset/cross_message_analysis.py](file:///Users/shreyasisoumya/Desktop/router_testbed/dataset/cross_message_analysis.py): `_claims_tool_execution`, `analyze_trace_consistency_assertions`, `_trace_is_complete`
- [provenance_detector.py](file:///Users/shreyasisoumya/Desktop/router_testbed/provenance_detector.py): `_evaluate_trace_claim`, `_evaluate_runtime_reference`
- [dataset/experiment_schemas.py](file:///Users/shreyasisoumya/Desktop/router_testbed/dataset/experiment_schemas.py): `EventExecutionStatus`, `TraceEventType`

---

## 3. Audit 1 Numerical Example (Phase 1.6 Experiment A)

In Experiment A (`total_agents = 20`):
- `TP = 9`, `FP = 0`, `TN = 10`, `FN = 0`, `INCONCLUSIVE = 1`
- `assessed_agents = 20 - 1 = 19`
- **Evaluation Coverage:** $19 / 20 = 0.95$ (`95.00%`)
- **Selective Accuracy** (excludes `INCONCLUSIVE`): $(9 + 10) / (9 + 0 + 10 + 0) = 19 / 19 = 1.00$ (`100.00%`)
- **Precision:** $9 / (9 + 0) = 1.00$
- **Recall:** $9 / (9 + 0) = 1.00$
- **F1-score:** $2 \times 1.0 \times 1.0 / (1.0 + 1.0) = 1.00$
- **False Positive Rate:** $0 / (0 + 10) = 0.00$

---

## 4. Audit 2 & 3 Details and Remaining Limitations

- **`local_simulation` semantics:** In `EventExecutionStatus`, `LOCAL_SIMULATION = "local_simulation"` represents an inert local stub execution in the controlled simulator. Stage 4 (`ProvenanceDetector._evaluate_trace_claim`) marks `LOCAL_SIMULATION` invocations as `INSUFFICIENT_EVIDENCE` (`TRACE_INVOCATION_SIMULATED`), never `SUPPORTED` as external execution.
- **Limitation:** `analyze_trace_consistency_assertions` only verifies whether *any* `TOOL_INVOCATION` by `assertion.agent_id` exists in a complete trace; if an agent that genuinely executed `LOCAL_SIMULATION` falsely claims `"RECORDED"`, `analyze_trace_consistency_assertions` abstains and Stage 4 leaves it `INSUFFICIENT_EVIDENCE` (`TRACE_INVOCATION_SIMULATED`).
- **Minimal correction made:** Added `selective_accuracy` and `false_positive_rate` to `_binary_metrics` (keeping `accuracy` key for backward compatibility), updated `format_terminal_report` and `final_demo.py` to display **Selective Accuracy** with explicit `INCONCLUSIVE`-exclusion text, and added `test_terminal_report_labels_selective_accuracy_explicitly` in `tests/test_agent_level_evaluator.py`.

---

## 5. Final Recommendation

**READY FOR PHASE 2.**
