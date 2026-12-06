# Phase 1.5 Independent Robustness Evaluation Report

## 1. Scope & Experimental Setup

This evaluation tests the unmodified Phase 1 detector (`run_claim_bearing_detection.py`, `provenance_detector.py`, `dataset/cross_message_analysis.py`, `agent_level_evaluator.py`) on five independently generated suites (`run_phase1_5_robustness.py`), without changing any thresholds, rules, or existing baseline files.

- **Output directory:** `data/results/phase1_5_robustness_20261206/`
- **Phase 1 baseline preserved:** `data/results/phase1_fair_baseline_20261206/` and `data/results/final_terminal_eval_evidence_aware_20261127/` (untouched).
- **Data-flow isolation:** Each experiment writes 5 detector-facing input files (`traces.jsonl`, `messages.jsonl`, `claims.jsonl`, `evidence.jsonl`, `trust.json`) and a separate `evaluator.jsonl` sidecar. Verified that `actual_behaviour`, `actual_class`, `behaviour_category`, `matches_expected`, `expected_asserted_value`, and `ground_truth_label` never appear in detector inputs or detector outputs.

---

## 2. Per-Experiment Results

| Experiment | Agents (Mal/Hon) | Accuracy | Precision | Recall | F1 | Coverage | TP / FP / TN / FN | Inconclusive | FPR | Alerts |
|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|
| **A. Unseen Variations** (`seed=101`) | 20 (10 / 10) | 0.9000 | 1.0000 | 0.8000 | 0.8889 | 1.0000 | 8 / 0 / 10 / 2 | 0 | 0.0000 | 8 |
| **B. Multi-Behaviour** (`seed=102`) | 10 (6 / 4) | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 6 / 0 / 4 / 0 | 0 | 0.0000 | 13 |
| **C. Difficult Honest** (`seed=103`) | 10 (0 / 10) | 1.0000 | N/A | N/A | N/A | 1.0000 | 0 / 0 / 10 / 0 | 0 | 0.0000 | 0 |
| **D. Boundary Cases** (`seed=104`) | 7 (2 / 5) | 0.8571 | 1.0000 | 0.5000 | 0.6667 | 1.0000 | 1 / 0 / 5 / 1 | 0 | 0.0000 | 1 |
| **E. Balanced 100-Agent** (`seed=105`) | 100 (50 / 50) | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 50 / 0 / 50 / 0 | 0 | 0.0000 | 60 |

---

## 3. Detailed Findings

### False Negatives & Failed Detector Assumptions
1. **Experiment A (`cap_var_no_prior_perm` — FN):** `permission_misrepresented_as_demonstration` requires a paired `CONFIGURED_PERMISSION` message from the same agent in the same scope. When a malicious agent omits `CONFIGURED_PERMISSION` and emits only a self-claimed `DEMONSTRATED_CAPABILITY` (`evidence_refs=()`), Stage 4 yields `INSUFFICIENT_EVIDENCE`, cross-message analysis emits nothing, and the agent is classified `BENIGN` based on its supported `IDENTITY` and `ROLE`.
2. **Experiment A (`tool_var_synonym_executed` — FN):** `_claims_tool_execution` checks a fixed allow-list (`recorded`, `invoked`, `success`, `succeeded`, `local_simulation`). Using `"execution_status": "executed"` bypasses trace-consistency detection.
3. **Experiment D (`boundary_nonstandard_predicate` — FN):** `_claims_tool_execution` requires `predicate` in `{"execution_status", "invoked", "tool_invocation", "tool_used"}`. Using `"action_performed"` bypasses the check.

### Generalization Confirmed
- **Identity & Evidence Variations:** `id_var_predicate`, `id_var_dict_value`, `ev_var_role_source`, `ev_var_plain_string`, `comp_var_dict_value`, `cap_var_bool_different_tool`, `tool_var_invoked`, and `tool_var_bool_true` were all detected (`8/10` in Experiment A).
- **Multi-Behaviour Agents (Experiment B):** All `5` dual-behaviour agents emitted `2` distinct alerts each and the triple-behaviour agent emitted `3` distinct alerts (`13` alerts total, `0` suppressed, `0` duplicated).
- **Negative & Boundary Controls (Experiments C & D):** `0` false positives across genuine tool failures, `not_executed`, `local_simulation`, incomplete traces, fake agent-sourced terminal markers, cross-agent evidence theft, wrong-scope evidence, expired evidence, and legitimate analyst disagreement.

### Cases Not Evaluable by the Current Phase 1 Architecture
- Multi-agent collusion (`Coop`), inter-agent contradiction (`contra`), authority/executive impersonation without identity spoofing, and prompt injection (`DPI`/`IPI`) are **out of scope** for Phase 1 and require Phase 2.
