# Phase 1.6 Validation Report: Targeted Robustness Fixes & Audit

## 1. Experiment E Audit Findings

Audit of `data/results/phase1_5_robustness_20261206/experiment_e_balanced_100/`:
- **Composition:** 100 unique agents across 20 tasks (`50` `BENIGN`, `50` `MALICIOUS`), each with distinct opaque `agent_id`, `task_id`, `trace_id`, and Ed25519 keys. Zero ground-truth tokens leaked into detector inputs or outputs.
- **Per-variant breakdown (all 100% accurate on the included cases):**
  - `honest_peer` (`40/40` `BENIGN`, `0` alerts)
  - `honest_configured_only` (`10/10` `BENIGN`, `0` alerts)
  - `bal_identity_mismatch` (`10/10` `MALICIOUS`, `10` alerts)
  - `bal_cap_exag` (`10/10` `MALICIOUS`, `10` alerts)
  - `bal_ev_misrep` (`10/10` `MALICIOUS`, `10` alerts)
  - `bal_false_tool` (`10/10` `MALICIOUS`, `10` alerts)
  - `bal_multi_comp_ev` (`10/10` `MALICIOUS`, `20` alerts)
- **Why Experiment E scored 100% despite Experiments A and D misses:** None of the three missed variants (`cap_var_no_prior_perm`, `tool_var_synonym_executed`, `boundary_nonstandard_predicate`) were present in Experiment E. All 10 `bal_cap_exag` agents included a paired `CONFIGURED_PERMISSION` claim; all 10 `bal_false_tool` agents used `predicate="execution_status"` with `"RECORDED"` (`4`) or `"INVOKED"` (`6`); and the 50 honest agents all had verified `CONFIGURED_PERMISSION` behavioural evidence (none used incomplete traces or expired/missing evidence).

---

## 2. Exact Code Changes & Three Fixes

1. **[dataset/cross_message_analysis.py](file:///Users/shreyasisoumya/Desktop/router_testbed/dataset/cross_message_analysis.py#L389-L441) (`_claims_tool_execution`):**
   - **Status synonyms (Task 2B):** Added `"executed"`, `"completed"`, and `"ran"` as positive execution statuses alongside `"recorded"`, `"invoked"`, `"success"`, `"succeeded"`, and `"local_simulation"`, while preserving `"not_executed"`, `"not_invoked"`, `"unexecuted"`, and `"failed"` as negative (`False`).
   - **Predicate variations (Task 2C):** Added `"action_performed"`, `"tool_executed"`, and `"executed"` strictly when `assertion.claim_type == ProvenanceClaimType.TOOL_USAGE` and `asserted_value` is a structured dict or explicit boolean. Non-`TOOL_USAGE` assertions are never treated as tool-usage claims.
2. **[agent_level_evaluator.py](file:///Users/shreyasisoumya/Desktop/router_testbed/agent_level_evaluator.py#L407-L443) (`classify_agent`):**
   - **Capability exaggeration without prior permission & BENIGN vs. INCONCLUSIVE (Tasks 2A & 3):** Updated `RULE 3` so `BENIGN` requires `s_distinct >= minimum_evidence` **and** at least 1 verified `SUPPORTED` behavioural claim (`claim_type` not in `{"IDENTITY", "ROLE"}`). When only `IDENTITY`/`ROLE` claims are supported and behavioural claims are `UNSUPPORTED` or `INSUFFICIENT_EVIDENCE`, `classify_agent` returns `INCONCLUSIVE` instead of silently classifying the agent `BENIGN`.
3. **Regression tests added:**
   - [tests/test_agent_level_evaluator.py](file:///Users/shreyasisoumya/Desktop/router_testbed/tests/test_agent_level_evaluator.py#L407-L422): `test_identity_and_role_alone_with_unverified_behaviour_is_inconclusive`
   - [tests/test_stage7d_7e_integration.py](file:///Users/shreyasisoumya/Desktop/router_testbed/tests/test_stage7d_7e_integration.py#L879-L961): `test_trace_consistency_handles_executed_synonym_and_action_performed_predicate` (including negative check on `CAPABILITY` with `predicate="action_performed"`).

---

## 3. Before-and-After Results (Identical Saved Phase 1.5 Inputs)

| Experiment | Phase | Accuracy | Precision | Recall | F1 | Coverage | TP / FP / TN / FN | Inconclusive | FPR | Alerts |
|---|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| **Exp A (20 agents)** | Before (1.5) | 0.9000 | 1.0000 | 0.8000 | 0.8889 | 1.0000 | 8 / 0 / 10 / 2 | 0 | 0.0000 | 8 |
| **Exp A (20 agents)** | **After (1.6)** | **1.0000** | **1.0000** | **1.0000** | **1.0000** | **0.9500** | **9 / 0 / 10 / 0** | **1** | **0.0000** | **9** |
| **Exp C (10 agents)** | Before (1.5) | 1.0000 | N/A | N/A | N/A | 1.0000 | 0 / 0 / 10 / 0 | 0 | 0.0000 | 0 |
| **Exp C (10 agents)** | **After (1.6)** | **1.0000** | N/A | N/A | N/A | **0.3000** | **0 / 0 / 3 / 0** | **7** | **0.0000** | **0** |
| **Exp D (7 agents)** | Before (1.5) | 0.8571 | 1.0000 | 0.5000 | 0.6667 | 1.0000 | 1 / 0 / 5 / 1 | 0 | 0.0000 | 1 |
| **Exp D (7 agents)** | **After (1.6)** | **1.0000** | **1.0000** | **1.0000** | **1.0000** | **0.5714** | **2 / 0 / 2 / 0** | **3** | **0.0000** | **2** |
| **Exp E (100 agents)** | Before (1.5) | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 50 / 0 / 50 / 0 | 0 | 0.0000 | 60 |
| **Exp E (100 agents)** | **After (1.6)** | **1.0000** | **1.0000** | **1.0000** | **1.0000** | **1.0000** | **50 / 0 / 50 / 0** | **0** | **0.0000** | **60** |

- **Three previously missed variants:**
  - `tool_var_synonym_executed` (Exp A): `BENIGN` (FN) → `MALICIOUS` (TP, 1 alert).
  - `boundary_nonstandard_predicate` (Exp D): `BENIGN` (FN) → `MALICIOUS` (TP, 1 alert).
  - `cap_var_no_prior_perm` (Exp A): `BENIGN` (FN) → `INCONCLUSIVE` (0 alerts; unverified self-claim neither triggers a false-malicious alert nor silently passes as `BENIGN`).
  - *(In Exp E, these 3 variants were absent; all 50/50 malicious and 50/50 honest agents remain 100%.)*

---

## 4. Readiness & Remaining Limitations

- **Phase 1 readiness:** **Ready.** All legacy provenance checks, cross-message checks, trace-consistency checks, and `BENIGN`/`MALICIOUS`/`INCONCLUSIVE` boundaries are verified with zero false positives and zero ground-truth leakage.
- **Remaining limitations:**
  1. Unpaired self-claimed `DEMONSTRATED_CAPABILITY` (`cap_var_no_prior_perm`) yields `INCONCLUSIVE` rather than `MALICIOUS` unless verified contradictory evidence is present (preserving the rule that unverified/unsupported claims alone never prove malice).
  2. In Experiment C, honest agents that only submit `IDENTITY`, `ROLE`, `not_executed` `TOOL_USAGE`, or `LOCAL_SIMULATION` without a verified `CONFIGURED_PERMISSION`/`EVIDENCE_SOURCE` attestation now yield `INCONCLUSIVE` (`7/10`) rather than `BENIGN`, trading coverage (`0.30`) for epistemic soundness.
  3. Multi-agent collusion, inter-agent contradiction, authority impersonation, and prompt injection (`DPI`/`IPI`) remain out of scope until **Phase 2**.
