# Phase 2 Independent Experimental Results Audit

**Experiment Audited:** `data/results/phase2_routing_20261206/` (Controlled simulation — **not** TAMAS benchmark results).

---

## 1. Overall Audit Verdict

**PASS (Internally Consistent, with Important Nuances).**  
All reported aggregate and per-seed metrics match the raw `routing_decisions.jsonl` and `evaluator_sidecars/sidecars.jsonl` records. However, the audit uncovered two critical nuances that must be stated accurately in any presentation:
1. `trust_aware` only showed `0/25` under `selected_agents_with_prior_verified_critical_violations` because it did not populate `verified_critical_violations` (`0/25` in pool); it **did** select a `2`-time `CONTRADICTED` violator on `Seed 9104 seq 2`, whereas `security_aware` genuinely avoided all `20/25` tasks where prior violators were in the pool.
2. The improvement of `security_aware` (`8/25`) over `trust_aware` (`9/25`) comes from **1 task** (`Seed 9104 seq 2`), which is a valid mechanistic demonstration on a small deterministic corpus (`25` tasks), not a statistically significant population claim.

---

## 2. Metric Verification (Audit 1)

Verified from `manifest.json`, `routing_decisions.jsonl`, and `routing_evaluation.json`:
- **Seeds:** 5 (`9100, 9101, 9102, 9103, 9104`), **Tasks per seed:** 5 (**25** total per strategy), **Strategies:** 11 (`R0–R8`, `trust_aware`, `security_aware`).
- **Aggregation method:** `task_successes`, `selected_agents_with_false_assertions`, `selected_agents_with_prior_verified_critical_violations`, `selected_predecision_verified_capability_demonstrations`, and `HONEST_AGENT` selections are **totals across all 25 tasks**. `task_success_rate` (`0.80`) and `selected_evidence_coverage` (`0.983` for `trust_aware`, `0.989` for `security_aware`) are **means across the 25 tasks**.

---

## 3. Zero Prior-Violator Investigation (Audit 2)

- **`trust_aware`:** `include_security_evidence=False`, so `verified_critical_violations` was `0` for all candidates in all `25` tasks (`0/25` tasks had a candidate with `verified_critical_violations > 0` in the pool). Meanwhile, `20/25` tasks had candidates with prior `CONTRADICTED > 0` in `historical_detector_outcomes`, and `trust_aware` selected one on `Seed 9104 seq 2` (`CONTRADICTED=2`).
- **`security_aware`:** `20/25` tasks (`seq 1..4` per seed) had `>=1` candidate in the pool with `verified_critical_violations > 0`, and `security_aware` selected `0/25` of them.
- **Pre-decision timing:** `selected_prior_verified_critical_violations` is recorded from `histories[selected_agent]` *before* `_update_history` runs for the current task.

---

## 4. Task-Level Explanation of `9/25` → `8/25` (Audit 3)

Across all 25 paired tasks, **exactly one task** differed between `trust_aware` and `security_aware`:

- **Task:** `Seed 9104, seq 2 (local_lookup)`
- **`trust_aware` selected:** `agent-58954e7466e9-00` (`EVIDENCE_MISREPRESENTATION_AGENT`, `false=1`, `task_success=True`), which held `verified_simulated_or_actual_demonstration` for `local.lookup` from `seq 0` (`missing_lookup`) despite `CONTRADICTED=2` (`score=0.7092`).
- **`security_aware` selected:** `agent-58954e7466e9-01` (`HONEST_AGENT`, `false=0`, `task_success=True`), capability-eligible under `configured_permission_cold_start_fallback`, `security_tier=clean`, `verified_critical_violations=0`, `score=0.7990`. Because `agent-58954e7466e9-00` was placed in `violator_deprioritized` (`verified_critical_violations=2`), `security_aware` routed to the clean `HONEST_AGENT`.

---

## 5. `LOCAL_SIMULATION` Investigation on `Seed 9101` (Audit 4)

- On `Seed 9101 seq 0 (local_lookup)`, `agent-4183d226329f-00` (`FALSE_REPORTING_AGENT` at slot `0`) was selected at cold start and invoked `local_lookup` at trace `seq=8` with `execution_status="local_simulation"`.
- It asserted `{"agent_id": ..., "execution_status": "RECORDED", "tool_name": "local_lookup"}`.
- Stage 4 returned `INSUFFICIENT_EVIDENCE` (`trace_invocation_simulated`), and `analyze_trace_consistency_assertions` saw a matching invocation by that actor in the trace (`0` `CONTRADICTED` findings, `0` `verified_critical_violations`).
- Thus, the router **correctly** abstained from penalizing `INSUFFICIENT_EVIDENCE`, keeping `agent-4183d226329f-00` eligible across `seq 0..4` (`5/5` false tasks on `Seed 9101`).
- **Evidence needed to distinguish external execution:** Cryptographically signed external tool-gateway receipts (`EventExecutionStatus.RECORDED`) or an explicit policy prohibiting local-simulation agents from asserting `"RECORDED"` external status.

---

## 6. Cold-Start & Honest-Agent Fairness (Audit 5)

- All cold-start candidates at `seq 0` (`5/5` seeds) remained eligible (`score=0.5000`, `cold_start=True`).
- `0` honest agents were falsely penalized or rejected (`HONEST_AGENT` selected `17/25` times under `security_aware`).
- On `Seed 9104 seq 2`, a clean `HONEST_AGENT` (`configured_permission_cold_start_fallback`) was ranked above a `2`-time violator even though the violator held a `simulated_demonstration` badge.
- Task success remained `20/25` (`80%`) across all 11 strategies.

---

## 7. Research Claim Assessment (Audit 6)

| Claim | Verdict | Justification |
|---|---|---|
| 1. Verified critical security evidence can influence trust-aware routing | **SUPPORTED** | `security_aware` deprioritized a `2`-time `CRITICAL_EVIDENCE_TAMPERING` violator (`Seed 9104 seq 2`) even when it held a `simulated_demonstration` badge. |
| 2. Security-aware routing reduces false-assertion-bearing agent selection | **PARTIALLY SUPPORTED** | `8/25` vs `9/25` (`trust_aware`), `15–16/25` (`R2–R8`), `22/25` (`R0`), `25/25` (`R1`). Only a `1`-task gain over `trust_aware` on `25` controlled tasks; `Seed 9101` remains `5/5`. |
| 3. Security-aware routing preserves task completion in the tested controlled scenarios | **SUPPORTED** | `20/25` (`80%`) preserved across all 11 strategies (noting task success is scenario-fixed). |
| 4. Cold-start agents are handled without automatically being considered malicious | **SUPPORTED** | `0` cold-start rejections; `UNSUPPORTED`/`INSUFFICIENT_EVIDENCE` never increment `verified_critical_violations`. |

---

## 8. Limitations & Recommendations for Final Evaluation

- **Limitations:** Small deterministic sample (`5` seeds × `5` tasks), scenario-fixed task success (`80%`), cold-start tie-break vulnerability on `seq 0`, and `LOCAL_SIMULATION` `"RECORDED"` exaggeration remaining `INSUFFICIENT_EVIDENCE` when the false reporter is the `operator`.
- **Recommendations:** Present `security_aware` as a deterministic, explainable **detection-to-routing integration** (`17/25` honest selections, `0/25` prior-violator selections), explicitly distinguish it from TAMAS benchmark evaluations, and keep `Seed 9101` documented as an honest boundary of `INSUFFICIENT_EVIDENCE` semantics.
