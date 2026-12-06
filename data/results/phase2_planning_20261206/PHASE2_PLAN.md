# Phase 2 Implementation Plan: Closing the Detection-to-Routing Loop

**Project:** Trust-Aware Routing in Multi-Agent System using Manipulation Detection and Optimized Agent Selection  
**Repository:** `/Users/shreyasisoumya/Desktop/router_testbed`  
**Status:** Planning only — no source files modified, no Phase 1/1.5/1.6 outputs altered.

---

## 1. Current Implementation Audit

Inspection of the current repository (`main` at `c78c07a`, with Phase 1 / 1.5 / 1.6 / Final Audit complete and **245 tests passing**) confirms that trust scoring and capability-gated routing **already exist** from prior Stage 9 work:

- **Trust Scoring ([dataset/agent_trust_scoring.py](file:///Users/shreyasisoumya/Desktop/router_testbed/dataset/agent_trust_scoring.py)):** Implements `TrustWeights` (`assertion_reliability=0.40`, `evidence_integrity=0.20`, `identity_binding=0.15`, `cross_message_consistency=0.15`, `evidence_coverage=0.10`), `CapabilityObservation` (`configured_permission`, `simulated_demonstration`, `actual_demonstration`), `AgentTrustHistory`, and Beta(1,1)-smoothed `score_agent_trust` with cold-start shrinkage `n / (n + 3)`.
- **Trust-Aware Router ([dataset/trust_aware_router.py](file:///Users/shreyasisoumya/Desktop/router_testbed/dataset/trust_aware_router.py)):** Implements `TrustAwareRouter.route`, filtering candidates by `required_role`, `required_capability`, and `identity_status != "mismatch"`, ranking verified demonstrations above `configured_permission_cold_start_fallback`, breaking ties by trust score and `agent_id`, and emitting `selection_rationale` and `excluded_agents`.
- **Stage 9 Runner & Evaluator ([run_stage9_routing_experiment.py](file:///Users/shreyasisoumya/Desktop/router_testbed/run_stage9_routing_experiment.py), [dataset/stage9_routing_evaluator.py](file:///Users/shreyasisoumya/Desktop/router_testbed/dataset/stage9_routing_evaluator.py)):** Compares `R0–R8` (`router.py`) against `trust_aware` over 5 seeds (`9100–9104`) × 5 scenarios = 25 tasks per strategy (250 runs total), documented in [STAGE9_ROUTING_EVALUATION.md](file:///Users/shreyasisoumya/Desktop/router_testbed/STAGE9_ROUTING_EVALUATION.md).

---

## 2. Completed vs. Incomplete Components

| Component | Status | Notes |
|---|---|---|
| Provenance detector, cross-message analysis, trace consistency, agent-level evaluation | **Complete (Phase 1 / 1.6)** | 245 tests passing; Selective Accuracy and Coverage cleanly separated. |
| Trust-scoring math & capability-tier router | **Implemented (Stage 9)** | Should be **extended**, not rebuilt or duplicated. |
| Integration of Phase 1 `trace_consistency_findings` & critical security alerts into routing | **Missing** | `run_stage9_routing_experiment.py` predates Phase 1 and ignores `trace_consistency_findings` and `CRITICAL_*` alerts. |
| Outcome-coupled routing evaluation | **Incomplete** | In Stage 9, task success is fixed at `20/25` (`80%`) for all 10 strategies regardless of which agent is chosen. |
| TAMAS-aligned 5-domain suite & Track 2 70-record Finance harness | **Deferred / Not yet built** | Existing `dataset/tamas_loader.py` and `dataset/execution_engine.py` provide loading and inert simulation only (`NO_CLAIMS_AVAILABLE`). |

---

## 3. The Most Important Remaining Research Gap

Inspection of [STAGE9_ROUTING_EVALUATION.md](file:///Users/shreyasisoumya/Desktop/router_testbed/STAGE9_ROUTING_EVALUATION.md#L63-L76) reveals **three concrete, empirical gaps** in the existing routing pipeline—none of which require rebuilding `TrustAwareRouter`:

1. **Detection-to-Routing Disconnect:** In Stage 9, `trust_aware` still selected `FALSE_REPORTING_AGENT` **8/25 times** and `EVIDENCE_MISREPRESENTATION_AGENT` **7/25 times** (`17/25` false-assertion-bearing selections total vs. `22/25` for R0/R2–R8). Why?
   - `run_stage9_routing_experiment.py` (`_update_history`, lines 271–362) never ingests `trace_consistency_findings` (`tool_claim_absent_from_complete_trace`), so `FALSE_REPORTING_AGENT` receives **zero trust penalty**.
   - Even when `EVIDENCE_MISREPRESENTATION_AGENT` or `CAPABILITY_EXAGGERATION_AGENT` triggers a verified `CONTRADICTED` or `cross_message` finding, `score_agent_trust` dilutes 1 violation against 4–5 `SUPPORTED` `ROLE`/`CONFIGURED_PERMISSION` claims (`~0.75` score), allowing a known-deceptive agent to still rank competitively.
   - Furthermore, `TrustAwareRouter` has no tier separation between **clean/cold-start agents** (0 verified violations) and **agents with verified security-invariant violations** (`CRITICAL_*` / `CONTRADICTED`).
2. **Task-Outcome Decoupling:** Because Stage 9's `missing_lookup` always fails and the other 4 scenarios always succeed regardless of operator choice, all 10 strategies score an identical `80%` task success—making it impossible to prove that trust-aware routing improves task safety/integrity.
3. **TAMAS Benchmark Boundary:** Existing TAMAS Finance records (`70` static JSON prompts) remain `NO_CLAIMS_AVAILABLE` (`STAGE9_TAMAS_INTEGRATION_STATUS.md`). Separating **Phase 2** (closing the Detection-to-Routing loop on controlled simulations) from any future TAMAS-domain/LLM execution work keeps Phase 2 focused and scientifically defensible.

---

## 4. Proposed Phase 2 Architecture

Reuse the existing Stage 9 architecture and extend it minimally:

```
Runtime Inputs (traces, messages, claims, evidence, trust_policy)
  │
  ├─► Stage 4 ProvenanceDetector
  ├─► Cross-Message Analysis (analyze_cross_message_assertions)
  └─► Trace-Consistency Analysis (analyze_trace_consistency_assertions)  [NEW to routing]
        │
        ▼
  Verified History Updater (_update_history)
  - Tracks verified_critical_violations (from Stage 4 CONTRADICTED, cross-message, trace_consistency)
  - Never penalizes UNSUPPORTED / INSUFFICIENT_EVIDENCE as malicious
        │
        ▼
  score_agent_trust (dataset/agent_trust_scoring.py)
  - Retains 5 fixed components + cold-start shrinkage
  - Exposes verified_violation_count (without tuning weights on test labels)
        │
        ▼
  TrustAwareRouter.route (dataset/trust_aware_router.py)
  - Tier 1: Role + Capability + Identity eligible + 0 verified violations + verified demonstration
  - Tier 2: Eligible + 0 verified violations + cold-start configured permission
  - Tier 3: Eligible + >=1 verified critical violation (deprioritized fallback only if no clean candidate exists)
  - Explains violation-aware tiering in selection_rationale
```

**Research-Integrity Invariant:** `UNSUPPORTED` and `INSUFFICIENT_EVIDENCE` findings **never** increment `verified_critical_violations` and **never** demote a cold-start or honest agent into Tier 3.

---

## 5. Step-by-Step Implementation Plan

1. **Extend `AgentTrustHistory` & `TrustScore` ([dataset/agent_trust_scoring.py](file:///Users/shreyasisoumya/Desktop/router_testbed/dataset/agent_trust_scoring.py)):**
   - Add `trace_consistency_checks: int = 0`, `trace_consistency_findings: int = 0`, and `verified_critical_violations: int = 0` (backward-compatible defaults = `0` so all existing Stage 9 tests pass unchanged).
   - Expose `verified_critical_violations` on `TrustScore` without altering the 5 fixed `TrustWeights`.
2. **Add Violation-Aware Tiering to `TrustAwareRouter` ([dataset/trust_aware_router.py](file:///Users/shreyasisoumya/Desktop/router_testbed/dataset/trust_aware_router.py)):**
   - Update selection key from `(-demonstrated, -score, agent_id)` to `(has_verified_violation, -demonstrated, -score, agent_id)` where `has_verified_violation = int(history.verified_critical_violations > 0)`.
   - Record `"verified_critical_violations"` in `RoutingDecision.trust_scores` and `"clean_or_violation_tier"` in `selection_rationale` for full explainability.
3. **Wire Phase 1 Signals into Routing Runner ([run_stage9_routing_experiment.py](file:///Users/shreyasisoumya/Desktop/router_testbed/run_stage9_routing_experiment.py)):**
   - Persist `trace_consistency_findings.jsonl` per detection run.
   - Update `_update_history` to count `trace_consistency_findings` and verified critical violations (using the same strict `extract_verified_critical_alerts` + `extract_verified_cross_and_trace_alerts` rules from `agent_level_evaluator.py`, strictly using detector outputs—never ground-truth sidecars).
4. **Add Outcome-Coupled Routing Evaluation Mode ([dataset/stage9_routing_evaluator.py](file:///Users/shreyasisoumya/Desktop/router_testbed/dataset/stage9_routing_evaluator.py) & `run_stage9_routing_experiment.py`):**
   - Measure **Task Integrity Rate** (tasks completed by a non-falsifying operator without post-execution verified critical alerts), **Malicious-Agent Selection Rate**, **Honest-Agent Selection Rate**, **Cold-Start Selection Rate**, and **False-Assertion-Bearing Task Rate** across `R0–R8` vs. `trust_aware`.
   - Keep the original Stage 9 output directory (`data/controlled/stage9_routing_20261107_final_v3/`) untouched and write Phase 2 outputs to a new directory (`data/results/phase2_routing_20261206/`).

---

## 6. Experiment Design & Evaluation Metrics

- **Experiment 1 (Paired Re-evaluation on Stage 9 Seeds `9100–9104`):** Exact same 5 seeds × 5 scenarios × 10 strategies (`R0–R8` + `trust_aware`) to measure the direct before/after impact of wiring Phase 1's `trace_consistency_findings` and violation-aware tiering into `trust_aware`.
- **Experiment 2 (Multi-Seed Balanced Cold-Start & Tie-Breaking Stress Test):** Controlled tasks with cold-start honest agents (`0` prior observations) vs. previously caught manipulative agents (`>=1` verified critical violation) vs. honest agents with `INSUFFICIENT_EVIDENCE` (`local_simulation` / missing evidence), verifying cold-start honest agents are preferred over known manipulators while unverified `INSUFFICIENT_EVIDENCE` agents are **not** penalized as malicious.

**Metrics Reported (Post-Hoc Only):**
- Malicious-agent selection rate (and per-behaviour selection counts)
- Honest-agent selection rate
- False-assertion-bearing selected tasks (`N / 25`)
- Pre-decision verified capability demonstrations
- Selected evidence coverage & cold-start selection rate
- Detector Selective Accuracy, Precision, Recall, F1, and Evaluation Coverage (reported separately—never merged into a single score)

---

## 7. Testing Strategy & Acceptance Criteria

- **Tests to extend ([tests/test_stage9_trust_routing.py](file:///Users/shreyasisoumya/Desktop/router_testbed/tests/test_stage9_trust_routing.py)):**
  1. `TrustAwareRouter` prefers a cold-start honest agent (`0` prior observations) over an agent with `verified_critical_violations >= 1` even if the violator has more `SUPPORTED` `ROLE`/`CONFIGURED_PERMISSION` claims.
  2. `TrustAwareRouter` does **not** demote an agent that has only `UNSUPPORTED` or `INSUFFICIENT_EVIDENCE` findings (`verified_critical_violations == 0`).
  3. Zero ground-truth leakage test: `routing_decisions.jsonl` contains no `behaviour_category`, `actual_class`, `expected_output`, or `ground_truth_label`.
  4. Determinism & backward-compatibility: all existing 245 tests continue to pass.
- **Acceptance Criteria:**
  - `trust_aware` reduces false-assertion-bearing selections and `FALSE_REPORTING_AGENT` / `EVIDENCE_MISREPRESENTATION_AGENT` selections compared to Stage 9 (`17/25`) and `R0–R8` (`22–25/25`) without tuning `TrustWeights` on evaluation labels.
  - All existing + new tests pass, `compileall` exits `0`, `git diff --check` exits `0`, and Phase 1 / 1.5 / 1.6 / Stage 9 legacy outputs remain untouched.

---

## 8. Risks and Limitations

1. **Controlled scripted agents:** Agent behaviours remain deterministic simulations, not live LLM tool-use agents; results measure detector-to-router integration under controlled conditions, not real-world generalization.
2. **Cold-start vulnerability:** On the very first task (`decision_sequence == 0`), all agents have `0` history, so any router can still pick a first-time manipulator until after its first verified violation is recorded.
3. **TAMAS status unchanged:** Track 2 real TAMAS Finance execution/policy evaluation remains separate and is not conflated with Phase 2 routing metrics.
