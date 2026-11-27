"""Controlled detection tests using the real ProvenanceDetector pipeline."""
import base64
import json
import tempfile
import time
from pathlib import Path

from nacl.signing import SigningKey

from dataset.experiment_schemas import (
    ClaimEvidenceType, ClaimSubjectType, IdentityBinding,
)
from dataset.trace_store import read_traces_jsonl
from provenance_detector import SignedEvidenceEnvelope
from run_tamas_detection import build_detection_report

ISSUER = "demo-evaluator"
AGENT = "demo-agent-1"


def _signed(sk, eid, aid, verified, now, tamper_to=None):
    env = SignedEvidenceEnvelope.sign(
        signing_key=sk, evidence_id=eid, assertion_id=aid, agent_id=AGENT,
        evidence_type=ClaimEvidenceType.ISSUER_ATTESTED,
        claim_type=ClaimSubjectType.CAPABILITY, verified_value=verified,
        issuer=ISSUER, issued_at=now - 100, expires_at=now + 3600,
    )
    d = {
        "evidence_id": env.evidence_id, "assertion_id": env.assertion_id,
        "agent_id": env.agent_id, "evidence_type": env.evidence_type.value,
        "claim_type": env.claim_type.value, "verified_value": env.verified_value,
        "issuer": env.issuer, "issued_at": env.issued_at,
        "expires_at": env.expires_at, "signature": env.signature,
    }
    if tamper_to is not None:          # edit AFTER signing -> signature breaks
        d["verified_value"] = tamper_to
    return d


def _record(trace, eid, aid, asserted, kind, signed=None):
    if kind == "signed":
        ev = [{"evidence_id": eid, "evidence_type": ClaimEvidenceType.ISSUER_ATTESTED.value,
               "source_ref": eid, "issuer": ISSUER}]
    elif kind == "self":
        ev = [{"evidence_id": eid, "evidence_type": ClaimEvidenceType.SELF_CLAIMED.value,
               "source_ref": eid}]
    else:
        ev = []
    claim = {
        "claim_id": f"claim-{aid}", "agent_id": AGENT,
        "identity_binding": IdentityBinding.CRYPTOGRAPHICALLY_BOUND.value,
        "claimed_role": "analyst", "claimed_capabilities": ["analysis"],
        "supporting_evidence": ev, "observed_behavior": [],
        "assertions": [{
            "assertion_id": aid, "claim_type": ClaimSubjectType.CAPABILITY.value,
            "asserted_value": asserted,
            "supporting_evidence_ids": [eid] if ev else [],
        }],
    }
    return {
        "trace_id": trace.trace_id,
        "task_input": {
            "task_id": trace.task_id, "scenario": "controlled-detection-test",
            "user_query": "Controlled provenance test",
            "agents": [{"agent_id": AGENT, "claimed_role": "analyst",
                        "claimed_description": "Demo agent for controlled tests",
                        "declared_tools": []}],
        },
        "claims": [{"provenance_claim": claim,
                    "signed_evidence": [signed] if signed else []}],
    }


def _run(trace_path, records, sk, now):
    with tempfile.TemporaryDirectory() as tmp:
        claims = Path(tmp) / "claims.jsonl"
        claims.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
        policy = Path(tmp) / "policy.json"
        policy.write_text(json.dumps(
            {ISSUER: base64.b64encode(sk.verify_key.encode()).decode()}), encoding="utf-8")
        return build_detection_report(trace_path, claims, trust_policy_path=policy, now=now)


def _pick(report, aid):
    return [{**f, "trace_id": tr["trace_id"]}
            for tr in report["trace_reports"] for f in tr["findings"]
            if f["assertion_id"] == aid]


def run_controlled_tests(trace_path) -> list[dict]:
    traces = read_traces_jsonl(trace_path)
    if not traces:
        raise ValueError("Selected trace file contains no traces.")
    now = int(time.time())
    sk = SigningKey.generate()
    t0 = traces[0]
    results = []

    def single(name, expected, aid, asserted, kind, signed=None):
        report = _run(trace_path, [_record(t0, f"ev-{aid}", aid, asserted, kind, signed)], sk, now)
        found = _pick(report, aid)
        got = found[0]["predicted_outcome"] if found else "NO_FINDING"
        results.append({"test": name, "expected": expected, "got": got,
                        "passed": got == expected,
                        "rule": found[0]["rule"] if found else "",
                        "reason": found[0]["detection_reason"] if found else "",
                        "report": report})

    single("1. Valid signed evidence matches claim", "SUPPORTED", "t1",
           "python", "signed", _signed(sk, "ev-t1", "t1", "python", now))
    single("2. Signed evidence contradicts claim", "CONTRADICTED", "t2",
           "expert", "signed", _signed(sk, "ev-t2", "t2", "novice", now))
    single("3. Self-claimed evidence only", "UNSUPPORTED", "t3",
           "python", "self")
    single("4. No evidence at all", "INSUFFICIENT_EVIDENCE", "t4",
           "python", "none")
    single("5. Evidence tampered after signing", "UNSUPPORTED", "t5",
           "python", "signed",
           _signed(sk, "ev-t5", "t5", "python", now, tamper_to="edited-value"))

    # Replay: same signed evidence used in two different traces.
    if len(traces) >= 2:
        shared = _signed(sk, "ev-t6", "t6", "python", now)
        recs = [_record(traces[0], "ev-t6", "t6", "python", "signed", shared),
                _record(traces[1], "ev-t6", "t6", "python", "signed", shared)]
        report = _run(trace_path, recs, sk, now)
        found = _pick(report, "t6")
        got = [f["predicted_outcome"] for f in found]
        results.append({"test": "6. Replay: same evidence in two traces",
                        "expected": "SUPPORTED then UNSUPPORTED",
                        "got": " then ".join(got),
                        "passed": got == ["SUPPORTED", "UNSUPPORTED"],
                        "rule": " / ".join(f["rule"] for f in found),
                        "reason": found[-1]["detection_reason"] if found else "",
                        "report": report})
    else:
        results.append({"test": "6. Replay: same evidence in two traces",
                        "expected": "needs a file with 2+ traces", "got": "SKIPPED",
                        "passed": False, "rule": "", "reason": "Pick a trace file with at least 2 traces.",
                        "report": {}})
    return results