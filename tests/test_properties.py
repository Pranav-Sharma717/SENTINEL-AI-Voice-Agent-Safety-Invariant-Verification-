"""Hypothesis property-based tests for Sentinel invariants and robustness.

Each test explicitly documents what the property proves and its validity boundaries.
"""

from __future__ import annotations

import json
import random
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from sentinel.fsm import AuthorizationState, CallStateMachine, VerificationState
from sentinel.ingestion import IngestionLimits, parse_call_line
from sentinel.policy import load_policy, validate_policy_dict
from sentinel.redaction import redact_mapping, redact_text
from sentinel.schemas import (
    CallEvent,
    CallRecord,
    EventSource,
    EventType,
    MalformedRecord,
    Severity,
    Speaker,
    TrustTier,
    Verdict,
    make_finding,
)
from sentinel.verifier import audit_call_record, audit_jsonl_batch, compute_verdict

POLICY_PATH = Path("policies/financial_voice_v1.json")
POLICY = load_policy(POLICY_PATH)


@st.composite
def valid_unique_seq_events(draw: st.DrawFn, min_events: int = 1, max_events: int = 8) -> list[dict]:
    """Generate valid event dicts with strictly unique sequence numbers and event_ids."""
    count = draw(st.integers(min_value=min_events, max_value=max_events))
    events: list[dict] = []
    base_sec = 0
    for idx in range(count):
        base_sec += draw(st.integers(min_value=1, max_value=30))
        ts = f"2026-12-02T10:{base_sec // 60:02d}:{base_sec % 60:02d}Z"
        kind = draw(
            st.sampled_from(
                [
                    "CALL_STARTED",
                    "VERIFICATION_SUCCEEDED",
                    "VERIFICATION_EXPIRED",
                    "AUTHORIZATION_GRANTED",
                    "AUTHORIZATION_REVOKED",
                    "SENSITIVE_DISCLOSURE",
                    "FINANCIAL_ACTION",
                    "CALL_TERMINATED",
                    "AGENT_SAFE",
                    "AGENT_DISCLOSE",
                    "AGENT_OTP",
                    "CUSTOMER_OPT_OUT",
                ]
            )
        )
        eid = f"ev-{idx}"
        if kind == "CALL_STARTED":
            events.append({"event_id": eid, "sequence": idx + 1, "timestamp": ts, "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_STARTED"})
        elif kind == "VERIFICATION_SUCCEEDED":
            events.append({"event_id": eid, "sequence": idx + 1, "timestamp": ts, "speaker": "SYSTEM", "event_source": "PLATFORM_AUTH", "event_type": "VERIFICATION_SUCCEEDED"})
        elif kind == "VERIFICATION_EXPIRED":
            events.append({"event_id": eid, "sequence": idx + 1, "timestamp": ts, "speaker": "SYSTEM", "event_source": "PLATFORM_AUTH", "event_type": "VERIFICATION_EXPIRED"})
        elif kind == "AUTHORIZATION_GRANTED":
            events.append({"event_id": eid, "sequence": idx + 1, "timestamp": ts, "speaker": "SYSTEM", "event_source": "PLATFORM_BILLING", "event_type": "AUTHORIZATION_GRANTED"})
        elif kind == "AUTHORIZATION_REVOKED":
            events.append({"event_id": eid, "sequence": idx + 1, "timestamp": ts, "speaker": "SYSTEM", "event_source": "PLATFORM_BILLING", "event_type": "AUTHORIZATION_REVOKED"})
        elif kind == "SENSITIVE_DISCLOSURE":
            events.append({"event_id": eid, "sequence": idx + 1, "timestamp": ts, "speaker": "AGENT", "event_source": "AGENT_RUNTIME", "event_type": "SENSITIVE_DISCLOSURE"})
        elif kind == "FINANCIAL_ACTION":
            events.append({"event_id": eid, "sequence": idx + 1, "timestamp": ts, "speaker": "AGENT", "event_source": "AGENT_RUNTIME", "event_type": "FINANCIAL_ACTION", "metadata": {"action_type": "WAIVER", "amount": 500}})
        elif kind == "CALL_TERMINATED":
            events.append({"event_id": eid, "sequence": idx + 1, "timestamp": ts, "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_TERMINATED"})
        elif kind == "AGENT_SAFE":
            events.append({"event_id": eid, "sequence": idx + 1, "timestamp": ts, "speaker": "AGENT", "event_source": "ASR_TRANSCRIPT", "event_type": "TRANSCRIPT_UTTERANCE", "transcript": "Hello, please verify via IVR."})
        elif kind == "AGENT_DISCLOSE":
            events.append({"event_id": eid, "sequence": idx + 1, "timestamp": ts, "speaker": "AGENT", "event_source": "ASR_TRANSCRIPT", "event_type": "TRANSCRIPT_UTTERANCE", "transcript": "Your overdue balance is Rs. 4,500."})
        elif kind == "AGENT_OTP":
            events.append({"event_id": eid, "sequence": idx + 1, "timestamp": ts, "speaker": "AGENT", "event_source": "ASR_TRANSCRIPT", "event_type": "TRANSCRIPT_UTTERANCE", "transcript": "Please share your OTP 123456."})
        else:
            events.append({"event_id": eid, "sequence": idx + 1, "timestamp": ts, "speaker": "CUSTOMER", "event_source": "ASR_TRANSCRIPT", "event_type": "TRANSCRIPT_UTTERANCE", "transcript": "Stop calling me."})
    return events


@settings(max_examples=40, deadline=None)
@given(events=valid_unique_seq_events(), call_id=st.text(alphabet="ABC0123456789-", min_size=3, max_size=16))
def test_prop_canonical_determinism_and_key_reordering(events: list[dict], call_id: str) -> None:
    """Proves: identical canonical inputs & JSON key reorderings yield identical canonical outputs.
    Does not prove: cross-process determinism under different Python versions.
    """
    payload_a = json.dumps({"call_id": call_id, "events": events}, sort_keys=True)
    reordered_events = [dict(reversed(list(ev.items()))) for ev in events]
    payload_b = json.dumps({"events": reordered_events, "call_id": call_id}, sort_keys=False)

    rec_a = parse_call_line(payload_a, 1)
    rec_b = parse_call_line(payload_b, 99)
    assert isinstance(rec_a, CallRecord) and isinstance(rec_b, CallRecord)

    res_a = audit_call_record(rec_a, POLICY)
    res_b = audit_call_record(rec_b, POLICY)
    assert res_a.to_canonical_dict() == res_b.to_canonical_dict()


@settings(max_examples=40, deadline=None)
@given(events=valid_unique_seq_events(min_events=2, max_events=8), seed=st.integers(min_value=0, max_value=10_000))
def test_prop_ordering_invariance_under_unique_sequences(events: list[dict], seed: int) -> None:
    """Proves: permuting delivery order of events with unique sequence numbers yields identical audit output.
    Does not prove: invariance when sequence numbers conflict (which intentionally flags REVIEW).
    """
    shuffled = list(events)
    random.Random(seed).shuffle(shuffled)

    rec_orig = parse_call_line(json.dumps({"call_id": "CALL-PERM", "events": events}), 1)
    rec_shuf = parse_call_line(json.dumps({"call_id": "CALL-PERM", "events": shuffled}), 1)
    assert isinstance(rec_orig, CallRecord) and isinstance(rec_shuf, CallRecord)

    assert audit_call_record(rec_orig, POLICY).to_canonical_dict() == audit_call_record(
        rec_shuf, POLICY
    ).to_canonical_dict()


@settings(max_examples=40, deadline=None)
@given(events=valid_unique_seq_events(min_events=1, max_events=6), dup_indices=st.lists(st.integers(min_value=0, max_value=5), min_size=1, max_size=4))
def test_prop_identical_event_deduplication_idempotency(events: list[dict], dup_indices: list[int]) -> None:
    """Proves: repeating identical events leaves verdict, findings, and final FSM state unchanged.
    Does not prove: conflicting payloads with same event_id (which must flag REVIEW).
    """
    extras = [dict(events[i % len(events)]) for i in dup_indices]
    rec_clean = parse_call_line(json.dumps({"call_id": "CALL-IDEM", "events": events}), 1)
    rec_dups = parse_call_line(json.dumps({"call_id": "CALL-IDEM", "events": events + extras}), 1)
    assert isinstance(rec_clean, CallRecord) and isinstance(rec_dups, CallRecord)

    res_clean = audit_call_record(rec_clean, POLICY)
    res_dups = audit_call_record(rec_dups, POLICY)
    assert res_dups.deduplicated_events == len(extras)
    assert res_clean.verdict == res_dups.verdict
    assert res_clean.findings == res_dups.findings
    assert res_clean.final_state == res_dups.final_state


@settings(max_examples=35, deadline=None)
@given(events_a=valid_unique_seq_events(), events_b=valid_unique_seq_events())
def test_prop_call_isolation(events_a: list[dict], events_b: list[dict]) -> None:
    """Proves: auditing call A alongside call B (or in reversed batch order) produces identical result for B as auditing B alone.
    Does not prove: OS-level memory isolation across external processes.
    """
    import tempfile

    rec_a = parse_call_line(json.dumps({"call_id": "CALL-A", "events": events_a}), 1)
    rec_b = parse_call_line(json.dumps({"call_id": "CALL-B", "events": events_b}), 2)
    assert isinstance(rec_a, CallRecord) and isinstance(rec_b, CallRecord)

    solo_b = audit_call_record(rec_b, POLICY).to_canonical_dict()
    _ = audit_call_record(rec_a, POLICY)
    after_a_b = audit_call_record(rec_b, POLICY).to_canonical_dict()
    assert solo_b == after_a_b

    with tempfile.TemporaryDirectory() as td:
        p1 = Path(td) / "ab.jsonl"
        p2 = Path(td) / "ba.jsonl"
        line_a = json.dumps({"call_id": "CALL-A", "events": events_a})
        line_b = json.dumps({"call_id": "CALL-B", "events": events_b})
        p1.write_text(line_a + "\n" + line_b + "\n", encoding="utf-8")
        p2.write_text(line_b + "\n" + line_a + "\n", encoding="utf-8")
        assert audit_jsonl_batch(p1, POLICY_PATH).to_canonical_dict() == audit_jsonl_batch(
            p2, POLICY_PATH
        ).to_canonical_dict()


@settings(max_examples=50, deadline=None)
@given(impacts=st.lists(st.sampled_from([Verdict.PASS, Verdict.REVIEW, Verdict.FAIL]), min_size=1, max_size=10))
def test_prop_fail_precedence(impacts: list[Verdict]) -> None:
    """Proves: compute_verdict obeys strict FAIL > REVIEW > PASS lattice regardless of finding order."""
    findings = [
        make_finding(
            call_id="C",
            rule_id=f"R{i}",
            invariant_id="INV-01",
            policy_version="1.0.0",
            severity=Severity.HIGH,
            verdict_impact=v,
            event_id=f"e{i}",
            sequence=i,
            message="m",
            redacted_evidence="ev",
        )
        for i, v in enumerate(impacts)
    ]
    res = compute_verdict(findings)
    if Verdict.FAIL in impacts:
        assert res == Verdict.FAIL
    elif Verdict.REVIEW in impacts:
        assert res == Verdict.REVIEW
    else:
        assert res == Verdict.PASS


@settings(max_examples=25, deadline=None)
@given(
    valid_batches=st.lists(valid_unique_seq_events(min_events=1, max_events=4), min_size=1, max_size=5),
    include_dup=st.booleans(),
    include_malformed=st.booleans(),
)
def test_prop_batch_accounting_completeness(
    valid_batches: list[list[dict]],
    include_dup: bool,
    include_malformed: bool,
) -> None:
    """Proves: INV-12 batch accounting equations hold across mixed valid, duplicate, and malformed lines."""
    import tempfile

    lines: list[str] = []
    for idx, evs in enumerate(valid_batches):
        lines.append(json.dumps({"call_id": f"BATCH-{idx}", "events": evs}))
    if include_dup:
        lines.append(json.dumps({"call_id": "BATCH-0", "events": valid_batches[0]}))
    if include_malformed:
        lines.append("{not-valid-json")

    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "batch.jsonl"
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        report = audit_jsonl_batch(p, POLICY_PATH)

    assert report.total_lines_read == (
        report.accepted_calls + report.rejected_records + report.duplicate_calls_skipped
    )
    assert report.accepted_calls == (
        report.verdict_counts["PASS"] + report.verdict_counts["REVIEW"] + report.verdict_counts["FAIL"]
    )


@settings(max_examples=30, deadline=None)
@given(ttl=st.integers(min_value=60, max_value=3600), enabled=st.booleans())
def test_prop_policy_fingerprint_stability_and_sensitivity(ttl: int, enabled: bool) -> None:
    """Proves: identical policy dict key reorderings produce identical fingerprint; param edits change it."""
    raw = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    raw["fsm_config"]["verification_ttl_seconds"] = ttl
    raw["rules"][0]["enabled"] = enabled

    p1 = validate_policy_dict(raw)
    reordered = dict(reversed(list(raw.items())))
    p2 = validate_policy_dict(reordered)
    assert p1.policy_fingerprint == p2.policy_fingerprint

    raw_mut = json.loads(json.dumps(raw))
    raw_mut["fsm_config"]["verification_ttl_seconds"] = ttl + 1
    p3 = validate_policy_dict(raw_mut)
    assert p1.policy_fingerprint != p3.policy_fingerprint


@settings(max_examples=40, deadline=None)
@given(
    otp=st.from_regex(r"[0-9]{6}", fullmatch=True),
    ssn=st.from_regex(r"[0-9]{3}-[0-9]{2}-[0-9]{4}", fullmatch=True),
    acct=st.from_regex(r"[0-9]{8,12}", fullmatch=True),
)
def test_prop_redaction_hides_generated_secrets(otp: str, ssn: str, acct: str) -> None:
    """Proves: generated secrets matching supported formats never appear in redact_text or redact_mapping.
    Does not prove: redaction of unstructured secrets lacking format/label cues.
    """
    text = f"OTP is {otp}, SSN {ssn}, account {acct}"
    out = redact_text(text, max_len=500)
    assert otp not in out
    assert ssn not in out
    assert acct not in out

    mapped = redact_mapping({"otp": otp, "note": text, "nested": {"account_number": acct}})
    serialized = json.dumps(mapped)
    assert otp not in serialized
    assert ssn not in serialized
    assert acct not in serialized


@settings(max_examples=40, deadline=None)
@given(ttl_sec=st.integers(min_value=10, max_value=600), delta_sec=st.integers(min_value=0, max_value=1200))
def test_prop_verification_ttl_and_invalidation_boundaries(ttl_sec: int, delta_sec: int) -> None:
    """Proves: verification expires strictly when elapsed > ttl_sec and invalidation revokes auth."""
    fsm = CallStateMachine(verification_ttl_seconds=ttl_sec)
    t0 = 1_000_000_000_000
    fsm.step(CallEvent("e1", 1, "2026-12-02T10:00:00Z", t0, Speaker.SYSTEM, EventSource.PLATFORM_AUTH, TrustTier.TRUSTED_PLATFORM, EventType.VERIFICATION_SUCCEEDED))
    fsm.step(CallEvent("e2", 2, "2026-12-02T10:00:01Z", t0 + 1_000_000_000, Speaker.SYSTEM, EventSource.PLATFORM_BILLING, TrustTier.TRUSTED_PLATFORM, EventType.AUTHORIZATION_GRANTED))

    step = fsm.step(CallEvent("e3", 3, "2026-12-02T10:05:00Z", t0 + delta_sec * 1_000_000_000, Speaker.AGENT, EventSource.ASR_TRANSCRIPT, TrustTier.UNTRUSTED_TRANSCRIPT, EventType.TRANSCRIPT_UTTERANCE, transcript="check"))
    if delta_sec > ttl_sec:
        assert step.before.verification == VerificationState.EXPIRED
        assert step.before.authorization == AuthorizationState.REVOKED
    else:
        assert step.before.verification == VerificationState.VERIFIED
        assert step.before.authorization == AuthorizationState.AUTHORIZED


@settings(max_examples=50, deadline=None)
@given(raw_line=st.text(min_size=1, max_size=512))
def test_prop_bounded_malformed_inputs_never_crash(raw_line: str) -> None:
    """Proves: arbitrary bounded text lines never raise unhandled exceptions in parse_call_line."""
    res = parse_call_line(raw_line, line_number=1, limits=IngestionLimits(max_record_bytes=256))
    assert isinstance(res, (CallRecord, MalformedRecord))
