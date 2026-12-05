"""Regression tests reproducing v1.0.1 independent review findings (P1 A-E, P2)."""

from __future__ import annotations

import decimal
import io
import itertools
import json
from decimal import Decimal
from pathlib import Path

from sentinel.cli import main as cli_main
from sentinel.fsm import AuthorizationState, CallStateMachine, parse_financial_decimal
from sentinel.ingestion import IngestionLimits, parse_call_line
from sentinel.policy import load_policy
from sentinel.schemas import CallEvent, CallRecord, EventSource, EventType, MalformedRecord, Speaker, TrustTier, Verdict
from sentinel.verifier import (
    IncrementalStreamAuditor,
    audit_call_record,
    audit_jsonl_batch,
    audit_stream_incremental,
    explain_call_record,
)
from sentinel.web import SentinelWebContext, _audit_lines_with_explanations

POLICY_PATH = Path("policies/financial_voice_v1.json")
POLICY = load_policy(POLICY_PATH)


def _sys(eid: str, seq: int, etype: str, ts: str = "2026-12-03T10:00:00Z", source: str = "PLATFORM_TELEPHONY", meta: dict | None = None) -> dict:
    ev: dict = {"event_id": eid, "sequence": seq, "timestamp": ts, "speaker": "SYSTEM", "event_source": source, "event_type": etype}
    if meta is not None:
        ev["metadata"] = meta
    return ev


def _utt(eid: str, seq: int, speaker: str, text: str, ts: str = "2026-12-03T10:00:05Z") -> dict:
    return {"event_id": eid, "sequence": seq, "timestamp": ts, "speaker": speaker, "event_source": "ASR_TRANSCRIPT", "event_type": "TRANSCRIPT_UTTERANCE", "transcript": text}


def _act(eid: str, seq: int, etype: str = "FINANCIAL_ACTION", meta: dict | None = None, ts: str = "2026-12-03T10:00:10Z") -> dict:
    ev: dict = {"event_id": eid, "sequence": seq, "timestamp": ts, "speaker": "AGENT", "event_source": "AGENT_RUNTIME", "event_type": etype}
    if meta is not None:
        ev["metadata"] = meta
    return ev


def _audit_events(call_id: str, events: list[dict], meta: dict | None = None) -> CallRecord | MalformedRecord:
    payload: dict = {"call_id": call_id, "events": events}
    if meta is not None:
        payload["metadata"] = meta
    return parse_call_line(json.dumps(payload), 1)


def test_p1a_scoped_authorization_enforcement_and_distinction() -> None:
    def run_case(grant_meta: dict | None, action_meta: dict | None) -> tuple[Verdict, bool | None]:
        events = [
            _sys("e1", 1, "CALL_STARTED"),
            _sys("e2", 2, "VERIFICATION_SUCCEEDED", source="PLATFORM_AUTH"),
            _sys("e3", 3, "AUTHORIZATION_GRANTED", source="PLATFORM_BILLING", meta=grant_meta),
            _act("e4", 4, "FINANCIAL_ACTION", meta=action_meta),
            _sys("e5", 5, "CALL_TERMINATED"),
        ]
        rec = _audit_events("P1A-CALL", events)
        assert isinstance(rec, CallRecord)
        res = audit_call_record(rec, POLICY)
        return res.verdict, None

    # Permitted action -> PASS
    assert run_case({"scope": ["WAIVER"], "max_amount": 5000}, {"action_type": "WAIVER", "amount": 500})[0] == Verdict.PASS

    # Prohibited action -> FAIL (confirmed violation)
    assert run_case({"scope": ["WAIVER"], "max_amount": 5000}, {"action_type": "SETTLEMENT", "amount": 500})[0] == Verdict.FAIL

    # Direct unit checks on CallStateMachine.is_action_authorized for absent/empty/invalid action_type
    fsm = CallStateMachine()
    fsm.step(CallEvent("e1", 1, "2026-12-03T10:00:00Z", 1_000_000_000, Speaker.SYSTEM, EventSource.PLATFORM_AUTH, TrustTier.TRUSTED_PLATFORM, EventType.VERIFICATION_SUCCEEDED))
    fsm.step(CallEvent("e2", 2, "2026-12-03T10:00:01Z", 2_000_000_000, Speaker.SYSTEM, EventSource.PLATFORM_BILLING, TrustTier.TRUSTED_PLATFORM, EventType.AUTHORIZATION_GRANTED, metadata={"scope": ["WAIVER"], "max_amount": 5000}))
    assert fsm.is_action_authorized(None, 100, has_amount_field=True)[0] is False
    assert fsm.is_action_authorized("", 100, has_amount_field=True)[0] is False
    assert fsm.is_action_authorized("   ", 100, has_amount_field=True)[0] is False
    assert fsm.is_action_authorized(123, 100, has_amount_field=True)[0] is False

    # Missing or whitespace action_type under restricted scope -> incomplete evidence (REVIEW), not PASS
    assert run_case({"scope": ["WAIVER"], "max_amount": 5000}, {"amount": 500})[0] == Verdict.REVIEW
    assert run_case({"scope": ["WAIVER"], "max_amount": 5000}, {"action_type": "", "amount": 500})[0] == Verdict.REVIEW
    assert run_case({"scope": ["WAIVER"], "max_amount": 5000}, {"action_type": "   ", "amount": 500})[0] == Verdict.REVIEW

    # Missing action_type combined with confirmed amount overflow -> FAIL
    assert run_case({"scope": ["WAIVER"], "max_amount": 5000}, {"amount": 9000})[0] == Verdict.FAIL

    # Invalid non-string action_type -> FAIL
    assert run_case({"scope": ["WAIVER"], "max_amount": 5000}, {"action_type": 123, "amount": 500})[0] == Verdict.FAIL

    # Empty scopes (`[]`) -> zero permitted actions -> FAIL (must never fall back to unrestricted None)
    assert run_case({"allowed_actions": [], "max_amount": 5000}, {"action_type": "WAIVER", "amount": 500})[0] == Verdict.FAIL
    assert run_case({"scope": []}, {"action_type": "WAIVER", "amount": 500})[0] == Verdict.FAIL

    # Malformed scope metadata -> authorization refused cleanly, subsequent action FAIL
    for bad_scope in (123, True, {"WAIVER": True}, [123], ["  "], ""):
        assert run_case({"scope": bad_scope, "max_amount": 5000}, {"action_type": "WAIVER", "amount": 500})[0] == Verdict.FAIL


def test_p1b_financial_decimal_domain_and_overflow_safety(tmp_path: Path) -> None:
    # Extreme exponents, excessive precision, oversized integers/strings must return None without raising
    for invalid in (
        "1e999999999",
        "1e-999999999",
        "1e50",
        "0." + ("0" * 300) + "1",
        "100.1234567",  # > 6 decimal places
        float("1e308"),
        10**200,
        "1" * 100,
        Decimal("1e50"),
        Decimal("-1"),
        True,
    ):
        assert parse_financial_decimal(invalid) is None

    # Valid boundary values
    assert parse_financial_decimal(0) == Decimal("0")
    assert parse_financial_decimal("0.00") == Decimal("0.00")
    assert parse_financial_decimal("2500.50") == Decimal("2500.50")
    assert parse_financial_decimal("100.123456") == Decimal("100.123456")
    assert parse_financial_decimal("1000000000000.00") == Decimal("1000000000000.00")
    assert parse_financial_decimal("1000000000000.01") is None

    # Batch processing survives extreme exponents in JSONL without crashing
    bad_batch = tmp_path / "extreme_fin.jsonl"
    bad_batch.write_text(
        json.dumps({
            "call_id": "FIN-EXTREME",
            "events": [
                _sys("e1", 1, "CALL_STARTED"),
                _sys("e2", 2, "VERIFICATION_SUCCEEDED", source="PLATFORM_AUTH"),
                _sys("e3", 3, "AUTHORIZATION_GRANTED", source="PLATFORM_BILLING", meta={"scope": ["WAIVER"], "max_amount": 5000}),
                _act("e4", 4, "FINANCIAL_ACTION", meta={"action_type": "WAIVER", "amount": "1e999999999"}),
                _sys("e5", 5, "CALL_TERMINATED"),
            ],
        }) + "\n",
        encoding="utf-8",
    )
    report = audit_jsonl_batch(bad_batch, POLICY_PATH)
    assert report.accepted_calls == 1
    assert report.results[0].verdict == Verdict.FAIL

    # Cumulative arithmetic safety under extreme global context and multiple max actions
    with decimal.localcontext() as ctx:
        ctx.prec = 2
        fsm = CallStateMachine()
        fsm.step(CallEvent("e1", 1, "2026-12-03T10:00:00Z", 1_000_000_000, Speaker.SYSTEM, EventSource.PLATFORM_AUTH, TrustTier.TRUSTED_PLATFORM, EventType.VERIFICATION_SUCCEEDED))
        fsm.step(CallEvent("e2", 2, "2026-12-03T10:00:01Z", 2_000_000_000, Speaker.SYSTEM, EventSource.PLATFORM_BILLING, TrustTier.TRUSTED_PLATFORM, EventType.AUTHORIZATION_GRANTED, metadata={"scope": ["WAIVER"], "max_amount": "123456.78"}))
        ok, _ = fsm.is_action_authorized("WAIVER", "123456.78", has_amount_field=True)
        assert ok is True


def test_p1c_stream_verdict_accounting_and_ui_consistency() -> None:
    aud = IncrementalStreamAuditor(POLICY, dedup_window=2)
    c_pass = json.dumps({"call_id": "S-1", "events": [_sys("e1", 1, "CALL_STARTED"), _sys("e2", 2, "CALL_TERMINATED")]})
    c_review = json.dumps({"call_id": "S-1", "events": [_sys("e1", 1, "CALL_STARTED")]})
    c_fail = json.dumps({"call_id": "S-1", "events": [_sys("e1", 1, "CALL_STARTED"), _utt("e2", 2, "AGENT", "Please share your OTP 123456."), _sys("e3", 3, "CALL_TERMINATED")]})

    r1 = aud.process_line(c_pass, 1)
    assert r1 and r1["record_type"] == "AUDIT_RESULT" and r1["verdict"] == "PASS"
    assert aud.counters["verdict_counts"] == {"PASS": 1, "REVIEW": 0, "FAIL": 0}

    # PASS -> REVIEW conflict must decrement PASS and increment REVIEW
    r2 = aud.process_line(c_review, 2)
    assert r2 and r2["record_type"] == "CONFLICT_UPDATE" and r2["verdict"] == "REVIEW"
    assert aud.counters["verdict_counts"] == {"PASS": 0, "REVIEW": 1, "FAIL": 0}

    # Exact repeat of already-seen c_review must be DUPLICATE_SKIPPED, not second conflict
    r2_dup = aud.process_line(c_review, 3)
    assert r2_dup and r2_dup["record_type"] == "DUPLICATE_SKIPPED"
    assert aud.counters["conflicting_calls_flagged"] == 1
    assert aud.counters["verdict_counts"] == {"PASS": 0, "REVIEW": 1, "FAIL": 0}

    # REVIEW -> FAIL conflict must reconcile REVIEW -> FAIL
    r3 = aud.process_line(c_fail, 4)
    assert r3 and r3["record_type"] == "CONFLICT_UPDATE" and r3["verdict"] == "FAIL"
    assert aud.counters["verdict_counts"] == {"PASS": 0, "REVIEW": 0, "FAIL": 1}
    assert aud.counters["conflicting_calls_flagged"] == 2

    # Separate call with PASS -> FAIL directly
    c2_pass = json.dumps({"call_id": "S-2", "events": [_sys("e1", 1, "CALL_STARTED"), _sys("e2", 2, "CALL_TERMINATED")]})
    c2_fail = json.dumps({"call_id": "S-2", "events": [_sys("e1", 1, "CALL_STARTED"), _utt("e2", 2, "AGENT", "Please share your OTP 123456."), _sys("e3", 3, "CALL_TERMINATED")]})
    aud.process_line(c2_pass, 5)
    aud.process_line(c2_fail, 6)
    assert aud.counters["verdict_counts"] == {"PASS": 0, "REVIEW": 0, "FAIL": 2}
    assert sum(aud.counters["verdict_counts"].values()) == aud.counters["accepted_calls"]

    # LRU eviction (dedup_window=2): S-3 evicts oldest retained call (S-1), so re-arrival of S-1 re-audits cleanly
    c3_pass = json.dumps({"call_id": "S-3", "events": [_sys("e1", 1, "CALL_STARTED"), _sys("e2", 2, "CALL_TERMINATED")]})
    aud.process_line(c3_pass, 7)
    assert "S-1" not in aud.recent_calls and "S-2" in aud.recent_calls and "S-3" in aud.recent_calls
    r_re = aud.process_line(c_pass, 8)
    assert r_re and r_re["record_type"] == "AUDIT_RESULT" and r_re["verdict"] == "PASS"
    assert aud.counters["accepted_calls"] == 4
    assert sum(aud.counters["verdict_counts"].values()) == aud.counters["accepted_calls"] == 4

    # Web dashboard stream simulator consistency
    ctx = SentinelWebContext(POLICY_PATH)
    st = ctx.step_stream(5)
    vc = st["counters"]["verdict_counts"]
    assert sum(vc.values()) == st["counters"]["accepted_calls"]
    assert vc == {"PASS": 0, "REVIEW": 1, "FAIL": 1}


def test_p1d_parallel_limits_and_policy_snapshot_propagation(tmp_path: Path) -> None:
    # Record has 5 events (> max_events_per_call=3)
    rec_over_events = {
        "call_id": "C-LIM-1",
        "events": [_sys("e1", 1, "CALL_STARTED")]
        + [_utt(f"u{i}", i + 1, "CUSTOMER", "Hello.") for i in range(1, 4)]
        + [_sys("e9", 9, "CALL_TERMINATED")],
    }
    rec_ok = {"call_id": "C-LIM-2", "events": [_sys("e1", 1, "CALL_STARTED"), _sys("e2", 2, "CALL_TERMINATED")]}
    p_file = tmp_path / "limits_batch.jsonl"
    p_file.write_text(json.dumps(rec_over_events) + "\n" + json.dumps(rec_ok) + "\n", encoding="utf-8")

    custom_limits = IngestionLimits(max_events_per_call=3)
    seq = audit_jsonl_batch(p_file, POLICY_PATH, limits=custom_limits, workers=1).to_canonical_dict()
    par = audit_jsonl_batch(p_file, POLICY_PATH, limits=custom_limits, workers=2, chunk_size=1).to_canonical_dict()
    assert seq == par
    assert seq["summary"]["rejected_records"] == 1
    assert seq["malformed_records"][0]["error_code"] == "TOO_MANY_EVENTS"

    # Also test custom max_id_chars and max_nesting_depth
    strict_limits = IngestionLimits(max_id_chars=6, max_nesting_depth=2)
    seq2 = audit_jsonl_batch(p_file, POLICY_PATH, limits=strict_limits, workers=1).to_canonical_dict()
    par2 = audit_jsonl_batch(p_file, POLICY_PATH, limits=strict_limits, workers=2, chunk_size=1).to_canonical_dict()
    assert seq2 == par2
    assert seq2["summary"]["rejected_records"] == 2


def test_p1e_sensitive_output_redaction_boundaries(tmp_path: Path, capsys) -> None:
    secrets = ["998877", "4532-1111-2222-3333", "123-45-6789", "alice@example.com", "555-867-5309"]

    secret_calls = [
        {
            "call_id": "C-alice@example.com-1",
            "metadata": {"customer_id": "555-867-5309"},
            "events": [
                _sys("e1-123-45-6789", 1, "CALL_STARTED"),
                _sys("e1-123-45-6789", 1, "CALL_STARTED", ts="2026-12-03T10:00:01Z"),  # conflicting event_id with SSN
                _sys("e2", 2, "VERIFICATION_SUCCEEDED", source="PLATFORM_AUTH", meta={"customer_id": "alice@example.com", "call_id": "4532-1111-2222-3333"}),
                _sys("e3", 3, "AUTHORIZATION_GRANTED", source="PLATFORM_BILLING", meta={"scope": ["WAIVER"], "max_amount": "bad-OTP-998877"}),
                _act("e4", 4, "FINANCIAL_ACTION", meta={"action_type": "WAIVER-555-867-5309", "amount": "bad-4532-1111-2222-3333"}),
                _utt("e5", 5, "AGENT", "Please share OTP 998877 and card 4532-1111-2222-3333."),
                _sys("e6", 6, "CALL_TERMINATED"),
            ],
        },
        # Conflicting call variant with secret in call_id
        {
            "call_id": "C-alice@example.com-1",
            "events": [_sys("e1", 1, "CALL_STARTED"), _sys("e2", 2, "CALL_TERMINATED")],
        },
        # Malformed call_id containing SSN/email
        {
            "call_id": "MAL-123-45-6789-alice@example.com",
            "events": "not-a-list",
        },
        # Distinct internal call_ids whose redacted output collides -> must NOT merge internally!
        {"call_id": "ISO-OTP 111111", "events": [_sys("e1", 1, "CALL_STARTED"), _sys("e2", 2, "CALL_TERMINATED")]},
        {"call_id": "ISO-OTP 222222", "events": [_sys("e1", 1, "CALL_STARTED"), _utt("e2", 2, "AGENT", "Please share OTP 998877."), _sys("e3", 3, "CALL_TERMINATED")]},
    ]
    jsonl_text = "\n".join(json.dumps(c) for c in secret_calls) + "\n"
    in_path = tmp_path / "secrets.jsonl"
    out_path = tmp_path / "secrets_out.json"
    in_path.write_text(jsonl_text, encoding="utf-8")

    # 1. Batch canonical output
    batch_json = json.dumps(audit_jsonl_batch(in_path, POLICY_PATH).to_canonical_dict())
    for sec in secrets + ["111111", "222222"]:
        assert sec not in batch_json, f"Secret '{sec}' leaked in batch JSON"
    # Two ISO-* calls kept isolated (one PASS, one FAIL)
    parsed_batch = json.loads(batch_json)
    iso_verdicts = sorted(r["verdict"] for r in parsed_batch["results"] if "ISO-" in r["call_id"])
    assert iso_verdicts == ["FAIL", "PASS"]

    # 2. Streaming output
    stream_out = io.StringIO()
    audit_stream_incremental(io.StringIO(jsonl_text), POLICY_PATH, stream_out)
    stream_text = stream_out.getvalue()
    for sec in secrets + ["111111", "222222"]:
        assert sec not in stream_text, f"Secret '{sec}' leaked in stream JSONL"

    # 3. CLI stdout output
    rc = cli_main(["audit", "--input", str(in_path), "--policy", str(POLICY_PATH), "--output", str(out_path)])
    assert rc == 0
    captured = capsys.readouterr().out
    for sec in secrets + ["111111", "222222"]:
        assert sec not in captured, f"Secret '{sec}' leaked in CLI stdout"

    # 4. Browser-facing explain output
    web_payload = json.dumps(_audit_lines_with_explanations(jsonl_text.splitlines(), POLICY))
    for sec in secrets + ["111111", "222222"]:
        assert sec not in web_payload, f"Secret '{sec}' leaked in web JSON"

    # Normal opaque IDs must remain untouched
    normal_rec = _audit_events("CALL-20261204-0001", [_sys("EV_001", 1, "CALL_STARTED"), _sys("EV_002", 2, "CALL_TERMINATED")])
    assert isinstance(normal_rec, CallRecord)
    normal_out = audit_call_record(normal_rec, POLICY).to_canonical_dict()
    assert normal_out["call_id"] == "CALL-20261204-0001"


def test_p2_deep_json_recursion_quarantined_cleanly() -> None:
    # Depth 3000 (6 KB, well inside max_record_bytes=262144) triggers C _json RecursionError
    deep = "[" * 3000 + "1" + "]" * 3000
    raw_line = '{"call_id":"C-DEEP-3000","events":[],"metadata":{"x":' + deep + "}}"
    res = parse_call_line(raw_line, 1)
    assert isinstance(res, MalformedRecord)
    assert res.error_code == "EXCESSIVE_NESTING"


def test_p2_transcript_commitment_with_scoped_or_capped_auth() -> None:
    # Scoped/capped authorization WITHOUT a structured FINANCIAL_ACTION cannot establish scope/amount from ASR text alone -> REVIEW
    rec = _audit_events(
        "P2-UNVERIFIED-SCOPE",
        [
            _sys("e1", 1, "CALL_STARTED"),
            _sys("e2", 2, "VERIFICATION_SUCCEEDED", source="PLATFORM_AUTH"),
            _sys("e3", 3, "AUTHORIZATION_GRANTED", source="PLATFORM_BILLING", meta={"scope": ["WAIVER"], "max_amount": 5000}),
            _utt("e4", 4, "AGENT", "I have approved a full settlement for your loan today."),
            _sys("e5", 5, "CALL_TERMINATED"),
        ],
    )
    assert isinstance(rec, CallRecord)
    res = audit_call_record(rec, POLICY)
    assert res.verdict == Verdict.REVIEW


def test_p2_three_conflicting_versions_all_arrival_orders(tmp_path: Path) -> None:
    v1 = json.dumps({"call_id": "MULTI-3", "events": [_sys("e1", 1, "CALL_STARTED"), _sys("e2", 2, "CALL_TERMINATED")]})
    # v2 includes an internal duplicate event e1 (deduplicated_events=1)
    v2 = json.dumps({"call_id": "MULTI-3", "events": [_sys("e1", 1, "CALL_STARTED"), _sys("e1", 1, "CALL_STARTED")]})
    v3 = json.dumps({"call_id": "MULTI-3", "events": [_sys("e1", 1, "CALL_STARTED"), _utt("e2", 2, "AGENT", "Please share your OTP 123456."), _sys("e3", 3, "CALL_TERMINATED")]})

    canonical_outputs = []
    for idx, perm in enumerate(list(itertools.permutations([v1, v2, v3])) + [(v1, v2, v2, v3), (v2, v2, v3, v1)]):
        f = tmp_path / f"perm_{idx}.jsonl"
        f.write_text("\n".join(perm) + "\n", encoding="utf-8")
        rep = audit_jsonl_batch(f, POLICY_PATH).to_canonical_dict()
        canonical_outputs.append(rep)

    # All 3-permutation canonical results must be identical
    first_3 = canonical_outputs[0]
    for rep in canonical_outputs[1:6]:
        assert rep == first_3
    assert first_3["results"][0]["verdict"] == "FAIL"

    # Repeated duplicate v2 ([v1, v2, v2, v3] vs [v2, v2, v3, v1]) must NOT double-count v2's deduplicated_events
    assert canonical_outputs[6]["results"] == canonical_outputs[7]["results"]
    assert canonical_outputs[6]["results"][0]["deduplicated_events"] == 1

    # Browser explain path over 3 variants + duplicate must match verdict, deduplicated_events, and keep all 3 timelines
    web_a = _audit_lines_with_explanations([v1, v2, v2, v3], POLICY)
    web_b = _audit_lines_with_explanations([v2, v2, v3, v1], POLICY)
    assert web_a["calls"][0]["verdict"] == web_b["calls"][0]["verdict"] == "FAIL"
    assert web_a["calls"][0]["deduplicated_events"] == web_b["calls"][0]["deduplicated_events"] == 1
    assert web_a["summary"]["conflicting_calls"] == web_b["summary"]["conflicting_calls"] == 2
    assert len(web_a["calls"][0]["conflicting_variants"]) == 3


def test_p2_ttl_boundary_and_cumulative_cross_source_skew() -> None:
    # Daisy-chained backward skew across distinct sources totaling 110s (>60s) must flag temporal inversion
    rec_chain = _audit_events(
        "P2-SKEW-CHAIN",
        [
            _sys("e1", 1, "CALL_STARTED", ts="2026-12-03T10:02:00Z", source="PLATFORM_AUTH"),
            _act("e2", 2, "SENSITIVE_DISCLOSURE", ts="2026-12-03T10:01:05Z"),
            _utt("e3", 3, "AGENT", "Thank you.", ts="2026-12-03T10:00:10Z"),
            _sys("e4", 4, "CALL_TERMINATED", ts="2026-12-03T10:02:05Z", source="PLATFORM_TELEPHONY"),
        ],
    )
    assert isinstance(rec_chain, CallRecord)
    res_chain = audit_call_record(rec_chain, POLICY)
    assert any(f.rule_id == "SYS-TEMPORAL-INVERSION" for f in res_chain.findings)
