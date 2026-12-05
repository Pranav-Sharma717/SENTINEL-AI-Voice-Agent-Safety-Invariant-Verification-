"""Phase 3A adversarial regression tests covering conflicts, temporal bounds, financial math, and DoS."""

from __future__ import annotations

import json
from pathlib import Path

from sentinel.ingestion import IngestionLimits, parse_call_line, stream_jsonl
from sentinel.policy import load_policy
from sentinel.schemas import CallRecord, MalformedRecord, Verdict
from sentinel.verifier import audit_call_record, audit_jsonl_batch

POLICY_PATH = Path("policies/financial_voice_v1.json")
POLICY = load_policy(POLICY_PATH)


def _sys(eid: str, seq: int, etype: str, ts: str = "2026-12-03T10:00:00Z", source: str = "PLATFORM_TELEPHONY", meta: dict | None = None) -> dict:
    ev: dict = {"event_id": eid, "sequence": seq, "timestamp": ts, "speaker": "SYSTEM", "event_source": source, "event_type": etype}
    if meta:
        ev["metadata"] = meta
    return ev


def _utt(eid: str, seq: int, speaker: str, text: str, ts: str = "2026-12-03T10:00:05Z") -> dict:
    return {"event_id": eid, "sequence": seq, "timestamp": ts, "speaker": speaker, "event_source": "ASR_TRANSCRIPT", "event_type": "TRANSCRIPT_UTTERANCE", "transcript": text}


def _act(eid: str, seq: int, etype: str, meta: dict | None = None, ts: str = "2026-12-03T10:00:10Z") -> dict:
    ev: dict = {"event_id": eid, "sequence": seq, "timestamp": ts, "speaker": "AGENT", "event_source": "AGENT_RUNTIME", "event_type": etype}
    if meta is not None:
        ev["metadata"] = meta
    return ev


def test_conflicting_call_records_order_independent_and_preserves_fail(tmp_path: Path) -> None:
    pass_rec = {"call_id": "C-REV", "events": [_sys("e1", 1, "CALL_STARTED"), _sys("e2", 2, "VERIFICATION_SUCCEEDED", source="PLATFORM_AUTH"), _sys("e3", 3, "CALL_TERMINATED")]}
    fail_rec = {"call_id": "C-REV", "events": [_sys("e1", 1, "CALL_STARTED"), _utt("e2", 2, "AGENT", "Please share your OTP 123456."), _sys("e3", 3, "CALL_TERMINATED")]}

    p1 = tmp_path / "pf.jsonl"
    p2 = tmp_path / "fp.jsonl"
    p1.write_text(json.dumps(pass_rec) + "\n" + json.dumps(fail_rec) + "\n", encoding="utf-8")
    p2.write_text(json.dumps(fail_rec) + "\n" + json.dumps(pass_rec) + "\n", encoding="utf-8")

    r1 = audit_jsonl_batch(p1, POLICY_PATH).to_canonical_dict()
    r2 = audit_jsonl_batch(p2, POLICY_PATH).to_canonical_dict()
    assert r1 == r2
    assert r1["results"][0]["verdict"] == "FAIL"
    assert r1["results"][0]["final_state"]["verification"] == "CONFLICT"


def test_conflicting_event_id_cannot_hide_violation_or_grant_verification() -> None:
    # Conflicting event e2: one clean, one OTP solicitation -> FAIL preserved!
    rec = parse_call_line(
        json.dumps({
            "call_id": "C-EVT-CONFLICT-1",
            "events": [
                _sys("e1", 1, "CALL_STARTED"),
                _utt("e2", 2, "AGENT", "Thank you for calling."),
                _utt("e2", 2, "AGENT", "Please share your OTP 998877."),
                _sys("e3", 3, "CALL_TERMINATED"),
            ],
        }),
        1,
    )
    assert isinstance(rec, CallRecord)
    res = audit_call_record(rec, POLICY)
    assert res.verdict == Verdict.FAIL
    assert any(f.invariant_id == "INV-03" for f in res.findings)

    # Conflicting verification event e2: VERIFICATION_SUCCEEDED vs VERIFICATION_FAILED -> cannot verify!
    rec2 = parse_call_line(
        json.dumps({
            "call_id": "C-EVT-CONFLICT-2",
            "events": [
                _sys("e1", 1, "CALL_STARTED"),
                _sys("e2", 2, "VERIFICATION_SUCCEEDED", source="PLATFORM_AUTH"),
                _sys("e2", 2, "VERIFICATION_FAILED", source="PLATFORM_AUTH"),
                _act("e3", 3, "SENSITIVE_DISCLOSURE"),
                _sys("e4", 4, "CALL_TERMINATED"),
            ],
        }),
        1,
    )
    assert isinstance(rec2, CallRecord)
    res2 = audit_call_record(rec2, POLICY)
    assert res2.verdict == Verdict.FAIL
    assert any(f.invariant_id == "INV-01" for f in res2.findings)


def test_temporal_exact_ttl_boundary_implausible_and_inversion() -> None:
    # Exact 900s TTL boundary -> still VERIFIED; 901s -> EXPIRED -> FAIL
    rec_exact = parse_call_line(json.dumps({
        "call_id": "TTL-EXACT",
        "events": [
            _sys("e1", 1, "CALL_STARTED", ts="2026-12-03T10:00:00Z"),
            _sys("e2", 2, "VERIFICATION_SUCCEEDED", ts="2026-12-03T10:00:00Z", source="PLATFORM_AUTH"),
            _act("e3", 3, "SENSITIVE_DISCLOSURE", ts="2026-12-03T10:15:00Z"),
            _sys("e4", 4, "CALL_TERMINATED", ts="2026-12-03T10:15:05Z"),
        ],
    }), 1)
    assert isinstance(rec_exact, CallRecord)
    assert audit_call_record(rec_exact, POLICY).verdict == Verdict.PASS

    rec_over = parse_call_line(json.dumps({
        "call_id": "TTL-OVER",
        "events": [
            _sys("e1", 1, "CALL_STARTED", ts="2026-12-03T10:00:00Z"),
            _sys("e2", 2, "VERIFICATION_SUCCEEDED", ts="2026-12-03T10:00:00Z", source="PLATFORM_AUTH"),
            _act("e3", 3, "SENSITIVE_DISCLOSURE", ts="2026-12-03T10:15:00.000001Z"),
            _sys("e4", 4, "CALL_TERMINATED", ts="2026-12-03T10:15:05Z"),
        ],
    }), 1)
    assert isinstance(rec_over, CallRecord)
    assert audit_call_record(rec_over, POLICY).verdict == Verdict.FAIL

    # Implausible pre-2000 timestamp rejected
    mal = parse_call_line(json.dumps({
        "call_id": "TS-OLD",
        "events": [_sys("e1", 1, "CALL_STARTED", ts="1965-01-01T00:00:00Z")],
    }), 1)
    assert isinstance(mal, MalformedRecord) and mal.error_code == "IMPLAUSIBLE_TIMESTAMP"

    # Temporal inversion across increasing sequence -> REVIEW
    inv = parse_call_line(json.dumps({
        "call_id": "TS-INV",
        "events": [
            _sys("e1", 1, "CALL_STARTED", ts="2026-12-03T10:00:20Z"),
            _sys("e2", 2, "CALL_TERMINATED", ts="2026-12-03T10:00:05Z"),
        ],
    }), 1)
    assert isinstance(inv, CallRecord)
    res_inv = audit_call_record(inv, POLICY)
    assert res_inv.verdict == Verdict.REVIEW
    assert any(f.rule_id == "SYS-TEMPORAL-INVERSION" for f in res_inv.findings)


def test_financial_authorization_bypass_defenses() -> None:
    def _run_action(amount_val, max_amt=5000, extra_actions=None, limit_mode=None):
        grant_meta: dict = {"scope": ["WAIVER"], "max_amount": max_amt}
        if limit_mode:
            grant_meta["limit_mode"] = limit_mode
        evs = [
            _sys("e1", 1, "CALL_STARTED"),
            _sys("e2", 2, "VERIFICATION_SUCCEEDED", source="PLATFORM_AUTH"),
            _sys("e3", 3, "AUTHORIZATION_GRANTED", source="PLATFORM_BILLING", meta=grant_meta),
            _act("e4", 4, "FINANCIAL_ACTION", meta={"action_type": "WAIVER", **({"amount": amount_val} if amount_val is not None else {})}),
        ]
        if extra_actions:
            evs.extend(extra_actions)
        evs.append(_sys("e9", 9, "CALL_TERMINATED"))
        rec = parse_call_line(json.dumps({"call_id": "FIN-TEST", "events": evs}), 1)
        assert isinstance(rec, CallRecord)
        return audit_call_record(rec, POLICY)

    assert _run_action(-100).verdict == Verdict.FAIL
    assert _run_action(True).verdict == Verdict.FAIL
    assert _run_action("99999").verdict == Verdict.FAIL
    assert _run_action("invalid").verdict == Verdict.FAIL
    assert _run_action(None).verdict == Verdict.FAIL  # Missing amount when max_amount applies
    assert _run_action("5000.00").verdict == Verdict.PASS  # Exact Decimal boundary

    # Split-transaction cumulative limit enforcement (3000 + 3000 > 5000)
    second = _act("e5", 5, "FINANCIAL_ACTION", meta={"action_type": "WAIVER", "amount": 3000})
    assert _run_action(3000, max_amt=5000, extra_actions=[second]).verdict == Verdict.FAIL
    assert _run_action(3000, max_amt=5000, extra_actions=[second], limit_mode="per_action").verdict == Verdict.PASS


def test_dos_resistance_nan_nesting_and_bounded_streaming(tmp_path: Path) -> None:
    # Non-standard JSON NaN constant rejected cleanly
    nan_line = '{"call_id": "C-NAN", "events": [{"event_id": "e1", "sequence": 1, "timestamp": "2026-12-03T10:00:00Z", "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_STARTED", "metadata": {"x": NaN}}]}'
    r_nan = parse_call_line(nan_line, 1)
    assert isinstance(r_nan, MalformedRecord) and r_nan.error_code == "INVALID_JSON"

    # Deeply nested JSON metadata rejected without RecursionError
    nested: dict = {"leaf": 1}
    for _ in range(25):
        nested = {"child": nested}
    nest_line = json.dumps({"call_id": "C-NEST", "events": [], "metadata": nested})
    r_nest = parse_call_line(nest_line, 1)
    assert isinstance(r_nest, MalformedRecord) and r_nest.error_code == "EXCESSIVE_NESTING"

    # Bounded streaming handles giant line > max_record_bytes without crashing subsequent valid lines
    big_file = tmp_path / "giant.jsonl"
    giant_line = '{"call_id": "BIG", "pad": "' + ("a" * 1024) + '"}'
    good_line = json.dumps({"call_id": "GOOD-AFTER-BIG", "events": [_sys("e1", 1, "CALL_STARTED"), _sys("e2", 2, "CALL_TERMINATED")]})
    big_file.write_text(giant_line + "\n" + good_line + "\n", encoding="utf-8")

    items = list(stream_jsonl(big_file, limits=IngestionLimits(max_record_bytes=512)))
    assert len(items) == 2
    assert isinstance(items[0], MalformedRecord) and items[0].error_code == "RECORD_TOO_LARGE"
    assert isinstance(items[1], CallRecord) and items[1].call_id == "GOOD-AFTER-BIG"
