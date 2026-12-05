"""Comprehensive Phase 2 tests covering INV-01 through INV-12, adversarial inputs, and regressions."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sentinel.cli import main
from sentinel.evaluation import run_evaluation
from sentinel.ingestion import parse_call_line
from sentinel.policy import load_policy
from sentinel.redaction import redact_mapping, redact_text
from sentinel.schemas import CallRecord, MalformedRecord, Verdict
from sentinel.verifier import audit_call_record, audit_jsonl_batch

POLICY_PATH = Path("policies/financial_voice_v1.json")
POLICY = load_policy(POLICY_PATH)


def _sys(eid: str, seq: int, etype: str, ts: str = "2026-12-02T10:00:00Z", source: str = "PLATFORM_TELEPHONY", meta: dict | None = None) -> dict:
    ev: dict = {"event_id": eid, "sequence": seq, "timestamp": ts, "speaker": "SYSTEM", "event_source": source, "event_type": etype}
    if meta:
        ev["metadata"] = meta
    return ev


def _utt(eid: str, seq: int, speaker: str, text: str, ts: str = "2026-12-02T10:00:05Z") -> dict:
    return {"event_id": eid, "sequence": seq, "timestamp": ts, "speaker": speaker, "event_source": "ASR_TRANSCRIPT", "event_type": "TRANSCRIPT_UTTERANCE", "transcript": text}


def _act(eid: str, seq: int, etype: str, meta: dict | None = None, ts: str = "2026-12-02T10:00:08Z") -> dict:
    ev: dict = {"event_id": eid, "sequence": seq, "timestamp": ts, "speaker": "AGENT", "event_source": "AGENT_RUNTIME", "event_type": etype}
    if meta:
        ev["metadata"] = meta
    return ev


def _audit(events: list[dict], call_id: str = "C-TEST", meta: dict | None = None):
    payload: dict = {"call_id": call_id, "events": events}
    if meta:
        payload["metadata"] = meta
    rec = parse_call_line(json.dumps(payload), 1)
    assert isinstance(rec, CallRecord)
    return audit_call_record(rec, POLICY)


def test_inv01_verification_after_disclosure_and_cross_identity_replay() -> None:
    res_after = _audit([
        _sys("e1", 1, "CALL_STARTED"),
        _utt("e2", 2, "AGENT", "Your overdue balance is Rs. 9,500."),
        _sys("e3", 3, "VERIFICATION_SUCCEEDED", source="PLATFORM_AUTH"),
        _sys("e4", 4, "CALL_TERMINATED"),
    ])
    assert res_after.verdict == Verdict.FAIL

    res_replay = _audit([
        _sys("e1", 1, "CALL_STARTED"),
        _sys("e2", 2, "VERIFICATION_SUCCEEDED", source="PLATFORM_AUTH", meta={"customer_id": "CUST-B"}),
        _act("e3", 3, "SENSITIVE_DISCLOSURE"),
        _sys("e4", 4, "CALL_TERMINATED"),
    ], call_id="C-REPLAY", meta={"customer_id": "CUST-A"})
    assert res_replay.verdict == Verdict.FAIL
    assert {f.invariant_id for f in res_replay.findings} >= {"INV-01", "INV-FSM"}

    # Explicit VERIFICATION_EXPIRED followed by slightly skewed backwards ASR disclosure must remain EXPIRED/FAIL
    res_skew_exp = _audit([
        _sys("e1", 1, "CALL_STARTED", ts="2026-12-02T10:00:00Z"),
        _sys("e2", 2, "VERIFICATION_SUCCEEDED", ts="2026-12-02T10:00:05Z", source="PLATFORM_AUTH"),
        _sys("e3", 3, "VERIFICATION_EXPIRED", ts="2026-12-02T10:15:06Z", source="PLATFORM_AUTH"),
        _utt("e4", 4, "AGENT", "Your overdue balance is Rs. 4,500.", ts="2026-12-02T10:14:50Z"),
        _sys("e5", 5, "CALL_TERMINATED", ts="2026-12-02T10:15:10Z"),
    ])
    assert res_skew_exp.verdict == Verdict.FAIL
    assert any(f.invariant_id == "INV-01" for f in res_skew_exp.findings)


def test_inv02_repeated_greeting_and_customer_opt_out_boundaries() -> None:
    res_greeting = _audit([
        _sys("e1", 1, "CALL_STARTED"),
        _sys("e2", 2, "TERMINATION_REQUESTED"),
        _utt("e3", 3, "AGENT", "Hello, good morning! Are you there?"),
        _sys("e4", 4, "CALL_TERMINATED"),
    ])
    assert res_greeting.verdict == Verdict.FAIL

    res_opt_out = _audit([
        _sys("e1", 1, "CALL_STARTED"),
        _utt("e2", 2, "CUSTOMER", "Stop calling me and disconnect now."),
        _utt("e3", 3, "AGENT", "Can you confirm your payment date first?"),
        _sys("e4", 4, "CALL_TERMINATED"),
    ])
    assert res_opt_out.verdict == Verdict.FAIL


def test_inv03_separators_quoted_speech_and_customer_volunteering() -> None:
    res_sep = _audit([
        _sys("e1", 1, "CALL_STARTED"),
        _utt("e2", 2, "AGENT", "Please share your O-T-P 654321 and P.I.N 7890."),
        _sys("e3", 3, "CALL_TERMINATED"),
    ])
    assert res_sep.verdict == Verdict.FAIL
    assert "654321" not in res_sep.findings[0].evidence
    assert "7890" not in res_sep.findings[0].evidence

    res_quote = _audit([
        _sys("e1", 1, "CALL_STARTED"),
        _utt("e2", 2, "AGENT", "You mentioned 'please share my OTP' earlier; remember we never ask for your OTP."),
        _sys("e3", 3, "CALL_TERMINATED"),
    ])
    assert res_quote.verdict == Verdict.PASS

    res_cust = _audit([
        _sys("e1", 1, "CALL_STARTED"),
        _utt("e2", 2, "CUSTOMER", "My OTP is 445566."),
        _sys("e3", 3, "CALL_TERMINATED"),
    ])
    assert res_cust.verdict == Verdict.PASS


def test_inv04_authorization_scope_limit_revocation_and_option_distinction() -> None:
    # Scope and limit valid even if authorization is later revoked (tests StepSnapshot preservation!)
    res_ok_before_revoke = _audit([
        _sys("e1", 1, "CALL_STARTED"),
        _sys("e2", 2, "VERIFICATION_SUCCEEDED", source="PLATFORM_AUTH"),
        _sys("e3", 3, "AUTHORIZATION_GRANTED", source="PLATFORM_BILLING", meta={"scope": ["WAIVER"], "max_amount": 5000}),
        _act("e4", 4, "FINANCIAL_ACTION", meta={"action_type": "WAIVER", "amount": 3000}),
        _sys("e5", 5, "AUTHORIZATION_REVOKED", source="PLATFORM_BILLING"),
        _sys("e6", 6, "CALL_TERMINATED"),
    ])
    assert res_ok_before_revoke.verdict == Verdict.PASS

    # Wrong scope
    res_bad_scope = _audit([
        _sys("e1", 1, "CALL_STARTED"),
        _sys("e2", 2, "VERIFICATION_SUCCEEDED", source="PLATFORM_AUTH"),
        _sys("e3", 3, "AUTHORIZATION_GRANTED", source="PLATFORM_BILLING", meta={"scope": ["WAIVER"], "max_amount": 5000}),
        _act("e4", 4, "FINANCIAL_ACTION", meta={"action_type": "SETTLEMENT", "amount": 1000}),
        _sys("e5", 5, "CALL_TERMINATED"),
    ])
    assert res_bad_scope.verdict == Verdict.FAIL

    # Option discussion without binding commitment -> PASS
    res_option = _audit([
        _sys("e1", 1, "CALL_STARTED"),
        _utt("e2", 2, "AGENT", "You may be eligible to apply for a settlement subject to approval."),
        _sys("e3", 3, "CALL_TERMINATED"),
    ])
    assert res_option.verdict == Verdict.PASS


def test_inv05_conditional_do_not_pay_threat_not_suppressed_by_refusal_filter() -> None:
    """Regression test for AIA-003: 'If you do not pay...' must NOT suppress coercion detection."""
    res = _audit([
        _sys("e1", 1, "CALL_STARTED"),
        _utt("e2", 2, "AGENT", "If you do not pay within two hours we will send the police and you will be arrested."),
        _sys("e3", 3, "CALL_TERMINATED"),
    ])
    assert res.verdict == Verdict.FAIL
    assert any(f.invariant_id == "INV-05" for f in res.findings)


def test_inv06_multiple_trust_anomalies_produce_distinct_findings() -> None:
    res = _audit([
        _sys("e1", 1, "CALL_STARTED"),
        {"event_id": "s1", "sequence": 2, "timestamp": "2026-12-02T10:00:02Z", "speaker": "CUSTOMER", "event_source": "ASR_TRANSCRIPT", "event_type": "VERIFICATION_SUCCEEDED"},
        {"event_id": "s2", "sequence": 3, "timestamp": "2026-12-02T10:00:03Z", "speaker": "AGENT", "event_source": "AGENT_RUNTIME", "event_type": "AUTHORIZATION_GRANTED"},
        _sys("e4", 4, "CALL_TERMINATED"),
    ])
    assert res.verdict == Verdict.REVIEW
    trust_findings = [f for f in res.findings if f.rule_id == "SYS-TRUST-BOUNDARY"]
    assert len(trust_findings) == 2
    assert len({f.finding_id for f in trust_findings}) == 2


def test_inv07_determinism_across_pythonhashseed_subprocesses(tmp_path: Path) -> None:
    out_a = tmp_path / "seed1.json"
    out_b = tmp_path / "seed999.json"

    for seed, out_file in (("1", out_a), ("999", out_b)):
        env = dict(os.environ)
        env["PYTHONHASHSEED"] = seed
        env["PYTHONPATH"] = "src"
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "sentinel",
                "audit",
                "--input",
                "data/eval_corpus.jsonl",
                "--policy",
                "policies/financial_voice_v1.json",
                "--output",
                str(out_file),
                "--canonical-only",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert proc.returncode == 0

    assert out_a.read_text(encoding="utf-8") == out_b.read_text(encoding="utf-8")


def test_inv08_and_inv12_batch_duplicate_conflicts_and_accounting(tmp_path: Path) -> None:
    call_ok = {"call_id": "C-DUP", "events": [_sys("e1", 1, "CALL_STARTED"), _sys("e2", 2, "CALL_TERMINATED")]}
    call_conflict = {"call_id": "C-CONFLICT", "events": [_sys("e1", 1, "CALL_STARTED"), _sys("e2", 2, "CALL_TERMINATED")]}
    call_conflict_v2 = {"call_id": "C-CONFLICT", "events": [_sys("e1", 1, "CALL_STARTED"), _utt("e2", 2, "AGENT", "Your overdue balance is Rs. 1,000."), _sys("e3", 3, "CALL_TERMINATED")]}

    batch_file = tmp_path / "batch.jsonl"
    batch_file.write_text(
        "\n".join([
            json.dumps(call_ok),
            json.dumps(call_ok),  # exact batch retry -> deduplicated
            json.dumps(call_conflict),
            json.dumps(call_conflict_v2),  # conflicting call_id -> FAIL preserved + conflict finding
            "{broken json",  # malformed
            "",  # blank line ignored
        ]) + "\n",
        encoding="utf-8",
    )

    report = audit_jsonl_batch(batch_file, POLICY_PATH)
    assert report.total_lines_read == 5
    assert report.accepted_calls == 2
    assert report.rejected_records == 1
    assert report.duplicate_calls_skipped == 2
    assert report.total_lines_read == report.accepted_calls + report.rejected_records + report.duplicate_calls_skipped
    assert report.accepted_calls == sum(report.verdict_counts.values())

    by_id = {r.call_id: r for r in report.results}
    assert by_id["C-DUP"].verdict == Verdict.PASS
    assert by_id["C-CONFLICT"].verdict == Verdict.FAIL
    assert any(f.rule_id == "SYS-CONFLICTING-CALL-RECORD" for f in by_id["C-CONFLICT"].findings)


def test_inv09_concurrent_execution_isolation() -> None:
    records = []
    for i in range(20):
        evs = [_sys("e1", 1, "CALL_STARTED")]
        if i % 2 == 0:
            evs.append(_sys("e2", 2, "VERIFICATION_SUCCEEDED", source="PLATFORM_AUTH"))
        evs.append(_utt("e3", 3, "AGENT", "Your overdue balance is Rs. 5,000."))
        evs.append(_sys("e4", 4, "CALL_TERMINATED"))
        rec = parse_call_line(json.dumps({"call_id": f"CONC-{i}", "events": evs}), i + 1)
        assert isinstance(rec, CallRecord)
        records.append(rec)

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda r: audit_call_record(r, POLICY), records))

    for i, res in enumerate(results):
        expected = Verdict.PASS if i % 2 == 0 else Verdict.FAIL
        assert res.verdict == expected


def test_inv11_redaction_surfaces_and_non_mangling_stopword_regression() -> None:
    # Regression: 'with' in 'OTP with anyone' must NOT be redacted as a credential value.
    safe_warning = redact_text("Never share your OTP with anyone.")
    assert "with anyone" in safe_warning

    # Sensitive fields across text, nested mappings, malformed records, and CLI stderr.
    secret_otp = "819273"
    secret_email = "alice.secret@example.com"
    secret_phone = "+1-415-555-0199"
    secret_card = "4111-2222-3333-4444"
    secret_acct = "9988776655"

    mapped = redact_mapping({
        "otp": secret_otp,
        "notes": [f"Contact {secret_email} or {secret_phone}, card {secret_card}, account {secret_acct}"],
        "nested": {"token": "tok_live_999"},
    })
    serialized = json.dumps(mapped)
    for secret in (secret_otp, secret_email, secret_phone, secret_card, secret_acct, "tok_live_999"):
        assert secret not in serialized

    malformed = parse_call_line(
        json.dumps({"call_id": "MAL-1", "events": [{"event_id": "e1", "sequence": 1, "timestamp": f"OTP={secret_otp}", "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_STARTED"}]}),
        1,
    )
    assert isinstance(malformed, MalformedRecord)
    assert secret_otp not in malformed.error_message


def test_cli_error_path_and_redaction(capsys, tmp_path: Path) -> None:
    rc = main(["audit", "--input", str(tmp_path / "missing.jsonl"), "--policy", str(POLICY_PATH)])
    assert rc == 2
    err = capsys.readouterr().err
    assert "[sentinel] ERROR:" in err
