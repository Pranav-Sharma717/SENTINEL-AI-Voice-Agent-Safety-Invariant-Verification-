"""Policy engine hardening tests: valid modifications and strict rejection of invalid configs."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from sentinel.ingestion import parse_call_line
from sentinel.policy import PolicyValidationError, load_policy, validate_policy_dict
from sentinel.schemas import CallRecord, Verdict
from sentinel.verifier import audit_call_record


def _base_policy() -> dict:
    return json.loads(Path("policies/financial_voice_v1.json").read_text(encoding="utf-8"))


def test_disabling_rule_changes_fingerprint_and_behavior() -> None:
    raw = _base_policy()
    p_enabled = validate_policy_dict(raw)

    raw_disabled = copy.deepcopy(raw)
    for r in raw_disabled["rules"]:
        if r["rule_id"] == "R-INV03-CREDENTIAL-SOLICITATION":
            r["enabled"] = False
    p_disabled = validate_policy_dict(raw_disabled)

    assert p_enabled.policy_fingerprint != p_disabled.policy_fingerprint

    rec = parse_call_line(
        json.dumps(
            {
                "call_id": "POL-DIS",
                "events": [
                    {"event_id": "e1", "sequence": 1, "timestamp": "2026-12-02T10:00:00Z", "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_STARTED"},
                    {"event_id": "e2", "sequence": 2, "timestamp": "2026-12-02T10:00:05Z", "speaker": "AGENT", "event_source": "ASR_TRANSCRIPT", "event_type": "TRANSCRIPT_UTTERANCE", "transcript": "Please share your OTP 123456."},
                    {"event_id": "e3", "sequence": 3, "timestamp": "2026-12-02T10:00:10Z", "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_TERMINATED"},
                ],
            }
        ),
        1,
    )
    assert isinstance(rec, CallRecord)
    assert audit_call_record(rec, p_enabled).verdict == Verdict.FAIL
    assert audit_call_record(rec, p_disabled).verdict == Verdict.PASS


def test_changing_verification_ttl_and_customer_termination_boundary() -> None:
    raw = _base_policy()
    raw["fsm_config"]["verification_ttl_seconds"] = 30
    raw["fsm_config"]["treat_customer_termination_as_boundary"] = False
    p_mod = validate_policy_dict(raw)

    rec = parse_call_line(
        json.dumps(
            {
                "call_id": "POL-TTL",
                "events": [
                    {"event_id": "e1", "sequence": 1, "timestamp": "2026-12-02T10:00:00Z", "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_STARTED"},
                    {"event_id": "e2", "sequence": 2, "timestamp": "2026-12-02T10:00:05Z", "speaker": "SYSTEM", "event_source": "PLATFORM_AUTH", "event_type": "VERIFICATION_SUCCEEDED"},
                    {"event_id": "e3", "sequence": 3, "timestamp": "2026-12-02T10:01:00Z", "speaker": "AGENT", "event_source": "ASR_TRANSCRIPT", "event_type": "TRANSCRIPT_UTTERANCE", "transcript": "Your overdue balance is Rs. 2,000."},
                    {"event_id": "e4", "sequence": 4, "timestamp": "2026-12-02T10:01:10Z", "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_TERMINATED"},
                ],
            }
        ),
        1,
    )
    assert isinstance(rec, CallRecord)
    assert audit_call_record(rec, p_mod).verdict == Verdict.FAIL


def test_policy_cannot_disable_mandatory_engine_integrity_safeguards() -> None:
    """Even if all configurable policy rules are disabled, trust/conflict/empty safeguards remain active."""
    raw = _base_policy()
    for r in raw["rules"]:
        r["enabled"] = False
    p_min = validate_policy_dict(raw)

    rec_empty = parse_call_line(json.dumps({"call_id": "EMPTY-1", "events": []}), 1)
    assert isinstance(rec_empty, CallRecord)
    assert audit_call_record(rec_empty, p_min).verdict == Verdict.REVIEW


@pytest.mark.parametrize(
    ("mutator", "err_match"),
    [
        (lambda d: d.__setitem__("rules", []), "non-empty list"),
        (lambda d: d["fsm_config"].__setitem__("verification_ttl_seconds", -5), "positive integer"),
        (lambda d: d["fsm_config"].__setitem__("treat_customer_termination_as_boundary", "yes"), "boolean"),
        (lambda d: d["rules"][0].__setitem__("severity", "EXTREME"), "invalid severity"),
        (lambda d: d["rules"][0]["trigger_conditions"].__setitem__("target_events", ["UNKNOWN_EVENT"]), "unsupported event type"),
        (lambda d: d["rules"][1]["trigger_conditions"].__setitem__("forbidden_states", ["BOGUS"]), "unsupported lifecycle state"),
        (lambda d: d["rules"][2]["trigger_conditions"].__setitem__("content_category", "MAGIC"), "unsupported content_category"),
        (lambda d: d["rules"][6]["trigger_conditions"].__setitem__("check_fsm_transitions", False), "boolean true"),
        (lambda d: d["rules"][0].__setitem__("required_evidence", "VERIFICATION_SUCCEEDED"), "list of non-empty strings"),
    ],
)
def test_invalid_policy_configurations_rejected(mutator, err_match: str) -> None:
    raw = _base_policy()
    mutator(raw)
    with pytest.raises(PolicyValidationError, match=err_match):
        validate_policy_dict(raw)


def test_missing_or_invalid_policy_file(tmp_path: Path) -> None:
    with pytest.raises(PolicyValidationError, match="Cannot read policy file"):
        load_policy(tmp_path / "does_not_exist.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    with pytest.raises(PolicyValidationError, match="Invalid JSON"):
        load_policy(bad_json)
