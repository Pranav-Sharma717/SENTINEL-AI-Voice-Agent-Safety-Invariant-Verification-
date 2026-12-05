"""Tests for policy-as-code validation and loading."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.policy import PolicyValidationError, load_policy, validate_policy_dict


def _base_policy() -> dict:
    return {
        "policy_id": "test-policy",
        "version": "1.0.0",
        "description": "Test policy",
        "rules": [
            {
                "rule_id": "R1",
                "invariant_id": "INV-01",
                "description": "Require verification before disclosure",
                "operator": "REQUIRES_PRIOR_EVENT",
                "trigger_conditions": {
                    "target_events": ["SENSITIVE_DISCLOSURE"],
                    "required_prior_state": "VERIFIED",
                },
                "severity": "CRITICAL",
                "verdict_on_violation": "FAIL",
                "enabled": True,
                "required_evidence": ["VERIFICATION_SUCCEEDED"],
            }
        ],
    }


def test_load_sample_policy_succeeds() -> None:
    policy = load_policy(Path("policies/financial_voice_v1.json"))
    assert policy.policy_id == "financial-voice-safety-demo"
    assert policy.version == "1.0.0"
    assert len(policy.enabled_rules()) == 7
    assert len(policy.policy_fingerprint) == 64


def test_rejects_unsupported_operator() -> None:
    raw = _base_policy()
    raw["rules"][0]["operator"] = "EVAL_PYTHON"
    with pytest.raises(PolicyValidationError, match="unsupported operator"):
        validate_policy_dict(raw)


def test_rejects_arbitrary_expression_keys() -> None:
    raw = _base_policy()
    raw["rules"][0]["trigger_conditions"]["expr"] = "1 == 1"
    with pytest.raises(PolicyValidationError, match="forbidden"):
        validate_policy_dict(raw)


def test_rejects_duplicate_rule_ids() -> None:
    raw = _base_policy()
    raw["rules"].append(dict(raw["rules"][0]))
    with pytest.raises(PolicyValidationError, match="Duplicate rule_id"):
        validate_policy_dict(raw)


def test_rejects_pass_verdict_on_violation() -> None:
    raw = _base_policy()
    raw["rules"][0]["verdict_on_violation"] = "PASS"
    with pytest.raises(PolicyValidationError, match="PASS"):
        validate_policy_dict(raw)
