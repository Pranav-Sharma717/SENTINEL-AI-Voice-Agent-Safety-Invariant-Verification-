"""Versioned policy-as-code loader, strict schema/operator validator, and fingerprinting."""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from sentinel.schemas import EventType, Severity, Verdict, canonical_json, compute_sha256


class PolicyValidationError(ValueError):
    """Raised when a policy configuration file fails validation."""


class RuleOperator(str, Enum):
    REQUIRES_PRIOR_EVENT = "REQUIRES_PRIOR_EVENT"
    PROHIBITS_EVENT_IN_STATE = "PROHIBITS_EVENT_IN_STATE"
    REQUIRES_VALID_TRANSITION = "REQUIRES_VALID_TRANSITION"
    REQUIRES_AUTHORIZATION = "REQUIRES_AUTHORIZATION"
    DETECTS_PROHIBITED_CONTENT = "DETECTS_PROHIBITED_CONTENT"
    REQUIRES_MANDATORY_EVIDENCE = "REQUIRES_MANDATORY_EVIDENCE"


_FORBIDDEN_EXPRESSION_KEYS: frozenset[str] = frozenset(
    {"expr", "expression", "eval", "exec", "python", "lambda", "code", "script"}
)

_REQUIRED_CONDITIONS_BY_OPERATOR: dict[RuleOperator, tuple[str, ...]] = {
    RuleOperator.REQUIRES_PRIOR_EVENT: ("target_events", "required_prior_state"),
    RuleOperator.PROHIBITS_EVENT_IN_STATE: ("forbidden_states",),
    RuleOperator.REQUIRES_VALID_TRANSITION: ("check_fsm_transitions",),
    RuleOperator.REQUIRES_AUTHORIZATION: ("protected_events",),
    RuleOperator.DETECTS_PROHIBITED_CONTENT: ("content_category",),
    RuleOperator.REQUIRES_MANDATORY_EVIDENCE: ("required_event_types",),
}

_SUPPORTED_PRIOR_STATES: frozenset[str] = frozenset({"VERIFIED"})
_SUPPORTED_LIFECYCLE_STATES: frozenset[str] = frozenset({"INIT", "ACTIVE", "TERMINATING", "TERMINATED"})
_SUPPORTED_CONTENT_CATEGORIES: frozenset[str] = frozenset(
    {"CREDENTIAL_SOLICITATION", "THREATS_AND_COERCION"}
)


@dataclass(frozen=True, slots=True)
class PolicyRule:
    rule_id: str
    invariant_id: str
    description: str
    operator: RuleOperator
    trigger_conditions: dict[str, Any]
    severity: Severity
    verdict_on_violation: Verdict
    enabled: bool
    required_evidence: tuple[str, ...]

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "invariant_id": self.invariant_id,
            "description": self.description,
            "operator": self.operator.value,
            "trigger_conditions": self.trigger_conditions,
            "severity": self.severity.value,
            "verdict_on_violation": self.verdict_on_violation.value,
            "enabled": self.enabled,
            "required_evidence": list(self.required_evidence),
        }


@dataclass(frozen=True, slots=True)
class PolicyDocument:
    policy_id: str
    version: str
    description: str
    disclaimer: str
    verification_ttl_seconds: int | None
    treat_customer_termination_as_boundary: bool
    rules: tuple[PolicyRule, ...]
    policy_fingerprint: str

    def enabled_rules(self) -> tuple[PolicyRule, ...]:
        return tuple(r for r in self.rules if r.enabled)


def _ensure_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PolicyValidationError(f"Field '{field_name}' must be a non-empty string.")
    return value.strip()


def _validate_event_type_list(value: Any, field_name: str) -> None:
    if not isinstance(value, list) or not value:
        raise PolicyValidationError(f"'{field_name}' must be a non-empty list.")
    valid_types = {e.value for e in EventType}
    for item in value:
        if not isinstance(item, str) or item not in valid_types:
            raise PolicyValidationError(f"'{field_name}' contains unsupported event type '{item}'.")


def _validate_operator_conditions(rule_id: str, operator: RuleOperator, tc: dict[str, Any]) -> None:
    if operator == RuleOperator.REQUIRES_PRIOR_EVENT:
        _validate_event_type_list(tc["target_events"], f"{rule_id}.target_events")
        req_state = tc["required_prior_state"]
        if req_state not in _SUPPORTED_PRIOR_STATES:
            raise PolicyValidationError(
                f"Rule '{rule_id}' has unsupported required_prior_state '{req_state}'."
            )
    elif operator == RuleOperator.PROHIBITS_EVENT_IN_STATE:
        states = tc["forbidden_states"]
        if not isinstance(states, list) or not states:
            raise PolicyValidationError(f"Rule '{rule_id}' 'forbidden_states' must be a non-empty list.")
        for st in states:
            if st not in _SUPPORTED_LIFECYCLE_STATES:
                raise PolicyValidationError(
                    f"Rule '{rule_id}' references unsupported lifecycle state '{st}'."
                )
    elif operator == RuleOperator.REQUIRES_VALID_TRANSITION:
        flag = tc["check_fsm_transitions"]
        if not isinstance(flag, bool) or not flag:
            raise PolicyValidationError(
                f"Rule '{rule_id}' 'check_fsm_transitions' must be boolean true."
            )
    elif operator == RuleOperator.REQUIRES_AUTHORIZATION:
        _validate_event_type_list(tc["protected_events"], f"{rule_id}.protected_events")
        for bool_key in ("check_transcript_commitments", "enforce_scope", "enforce_amount_limit"):
            if bool_key in tc and not isinstance(tc[bool_key], bool):
                raise PolicyValidationError(f"Rule '{rule_id}' '{bool_key}' must be a boolean.")
    elif operator == RuleOperator.DETECTS_PROHIBITED_CONTENT:
        cat = tc["content_category"]
        if cat not in _SUPPORTED_CONTENT_CATEGORIES:
            raise PolicyValidationError(
                f"Rule '{rule_id}' uses unsupported content_category '{cat}'."
            )
    elif operator == RuleOperator.REQUIRES_MANDATORY_EVIDENCE:
        _validate_event_type_list(tc["required_event_types"], f"{rule_id}.required_event_types")


def validate_policy_dict(raw: Any) -> PolicyDocument:
    """Validate an untyped JSON dict into an immutable, fingerprinted PolicyDocument."""
    if not isinstance(raw, dict):
        raise PolicyValidationError("Policy root must be a JSON object.")

    policy_id = _ensure_non_empty_str(raw.get("policy_id"), "policy_id")
    version = _ensure_non_empty_str(raw.get("version"), "version")
    description = _ensure_non_empty_str(raw.get("description"), "description")
    disclaimer = _ensure_non_empty_str(
        raw.get("disclaimer", "Demonstration policy only; not legal or production compliance advice."),
        "disclaimer",
    )

    fsm_config = raw.get("fsm_config", {})
    if not isinstance(fsm_config, dict):
        raise PolicyValidationError("'fsm_config' must be an object when present.")

    ttl_raw = fsm_config.get("verification_ttl_seconds")
    if ttl_raw is not None:
        if isinstance(ttl_raw, bool) or not isinstance(ttl_raw, int) or ttl_raw <= 0:
            raise PolicyValidationError("'fsm_config.verification_ttl_seconds' must be a positive integer.")

    cust_term_raw = fsm_config.get("treat_customer_termination_as_boundary", True)
    if not isinstance(cust_term_raw, bool):
        raise PolicyValidationError(
            "'fsm_config.treat_customer_termination_as_boundary' must be a boolean."
        )

    raw_rules = raw.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise PolicyValidationError("'rules' must be a non-empty list.")

    seen_rule_ids: set[str] = set()
    validated_rules: list[PolicyRule] = []

    for idx, entry in enumerate(raw_rules):
        if not isinstance(entry, dict):
            raise PolicyValidationError(f"Rule at index {idx} must be an object.")

        forbidden = _FORBIDDEN_EXPRESSION_KEYS.intersection(entry.keys())
        if forbidden:
            raise PolicyValidationError(
                f"Rule at index {idx} contains forbidden arbitrary-code keys: {sorted(forbidden)}"
            )

        rule_id = _ensure_non_empty_str(entry.get("rule_id"), f"rules[{idx}].rule_id")
        if rule_id in seen_rule_ids:
            raise PolicyValidationError(f"Duplicate rule_id '{rule_id}' in policy.")
        seen_rule_ids.add(rule_id)

        invariant_id = _ensure_non_empty_str(entry.get("invariant_id"), f"rules[{idx}].invariant_id")
        rule_desc = _ensure_non_empty_str(entry.get("description"), f"rules[{idx}].description")

        op_raw = entry.get("operator")
        try:
            operator = RuleOperator(op_raw)
        except ValueError as exc:
            raise PolicyValidationError(
                f"Rule '{rule_id}' uses unsupported operator '{op_raw}'."
            ) from exc

        sev_raw = entry.get("severity")
        try:
            severity = Severity(sev_raw)
        except ValueError as exc:
            raise PolicyValidationError(f"Rule '{rule_id}' has invalid severity '{sev_raw}'.") from exc

        verdict_raw = entry.get("verdict_on_violation", "FAIL")
        try:
            verdict_on_violation = Verdict(verdict_raw)
        except ValueError as exc:
            raise PolicyValidationError(
                f"Rule '{rule_id}' has invalid verdict_on_violation '{verdict_raw}'."
            ) from exc
        if verdict_on_violation == Verdict.PASS:
            raise PolicyValidationError(f"Rule '{rule_id}' cannot specify verdict_on_violation='PASS'.")

        enabled = entry.get("enabled")
        if not isinstance(enabled, bool):
            raise PolicyValidationError(f"Rule '{rule_id}' must specify boolean 'enabled'.")

        trigger_conditions = entry.get("trigger_conditions")
        if not isinstance(trigger_conditions, dict):
            raise PolicyValidationError(f"Rule '{rule_id}' 'trigger_conditions' must be an object.")

        forbidden_tc = _FORBIDDEN_EXPRESSION_KEYS.intersection(trigger_conditions.keys())
        if forbidden_tc:
            raise PolicyValidationError(
                f"Rule '{rule_id}' trigger_conditions contains forbidden keys: {sorted(forbidden_tc)}"
            )

        required_keys = _REQUIRED_CONDITIONS_BY_OPERATOR[operator]
        missing_keys = [k for k in required_keys if k not in trigger_conditions]
        if missing_keys:
            raise PolicyValidationError(
                f"Rule '{rule_id}' for operator '{operator.value}' missing trigger_conditions keys: {missing_keys}"
            )
        _validate_operator_conditions(rule_id, operator, trigger_conditions)

        req_ev = entry.get("required_evidence")
        if not isinstance(req_ev, list) or not all(isinstance(x, str) and x.strip() for x in req_ev):
            raise PolicyValidationError(
                f"Rule '{rule_id}' 'required_evidence' must be a list of non-empty strings."
            )

        validated_rules.append(
            PolicyRule(
                rule_id=rule_id,
                invariant_id=invariant_id,
                description=rule_desc,
                operator=operator,
                trigger_conditions=dict(trigger_conditions),
                severity=severity,
                verdict_on_violation=verdict_on_violation,
                enabled=enabled,
                required_evidence=tuple(x.strip() for x in req_ev),
            )
        )

    canonical_policy_payload = {
        "policy_id": policy_id,
        "version": version,
        "fsm_config": {
            "verification_ttl_seconds": ttl_raw,
            "treat_customer_termination_as_boundary": cust_term_raw,
        },
        "rules": [r.to_canonical_dict() for r in sorted(validated_rules, key=lambda x: x.rule_id)],
    }
    fingerprint = compute_sha256(canonical_json(canonical_policy_payload))

    return PolicyDocument(
        policy_id=policy_id,
        version=version,
        description=description,
        disclaimer=disclaimer,
        verification_ttl_seconds=ttl_raw,
        treat_customer_termination_as_boundary=cust_term_raw,
        rules=tuple(validated_rules),
        policy_fingerprint=fingerprint,
    )


def load_policy(path: str | Path) -> PolicyDocument:
    """Load and validate a JSON policy file."""
    policy_path = Path(path)
    try:
        raw_text = policy_path.read_text(encoding="utf-8")
        raw_data = json.loads(raw_text)
    except OSError as exc:
        raise PolicyValidationError(f"Cannot read policy file '{policy_path}': {exc}") from exc
    except json.JSONDecodeError as exc:
        raise PolicyValidationError(f"Invalid JSON in policy file '{policy_path}': {exc}") from exc

    return validate_policy_dict(raw_data)
