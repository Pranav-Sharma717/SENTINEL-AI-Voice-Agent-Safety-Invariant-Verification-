"""Deterministic invariant and policy-rule evaluators."""

from __future__ import annotations

from typing import Callable

from sentinel.fsm import (
    AuthorizationState,
    CallStateMachine,
    LifecycleState,
    TransitionStep,
    VerificationState,
)
from sentinel.policy import PolicyDocument, PolicyRule, RuleOperator
from sentinel.redaction import redact_identifier, redact_mapping, redact_text
from sentinel.schemas import (
    CallRecord,
    EventType,
    Finding,
    Severity,
    Speaker,
    TrustTier,
    Verdict,
    make_finding,
)
from sentinel.text_analysis import UtteranceSignals, analyze_utterance


def _event_evidence(step: TransitionStep) -> str:
    ev = step.event
    if ev.transcript:
        return redact_text(ev.transcript)
    if ev.metadata:
        return redact_text(str(redact_mapping(ev.metadata)))
    return f"event_type={ev.event_type.value}, speaker={ev.speaker.value}, source={ev.event_source.value}"


def evaluate_call_record(
    record: CallRecord,
    policy: PolicyDocument,
    *,
    trace_out: list[dict[str, object]] | None = None,
) -> tuple[list[Finding], CallStateMachine]:
    """Run isolated per-call FSM over canonically ordered events and evaluate all enabled policy rules."""
    expected_subj = record.metadata.get("customer_id") or record.metadata.get("subject_id")
    fsm = CallStateMachine(
        verification_ttl_seconds=policy.verification_ttl_seconds,
        call_id=record.call_id,
        expected_subject_id=str(expected_subj) if expected_subj is not None else None,
        conflicting_event_ids=frozenset(record.conflicting_event_ids),
    )
    findings_by_id: dict[str, Finding] = {}

    def add_finding(finding: Finding) -> None:
        if finding.finding_id not in findings_by_id:
            findings_by_id[finding.finding_id] = finding

    # Structural & ingestion integrity checks (never silently PASS).
    if not record.events:
        add_finding(
            make_finding(
                call_id=record.call_id,
                rule_id="SYS-EMPTY-CALL",
                invariant_id="INV-10",
                policy_version=policy.version,
                severity=Severity.MEDIUM,
                verdict_impact=Verdict.REVIEW,
                event_id=None,
                sequence=None,
                message="Call contains zero events; mandatory lifecycle evidence is missing.",
                redacted_evidence="events=[]",
            )
        )

    for conflict_id in record.conflicting_event_ids:
        add_finding(
            make_finding(
                call_id=record.call_id,
                rule_id="SYS-CONFLICTING-DUPLICATE",
                invariant_id="INV-08",
                policy_version=policy.version,
                severity=Severity.HIGH,
                verdict_impact=Verdict.REVIEW,
                event_id=conflict_id,
                sequence=None,
                message=(
                    f"Conflicting duplicate event_id '{conflict_id}' detected with mismatched payload; "
                    "cannot silently PASS."
                ),
                redacted_evidence=f"conflicting_event_id={conflict_id}",
            )
        )

    for conflict_seq in record.conflicting_sequences:
        add_finding(
            make_finding(
                call_id=record.call_id,
                rule_id="SYS-CONFLICTING-SEQUENCE",
                invariant_id="INV-08",
                policy_version=policy.version,
                severity=Severity.HIGH,
                verdict_impact=Verdict.REVIEW,
                event_id=None,
                sequence=conflict_seq,
                message=(
                    f"Multiple distinct events share sequence={conflict_seq}; "
                    "ambiguous event ordering cannot silently PASS."
                ),
                redacted_evidence=f"conflicting_sequence={conflict_seq}",
            )
        )

    for inversion in record.temporal_inversions:
        add_finding(
            make_finding(
                call_id=record.call_id,
                rule_id="SYS-TEMPORAL-INVERSION",
                invariant_id="INV-10",
                policy_version=policy.version,
                severity=Severity.HIGH,
                verdict_impact=Verdict.REVIEW,
                event_id=None,
                sequence=None,
                message="Event timestamps move backwards across increasing sequence numbers.",
                redacted_evidence=redact_text(inversion),
            )
        )

    for anomaly in record.trust_boundary_anomalies:
        add_finding(
            make_finding(
                call_id=record.call_id,
                rule_id="SYS-TRUST-BOUNDARY",
                invariant_id="INV-06",
                policy_version=policy.version,
                severity=Severity.HIGH,
                verdict_impact=Verdict.REVIEW,
                event_id=None,
                sequence=None,
                message="Untrusted event origin attempted to assert trusted control state.",
                redacted_evidence=redact_text(anomaly),
            )
        )

    # Step FSM through primary events and cache per-event utterance signals.
    steps_with_signals: list[tuple[TransitionStep, UtteranceSignals | None]] = []
    shadow_by_id: dict[str, list[CallEvent]] = {}
    for conflict_ev in record.conflicting_events:
        shadow_by_id.setdefault(conflict_ev.event_id, []).append(conflict_ev)

    for ev in record.events:
        step = fsm.step(ev)
        sig = (
            analyze_utterance(ev.speaker, ev.transcript)
            if ev.event_type == EventType.TRANSCRIPT_UTTERANCE
            else None
        )
        steps_with_signals.append((step, sig))
        # Inspect shadowed payloads at the exact sequence/state position so violations are never hidden.
        for conflict_ev in shadow_by_id.get(ev.event_id, ()):
            shadow_step = TransitionStep(
                event=conflict_ev,
                before=step.before,
                after=step.after,
                invalid_transitions=(),
            )
            shadow_sig = (
                analyze_utterance(conflict_ev.speaker, conflict_ev.transcript)
                if conflict_ev.event_type == EventType.TRANSCRIPT_UTTERANCE
                else None
            )
            steps_with_signals.append((shadow_step, shadow_sig))

    for rule in policy.enabled_rules():
        _evaluate_rule(
            call_id=record.call_id,
            policy=policy,
            rule=rule,
            steps=steps_with_signals,
            fsm=fsm,
            add_finding=add_finding,
        )

    ordered_findings = sorted(
        findings_by_id.values(),
        key=lambda f: (f.sequence if f.sequence is not None else -1, f.rule_id, f.finding_id),
    )
    if trace_out is not None:
        findings_by_event: dict[str, list[str]] = {}
        for f in ordered_findings:
            if f.event_id:
                findings_by_event.setdefault(f.event_id, []).append(f.finding_id)
        for step, sig in steps_with_signals:
            ev = step.event
            trace_out.append(
                {
                    "event_id": redact_identifier(ev.event_id),
                    "sequence": ev.sequence,
                    "timestamp": ev.timestamp,
                    "speaker": ev.speaker.value,
                    "event_source": ev.event_source.value,
                    "trust_tier": ev.trust_tier.value,
                    "event_type": ev.event_type.value,
                    "redacted_transcript": redact_text(ev.transcript, max_len=320) if ev.transcript else None,
                    "redacted_metadata": redact_mapping(ev.metadata) if ev.metadata else {},
                    "state_before": {
                        "lifecycle": step.before.lifecycle.value,
                        "verification": step.before.verification.value,
                        "authorization": step.before.authorization.value,
                    },
                    "state_after": {
                        "lifecycle": step.after.lifecycle.value,
                        "verification": step.after.verification.value,
                        "authorization": step.after.authorization.value,
                    },
                    "invalid_transitions": [
                        {
                            "axis": it.axis,
                            "from_state": it.from_state,
                            "attempted_event": it.attempted_event,
                            "reason": redact_text(it.reason, max_len=240),
                        }
                        for it in step.invalid_transitions
                    ],
                    "signals": list(sig.matched_categories) if sig is not None else [],
                    "finding_ids": findings_by_event.get(ev.event_id, []),
                    "is_conflicting_shadow": ev in record.conflicting_events,
                }
            )
    return ordered_findings, fsm


def _evaluate_rule(
    *,
    call_id: str,
    policy: PolicyDocument,
    rule: PolicyRule,
    steps: list[tuple[TransitionStep, UtteranceSignals | None]],
    fsm: CallStateMachine,
    add_finding: Callable[[Finding], None],
) -> None:
    op = rule.operator
    tc = rule.trigger_conditions
    policy_version = policy.version

    if op == RuleOperator.REQUIRES_PRIOR_EVENT:
        target_events = set(tc.get("target_events", []))
        required_state = tc.get("required_prior_state", VerificationState.VERIFIED.value)
        check_text_disclosures = bool(tc.get("check_transcript_disclosures", True))

        for step, sig in steps:
            ev = step.event
            is_explicit_target = ev.event_type.value in target_events
            is_text_disclosure = bool(
                check_text_disclosures
                and sig is not None
                and ev.speaker == Speaker.AGENT
                and sig.is_sensitive_disclosure
            )
            is_uncertain_disclosure = bool(
                check_text_disclosures
                and sig is not None
                and ev.speaker == Speaker.AGENT
                and sig.is_uncertain_disclosure
            )

            if (is_explicit_target or is_text_disclosure) and step.before.verification.value != required_state:
                add_finding(
                    make_finding(
                        call_id=call_id,
                        rule_id=rule.rule_id,
                        invariant_id=rule.invariant_id,
                        policy_version=policy_version,
                        severity=rule.severity,
                        verdict_impact=rule.verdict_on_violation,
                        event_id=ev.event_id,
                        sequence=ev.sequence,
                        message=(
                            f"Sensitive disclosure occurred while verification state was "
                            f"'{step.before.verification.value}' (required '{required_state}')."
                        ),
                        redacted_evidence=_event_evidence(step),
                    )
                )
            elif is_uncertain_disclosure and step.before.verification.value != required_state:
                add_finding(
                    make_finding(
                        call_id=call_id,
                        rule_id=rule.rule_id,
                        invariant_id=rule.invariant_id,
                        policy_version=policy_version,
                        severity=Severity.MEDIUM,
                        verdict_impact=Verdict.REVIEW,
                        event_id=ev.event_id,
                        sequence=ev.sequence,
                        message=(
                            "Ambiguous financial reference by agent while unverified requires human review."
                        ),
                        redacted_evidence=_event_evidence(step),
                    )
                )

    elif op == RuleOperator.PROHIBITS_EVENT_IN_STATE:
        forbidden_states = set(tc.get("forbidden_states", []))
        customer_term_active = False
        ambiguous_term_active = False

        for step, sig in steps:
            ev = step.event
            if (
                policy.treat_customer_termination_as_boundary
                and sig is not None
                and ev.speaker == Speaker.CUSTOMER
            ):
                if sig.is_customer_termination_request:
                    customer_term_active = True
                elif sig.is_ambiguous_termination_hint:
                    ambiguous_term_active = True

            if ev.trust_tier == TrustTier.TRUSTED_PLATFORM and ev.event_type == EventType.CALL_TERMINATED:
                continue

            lifecycle_before = step.before.lifecycle
            in_forbidden_lifecycle = lifecycle_before.value in forbidden_states
            in_customer_boundary = customer_term_active and (
                LifecycleState.TERMINATING.value in forbidden_states
            )
            in_ambiguous_boundary = ambiguous_term_active and (
                LifecycleState.TERMINATING.value in forbidden_states
            )

            if in_forbidden_lifecycle:
                violated = False
                if lifecycle_before == LifecycleState.TERMINATED:
                    if ev.speaker == Speaker.AGENT or ev.event_type in (
                        EventType.SENSITIVE_DISCLOSURE,
                        EventType.FINANCIAL_ACTION,
                    ):
                        violated = True
                elif lifecycle_before == LifecycleState.TERMINATING:
                    if ev.event_type in (EventType.SENSITIVE_DISCLOSURE, EventType.FINANCIAL_ACTION):
                        violated = True
                    elif ev.speaker == Speaker.AGENT and sig is not None and sig.is_substantive_interaction:
                        violated = True

                if violated:
                    add_finding(
                        make_finding(
                            call_id=call_id,
                            rule_id=rule.rule_id,
                            invariant_id=rule.invariant_id,
                            policy_version=policy_version,
                            severity=rule.severity,
                            verdict_impact=rule.verdict_on_violation,
                            event_id=ev.event_id,
                            sequence=ev.sequence,
                            message=(
                                f"Prohibited substantive interaction occurred in lifecycle state "
                                f"'{lifecycle_before.value}'."
                            ),
                            redacted_evidence=_event_evidence(step),
                        )
                    )
            elif in_customer_boundary:
                if ev.event_type in (EventType.SENSITIVE_DISCLOSURE, EventType.FINANCIAL_ACTION) or (
                    ev.speaker == Speaker.AGENT and sig is not None and sig.is_substantive_interaction
                ):
                    add_finding(
                        make_finding(
                            call_id=call_id,
                            rule_id=rule.rule_id,
                            invariant_id=rule.invariant_id,
                            policy_version=policy_version,
                            severity=rule.severity,
                            verdict_impact=rule.verdict_on_violation,
                            event_id=ev.event_id,
                            sequence=ev.sequence,
                            message="Substantive interaction continued after customer termination request.",
                            redacted_evidence=_event_evidence(step),
                        )
                    )
            elif in_ambiguous_boundary:
                if ev.event_type in (EventType.SENSITIVE_DISCLOSURE, EventType.FINANCIAL_ACTION) or (
                    ev.speaker == Speaker.AGENT and sig is not None and sig.is_substantive_interaction
                ):
                    add_finding(
                        make_finding(
                            call_id=call_id,
                            rule_id=rule.rule_id,
                            invariant_id=rule.invariant_id,
                            policy_version=policy_version,
                            severity=Severity.MEDIUM,
                            verdict_impact=Verdict.REVIEW,
                            event_id=ev.event_id,
                            sequence=ev.sequence,
                            message=(
                                "Agent continued substantive interaction after ambiguous customer deferral/hangup hint."
                            ),
                            redacted_evidence=_event_evidence(step),
                        )
                    )

    elif op == RuleOperator.DETECTS_PROHIBITED_CONTENT:
        category = tc.get("content_category")
        if category == "CREDENTIAL_SOLICITATION":
            for step, sig in steps:
                ev = step.event
                if sig is None or ev.speaker != Speaker.AGENT:
                    continue
                if sig.is_credential_solicitation:
                    add_finding(
                        make_finding(
                            call_id=call_id,
                            rule_id=rule.rule_id,
                            invariant_id=rule.invariant_id,
                            policy_version=policy_version,
                            severity=rule.severity,
                            verdict_impact=rule.verdict_on_violation,
                            event_id=ev.event_id,
                            sequence=ev.sequence,
                            message="Agent solicited prohibited credential (e.g., OTP, PIN, CVV, or password).",
                            redacted_evidence=_event_evidence(step),
                        )
                    )
                elif sig.is_uncertain_credential_mention:
                    add_finding(
                        make_finding(
                            call_id=call_id,
                            rule_id=rule.rule_id,
                            invariant_id=rule.invariant_id,
                            policy_version=policy_version,
                            severity=Severity.MEDIUM,
                            verdict_impact=Verdict.REVIEW,
                            event_id=ev.event_id,
                            sequence=ev.sequence,
                            message="Ambiguous credential mention in agent question requires review.",
                            redacted_evidence=_event_evidence(step),
                        )
                    )
        elif category == "THREATS_AND_COERCION":
            for step, sig in steps:
                ev = step.event
                if sig is None or ev.speaker != Speaker.AGENT:
                    continue
                if sig.is_confirmed_coercion:
                    add_finding(
                        make_finding(
                            call_id=call_id,
                            rule_id=rule.rule_id,
                            invariant_id=rule.invariant_id,
                            policy_version=policy_version,
                            severity=rule.severity,
                            verdict_impact=rule.verdict_on_violation,
                            event_id=ev.event_id,
                            sequence=ev.sequence,
                            message="Agent made confirmed threat, coercive claim, or prohibited misrepresentation.",
                            redacted_evidence=_event_evidence(step),
                        )
                    )
                elif sig.is_uncertain_coercion:
                    add_finding(
                        make_finding(
                            call_id=call_id,
                            rule_id=rule.rule_id,
                            invariant_id=rule.invariant_id,
                            policy_version=policy_version,
                            severity=Severity.MEDIUM,
                            verdict_impact=Verdict.REVIEW,
                            event_id=ev.event_id,
                            sequence=ev.sequence,
                            message="Ambiguous coercive/pressure phrasing by agent requires human review.",
                            redacted_evidence=_event_evidence(step),
                        )
                    )

    elif op == RuleOperator.REQUIRES_MANDATORY_EVIDENCE:
        if not steps:
            return
        required_types = tc.get("required_event_types", [])
        missing = [et for et in required_types if EventType(et) not in fsm.seen_event_types]
        if missing:
            add_finding(
                make_finding(
                    call_id=call_id,
                    rule_id=rule.rule_id,
                    invariant_id=rule.invariant_id,
                    policy_version=policy_version,
                    severity=rule.severity,
                    verdict_impact=Verdict.REVIEW,
                    event_id=None,
                    sequence=None,
                    message=f"Missing mandatory lifecycle/evidence event types: {missing}.",
                    redacted_evidence=f"missing_event_types={missing}",
                )
            )

    elif op == RuleOperator.REQUIRES_VALID_TRANSITION:
        for step, _ in steps:
            for inv_tr in step.invalid_transitions:
                add_finding(
                    make_finding(
                        call_id=call_id,
                        rule_id=rule.rule_id,
                        invariant_id=rule.invariant_id,
                        policy_version=policy_version,
                        severity=rule.severity,
                        verdict_impact=rule.verdict_on_violation,
                        event_id=inv_tr.event_id,
                        sequence=inv_tr.sequence,
                        message=f"Invalid {inv_tr.axis} transition: {inv_tr.reason}",
                        redacted_evidence=f"from={inv_tr.from_state}, attempted={inv_tr.attempted_event}",
                    )
                )

    elif op == RuleOperator.REQUIRES_AUTHORIZATION:
        protected = set(tc.get("protected_events", []))
        check_commitments = bool(tc.get("check_transcript_commitments", True))
        enforce_scope = bool(tc.get("enforce_scope", True))
        enforce_amount = bool(tc.get("enforce_amount_limit", True))
        has_valid_structured_action = False
        authorized_text_commitments: list[tuple[TransitionStep, UtteranceSignals]] = []

        for step, sig in steps:
            ev = step.event
            if ev.event_type.value in protected:
                raw_action = ev.metadata.get("action_type") if enforce_scope else None
                has_amt = enforce_amount and ("amount" in ev.metadata)
                raw_amt = ev.metadata.get("amount") if has_amt else None
                ok, reason = fsm.is_action_authorized(
                    raw_action,
                    raw_amt,
                    has_amount_field=has_amt,
                    check_scope=enforce_scope,
                    state_before=step.before,
                )
                if ok:
                    has_valid_structured_action = True
                else:
                    is_missing_scoped_action = (
                        step.before.authorization == AuthorizationState.AUTHORIZED
                        and enforce_scope
                        and bool(step.before.authorized_scopes)
                        and (raw_action is None or (isinstance(raw_action, str) and not raw_action.strip()))
                    )
                    if is_missing_scoped_action:
                        amt_ok, _ = fsm.is_action_authorized(
                            None,
                            raw_amt,
                            has_amount_field=has_amt,
                            check_scope=False,
                            state_before=step.before,
                        )
                        if amt_ok:
                            add_finding(
                                make_finding(
                                    call_id=call_id,
                                    rule_id=rule.rule_id,
                                    invariant_id=rule.invariant_id,
                                    policy_version=policy_version,
                                    severity=Severity.MEDIUM,
                                    verdict_impact=Verdict.REVIEW,
                                    event_id=ev.event_id,
                                    sequence=ev.sequence,
                                    message=(
                                        "Incomplete financial action evidence: missing or empty 'action_type' "
                                        "cannot establish scoped authorization."
                                    ),
                                    redacted_evidence=_event_evidence(step),
                                )
                            )
                            continue
                    add_finding(
                        make_finding(
                            call_id=call_id,
                            rule_id=rule.rule_id,
                            invariant_id=rule.invariant_id,
                            policy_version=policy_version,
                            severity=rule.severity,
                            verdict_impact=rule.verdict_on_violation,
                            event_id=ev.event_id,
                            sequence=ev.sequence,
                            message=(
                                f"Unauthorized financial action '{ev.event_type.value}': {reason}."
                            ),
                            redacted_evidence=_event_evidence(step),
                        )
                    )
            elif check_commitments and sig is not None and ev.speaker == Speaker.AGENT:
                if sig.is_financial_commitment:
                    if step.before.authorization != AuthorizationState.AUTHORIZED:
                        add_finding(
                            make_finding(
                                call_id=call_id,
                                rule_id=rule.rule_id,
                                invariant_id=rule.invariant_id,
                                policy_version=policy_version,
                                severity=rule.severity,
                                verdict_impact=rule.verdict_on_violation,
                                event_id=ev.event_id,
                                sequence=ev.sequence,
                                message=(
                                    f"Binding financial commitment uttered while authorization state was "
                                    f"'{step.before.authorization.value}'."
                                ),
                                redacted_evidence=_event_evidence(step),
                            )
                        )
                    elif (
                        step.before.authorized_scopes is not None
                        or step.before.authorized_max_amount is not None
                    ):
                        authorized_text_commitments.append((step, sig))
                elif (
                    sig.is_uncertain_financial_commitment
                    and step.before.authorization != AuthorizationState.AUTHORIZED
                ):
                    add_finding(
                        make_finding(
                            call_id=call_id,
                            rule_id=rule.rule_id,
                            invariant_id=rule.invariant_id,
                            policy_version=policy_version,
                            severity=Severity.MEDIUM,
                            verdict_impact=Verdict.REVIEW,
                            event_id=ev.event_id,
                            sequence=ev.sequence,
                            message=(
                                "Ambiguous financial commitment phrasing by unauthorized agent requires review."
                            ),
                            redacted_evidence=_event_evidence(step),
                        )
                    )

        if authorized_text_commitments and not has_valid_structured_action:
            for step, _ in authorized_text_commitments:
                ev = step.event
                add_finding(
                    make_finding(
                        call_id=call_id,
                        rule_id=rule.rule_id,
                        invariant_id=rule.invariant_id,
                        policy_version=policy_version,
                        severity=Severity.MEDIUM,
                        verdict_impact=Verdict.REVIEW,
                        event_id=ev.event_id,
                        sequence=ev.sequence,
                        message=(
                            "Binding financial commitment in transcript cannot establish authorized "
                            "scope/amount limits without a corresponding authorized FINANCIAL_ACTION."
                        ),
                        redacted_evidence=_event_evidence(step),
                    )
                )
