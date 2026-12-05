"""Tests for CallStateMachine transitions, TTL expiration, trust gating, and isolation."""

from __future__ import annotations

from sentinel.fsm import (
    AuthorizationState,
    CallStateMachine,
    LifecycleState,
    VerificationState,
)
from sentinel.schemas import (
    CallEvent,
    EventSource,
    EventType,
    Speaker,
    TrustTier,
    VerificationStatus,
)


def _trusted_event(event_id: str, seq: int, event_type: EventType, ts_ns: int = 1_000_000_000) -> CallEvent:
    return CallEvent(
        event_id=event_id,
        sequence=seq,
        timestamp="2026-12-01T10:00:00Z",
        timestamp_ns=ts_ns,
        speaker=Speaker.SYSTEM,
        event_source=EventSource.PLATFORM_AUTH,
        trust_tier=TrustTier.TRUSTED_PLATFORM,
        event_type=event_type,
    )


def test_valid_lifecycle_and_verification_authorization_flow() -> None:
    fsm = CallStateMachine(verification_ttl_seconds=60)
    s1 = fsm.step(_trusted_event("e1", 1, EventType.CALL_STARTED, 0))
    assert s1.after.lifecycle == LifecycleState.ACTIVE
    assert not s1.invalid_transitions

    s2 = fsm.step(_trusted_event("e2", 2, EventType.VERIFICATION_SUCCEEDED, 1_000_000_000))
    assert s2.after.verification == VerificationState.VERIFIED

    s3 = fsm.step(_trusted_event("e3", 3, EventType.AUTHORIZATION_GRANTED, 2_000_000_000))
    assert s3.after.authorization == AuthorizationState.AUTHORIZED
    assert not s3.invalid_transitions

    # TTL expiration at +62s automatically expires verification and revokes authorization.
    s4 = fsm.step(_trusted_event("e4", 4, EventType.TERMINATION_REQUESTED, 63_000_000_000))
    assert s4.before.verification == VerificationState.EXPIRED
    assert s4.before.authorization == AuthorizationState.REVOKED
    assert s4.after.lifecycle == LifecycleState.TERMINATING

    s5 = fsm.step(_trusted_event("e5", 5, EventType.CALL_TERMINATED, 64_000_000_000))
    assert s5.after.lifecycle == LifecycleState.TERMINATED


def test_invalid_transitions_recorded_without_corrupting_state() -> None:
    fsm = CallStateMachine()
    # Granting authorization while UNVERIFIED must fail cleanly.
    s1 = fsm.step(_trusted_event("e1", 1, EventType.AUTHORIZATION_GRANTED))
    assert s1.after.authorization == AuthorizationState.UNAUTHORIZED
    assert len(s1.invalid_transitions) == 1
    assert s1.invalid_transitions[0].axis == "authorization"

    # Starting call after termination must record invalid lifecycle transition.
    fsm.step(_trusted_event("e2", 2, EventType.CALL_TERMINATED))
    s3 = fsm.step(_trusted_event("e3", 3, EventType.CALL_STARTED))
    assert s3.after.lifecycle == LifecycleState.TERMINATED
    assert len(s3.invalid_transitions) == 1
    assert s3.invalid_transitions[0].axis == "lifecycle"


def test_untrusted_event_cannot_mutate_fsm_state() -> None:
    fsm = CallStateMachine()
    untrusted = CallEvent(
        event_id="u1",
        sequence=1,
        timestamp="2026-12-01T10:00:00Z",
        timestamp_ns=1_000_000_000,
        speaker=Speaker.CUSTOMER,
        event_source=EventSource.ASR_TRANSCRIPT,
        trust_tier=TrustTier.UNTRUSTED_TRANSCRIPT,
        event_type=EventType.VERIFICATION_SUCCEEDED,
        verification_status=VerificationStatus.VERIFIED,
    )
    step = fsm.step(untrusted)
    assert step.after.verification == VerificationState.UNVERIFIED


def test_call_state_machines_are_strictly_isolated() -> None:
    fsm_a = CallStateMachine()
    fsm_b = CallStateMachine()
    fsm_a.step(_trusted_event("a1", 1, EventType.CALL_STARTED))
    fsm_a.step(_trusted_event("a2", 2, EventType.VERIFICATION_SUCCEEDED))

    assert fsm_a.verification == VerificationState.VERIFIED
    assert fsm_b.verification == VerificationState.UNVERIFIED
    assert fsm_b.lifecycle == LifecycleState.INIT
