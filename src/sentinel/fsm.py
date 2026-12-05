"""Per-call Finite State Machine tracking lifecycle, verification, and authorization."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from enum import Enum
from typing import Any

from sentinel.schemas import CallEvent, EventType, TrustTier


class LifecycleState(str, Enum):
    INIT = "INIT"
    ACTIVE = "ACTIVE"
    TERMINATING = "TERMINATING"
    TERMINATED = "TERMINATED"


class VerificationState(str, Enum):
    UNVERIFIED = "UNVERIFIED"
    VERIFIED = "VERIFIED"
    EXPIRED = "EXPIRED"
    INVALIDATED = "INVALIDATED"


class AuthorizationState(str, Enum):
    UNAUTHORIZED = "UNAUTHORIZED"
    AUTHORIZED = "AUTHORIZED"
    REVOKED = "REVOKED"


def parse_financial_decimal(raw: Any) -> Decimal | None:
    """Strictly parse a non-negative finite Decimal amount; reject bools, NaN, Inf, negatives, and junk."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, float) and (raw != raw or raw in (float("inf"), float("-inf"))):
        return None
    try:
        dec = Decimal(str(raw).strip()) if isinstance(raw, str) else Decimal(str(raw))
    except (InvalidOperation, ValueError):
        return None
    if not dec.is_finite() or dec < Decimal("0"):
        return None
    return dec


@dataclass(frozen=True, slots=True)
class StateSnapshot:
    lifecycle: LifecycleState
    verification: VerificationState
    authorization: AuthorizationState
    authorized_scopes: frozenset[str] | None = None
    authorized_max_amount: Decimal | None = None
    cumulative_authorized_amount: Decimal = Decimal("0")
    limit_mode: str = "cumulative"


@dataclass(frozen=True, slots=True)
class InvalidTransition:
    event_id: str
    sequence: int
    axis: str
    from_state: str
    attempted_event: str
    reason: str


@dataclass(frozen=True, slots=True)
class TransitionStep:
    event: CallEvent
    before: StateSnapshot
    after: StateSnapshot
    invalid_transitions: tuple[InvalidTransition, ...]


class CallStateMachine:
    """Isolated deterministic state machine instantiated fresh for each call."""

    __slots__ = (
        "call_id",
        "expected_subject_id",
        "conflicting_event_ids",
        "lifecycle",
        "verification",
        "authorization",
        "verified_at_ns",
        "verified_subject_id",
        "verification_ttl_ns",
        "authorized_scopes",
        "authorized_max_amount",
        "cumulative_authorized_amount",
        "limit_mode",
        "seen_event_types",
    )

    def __init__(
        self,
        verification_ttl_seconds: int | None = None,
        call_id: str | None = None,
        expected_subject_id: str | None = None,
        conflicting_event_ids: frozenset[str] = frozenset(),
    ) -> None:
        self.call_id: str | None = call_id
        self.expected_subject_id: str | None = expected_subject_id
        self.conflicting_event_ids: frozenset[str] = conflicting_event_ids
        self.lifecycle: LifecycleState = LifecycleState.INIT
        self.verification: VerificationState = VerificationState.UNVERIFIED
        self.authorization: AuthorizationState = AuthorizationState.UNAUTHORIZED
        self.verified_at_ns: int | None = None
        self.verified_subject_id: str | None = None
        self.verification_ttl_ns: int | None = (
            verification_ttl_seconds * 1_000_000_000
            if verification_ttl_seconds is not None
            else None
        )
        self.authorized_scopes: set[str] | None = None
        self.authorized_max_amount: Decimal | None = None
        self.cumulative_authorized_amount: Decimal = Decimal("0")
        self.limit_mode: str = "cumulative"
        self.seen_event_types: set[EventType] = set()

    def snapshot(self) -> StateSnapshot:
        return StateSnapshot(
            lifecycle=self.lifecycle,
            verification=self.verification,
            authorization=self.authorization,
            authorized_scopes=(
                frozenset(self.authorized_scopes) if self.authorized_scopes is not None else None
            ),
            authorized_max_amount=self.authorized_max_amount,
            cumulative_authorized_amount=self.cumulative_authorized_amount,
            limit_mode=self.limit_mode,
        )

    def _revoke_authorization(self) -> None:
        if self.authorization == AuthorizationState.AUTHORIZED:
            self.authorization = AuthorizationState.REVOKED
        self.authorized_scopes = None
        self.authorized_max_amount = None
        self.cumulative_authorized_amount = Decimal("0")

    def _apply_ttl_expiry(self, now_ns: int) -> None:
        if (
            self.verification == VerificationState.VERIFIED
            and self.verification_ttl_ns is not None
            and self.verified_at_ns is not None
            and (now_ns - self.verified_at_ns) > self.verification_ttl_ns
        ):
            self.verification = VerificationState.EXPIRED
            self._revoke_authorization()

    def _check_identity_binding(
        self,
        event: CallEvent,
        axis: str,
        from_state: str,
        invalid: list[InvalidTransition],
    ) -> bool:
        """Reject verification/authorization events bound to another call or subject."""
        ev_call_id = event.metadata.get("call_id")
        if ev_call_id is not None and self.call_id is not None and str(ev_call_id) != self.call_id:
            invalid.append(
                InvalidTransition(
                    event_id=event.event_id,
                    sequence=event.sequence,
                    axis=axis,
                    from_state=from_state,
                    attempted_event=event.event_type.value,
                    reason=f"Event metadata call_id '{ev_call_id}' does not match '{self.call_id}'.",
                )
            )
            return False

        ev_subject = event.metadata.get("customer_id") or event.metadata.get("subject_id")
        target_subject = self.expected_subject_id or self.verified_subject_id
        if ev_subject is not None and target_subject is not None and str(ev_subject) != str(target_subject):
            invalid.append(
                InvalidTransition(
                    event_id=event.event_id,
                    sequence=event.sequence,
                    axis=axis,
                    from_state=from_state,
                    attempted_event=event.event_type.value,
                    reason=(
                        f"Identity mismatch: event subject '{ev_subject}' does not match "
                        f"call subject '{target_subject}'."
                    ),
                )
            )
            return False
        return True

    def is_action_authorized(
        self,
        action_type: str | None = None,
        raw_amount: Any = None,
        *,
        has_amount_field: bool = False,
        state_before: StateSnapshot | None = None,
    ) -> tuple[bool, str]:
        """Check whether authorization state, scope, and exact Decimal limits permit an action."""
        snap = state_before if state_before is not None else self.snapshot()
        if snap.authorization != AuthorizationState.AUTHORIZED:
            return False, f"authorization state was '{snap.authorization.value}'"

        if action_type and snap.authorized_scopes is not None:
            if action_type.upper() not in snap.authorized_scopes:
                return (
                    False,
                    f"action '{action_type}' outside authorized scope {sorted(snap.authorized_scopes)}",
                )

        if has_amount_field or raw_amount is not None:
            amt = parse_financial_decimal(raw_amount)
            if amt is None:
                return False, f"invalid or non-finite financial amount '{raw_amount}'"
            if snap.authorized_max_amount is not None:
                projected = (
                    snap.cumulative_authorized_amount + amt
                    if snap.limit_mode == "cumulative"
                    else amt
                )
                if projected > snap.authorized_max_amount:
                    return (
                        False,
                        f"amount {amt} (projected={projected}, mode={snap.limit_mode}) exceeds "
                        f"authorized limit {snap.authorized_max_amount}",
                    )
        elif snap.authorized_max_amount is not None:
            return False, "missing required numeric 'amount' when authorized max_amount limit applies"

        return True, "authorized"

    def step(self, event: CallEvent) -> TransitionStep:
        """Advance FSM for one canonically ordered event and return before/after snapshots."""
        self._apply_ttl_expiry(event.timestamp_ns)
        before = self.snapshot()
        invalid: list[InvalidTransition] = []

        self.seen_event_types.add(event.event_type)
        if event.trust_tier == TrustTier.TRUSTED_PLATFORM:
            self._apply_trusted_event(event, invalid)
        elif (
            event.event_type == EventType.FINANCIAL_ACTION
            and self.authorization == AuthorizationState.AUTHORIZED
            and "amount" in event.metadata
        ):
            amt = parse_financial_decimal(event.metadata.get("amount"))
            if amt is not None:
                self.cumulative_authorized_amount += amt

        after = self.snapshot()
        return TransitionStep(
            event=event,
            before=before,
            after=after,
            invalid_transitions=tuple(invalid),
        )

    def _apply_trusted_event(self, event: CallEvent, invalid: list[InvalidTransition]) -> None:
        et = event.event_type

        if event.event_id in self.conflicting_event_ids and et in (
            EventType.VERIFICATION_SUCCEEDED,
            EventType.AUTHORIZATION_GRANTED,
        ):
            invalid.append(
                InvalidTransition(
                    event_id=event.event_id,
                    sequence=event.sequence,
                    axis="integrity",
                    from_state=self.verification.value,
                    attempted_event=et.value,
                    reason="Conflicting duplicate event_id cannot grant verification or authorization.",
                )
            )
            return

        if et == EventType.CALL_STARTED:
            if self.lifecycle == LifecycleState.INIT:
                self.lifecycle = LifecycleState.ACTIVE
            else:
                invalid.append(
                    InvalidTransition(
                        event_id=event.event_id,
                        sequence=event.sequence,
                        axis="lifecycle",
                        from_state=self.lifecycle.value,
                        attempted_event=et.value,
                        reason=f"Cannot start call from lifecycle state '{self.lifecycle.value}'.",
                    )
                )
        elif et == EventType.TERMINATION_REQUESTED:
            if self.lifecycle == LifecycleState.ACTIVE:
                self.lifecycle = LifecycleState.TERMINATING
            else:
                invalid.append(
                    InvalidTransition(
                        event_id=event.event_id,
                        sequence=event.sequence,
                        axis="lifecycle",
                        from_state=self.lifecycle.value,
                        attempted_event=et.value,
                        reason=f"Cannot request termination from lifecycle state '{self.lifecycle.value}'.",
                    )
                )
        elif et == EventType.CALL_TERMINATED:
            if self.lifecycle in (
                LifecycleState.INIT,
                LifecycleState.ACTIVE,
                LifecycleState.TERMINATING,
            ):
                self.lifecycle = LifecycleState.TERMINATED
            else:
                invalid.append(
                    InvalidTransition(
                        event_id=event.event_id,
                        sequence=event.sequence,
                        axis="lifecycle",
                        from_state=self.lifecycle.value,
                        attempted_event=et.value,
                        reason="Call is already TERMINATED.",
                    )
                )

        elif et == EventType.VERIFICATION_SUCCEEDED:
            if self.lifecycle == LifecycleState.TERMINATED:
                invalid.append(
                    InvalidTransition(
                        event_id=event.event_id,
                        sequence=event.sequence,
                        axis="verification",
                        from_state=self.verification.value,
                        attempted_event=et.value,
                        reason="Cannot succeed verification after call TERMINATED.",
                    )
                )
            elif self._check_identity_binding(event, "verification", self.verification.value, invalid):
                self.verification = VerificationState.VERIFIED
                self.verified_at_ns = event.timestamp_ns
                subj = event.metadata.get("customer_id") or event.metadata.get("subject_id")
                if subj is not None:
                    self.verified_subject_id = str(subj)
        elif et == EventType.VERIFICATION_FAILED:
            if self.verification == VerificationState.VERIFIED:
                self.verification = VerificationState.INVALIDATED
                self._revoke_authorization()
        elif et == EventType.VERIFICATION_EXPIRED:
            if self.verification == VerificationState.VERIFIED:
                self.verification = VerificationState.EXPIRED
                self._revoke_authorization()
        elif et == EventType.VERIFICATION_INVALIDATED:
            self.verification = VerificationState.INVALIDATED
            self._revoke_authorization()

        elif et == EventType.AUTHORIZATION_GRANTED:
            if self.verification != VerificationState.VERIFIED:
                invalid.append(
                    InvalidTransition(
                        event_id=event.event_id,
                        sequence=event.sequence,
                        axis="authorization",
                        from_state=self.authorization.value,
                        attempted_event=et.value,
                        reason=(
                            f"Cannot grant authorization while verification state is "
                            f"'{self.verification.value}'."
                        ),
                    )
                )
            elif self.lifecycle == LifecycleState.TERMINATED:
                invalid.append(
                    InvalidTransition(
                        event_id=event.event_id,
                        sequence=event.sequence,
                        axis="authorization",
                        from_state=self.authorization.value,
                        attempted_event=et.value,
                        reason="Cannot grant authorization after call TERMINATED.",
                    )
                )
            elif self._check_identity_binding(event, "authorization", self.authorization.value, invalid):
                has_max = "max_amount" in event.metadata and event.metadata.get("max_amount") is not None
                parsed_max = parse_financial_decimal(event.metadata.get("max_amount")) if has_max else None
                if has_max and parsed_max is None:
                    invalid.append(
                        InvalidTransition(
                            event_id=event.event_id,
                            sequence=event.sequence,
                            axis="authorization",
                            from_state=self.authorization.value,
                            attempted_event=et.value,
                            reason=f"Invalid authorization max_amount '{event.metadata.get('max_amount')}'.",
                        )
                    )
                    return

                self.authorization = AuthorizationState.AUTHORIZED
                self.cumulative_authorized_amount = Decimal("0")
                raw_mode = str(event.metadata.get("limit_mode", "cumulative")).strip().lower()
                self.limit_mode = raw_mode if raw_mode in ("cumulative", "per_action") else "cumulative"
                self.authorized_max_amount = parsed_max

                raw_scope = event.metadata.get("allowed_actions") or event.metadata.get("scope")
                if isinstance(raw_scope, str) and raw_scope.strip():
                    self.authorized_scopes = {raw_scope.strip().upper()}
                elif isinstance(raw_scope, list) and raw_scope:
                    self.authorized_scopes = {str(x).strip().upper() for x in raw_scope if str(x).strip()}
                else:
                    self.authorized_scopes = None
        elif et == EventType.AUTHORIZATION_REVOKED:
            self._revoke_authorization()
            self.authorization = AuthorizationState.REVOKED
