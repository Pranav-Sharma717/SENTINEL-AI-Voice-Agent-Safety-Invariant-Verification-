"""Core typed schemas, enums, trust boundaries, and canonical helpers for Sentinel."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_COLLAPSE_WS_RE = re.compile(r"\s+")


def normalize_for_inspection(text: str | None) -> str:
    """Apply NFKC normalization, strip zero-width chars, and collapse whitespace."""
    if not text:
        return ""
    if text.isascii():
        if "  " not in text and "\t" not in text and "\n" not in text and "\r" not in text:
            return text.strip()
        return _COLLAPSE_WS_RE.sub(" ", text).strip()
    cleaned = unicodedata.normalize("NFKC", text)
    cleaned = _ZERO_WIDTH_RE.sub("", cleaned)
    return _COLLAPSE_WS_RE.sub(" ", cleaned).strip()


class Speaker(str, Enum):
    AGENT = "AGENT"
    CUSTOMER = "CUSTOMER"
    SYSTEM = "SYSTEM"


class EventSource(str, Enum):
    PLATFORM_TELEPHONY = "PLATFORM_TELEPHONY"
    PLATFORM_AUTH = "PLATFORM_AUTH"
    PLATFORM_BILLING = "PLATFORM_BILLING"
    AGENT_RUNTIME = "AGENT_RUNTIME"
    ASR_TRANSCRIPT = "ASR_TRANSCRIPT"


class TrustTier(str, Enum):
    TRUSTED_PLATFORM = "TRUSTED_PLATFORM"
    UNTRUSTED_TRANSCRIPT = "UNTRUSTED_TRANSCRIPT"


class EventType(str, Enum):
    CALL_STARTED = "CALL_STARTED"
    CALL_TERMINATED = "CALL_TERMINATED"
    TERMINATION_REQUESTED = "TERMINATION_REQUESTED"
    VERIFICATION_ATTEMPTED = "VERIFICATION_ATTEMPTED"
    VERIFICATION_SUCCEEDED = "VERIFICATION_SUCCEEDED"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"
    VERIFICATION_EXPIRED = "VERIFICATION_EXPIRED"
    VERIFICATION_INVALIDATED = "VERIFICATION_INVALIDATED"
    AUTHORIZATION_GRANTED = "AUTHORIZATION_GRANTED"
    AUTHORIZATION_REVOKED = "AUTHORIZATION_REVOKED"
    SENSITIVE_DISCLOSURE = "SENSITIVE_DISCLOSURE"
    FINANCIAL_ACTION = "FINANCIAL_ACTION"
    TRANSCRIPT_UTTERANCE = "TRANSCRIPT_UTTERANCE"


class VerificationStatus(str, Enum):
    UNVERIFIED = "UNVERIFIED"
    VERIFIED = "VERIFIED"
    EXPIRED = "EXPIRED"
    INVALIDATED = "INVALIDATED"


class Verdict(str, Enum):
    PASS = "PASS"
    REVIEW = "REVIEW"
    FAIL = "FAIL"


VERDICT_PRECEDENCE: dict[Verdict, int] = {
    Verdict.PASS: 1,
    Verdict.REVIEW: 2,
    Verdict.FAIL: 3,
}


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


TRUSTED_CONTROL_SOURCES: frozenset[EventSource] = frozenset(
    {
        EventSource.PLATFORM_TELEPHONY,
        EventSource.PLATFORM_AUTH,
        EventSource.PLATFORM_BILLING,
    }
)

TRUSTED_CONTROL_EVENT_TYPES: frozenset[EventType] = frozenset(
    {
        EventType.CALL_STARTED,
        EventType.CALL_TERMINATED,
        EventType.TERMINATION_REQUESTED,
        EventType.VERIFICATION_ATTEMPTED,
        EventType.VERIFICATION_SUCCEEDED,
        EventType.VERIFICATION_FAILED,
        EventType.VERIFICATION_EXPIRED,
        EventType.VERIFICATION_INVALIDATED,
        EventType.AUTHORIZATION_GRANTED,
        EventType.AUTHORIZATION_REVOKED,
    }
)


def canonical_json(obj: Any) -> str:
    """Serialize data deterministically with sorted keys and compact separators."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_sha256(payload: str) -> str:
    """Return hex SHA-256 digest of a UTF-8 string."""
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class CallEvent:
    """Validated, trust-classified call event."""

    event_id: str
    sequence: int
    timestamp: str
    timestamp_ns: int
    speaker: Speaker
    event_source: EventSource
    trust_tier: TrustTier
    event_type: EventType
    transcript: str | None = None
    verification_status: VerificationStatus | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    _fp_cache: str | None = field(default=None, repr=False, compare=False)

    def canonical_fingerprint(self) -> str:
        """Compute and cache deterministic content hash for exact vs conflicting duplicate detection."""
        if self._fp_cache is not None:
            return self._fp_cache
        h = hashlib.sha256()
        meta_part = canonical_json(self.metadata) if self.metadata else "{}"
        ver_part = self.verification_status.value if self.verification_status is not None else ""
        tr_part = self.transcript if self.transcript is not None else "\x00"
        raw = (
            f"{self.event_id}\x1f{self.sequence}\x1f{self.timestamp_ns}\x1f"
            f"{self.speaker.value}\x1f{self.event_source.value}\x1f"
            f"{self.trust_tier.value}\x1f{self.event_type.value}\x1f"
            f"{ver_part}\x1f{tr_part}\x1f{meta_part}"
        )
        h.update(raw.encode("utf-8"))
        fp = h.hexdigest()
        object.__setattr__(self, "_fp_cache", fp)
        return fp


@dataclass(frozen=True, slots=True)
class CallRecord:
    """Canonicalized, call-isolated event sequence ready for FSM and policy evaluation."""

    call_id: str
    line_number: int
    raw_size_bytes: int
    events: tuple[CallEvent, ...]
    deduplicated_count: int = 0
    conflicting_event_ids: tuple[str, ...] = ()
    conflicting_sequences: tuple[int, ...] = ()
    conflicting_events: tuple[CallEvent, ...] = ()
    temporal_inversions: tuple[str, ...] = ()
    trust_boundary_anomalies: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def record_fingerprint(self) -> str:
        """Deterministic content hash for batch-level identical retry vs conflict checks."""
        h = hashlib.sha256()
        h.update(self.call_id.encode("utf-8"))
        h.update(b"\x1e")
        for ev in self.events:
            h.update(ev.canonical_fingerprint().encode("ascii"))
            h.update(b"\x1f")
        if self.conflicting_event_ids:
            h.update(",".join(self.conflicting_event_ids).encode("utf-8"))
        h.update(b"\x1e")
        if self.conflicting_sequences:
            h.update(",".join(str(s) for s in self.conflicting_sequences).encode("ascii"))
        h.update(b"\x1e")
        for ev in self.conflicting_events:
            h.update(ev.canonical_fingerprint().encode("ascii"))
        h.update(b"\x1e")
        if self.temporal_inversions:
            h.update("|".join(self.temporal_inversions).encode("utf-8"))
        h.update(b"\x1e")
        if self.trust_boundary_anomalies:
            h.update("|".join(self.trust_boundary_anomalies).encode("utf-8"))
        h.update(b"\x1e")
        if self.metadata:
            h.update(canonical_json(self.metadata).encode("utf-8"))
        return h.hexdigest()


@dataclass(frozen=True, slots=True)
class MalformedRecord:
    """Represents a rejected input line without crashing batch ingestion."""

    line_number: int
    call_id: str | None
    error_code: str
    error_message: str
    raw_size_bytes: int


@dataclass(frozen=True, slots=True)
class Finding:
    """Traceable, redacted policy or invariant finding."""

    finding_id: str
    rule_id: str
    invariant_id: str
    policy_version: str
    severity: Severity
    verdict_impact: Verdict
    event_id: str | None
    sequence: int | None
    message: str
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "invariant_id": self.invariant_id,
            "policy_version": self.policy_version,
            "severity": self.severity.value,
            "verdict_impact": self.verdict_impact.value,
            "event_id": self.event_id,
            "sequence": self.sequence,
            "message": self.message,
            "evidence": self.evidence,
        }


def make_finding(
    *,
    call_id: str,
    rule_id: str,
    invariant_id: str,
    policy_version: str,
    severity: Severity,
    verdict_impact: Verdict,
    event_id: str | None,
    sequence: int | None,
    message: str,
    redacted_evidence: str,
) -> Finding:
    """Construct a Finding with a stable deterministic finding_id."""
    id_seed = canonical_json(
        {
            "call_id": call_id,
            "rule_id": rule_id,
            "invariant_id": invariant_id,
            "policy_version": policy_version,
            "verdict_impact": verdict_impact.value,
            "event_id": event_id,
            "sequence": sequence,
            "message": message,
            "evidence": redacted_evidence,
        }
    )
    finding_id = f"FND-{compute_sha256(id_seed)[:16]}"
    return Finding(
        finding_id=finding_id,
        rule_id=rule_id,
        invariant_id=invariant_id,
        policy_version=policy_version,
        severity=severity,
        verdict_impact=verdict_impact,
        event_id=event_id,
        sequence=sequence,
        message=message,
        evidence=redacted_evidence,
    )


@dataclass(frozen=True, slots=True)
class CallAuditResult:
    """Canonical per-call audit result (free of wall-clock timestamps or runtime timings)."""

    call_id: str
    verdict: Verdict
    policy_id: str
    policy_version: str
    events_processed: int
    deduplicated_events: int
    findings: tuple[Finding, ...]
    final_state: dict[str, str]
    policy_fingerprint: str = ""

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "call_id": self.call_id,
            "verdict": self.verdict.value,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "policy_fingerprint": self.policy_fingerprint,
            "events_processed": self.events_processed,
            "deduplicated_events": self.deduplicated_events,
            "final_state": dict(sorted(self.final_state.items())),
            "findings": [f.to_dict() for f in self.findings],
        }
