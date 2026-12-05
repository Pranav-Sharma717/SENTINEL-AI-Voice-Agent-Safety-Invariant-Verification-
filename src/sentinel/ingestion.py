"""Streaming JSONL ingestion, schema validation, trust classification, and canonicalization."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from sentinel.redaction import redact_identifier, redact_text
from sentinel.schemas import (
    TRUSTED_CONTROL_EVENT_TYPES,
    TRUSTED_CONTROL_SOURCES,
    CallEvent,
    CallRecord,
    EventSource,
    EventType,
    MalformedRecord,
    Speaker,
    TrustTier,
    VerificationStatus,
)

# Plausible timestamp window: 2000-01-01T00:00:00Z .. 2100-01-01T00:00:00Z
_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MIN_EPOCH_NS = 946_684_800 * 1_000_000_000
_MAX_EPOCH_NS = 4_102_444_800 * 1_000_000_000


@dataclass(frozen=True, slots=True)
class IngestionLimits:
    """Hard resource bounds enforced per record during streaming ingestion."""

    max_record_bytes: int = 262_144
    max_events_per_call: int = 2_000
    max_transcript_chars: int = 8_192
    max_id_chars: int = 128
    max_nesting_depth: int = 16


class EventValidationError(ValueError):
    """Internal validation failure with structured error code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"Non-standard JSON constant '{val}' is not permitted.")


def _check_nesting_depth(obj: Any, max_depth: int) -> None:
    """Iteratively verify container nesting depth without recursion."""
    stack: list[tuple[Any, int]] = [(obj, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise EventValidationError(
                "EXCESSIVE_NESTING",
                f"JSON structure exceeds max nesting depth of {max_depth}.",
            )
        if isinstance(current, dict):
            for v in current.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
        elif isinstance(current, list):
            for v in current:
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))


def parse_iso8601_to_ns(raw_ts: Any) -> int:
    """Parse timezone-aware ISO-8601 timestamp string into plausible UTC nanoseconds."""
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        raise EventValidationError("INVALID_TIMESTAMP", "Timestamp must be a non-empty string.")
    ts_str = raw_ts.strip()
    try:
        dt = datetime.fromisoformat(ts_str)
    except ValueError as exc:
        raise EventValidationError(
            "INVALID_TIMESTAMP", f"Malformed ISO-8601 timestamp '{raw_ts}'."
        ) from exc
    if dt.tzinfo is None:
        raise EventValidationError(
            "NAIVE_TIMESTAMP",
            f"Timestamp '{raw_ts}' must include an explicit timezone offset or 'Z'.",
        )
    delta = dt.astimezone(timezone.utc) - _EPOCH_UTC
    ns = (delta.days * 86_400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1_000
    if ns < _MIN_EPOCH_NS or ns > _MAX_EPOCH_NS:
        raise EventValidationError(
            "IMPLAUSIBLE_TIMESTAMP",
            f"Timestamp '{raw_ts}' falls outside plausible range (2000-2100 UTC).",
        )
    return ns


def _validate_id(value: Any, field_name: str, max_len: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise EventValidationError("MISSING_FIELD", f"'{field_name}' must be a non-empty string.")
    cleaned = value.strip()
    if len(cleaned) > max_len:
        raise EventValidationError(
            "OVERSIZED_FIELD", f"'{field_name}' exceeds max length of {max_len} chars."
        )
    return cleaned


def classify_event_trust(
    *,
    event_id: str,
    speaker: Speaker,
    event_source: EventSource,
    event_type: EventType,
    verification_status: VerificationStatus | None,
    metadata: dict[str, Any],
    anomalies: list[str],
) -> tuple[TrustTier, VerificationStatus | None, dict[str, Any]]:
    """Enforce trust boundary separating platform control events from untrusted transcript streams."""
    is_trusted_origin = (
        speaker == Speaker.SYSTEM
        and event_source in TRUSTED_CONTROL_SOURCES
        and event_type in TRUSTED_CONTROL_EVENT_TYPES
    )
    cleaned_meta = dict(metadata)
    if is_trusted_origin:
        return TrustTier.TRUSTED_PLATFORM, verification_status, cleaned_meta

    if event_type in TRUSTED_CONTROL_EVENT_TYPES:
        anomalies.append(
            f"Event '{event_id}' claimed control event_type '{event_type.value}' from untrusted origin "
            f"(speaker={speaker.value}, source={event_source.value}); downgraded to UNTRUSTED_TRANSCRIPT."
        )
    if verification_status == VerificationStatus.VERIFIED:
        anomalies.append(
            f"Event '{event_id}' asserted verification_status=VERIFIED from untrusted origin; ignored."
        )
        verification_status = None

    for forbidden_meta_key in ("verification_status", "trust_tier", "policy_override", "authorization_state"):
        if forbidden_meta_key in cleaned_meta:
            anomalies.append(
                f"Event '{event_id}' supplied '{forbidden_meta_key}' in untrusted metadata; stripped."
            )
            cleaned_meta.pop(forbidden_meta_key, None)

    return TrustTier.UNTRUSTED_TRANSCRIPT, verification_status, cleaned_meta


def _validate_event(
    raw_event: Any,
    idx: int,
    limits: IngestionLimits,
    anomalies: list[str],
) -> CallEvent:
    if not isinstance(raw_event, dict):
        raise EventValidationError("INVALID_EVENT", f"Event at index {idx} must be an object.")

    event_id = _validate_id(raw_event.get("event_id"), f"events[{idx}].event_id", limits.max_id_chars)

    seq = raw_event.get("sequence")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise EventValidationError(
            "INVALID_SEQUENCE", f"Event '{event_id}' sequence must be a non-negative integer."
        )

    raw_ts = raw_event.get("timestamp")
    timestamp_ns = parse_iso8601_to_ns(raw_ts)

    try:
        speaker = Speaker(raw_event.get("speaker"))
    except ValueError as exc:
        raise EventValidationError(
            "INVALID_SPEAKER", f"Event '{event_id}' has unsupported speaker '{raw_event.get('speaker')}'."
        ) from exc

    try:
        event_source = EventSource(raw_event.get("event_source"))
    except ValueError as exc:
        raise EventValidationError(
            "INVALID_SOURCE",
            f"Event '{event_id}' has unsupported event_source '{raw_event.get('event_source')}'.",
        ) from exc

    try:
        event_type = EventType(raw_event.get("event_type"))
    except ValueError as exc:
        raise EventValidationError(
            "INVALID_EVENT_TYPE",
            f"Event '{event_id}' has unsupported event_type '{raw_event.get('event_type')}'.",
        ) from exc

    transcript = raw_event.get("transcript")
    if transcript is not None:
        if not isinstance(transcript, str):
            raise EventValidationError(
                "INVALID_TRANSCRIPT", f"Event '{event_id}' transcript must be a string or null."
            )
        if len(transcript) > limits.max_transcript_chars:
            raise EventValidationError(
                "OVERSIZED_TRANSCRIPT",
                f"Event '{event_id}' transcript exceeds {limits.max_transcript_chars} chars.",
            )

    raw_ver_status = raw_event.get("verification_status")
    verification_status: VerificationStatus | None = None
    if raw_ver_status is not None:
        try:
            verification_status = VerificationStatus(raw_ver_status)
        except ValueError as exc:
            raise EventValidationError(
                "INVALID_VERIFICATION_STATUS",
                f"Event '{event_id}' has invalid verification_status '{raw_ver_status}'.",
            ) from exc

    metadata = raw_event.get("metadata", {})
    if metadata is None:
        metadata = {}
    if not isinstance(metadata, dict):
        raise EventValidationError(
            "INVALID_METADATA", f"Event '{event_id}' metadata must be an object."
        )
    if metadata:
        _check_nesting_depth(metadata, limits.max_nesting_depth)

    trust_tier, safe_ver_status, safe_meta = classify_event_trust(
        event_id=event_id,
        speaker=speaker,
        event_source=event_source,
        event_type=event_type,
        verification_status=verification_status,
        metadata=metadata,
        anomalies=anomalies,
    )

    return CallEvent(
        event_id=event_id,
        sequence=seq,
        timestamp=str(raw_ts).strip(),
        timestamp_ns=timestamp_ns,
        speaker=speaker,
        event_source=event_source,
        trust_tier=trust_tier,
        event_type=event_type,
        transcript=transcript,
        verification_status=safe_ver_status,
        metadata=safe_meta,
    )


def parse_call_line(
    raw_line: str,
    line_number: int,
    limits: IngestionLimits | None = None,
) -> CallRecord | MalformedRecord:
    """Parse, validate, deduplicate, and canonically order a single JSONL call record."""
    cfg = limits or IngestionLimits()
    raw_bytes = len(raw_line.encode("utf-8", errors="replace"))
    if raw_bytes > cfg.max_record_bytes:
        return MalformedRecord(
            line_number=line_number,
            call_id=None,
            error_code="RECORD_TOO_LARGE",
            error_message=f"Line {line_number} size ({raw_bytes} bytes) exceeds limit ({cfg.max_record_bytes} bytes).",
            raw_size_bytes=raw_bytes,
        )

    try:
        payload = json.loads(raw_line, parse_constant=_reject_json_constant)
    except RecursionError:
        return MalformedRecord(
            line_number=line_number,
            call_id=None,
            error_code="EXCESSIVE_NESTING",
            error_message=f"Line {line_number} JSON structure exceeds parser recursion / max nesting depth ({cfg.max_nesting_depth}).",
            raw_size_bytes=raw_bytes,
        )
    except (json.JSONDecodeError, ValueError) as exc:
        return MalformedRecord(
            line_number=line_number,
            call_id=None,
            error_code="INVALID_JSON",
            error_message=redact_text(f"Line {line_number} is not valid JSON: {exc}."),
            raw_size_bytes=raw_bytes,
        )

    if not isinstance(payload, dict):
        return MalformedRecord(
            line_number=line_number,
            call_id=None,
            error_code="INVALID_RECORD_TYPE",
            error_message=f"Line {line_number} must decode to a JSON object.",
            raw_size_bytes=raw_bytes,
        )

    raw_call_id = payload.get("call_id")
    call_id_hint = raw_call_id.strip() if isinstance(raw_call_id, str) and raw_call_id.strip() else None

    try:
        call_id = _validate_id(raw_call_id, "call_id", cfg.max_id_chars)
        raw_events = payload.get("events")
        if not isinstance(raw_events, list):
            raise EventValidationError("MISSING_EVENTS", "'events' must be a list.")
        if len(raw_events) > cfg.max_events_per_call:
            raise EventValidationError(
                "TOO_MANY_EVENTS",
                f"Call '{call_id}' has {len(raw_events)} events, exceeding limit ({cfg.max_events_per_call}).",
            )

        call_meta = payload.get("metadata", {})
        if call_meta is None:
            call_meta = {}
        if not isinstance(call_meta, dict):
            raise EventValidationError("INVALID_METADATA", "Call 'metadata' must be an object.")
        _check_nesting_depth(call_meta, cfg.max_nesting_depth)

        anomalies: list[str] = []
        if "policy_override" in call_meta:
            anomalies.append("Call metadata supplied 'policy_override'; ignored.")
        safe_call_meta = {k: v for k, v in call_meta.items() if k != "policy_override"}

        validated_events: list[CallEvent] = []
        for idx, raw_event in enumerate(raw_events):
            validated_events.append(_validate_event(raw_event, idx, cfg, anomalies))
    except EventValidationError as exc:
        return MalformedRecord(
            line_number=line_number,
            call_id=redact_identifier(call_id_hint) if call_id_hint is not None else None,
            error_code=exc.code,
            error_message=redact_text(exc.message),
            raw_size_bytes=raw_bytes,
        )

    # Canonical ordering before deduplication; only compute fingerprints in sort key when event_ids repeat.
    if len({e.event_id for e in validated_events}) == len(validated_events):
        ordered = sorted(
            validated_events,
            key=lambda e: (e.sequence, e.timestamp_ns, e.event_id),
        )
    else:
        ordered = sorted(
            validated_events,
            key=lambda e: (e.sequence, e.timestamp_ns, e.event_id, e.canonical_fingerprint()),
        )

    seen_by_id: dict[str, CallEvent] = {}
    seen_by_seq: dict[int, str] = {}
    deduped: list[CallEvent] = []
    conflicting_events: list[CallEvent] = []
    deduplicated_count = 0
    conflicting_ids: list[str] = []
    conflicting_seqs: list[int] = []

    for ev in ordered:
        if ev.event_id not in seen_by_id:
            seen_by_id[ev.event_id] = ev
            deduped.append(ev)
            if ev.sequence in seen_by_seq and seen_by_seq[ev.sequence] != ev.event_id:
                if ev.sequence not in conflicting_seqs:
                    conflicting_seqs.append(ev.sequence)
            else:
                seen_by_seq[ev.sequence] = ev.event_id
        else:
            existing = seen_by_id[ev.event_id]
            if ev.canonical_fingerprint() == existing.canonical_fingerprint():
                deduplicated_count += 1
            else:
                if ev.event_id not in conflicting_ids:
                    conflicting_ids.append(ev.event_id)
                conflicting_events.append(ev)

    if conflicting_events:
        conflicting_events.sort(
            key=lambda e: (e.sequence, e.timestamp_ns, e.event_id, e.canonical_fingerprint())
        )

    # Check monotonic timestamps: strict non-decreasing within the same event_source,
    # and bounded cross-source skew tolerance (60s) against the running cross-source max timestamp.
    _CROSS_SOURCE_SKEW_NS = 60 * 1_000_000_000
    temporal_inversions: list[str] = []
    max_global: CallEvent | None = None
    prev_by_source: dict[EventSource, CallEvent] = {}
    for ev in deduped:
        prev_src = prev_by_source.get(ev.event_source)
        if prev_src is not None and ev.sequence > prev_src.sequence and ev.timestamp_ns < prev_src.timestamp_ns:
            temporal_inversions.append(
                f"same-source ({ev.event_source.value}) inversion: seq {prev_src.sequence} ({prev_src.timestamp}) > seq {ev.sequence} ({ev.timestamp})"
            )
        elif (
            max_global is not None
            and ev.sequence > max_global.sequence
            and (max_global.timestamp_ns - ev.timestamp_ns) > _CROSS_SOURCE_SKEW_NS
        ):
            temporal_inversions.append(
                f"cross-source inversion (>60s): seq {max_global.sequence} ({max_global.timestamp}) > seq {ev.sequence} ({ev.timestamp})"
            )
        prev_by_source[ev.event_source] = ev
        if max_global is None or ev.timestamp_ns > max_global.timestamp_ns:
            max_global = ev

    return CallRecord(
        call_id=call_id,
        line_number=line_number,
        raw_size_bytes=raw_bytes,
        events=tuple(deduped),
        deduplicated_count=deduplicated_count,
        conflicting_event_ids=tuple(sorted(conflicting_ids)),
        conflicting_sequences=tuple(sorted(conflicting_seqs)),
        conflicting_events=tuple(conflicting_events),
        temporal_inversions=tuple(temporal_inversions),
        trust_boundary_anomalies=tuple(anomalies),
        metadata=safe_call_meta,
    )


def iter_bounded_lines(handle: Any, max_bytes: int) -> Iterator[tuple[int, str | MalformedRecord]]:
    """Read lines with bounded buffer allocation so giant single lines cannot exhaust RAM."""
    line_number = 0
    # Read in binary mode or text mode using bounded readline limit.
    while True:
        chunk = handle.readline(max_bytes + 1)
        if not chunk:
            break
        line_number += 1
        chunk_bytes = len(chunk.encode("utf-8", errors="replace"))
        if not chunk.endswith("\n") and chunk_bytes > max_bytes:
            # Drain remainder of oversized line in small fixed chunks without buffering.
            total_bytes = chunk_bytes
            while True:
                tail = handle.readline(65_536)
                if not tail:
                    break
                total_bytes += len(tail.encode("utf-8", errors="replace"))
                if tail.endswith("\n"):
                    break
            yield (
                line_number,
                MalformedRecord(
                    line_number=line_number,
                    call_id=None,
                    error_code="RECORD_TOO_LARGE",
                    error_message=f"Line {line_number} size (>={total_bytes} bytes) exceeds limit ({max_bytes} bytes).",
                    raw_size_bytes=total_bytes,
                ),
            )
            continue

        stripped = chunk.strip()
        if not stripped:
            continue
        yield line_number, stripped


def stream_jsonl(
    path: str | Path,
    limits: IngestionLimits | None = None,
) -> Iterator[CallRecord | MalformedRecord]:
    """Stream JSONL call records one line at a time with bounded per-line buffering."""
    file_path = Path(path)
    cfg = limits or IngestionLimits()
    with file_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_number, item in iter_bounded_lines(handle, cfg.max_record_bytes):
            if isinstance(item, MalformedRecord):
                yield item
            else:
                yield parse_call_line(item, line_number=line_number, limits=cfg)
