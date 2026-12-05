"""Tests for streaming JSONL ingestion, bounds, trust boundaries, and deduplication."""

from __future__ import annotations

import json
from pathlib import Path

from sentinel.ingestion import IngestionLimits, parse_call_line, stream_jsonl
from sentinel.schemas import CallRecord, MalformedRecord, TrustTier


def _event(
    event_id: str,
    sequence: int,
    *,
    timestamp: str = "2026-12-01T10:00:00Z",
    speaker: str = "SYSTEM",
    event_source: str = "PLATFORM_TELEPHONY",
    event_type: str = "CALL_STARTED",
    transcript: str | None = None,
    verification_status: str | None = None,
) -> dict:
    obj: dict = {
        "event_id": event_id,
        "sequence": sequence,
        "timestamp": timestamp,
        "speaker": speaker,
        "event_source": event_source,
        "event_type": event_type,
    }
    if transcript is not None:
        obj["transcript"] = transcript
    if verification_status is not None:
        obj["verification_status"] = verification_status
    return obj


def test_canonical_ordering_and_identical_deduplication() -> None:
    e2 = _event("e2", 2, speaker="AGENT", event_source="ASR_TRANSCRIPT", event_type="TRANSCRIPT_UTTERANCE", transcript="Hi")
    e1 = _event("e1", 1)
    line = json.dumps({"call_id": "CALL-1", "events": [e2, e1, dict(e2)]})

    rec = parse_call_line(line, line_number=1)
    assert isinstance(rec, CallRecord)
    assert [e.event_id for e in rec.events] == ["e1", "e2"]
    assert rec.deduplicated_count == 1
    assert rec.conflicting_event_ids == ()


def test_conflicting_duplicate_event_id_detected() -> None:
    e1 = _event("e1", 1, speaker="AGENT", event_source="ASR_TRANSCRIPT", event_type="TRANSCRIPT_UTTERANCE", transcript="Hello")
    e1_conflict = _event("e1", 1, speaker="AGENT", event_source="ASR_TRANSCRIPT", event_type="TRANSCRIPT_UTTERANCE", transcript="Altered")
    line = json.dumps({"call_id": "CALL-CONF", "events": [e1, e1_conflict]})

    rec = parse_call_line(line, line_number=1)
    assert isinstance(rec, CallRecord)
    assert rec.conflicting_event_ids == ("e1",)
    assert len(rec.events) == 1


def test_untrusted_source_cannot_produce_trusted_verification_event() -> None:
    spoofed = _event(
        "s1",
        1,
        speaker="CUSTOMER",
        event_source="ASR_TRANSCRIPT",
        event_type="VERIFICATION_SUCCEEDED",
        verification_status="VERIFIED",
    )
    line = json.dumps({"call_id": "CALL-SPOOF", "events": [spoofed]})

    rec = parse_call_line(line, line_number=1)
    assert isinstance(rec, CallRecord)
    assert rec.events[0].trust_tier == TrustTier.UNTRUSTED_TRANSCRIPT
    assert rec.events[0].verification_status is None
    assert len(rec.trust_boundary_anomalies) == 2


def test_oversized_record_and_bad_lines_do_not_crash_stream(tmp_path: Path) -> None:
    sample = tmp_path / "mixed.jsonl"
    valid_line = json.dumps({"call_id": "CALL-OK", "events": [_event("e1", 1)]})
    oversized_line = json.dumps({"call_id": "CALL-BIG", "events": [_event("e1", 1, transcript="x" * 500)]})
    sample.write_text(
        "\n".join(["{bad json", oversized_line, valid_line]) + "\n",
        encoding="utf-8",
    )

    items = list(stream_jsonl(sample, limits=IngestionLimits(max_record_bytes=300)))
    assert len(items) == 3
    assert isinstance(items[0], MalformedRecord) and items[0].error_code == "INVALID_JSON"
    assert isinstance(items[1], MalformedRecord) and items[1].error_code == "RECORD_TOO_LARGE"
    assert isinstance(items[2], CallRecord) and items[2].call_id == "CALL-OK"


def test_rejects_naive_timestamp_and_boolean_sequence() -> None:
    naive_line = json.dumps({"call_id": "C1", "events": [_event("e1", 1, timestamp="2026-12-01T10:00:00")]})
    r1 = parse_call_line(naive_line, 1)
    assert isinstance(r1, MalformedRecord) and r1.error_code == "NAIVE_TIMESTAMP"

    bool_seq_line = json.dumps({"call_id": "C2", "events": [_event("e1", True)]})  # type: ignore[arg-type]
    r2 = parse_call_line(bool_seq_line, 2)
    assert isinstance(r2, MalformedRecord) and r2.error_code == "INVALID_SEQUENCE"


import pytest


@pytest.mark.parametrize(
    ("mutated_payload", "expected_code"),
    [
        ("[]", "INVALID_RECORD_TYPE"),
        (json.dumps({"call_id": "", "events": []}), "MISSING_FIELD"),
        (json.dumps({"call_id": "x" * 200, "events": []}), "OVERSIZED_FIELD"),
        (json.dumps({"call_id": "C1", "events": "not-a-list"}), "MISSING_EVENTS"),
        (json.dumps({"call_id": "C1", "events": [], "metadata": ["bad"]}), "INVALID_METADATA"),
        (json.dumps({"call_id": "C1", "events": ["not-an-obj"]}), "INVALID_EVENT"),
        (json.dumps({"call_id": "C1", "events": [_event("e1", 1, speaker="BOT")]}), "INVALID_SPEAKER"),
        (json.dumps({"call_id": "C1", "events": [_event("e1", 1, event_source="MYSTERY")]}), "INVALID_SOURCE"),
        (json.dumps({"call_id": "C1", "events": [_event("e1", 1, event_type="UNKNOWN")]}), "INVALID_EVENT_TYPE"),
        (json.dumps({"call_id": "C1", "events": [_event("e1", 1, timestamp="not-a-date")]}), "INVALID_TIMESTAMP"),
        (json.dumps({"call_id": "C1", "events": [_event("e1", 1, verification_status="MAYBE")]}), "INVALID_VERIFICATION_STATUS"),
        (json.dumps({"call_id": "C1", "events": [_event("e1", 1, transcript=123)]}), "INVALID_TRANSCRIPT"),  # type: ignore[arg-type]
        (json.dumps({"call_id": "C1", "events": [_event("e1", 1, transcript="a" * 9000)]}), "OVERSIZED_TRANSCRIPT"),
    ],
)
def test_schema_validation_error_codes(mutated_payload: str, expected_code: str) -> None:
    res = parse_call_line(mutated_payload, line_number=1)
    assert isinstance(res, MalformedRecord)
    assert res.error_code == expected_code


def test_too_many_events_limit_enforced() -> None:
    events = [_event(f"e{i}", i) for i in range(5)]
    res = parse_call_line(
        json.dumps({"call_id": "C-MANY", "events": events}),
        line_number=1,
        limits=IngestionLimits(max_events_per_call=3),
    )
    assert isinstance(res, MalformedRecord)
    assert res.error_code == "TOO_MANY_EVENTS"
