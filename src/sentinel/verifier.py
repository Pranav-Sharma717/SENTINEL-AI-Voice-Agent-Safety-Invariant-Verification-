"""End-to-end call, batch, parallel, and continuous streaming verification orchestrators."""

from __future__ import annotations

import json
import signal
import sys
import time
from collections import OrderedDict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, TextIO

from sentinel.ingestion import IngestionLimits, iter_bounded_lines, parse_call_line, stream_jsonl
from sentinel.invariants import evaluate_call_record
from sentinel.policy import PolicyDocument, load_policy
from sentinel.redaction import redact_identifier, redact_text
from sentinel.schemas import (
    VERDICT_PRECEDENCE,
    CallAuditResult,
    CallRecord,
    MalformedRecord,
    Severity,
    Verdict,
    make_finding,
)


@dataclass(frozen=True, slots=True)
class RuntimeTelemetry:
    """Non-canonical runtime measurements separated from deterministic audit outputs."""

    started_at_utc: str
    finished_at_utc: str
    wall_time_ms: float
    calls_per_second: float
    events_per_second: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "started_at_utc": self.started_at_utc,
            "finished_at_utc": self.finished_at_utc,
            "wall_time_ms": round(self.wall_time_ms, 3),
            "calls_per_second": round(self.calls_per_second, 2),
            "events_per_second": round(self.events_per_second, 2),
        }


@dataclass(frozen=True, slots=True)
class BatchAuditReport:
    """Combined canonical audit report plus separate runtime telemetry."""

    policy_id: str
    policy_version: str
    policy_fingerprint: str
    total_lines_read: int
    accepted_calls: int
    rejected_records: int
    duplicate_calls_skipped: int
    total_events_processed: int
    verdict_counts: dict[str, int]
    results: tuple[CallAuditResult, ...]
    malformed_records: tuple[MalformedRecord, ...]
    telemetry: RuntimeTelemetry

    def to_canonical_dict(self) -> dict[str, Any]:
        """Return deterministic audit payload independent of execution time/host."""
        return {
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "policy_fingerprint": self.policy_fingerprint,
            "summary": {
                "total_lines_read": self.total_lines_read,
                "accepted_calls": self.accepted_calls,
                "rejected_records": self.rejected_records,
                "duplicate_calls_skipped": self.duplicate_calls_skipped,
                "total_events_processed": self.total_events_processed,
                "verdict_counts": dict(self.verdict_counts),
            },
            "results": [r.to_canonical_dict() for r in self.results],
            "malformed_records": [
                {
                    "line_number": m.line_number,
                    "call_id": redact_identifier(m.call_id) if m.call_id is not None else None,
                    "error_code": m.error_code,
                    "error_message": redact_text(m.error_message),
                    "raw_size_bytes": m.raw_size_bytes,
                }
                for m in self.malformed_records
            ],
        }

    def to_full_dict(self) -> dict[str, Any]:
        """Return canonical report alongside non-canonical runtime telemetry."""
        payload = self.to_canonical_dict()
        payload["runtime_telemetry"] = self.telemetry.to_dict()
        return payload


def compute_verdict(findings: list[Any] | tuple[Any, ...]) -> Verdict:
    """Aggregate verdict with strict precedence: FAIL > REVIEW > PASS."""
    current = Verdict.PASS
    for f in findings:
        if VERDICT_PRECEDENCE[f.verdict_impact] > VERDICT_PRECEDENCE[current]:
            current = f.verdict_impact
    return current


def audit_call_record(record: CallRecord, policy: PolicyDocument) -> CallAuditResult:
    """Audit a single isolated CallRecord against a validated PolicyDocument."""
    findings, fsm = evaluate_call_record(record, policy)
    verdict = compute_verdict(findings)
    return CallAuditResult(
        call_id=record.call_id,
        verdict=verdict,
        policy_id=policy.policy_id,
        policy_version=policy.version,
        policy_fingerprint=policy.policy_fingerprint,
        events_processed=len(record.events),
        deduplicated_events=record.deduplicated_count,
        findings=tuple(findings),
        final_state={
            "lifecycle": fsm.lifecycle.value,
            "verification": fsm.verification.value,
            "authorization": fsm.authorization.value,
        },
    )


def explain_call_record(record: CallRecord, policy: PolicyDocument) -> dict[str, Any]:
    """Audit a single CallRecord and return canonical result plus redacted FSM timeline trace."""
    trace: list[dict[str, object]] = []
    findings, fsm = evaluate_call_record(record, policy, trace_out=trace)
    verdict = compute_verdict(findings)
    result = CallAuditResult(
        call_id=record.call_id,
        verdict=verdict,
        policy_id=policy.policy_id,
        policy_version=policy.version,
        policy_fingerprint=policy.policy_fingerprint,
        events_processed=len(record.events),
        deduplicated_events=record.deduplicated_count,
        findings=tuple(findings),
        final_state={
            "lifecycle": fsm.lifecycle.value,
            "verification": fsm.verification.value,
            "authorization": fsm.authorization.value,
        },
    )
    return {
        **result.to_canonical_dict(),
        "conflicting_event_ids": [redact_identifier(cid) for cid in record.conflicting_event_ids],
        "conflicting_sequences": list(record.conflicting_sequences),
        "temporal_inversions": [redact_text(inv) for inv in record.temporal_inversions],
        "trust_boundary_anomalies": [redact_text(a) for a in record.trust_boundary_anomalies],
        "timeline": trace,
    }


def _merge_call_results(
    *,
    item_call_id: str,
    rec_fp: str,
    audit_res: CallAuditResult,
    seen_calls: dict[str, tuple[str, CallAuditResult]],
    policy: PolicyDocument,
    seen_fps: dict[str, set[str]] | None = None,
) -> bool:
    """Insert or merge a call result; return True if duplicate_calls_skipped should increment."""
    if item_call_id not in seen_calls:
        seen_calls[item_call_id] = (rec_fp, audit_res)
        if seen_fps is not None:
            seen_fps[item_call_id] = {rec_fp}
        return False

    prev_fp, prev_res = seen_calls[item_call_id]
    known_fps = seen_fps.get(item_call_id) if seen_fps is not None else {prev_fp}
    if known_fps is not None and rec_fp in known_fps:
        return True
    if seen_fps is not None:
        seen_fps.setdefault(item_call_id, {prev_fp}).add(rec_fp)

    safe_call_id = redact_identifier(item_call_id)
    conflict_finding = make_finding(
        call_id=item_call_id,
        rule_id="SYS-CONFLICTING-CALL-RECORD",
        invariant_id="INV-08",
        policy_version=policy.version,
        severity=Severity.HIGH,
        verdict_impact=Verdict.REVIEW,
        event_id=None,
        sequence=None,
        message=f"Conflicting duplicate call records received for call_id '{safe_call_id}'.",
        redacted_evidence=f"call_id={safe_call_id}, conflicting_records=true",
    )
    merged_by_id = {f.finding_id: f for f in prev_res.findings}
    for f in audit_res.findings:
        merged_by_id.setdefault(f.finding_id, f)
    merged_by_id.setdefault(conflict_finding.finding_id, conflict_finding)
    merged_findings = tuple(
        sorted(
            merged_by_id.values(),
            key=lambda f: (f.sequence if f.sequence is not None else -1, f.rule_id, f.finding_id),
        )
    )
    merged_verdict = compute_verdict(merged_findings)
    conflict_state = (
        prev_res.final_state
        if prev_res.final_state == audit_res.final_state
        else {
            "authorization": "CONFLICT",
            "lifecycle": "CONFLICT",
            "verification": "CONFLICT",
        }
    )
    seen_calls[item_call_id] = (
        prev_fp,
        CallAuditResult(
            call_id=item_call_id,
            verdict=merged_verdict,
            policy_id=policy.policy_id,
            policy_version=policy.version,
            policy_fingerprint=policy.policy_fingerprint,
            events_processed=max(prev_res.events_processed, audit_res.events_processed),
            deduplicated_events=prev_res.deduplicated_events + audit_res.deduplicated_events,
            findings=merged_findings,
            final_state=conflict_state,
        ),
    )
    return True


_WORKER_POLICY: PolicyDocument | None = None
_WORKER_LIMITS: IngestionLimits | None = None


def _init_audit_worker(policy: PolicyDocument, limits: IngestionLimits) -> None:
    """Bind parent-validated PolicyDocument snapshot and IngestionLimits once per worker process."""
    global _WORKER_POLICY, _WORKER_LIMITS
    _WORKER_POLICY = policy
    _WORKER_LIMITS = limits


def _audit_worker_chunk(chunk: list[tuple[int, str]]) -> list[tuple[str, str, CallAuditResult] | MalformedRecord]:
    """Process a chunk of raw JSONL lines in a worker process (Windows spawn compatible)."""
    if _WORKER_POLICY is None or _WORKER_LIMITS is None:
        raise RuntimeError("Worker process was not initialized with policy and ingestion limits.")
    policy = _WORKER_POLICY
    limits = _WORKER_LIMITS
    out: list[tuple[str, str, CallAuditResult] | MalformedRecord] = []
    for line_no, raw_line in chunk:
        parsed = parse_call_line(raw_line, line_number=line_no, limits=limits)
        if isinstance(parsed, MalformedRecord):
            out.append(parsed)
        else:
            out.append((parsed.call_id, parsed.record_fingerprint(), audit_call_record(parsed, policy)))
    return out


def audit_jsonl_batch(
    input_path: str | Path,
    policy_path: str | Path,
    limits: IngestionLimits | None = None,
    *,
    workers: int = 1,
    chunk_size: int = 500,
) -> BatchAuditReport:
    """Stream and audit an entire JSONL call batch deterministically (sequential or bounded multiprocessing)."""
    if workers < 1:
        raise ValueError("workers must be >= 1")
    policy = load_policy(policy_path)
    cfg = limits or IngestionLimits()

    started_at = datetime.now(timezone.utc).isoformat()
    t0 = time.perf_counter()

    seen_calls: dict[str, tuple[str, CallAuditResult]] = {}
    seen_fps: dict[str, set[str]] = {}
    malformed: list[MalformedRecord] = []
    duplicate_calls_skipped = 0
    total_lines = 0

    if workers == 1:
        for item in stream_jsonl(input_path, limits=cfg):
            total_lines += 1
            if isinstance(item, MalformedRecord):
                malformed.append(item)
                continue
            rec_fp = item.record_fingerprint()
            audit_res = audit_call_record(item, policy)
            if _merge_call_results(
                item_call_id=item.call_id,
                rec_fp=rec_fp,
                audit_res=audit_res,
                seen_calls=seen_calls,
                policy=policy,
                seen_fps=seen_fps,
            ):
                duplicate_calls_skipped += 1
    else:
        max_in_flight = workers * 2
        in_flight = []
        chunk: list[tuple[int, str]] = []

        def _drain_one(fut: Any) -> None:
            nonlocal duplicate_calls_skipped
            for entry in fut.result():
                if isinstance(entry, MalformedRecord):
                    malformed.append(entry)
                else:
                    cid, rec_fp, audit_res = entry
                    if _merge_call_results(
                        item_call_id=cid,
                        rec_fp=rec_fp,
                        audit_res=audit_res,
                        seen_calls=seen_calls,
                        policy=policy,
                        seen_fps=seen_fps,
                    ):
                        duplicate_calls_skipped += 1

        with ProcessPoolExecutor(
            max_workers=workers,
            initializer=_init_audit_worker,
            initargs=(policy, cfg),
        ) as pool:
            with Path(input_path).open("r", encoding="utf-8", errors="replace") as handle:
                for line_no, item in iter_bounded_lines(handle, cfg.max_record_bytes):
                    total_lines += 1
                    if isinstance(item, MalformedRecord):
                        malformed.append(item)
                        continue
                    chunk.append((line_no, item))
                    if len(chunk) >= chunk_size:
                        in_flight.append(pool.submit(_audit_worker_chunk, chunk))
                        chunk = []
                        if len(in_flight) >= max_in_flight:
                            _drain_one(in_flight.pop(0))
                if chunk:
                    in_flight.append(pool.submit(_audit_worker_chunk, chunk))
            for fut in in_flight:
                _drain_one(fut)

    elapsed_s = max(time.perf_counter() - t0, 1e-9)
    finished_at = datetime.now(timezone.utc).isoformat()

    results = sorted((res for _, res in seen_calls.values()), key=lambda r: r.call_id)
    malformed.sort(key=lambda m: m.line_number)

    verdict_counts: dict[str, int] = {
        Verdict.PASS.value: 0,
        Verdict.REVIEW.value: 0,
        Verdict.FAIL.value: 0,
    }
    total_events = 0
    for res in results:
        verdict_counts[res.verdict.value] += 1
        total_events += res.events_processed

    telemetry = RuntimeTelemetry(
        started_at_utc=started_at,
        finished_at_utc=finished_at,
        wall_time_ms=elapsed_s * 1000.0,
        calls_per_second=len(results) / elapsed_s,
        events_per_second=total_events / elapsed_s,
    )

    return BatchAuditReport(
        policy_id=policy.policy_id,
        policy_version=policy.version,
        policy_fingerprint=policy.policy_fingerprint,
        total_lines_read=total_lines,
        accepted_calls=len(results),
        rejected_records=len(malformed),
        duplicate_calls_skipped=duplicate_calls_skipped,
        total_events_processed=total_events,
        verdict_counts=verdict_counts,
        results=tuple(results),
        malformed_records=tuple(malformed),
        telemetry=telemetry,
    )


class IncrementalStreamAuditor:
    """Stateful bounded-LRU incremental auditor shared by CLI `stream` and UI stream demo."""

    def __init__(
        self,
        policy: PolicyDocument,
        *,
        limits: IngestionLimits | None = None,
        dedup_window: int = 100_000,
    ) -> None:
        if dedup_window < 1:
            raise ValueError("dedup_window must be >= 1")
        self.policy = policy
        self.limits = limits or IngestionLimits()
        self.dedup_window = dedup_window
        self.recent_calls: OrderedDict[str, tuple[set[str], CallAuditResult]] = OrderedDict()
        self.counters: dict[str, Any] = {
            "policy_id": policy.policy_id,
            "policy_version": policy.version,
            "policy_fingerprint": policy.policy_fingerprint,
            "total_lines_read": 0,
            "accepted_calls": 0,
            "rejected_records": 0,
            "duplicate_calls_skipped": 0,
            "conflicting_calls_flagged": 0,
            "total_events_processed": 0,
            "verdict_counts": {Verdict.PASS.value: 0, Verdict.REVIEW.value: 0, Verdict.FAIL.value: 0},
        }

    def process_line(self, raw_line: str, line_number: int) -> dict[str, Any] | None:
        """Process one completed JSONL line; return emitted record dict or None if blank."""
        stripped = raw_line.strip()
        if not stripped:
            return None
        self.counters["total_lines_read"] += 1
        parsed = parse_call_line(stripped, line_number=line_number, limits=self.limits)
        if isinstance(parsed, MalformedRecord):
            self.counters["rejected_records"] += 1
            return {
                "record_type": "MALFORMED",
                "line_number": parsed.line_number,
                "call_id": redact_identifier(parsed.call_id) if parsed.call_id is not None else None,
                "error_code": parsed.error_code,
                "error_message": redact_text(parsed.error_message),
            }

        rec_fp = parsed.record_fingerprint()
        if parsed.call_id in self.recent_calls:
            seen_fps_set, prev_res = self.recent_calls[parsed.call_id]
            self.recent_calls.move_to_end(parsed.call_id)
            self.counters["duplicate_calls_skipped"] += 1
            if rec_fp not in seen_fps_set:
                seen_fps_set.add(rec_fp)
                self.counters["conflicting_calls_flagged"] += 1
                audit_res = audit_call_record(parsed, self.policy)
                temp_map = {parsed.call_id: ("", prev_res)}
                _merge_call_results(
                    item_call_id=parsed.call_id,
                    rec_fp=rec_fp,
                    audit_res=audit_res,
                    seen_calls=temp_map,
                    policy=self.policy,
                )
                merged_res = temp_map[parsed.call_id][1]
                self.recent_calls[parsed.call_id] = (seen_fps_set, merged_res)
                if merged_res.verdict != prev_res.verdict:
                    self.counters["verdict_counts"][prev_res.verdict.value] -= 1
                    self.counters["verdict_counts"][merged_res.verdict.value] += 1
                return {"record_type": "CONFLICT_UPDATE", **merged_res.to_canonical_dict()}
            return {"record_type": "DUPLICATE_SKIPPED", "call_id": redact_identifier(parsed.call_id)}

        audit_res = audit_call_record(parsed, self.policy)
        self.recent_calls[parsed.call_id] = ({rec_fp}, audit_res)
        if len(self.recent_calls) > self.dedup_window:
            self.recent_calls.popitem(last=False)
        self.counters["accepted_calls"] += 1
        self.counters["total_events_processed"] += audit_res.events_processed
        self.counters["verdict_counts"][audit_res.verdict.value] += 1
        return {"record_type": "AUDIT_RESULT", **audit_res.to_canonical_dict()}


def audit_stream_incremental(
    input_handle: TextIO,
    policy_path: str | Path,
    output_handle: TextIO,
    *,
    limits: IngestionLimits | None = None,
    dedup_window: int = 100_000,
    follow: bool = False,
    poll_interval_sec: float = 0.2,
    max_records: int | None = None,
) -> dict[str, Any]:
    """Continuously audit completed call JSONL records with bounded memory and incremental output.

    Each input line must represent a completed call record. Deduplication uses a bounded
    LRU window (`dedup_window` recent call_ids) to guarantee O(1) steady-state memory;
    this provides bounded-window at-least-once auditing, not distributed exactly-once state.
    """
    policy = load_policy(policy_path)
    auditor = IncrementalStreamAuditor(policy, limits=limits, dedup_window=dedup_window)
    cfg = auditor.limits
    shutdown_reason = "EOF"
    stop_requested = False

    def _handle_signal(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested, shutdown_reason
        stop_requested = True
        shutdown_reason = "SIGNAL"

    prev_sigint = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGINT, _handle_signal)

    t0 = time.perf_counter()
    line_no = 0
    try:
        while not stop_requested:
            raw = input_handle.readline(cfg.max_record_bytes + 1)
            if not raw:
                if follow and not stop_requested:
                    time.sleep(poll_interval_sec)
                    continue
                break

            line_no += 1
            raw_bytes = len(raw.encode("utf-8", errors="replace"))
            if not raw.endswith("\n") and raw_bytes > cfg.max_record_bytes:
                total_b = raw_bytes
                while True:
                    tail = input_handle.readline(65_536)
                    if not tail:
                        break
                    total_b += len(tail.encode("utf-8", errors="replace"))
                    if tail.endswith("\n"):
                        break
                auditor.counters["total_lines_read"] += 1
                auditor.counters["rejected_records"] += 1
                out_obj = {
                    "record_type": "MALFORMED",
                    "line_number": line_no,
                    "error_code": "RECORD_TOO_LARGE",
                    "error_message": f"Line {line_no} size (>={total_b} bytes) exceeds limit ({cfg.max_record_bytes} bytes).",
                }
                output_handle.write(json.dumps(out_obj, separators=(",", ":")) + "\n")
                output_handle.flush()
            else:
                emitted = auditor.process_line(raw, line_no)
                if emitted is not None and emitted.get("record_type") != "DUPLICATE_SKIPPED":
                    output_handle.write(json.dumps(emitted, separators=(",", ":")) + "\n")
                    output_handle.flush()

            if max_records is not None and auditor.counters["total_lines_read"] >= max_records:
                shutdown_reason = "MAX_RECORDS"
                break
    except KeyboardInterrupt:
        shutdown_reason = "KEYBOARD_INTERRUPT"
    finally:
        signal.signal(signal.SIGINT, prev_sigint)

    return {
        **auditor.counters,
        "shutdown_reason": shutdown_reason,
        "wall_time_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }
