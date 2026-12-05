"""Integration tests for bounded multiprocessing parity and continuous streaming mode."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

from sentinel.cli import main
from sentinel.ingestion import IngestionLimits
from sentinel.verifier import audit_jsonl_batch, audit_stream_incremental


def test_parallel_batch_matches_sequential_canonically(tmp_path: Path) -> None:
    seq = audit_jsonl_batch("data/eval_corpus.jsonl", "policies/financial_voice_v1.json", workers=1)
    par = audit_jsonl_batch(
        "data/eval_corpus.jsonl",
        "policies/financial_voice_v1.json",
        workers=2,
        chunk_size=12,
    )
    assert seq.to_canonical_dict() == par.to_canonical_dict()


def test_continuous_stream_incremental_execution_and_bounded_dedup(tmp_path: Path) -> None:
    lines = Path("data/sample_calls.jsonl").read_text(encoding="utf-8").splitlines()
    # Add exact retry, conflicting retry, and malformed record
    c_pass = json.loads(lines[0])
    c_conflict = dict(c_pass)
    c_conflict["events"] = [c_pass["events"][0], c_pass["events"][-1]]

    stream_input = "\n".join([lines[0], lines[0], "{broken-json", json.dumps(c_conflict), lines[4]]) + "\n"
    in_buf = io.StringIO(stream_input)
    out_buf = io.StringIO()

    counters = audit_stream_incremental(
        in_buf,
        "policies/financial_voice_v1.json",
        out_buf,
        dedup_window=2,
    )
    assert counters["total_lines_read"] == 5
    assert counters["accepted_calls"] == 2  # lines[0] + lines[4]
    assert counters["rejected_records"] == 1
    assert counters["duplicate_calls_skipped"] == 2
    assert counters["conflicting_calls_flagged"] == 1

    emitted = [json.loads(line) for line in out_buf.getvalue().strip().splitlines()]
    assert [e["record_type"] for e in emitted] == [
        "AUDIT_RESULT",
        "MALFORMED",
        "CONFLICT_UPDATE",
        "AUDIT_RESULT",
    ]
    assert emitted[2]["verdict"] == "REVIEW"


def test_cli_stream_stdin_subprocess() -> None:
    sample_text = Path("data/sample_calls.jsonl").read_text(encoding="utf-8")
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "sentinel",
            "stream",
            "--input",
            "-",
            "--policy",
            "policies/financial_voice_v1.json",
            "--output",
            "-",
        ],
        input=sample_text,
        env={"PYTHONPATH": "src"},
        capture_output=True,
        text=True,
        check=True,
    )
    results = [json.loads(line) for line in proc.stdout.strip().splitlines()]
    assert len(results) == 7
    assert "[sentinel-stream]" in proc.stderr


def test_cli_stream_file_input_output_and_oversized_line(tmp_path: Path) -> None:
    sample_lines = Path("data/sample_calls.jsonl").read_text(encoding="utf-8").splitlines()
    in_file = tmp_path / "stream_in.jsonl"
    out_file = tmp_path / "stream_out.jsonl"
    in_file.write_text("\n".join(sample_lines[:3]) + "\n", encoding="utf-8")

    rc = main([
        "stream",
        "--input",
        str(in_file),
        "--policy",
        "policies/financial_voice_v1.json",
        "--output",
        str(out_file),
        "--max-records",
        "2",
    ])
    assert rc == 0
    emitted = [json.loads(l) for l in out_file.read_text(encoding="utf-8").splitlines()]
    assert len(emitted) == 2

    # Direct test for oversized line in stream + LRU eviction (dedup_window=1)
    giant = '{"call_id":"BIG","pad":"' + ("x" * 2000) + '"}\n'
    buf_in = io.StringIO(giant + sample_lines[0] + "\n" + sample_lines[4] + "\n" + sample_lines[0] + "\n")
    buf_out = io.StringIO()
    counters = audit_stream_incremental(
        buf_in,
        "policies/financial_voice_v1.json",
        buf_out,
        limits=IngestionLimits(max_record_bytes=1500),
        dedup_window=1,
    )
    assert counters["rejected_records"] == 1
    # Because dedup_window=1, sample_lines[0] was evicted by sample_lines[4] and re-audited on 2nd arrival
    assert counters["accepted_calls"] == 3
