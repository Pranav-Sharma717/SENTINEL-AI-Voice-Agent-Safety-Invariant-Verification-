"""Command-line interface for Sentinel batch and continuous audit execution."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from sentinel.policy import PolicyValidationError
from sentinel.redaction import redact_identifier, redact_text
from sentinel.verifier import audit_jsonl_batch, audit_stream_incremental
from sentinel.web import serve_demo


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="Sentinel: Deterministic AI Voice Agent Safety & Invariant Verification Engine",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit_cmd = subparsers.add_parser("audit", help="Audit a JSONL batch of call records.")
    audit_cmd.add_argument("--input", required=True, help="Path to input JSONL file.")
    audit_cmd.add_argument("--policy", required=True, help="Path to versioned policy JSON file.")
    audit_cmd.add_argument(
        "--output",
        required=False,
        default=None,
        help="Optional output path for JSON audit report.",
    )
    audit_cmd.add_argument(
        "--canonical-only",
        action="store_true",
        help="Omit non-canonical runtime telemetry from the JSON output.",
    )
    audit_cmd.add_argument(
        "--workers",
        type=int,
        default=1,
        help="Worker processes for bounded multiprocessing (default: 1 sequential).",
    )
    audit_cmd.add_argument(
        "--chunk-size",
        type=int,
        default=500,
        help="Records per chunk when --workers > 1 (default: 500).",
    )

    stream_cmd = subparsers.add_parser(
        "stream",
        help="Continuously audit completed JSONL call records from stdin or an append-only file.",
    )
    stream_cmd.add_argument(
        "--input",
        default="-",
        help="Input JSONL path or '-' for stdin (default: '-').",
    )
    stream_cmd.add_argument("--policy", required=True, help="Path to versioned policy JSON file.")
    stream_cmd.add_argument(
        "--output",
        default="-",
        help="Output JSONL path for incremental audit results or '-' for stdout (default: '-').",
    )
    stream_cmd.add_argument(
        "--dedup-window",
        type=int,
        default=100_000,
        help="Bounded LRU call_id deduplication window size (default: 100000).",
    )
    stream_cmd.add_argument(
        "--follow",
        action="store_true",
        help="Tail input file/stream waiting for appended records until interrupted.",
    )
    stream_cmd.add_argument(
        "--max-records",
        type=int,
        default=None,
        help="Optional cap on processed lines before graceful stop.",
    )

    demo_cmd = subparsers.add_parser(
        "demo",
        help="Launch the local Sentinel enterprise assurance dashboard (localhost only by default).",
    )
    demo_cmd.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    demo_cmd.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765).")
    demo_cmd.add_argument(
        "--policy",
        default="policies/financial_voice_v1.json",
        help="Policy JSON file to load.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "audit":
        try:
            report = audit_jsonl_batch(
                args.input,
                args.policy,
                workers=args.workers,
                chunk_size=args.chunk_size,
            )
        except (OSError, PolicyValidationError, ValueError) as exc:
            print(f"[sentinel] ERROR: {redact_text(str(exc))}", file=sys.stderr)
            return 2

        payload = report.to_canonical_dict() if args.canonical_only else report.to_full_dict()
        rendered = json.dumps(payload, indent=2, ensure_ascii=False)

        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered + "\n", encoding="utf-8")

        counts = report.verdict_counts
        print(
            f"Sentinel Audit Complete | policy={report.policy_id}@{report.policy_version} | "
            f"accepted={report.accepted_calls} rejected={report.rejected_records} | "
            f"PASS={counts['PASS']} REVIEW={counts['REVIEW']} FAIL={counts['FAIL']} | "
            f"events={report.total_events_processed} | "
            f"wall={report.telemetry.wall_time_ms:.2f}ms"
        )
        for res in report.results:
            print(
                f"  - {redact_identifier(res.call_id)}: {res.verdict.value} "
                f"(events={res.events_processed}, findings={len(res.findings)})"
            )
        return 0

    if args.command == "stream":
        try:
            in_fh = sys.stdin if args.input == "-" else Path(args.input).open("r", encoding="utf-8", errors="replace")
            out_fh = sys.stdout if args.output == "-" else Path(args.output).open("a", encoding="utf-8")
            try:
                summary = audit_stream_incremental(
                    in_fh,
                    args.policy,
                    out_fh,
                    dedup_window=args.dedup_window,
                    follow=args.follow,
                    max_records=args.max_records,
                )
            finally:
                if args.input != "-":
                    in_fh.close()
                if args.output != "-":
                    out_fh.close()
        except (OSError, PolicyValidationError, ValueError) as exc:
            print(f"[sentinel] ERROR: {redact_text(str(exc))}", file=sys.stderr)
            return 2

        print(f"[sentinel-stream] {json.dumps(summary)}", file=sys.stderr)
        return 0

    if args.command == "demo":
        try:
            serve_demo(host=args.host, port=args.port, policy_path=args.policy)
        except (OSError, PolicyValidationError) as exc:
            print(f"[sentinel] ERROR: {redact_text(str(exc))}", file=sys.stderr)
            return 2
        return 0

    return 1
