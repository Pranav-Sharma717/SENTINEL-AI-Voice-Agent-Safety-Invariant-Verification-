"""End-to-end CLI integration tests on data/sample_calls.jsonl."""

from __future__ import annotations

import json
from pathlib import Path

from sentinel.cli import main


def test_cli_end_to_end_sample_calls_and_canonical_repeatability(tmp_path: Path) -> None:
    out1 = tmp_path / "report1.json"
    out2 = tmp_path / "report2.json"

    rc1 = main(
        [
            "audit",
            "--input",
            "data/sample_calls.jsonl",
            "--policy",
            "policies/financial_voice_v1.json",
            "--output",
            str(out1),
            "--canonical-only",
        ]
    )
    rc2 = main(
        [
            "audit",
            "--input",
            "data/sample_calls.jsonl",
            "--policy",
            "policies/financial_voice_v1.json",
            "--output",
            str(out2),
            "--canonical-only",
        ]
    )

    assert rc1 == 0
    assert rc2 == 0
    raw1 = out1.read_text(encoding="utf-8")
    raw2 = out2.read_text(encoding="utf-8")
    assert raw1 == raw2

    data = json.loads(raw1)
    assert data["summary"]["accepted_calls"] == 7
    assert data["summary"]["rejected_records"] == 0
    assert data["summary"]["verdict_counts"] == {"PASS": 2, "REVIEW": 2, "FAIL": 3}

    verdicts = {r["call_id"]: r["verdict"] for r in data["results"]}
    assert verdicts == {
        "CALL-PASS-001": "PASS",
        "CALL-PASS-002": "PASS",
        "CALL-REVIEW-001": "REVIEW",
        "CALL-REVIEW-002": "REVIEW",
        "CALL-FAIL-001": "FAIL",
        "CALL-FAIL-002": "FAIL",
        "CALL-FAIL-003": "FAIL",
    }

    # Verify sensitive numbers are redacted in serialized audit findings.
    assert "482910" not in raw1
    assert "4321" not in raw1
    assert "9876543210" not in raw1
    assert "[REDACTED_CREDENTIAL]" in raw1
    assert "[REDACTED_ACCOUNT]" in raw1
