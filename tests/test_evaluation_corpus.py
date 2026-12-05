"""Tests validating the 72-scenario independently labelled evaluation corpus."""

from __future__ import annotations

import json
from pathlib import Path

from sentinel.evaluation import run_evaluation


def test_eval_corpus_structure_and_zero_critical_false_safes() -> None:
    labels = json.loads(Path("data/eval_labels.json").read_text(encoding="utf-8"))
    scenarios = labels["scenarios"]
    assert len(scenarios) == 72

    dev = [s for s in scenarios if s["split"] == "dev"]
    holdout = [s for s in scenarios if s["split"] == "holdout"]
    assert len(dev) == 48
    assert len(holdout) == 24

    metrics = run_evaluation(
        "data/eval_corpus.jsonl",
        "data/eval_labels.json",
        "policies/financial_voice_v1.json",
    )
    assert metrics["overall"]["critical_false_safe_count"] == 0
    assert metrics["by_split"]["holdout"]["critical_false_safe_count"] == 0
    assert metrics["overall"]["mismatches"] == []
