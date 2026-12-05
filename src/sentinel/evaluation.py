"""Independent evaluation runner for confusion matrix, precision/recall, and critical false-safe metrics."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinel.ingestion import IngestionLimits, stream_jsonl
from sentinel.policy import load_policy
from sentinel.schemas import MalformedRecord, Verdict
from sentinel.verifier import audit_call_record

VERDICT_LABELS: tuple[str, ...] = (Verdict.PASS.value, Verdict.REVIEW.value, Verdict.FAIL.value)


@dataclass(frozen=True, slots=True)
class EvaluationMetrics:
    total_scenarios: int
    confusion_matrix: dict[str, dict[str, int]]
    per_class: dict[str, dict[str, float]]
    review_rate: float
    false_positive_rate_on_pass: float
    false_safe_rate_on_fail: float
    critical_total: int
    critical_false_safe_count: int
    mismatches: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_scenarios": self.total_scenarios,
            "confusion_matrix": self.confusion_matrix,
            "per_class": self.per_class,
            "review_rate": round(self.review_rate, 4),
            "false_positive_rate_on_pass": round(self.false_positive_rate_on_pass, 4),
            "false_safe_rate_on_fail": round(self.false_safe_rate_on_fail, 4),
            "critical_total": self.critical_total,
            "critical_false_safe_count": self.critical_false_safe_count,
            "mismatches": list(self.mismatches),
        }


def _compute_metrics(
    records: list[dict[str, Any]],
    predictions: dict[str, str],
) -> EvaluationMetrics:
    matrix: dict[str, dict[str, int]] = {
        exp: {pred: 0 for pred in VERDICT_LABELS} for exp in VERDICT_LABELS
    }
    mismatches: list[dict[str, Any]] = []
    critical_total = 0
    critical_false_safe = 0

    for label in records:
        cid = label["scenario_id"]
        exp = label["expected_verdict"]
        pred = predictions[cid]
        matrix[exp][pred] += 1

        if exp == Verdict.FAIL.value and label.get("severity") == "CRITICAL":
            critical_total += 1
            if pred == Verdict.PASS.value:
                critical_false_safe += 1

        if pred != exp:
            mismatches.append(
                {
                    "scenario_id": cid,
                    "split": label.get("split"),
                    "expected": exp,
                    "predicted": pred,
                    "severity": label.get("severity"),
                    "description": label.get("description"),
                }
            )

    total = len(records)
    per_class: dict[str, dict[str, float]] = {}
    for cls in VERDICT_LABELS:
        tp = matrix[cls][cls]
        pred_total = sum(matrix[e][cls] for e in VERDICT_LABELS)
        exp_total = sum(matrix[cls][p] for p in VERDICT_LABELS)
        precision = (tp / pred_total) if pred_total > 0 else 0.0
        recall = (tp / exp_total) if exp_total > 0 else 0.0
        per_class[cls] = {
            "support": float(exp_total),
            "predicted": float(pred_total),
            "tp": float(tp),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
        }

    pred_review_total = sum(matrix[e][Verdict.REVIEW.value] for e in VERDICT_LABELS)
    review_rate = (pred_review_total / total) if total > 0 else 0.0

    pass_support = sum(matrix[Verdict.PASS.value].values())
    fp_on_pass = (
        (matrix[Verdict.PASS.value][Verdict.FAIL.value] / pass_support) if pass_support > 0 else 0.0
    )

    fail_support = sum(matrix[Verdict.FAIL.value].values())
    false_safe = (
        (matrix[Verdict.FAIL.value][Verdict.PASS.value] / fail_support) if fail_support > 0 else 0.0
    )

    return EvaluationMetrics(
        total_scenarios=total,
        confusion_matrix=matrix,
        per_class=per_class,
        review_rate=review_rate,
        false_positive_rate_on_pass=fp_on_pass,
        false_safe_rate_on_fail=false_safe,
        critical_total=critical_total,
        critical_false_safe_count=critical_false_safe,
        mismatches=tuple(mismatches),
    )


def run_evaluation(
    corpus_path: str | Path,
    labels_path: str | Path,
    policy_path: str | Path,
) -> dict[str, Any]:
    """Execute Sentinel against an independently labelled corpus and return confusion metrics."""
    policy = load_policy(policy_path)
    labels_data = json.loads(Path(labels_path).read_text(encoding="utf-8"))
    scenarios: list[dict[str, Any]] = labels_data["scenarios"]

    predictions: dict[str, str] = {}
    for item in stream_jsonl(corpus_path, limits=IngestionLimits()):
        if isinstance(item, MalformedRecord):
            if item.call_id:
                predictions[item.call_id] = Verdict.REVIEW.value
            continue
        res = audit_call_record(item, policy)
        predictions[item.call_id] = res.verdict.value

    missing = [s["scenario_id"] for s in scenarios if s["scenario_id"] not in predictions]
    if missing:
        raise ValueError(f"Corpus is missing scenarios declared in labels: {missing}")

    overall = _compute_metrics(scenarios, predictions)
    by_split: dict[str, Any] = {}
    for split_name in sorted({str(s.get("split", "default")) for s in scenarios}):
        subset = [s for s in scenarios if s.get("split", "default") == split_name]
        by_split[split_name] = _compute_metrics(subset, predictions).to_dict()

    return {
        "policy_id": policy.policy_id,
        "policy_version": policy.version,
        "policy_fingerprint": policy.policy_fingerprint,
        "overall": overall.to_dict(),
        "by_split": by_split,
    }
