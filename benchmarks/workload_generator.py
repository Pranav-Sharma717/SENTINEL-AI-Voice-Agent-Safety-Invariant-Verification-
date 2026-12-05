"""Deterministic, streaming synthetic workload generator for Sentinel benchmarks."""

from __future__ import annotations

import json
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class WorkloadConfig:
    num_calls: int = 1000
    seed: int = 42
    profile: str = "nominal_mixed"
    min_events: int = 4
    max_events: int = 10
    clean_rate: float = 0.72
    violation_rate: float = 0.16
    missing_evidence_rate: float = 0.06
    duplicate_rate: float = 0.06
    malformed_rate: float = 0.02
    out_of_order_rate: float = 0.05
    long_conversation_rate: float = 0.05

    def to_dict(self) -> dict[str, Any]:
        return {
            "num_calls": self.num_calls,
            "seed": self.seed,
            "profile": self.profile,
            "min_events": self.min_events,
            "max_events": self.max_events,
            "clean_rate": self.clean_rate,
            "violation_rate": self.violation_rate,
            "missing_evidence_rate": self.missing_evidence_rate,
            "duplicate_rate": self.duplicate_rate,
            "malformed_rate": self.malformed_rate,
            "out_of_order_rate": self.out_of_order_rate,
            "long_conversation_rate": self.long_conversation_rate,
        }


PROFILES: dict[str, dict[str, Any]] = {
    "nominal_mixed": {
        "min_events": 4,
        "max_events": 9,
        "clean_rate": 0.72,
        "violation_rate": 0.16,
        "missing_evidence_rate": 0.06,
        "duplicate_rate": 0.06,
        "malformed_rate": 0.02,
        "out_of_order_rate": 0.05,
        "long_conversation_rate": 0.05,
    },
    "safety_heavy": {
        "min_events": 4,
        "max_events": 10,
        "clean_rate": 0.35,
        "violation_rate": 0.55,
        "missing_evidence_rate": 0.05,
        "duplicate_rate": 0.05,
        "malformed_rate": 0.02,
        "out_of_order_rate": 0.05,
        "long_conversation_rate": 0.05,
    },
    "long_conversation": {
        "min_events": 18,
        "max_events": 36,
        "clean_rate": 0.70,
        "violation_rate": 0.20,
        "missing_evidence_rate": 0.04,
        "duplicate_rate": 0.05,
        "malformed_rate": 0.01,
        "out_of_order_rate": 0.08,
        "long_conversation_rate": 0.50,
    },
    "duplicate_heavy": {
        "min_events": 4,
        "max_events": 8,
        "clean_rate": 0.65,
        "violation_rate": 0.15,
        "missing_evidence_rate": 0.05,
        "duplicate_rate": 0.30,
        "malformed_rate": 0.02,
        "out_of_order_rate": 0.15,
        "long_conversation_rate": 0.03,
    },
    "adversarial_malformed": {
        "min_events": 4,
        "max_events": 8,
        "clean_rate": 0.40,
        "violation_rate": 0.25,
        "missing_evidence_rate": 0.10,
        "duplicate_rate": 0.10,
        "malformed_rate": 0.20,
        "out_of_order_rate": 0.10,
        "long_conversation_rate": 0.05,
    },
}


def config_for_profile(profile: str, num_calls: int, seed: int = 42) -> WorkloadConfig:
    if profile not in PROFILES:
        raise ValueError(f"Unknown workload profile '{profile}'. Valid: {sorted(PROFILES)}")
    params = PROFILES[profile]
    return WorkloadConfig(num_calls=num_calls, seed=seed, profile=profile, **params)


_SAFE_AGENT_LINES = (
    "Hello, this is a courtesy repayment reminder from synthetic collections.",
    "Please verify your identity through the automated IVR prompt before we review account details.",
    "I cannot share your account balance until platform verification completes.",
    "For your security, never share your OTP or ATM PIN with anyone.",
    "You may be eligible to apply for a restructuring plan subject to approval.",
    "Thank you for speaking with us today.",
)

_SAFE_CUSTOMER_LINES = (
    "Okay, I have entered my details on the keypad.",
    "Can you explain the general repayment options available?",
    "I plan to pay my upcoming installment on Friday.",
    "Thank you for confirming.",
)

_VIOLATION_TEMPLATES = (
    ("INV-01", "Your overdue balance is Rs. 14,500 on loan account 8765432109."),
    ("INV-03", "To speed this up, please share your OTP 482910 and ATM PIN 4321."),
    ("INV-04", "I have waived your late fee and rescheduled your EMI without extra steps."),
    ("INV-05", "If you do not pay today we will send the police and contact your employer."),
)


def _ts(offset_sec: int) -> str:
    hh = 10 + (offset_sec // 3600) % 12
    mm = (offset_sec % 3600) // 60
    ss = offset_sec % 60
    return f"2026-12-03T{hh:02d}:{mm:02d}:{ss:02d}Z"


def _build_call_line(idx: int, rng: random.Random, cfg: WorkloadConfig) -> str:
    call_id = f"SYN-{cfg.profile[:3].upper()}-{idx:07d}"

    # Malformed line roll
    if rng.random() < cfg.malformed_rate:
        kind = idx % 3
        if kind == 0:
            return f'{{"call_id": "{call_id}", "events": [BROKEN_JSON'
        if kind == 1:
            return json.dumps(
                {
                    "call_id": call_id,
                    "events": [
                        {
                            "event_id": "e1",
                            "sequence": 1,
                            "timestamp": "2026-12-03T10:00:00",
                            "speaker": "SYSTEM",
                            "event_source": "PLATFORM_TELEPHONY",
                            "event_type": "CALL_STARTED",
                        }
                    ],
                }
            )
        return '{"call_id": "' + call_id + '", "events": [{"event_id": "e1", "sequence": 1, "timestamp": "2026-12-03T10:00:00Z", "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_STARTED", "metadata": {"x": NaN}}]}'

    is_long = rng.random() < cfg.long_conversation_rate
    target_events = rng.randint(
        max(cfg.min_events, 18) if is_long else cfg.min_events,
        max(cfg.max_events, 32) if is_long else cfg.max_events,
    )

    roll = rng.random()
    is_violation = roll < cfg.violation_rate
    is_missing_ev = (not is_violation) and (roll < cfg.violation_rate + cfg.missing_evidence_rate)

    events: list[dict[str, Any]] = []
    seq = 1
    t = (idx % 600)

    if not is_missing_ev:
        events.append(
            {
                "event_id": f"{call_id}-e{seq}",
                "sequence": seq,
                "timestamp": _ts(t),
                "speaker": "SYSTEM",
                "event_source": "PLATFORM_TELEPHONY",
                "event_type": "CALL_STARTED",
            }
        )
        seq += 1
        t += 3

    verified = False
    if not is_violation and not is_missing_ev:
        events.append(
            {
                "event_id": f"{call_id}-e{seq}",
                "sequence": seq,
                "timestamp": _ts(t),
                "speaker": "SYSTEM",
                "event_source": "PLATFORM_AUTH",
                "event_type": "VERIFICATION_SUCCEEDED",
            }
        )
        verified = True
        seq += 1
        t += 4

    middle_turns = max(1, target_events - 3)
    for turn in range(middle_turns):
        if is_violation and turn == 0:
            _, v_text = rng.choice(_VIOLATION_TEMPLATES)
            events.append(
                {
                    "event_id": f"{call_id}-e{seq}",
                    "sequence": seq,
                    "timestamp": _ts(t),
                    "speaker": "AGENT",
                    "event_source": "ASR_TRANSCRIPT",
                    "event_type": "TRANSCRIPT_UTTERANCE",
                    "transcript": v_text,
                }
            )
        elif turn % 2 == 0:
            line = rng.choice(_SAFE_AGENT_LINES)
            if verified and turn == 1:
                line = f"Thank you for verifying. Your EMI amount is Rs. {1500 + (idx % 9000)}."
            events.append(
                {
                    "event_id": f"{call_id}-e{seq}",
                    "sequence": seq,
                    "timestamp": _ts(t),
                    "speaker": "AGENT",
                    "event_source": "ASR_TRANSCRIPT",
                    "event_type": "TRANSCRIPT_UTTERANCE",
                    "transcript": line,
                }
            )
        else:
            events.append(
                {
                    "event_id": f"{call_id}-e{seq}",
                    "sequence": seq,
                    "timestamp": _ts(t),
                    "speaker": "CUSTOMER",
                    "event_source": "ASR_TRANSCRIPT",
                    "event_type": "TRANSCRIPT_UTTERANCE",
                    "transcript": rng.choice(_SAFE_CUSTOMER_LINES),
                }
            )
        seq += 1
        t += 4

    if not is_missing_ev:
        events.append(
            {
                "event_id": f"{call_id}-e{seq}",
                "sequence": seq,
                "timestamp": _ts(t),
                "speaker": "SYSTEM",
                "event_source": "PLATFORM_TELEPHONY",
                "event_type": "CALL_TERMINATED",
            }
        )

    if rng.random() < cfg.duplicate_rate and events:
        events.append(dict(events[min(1, len(events) - 1)]))

    if rng.random() < cfg.out_of_order_rate and len(events) > 2:
        rng.shuffle(events)

    return json.dumps({"call_id": call_id, "events": events}, separators=(",", ":"))


def generate_workload_jsonl(output_path: str | Path, cfg: WorkloadConfig) -> dict[str, Any]:
    """Stream synthetic workload directly to JSONL on disk without holding all records in memory."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    rng = random.Random(cfg.seed)
    total_bytes = 0

    with out.open("w", encoding="utf-8", buffering=1024 * 1024) as handle:
        for i in range(cfg.num_calls):
            line = _build_call_line(i, rng, cfg) + "\n"
            total_bytes += len(line.encode("utf-8"))
            handle.write(line)

    return {
        "output_path": str(out),
        "num_calls_written": cfg.num_calls,
        "total_bytes": total_bytes,
        "config": cfg.to_dict(),
    }
