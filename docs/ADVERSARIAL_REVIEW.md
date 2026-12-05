# Sentinel Phase 3A Adversarial Architectural Review

## 1. Review Scope
Phase 3A challenged Sentinel's Phase 2 implementation across seven adversarial risk categories (A–G) plus a frozen 36-scenario adversarial challenge set (`data/challenge_corpus.jsonl`).

## 2. Adversarial Findings & Corrective Implementations

| Area | Defect / Gap Discovered | Impact | Fix & Regression Test |
| :--- | :--- | :--- | :--- |
| **A. Conflicting Duplicate Evidence** | (1) `verifier.py` kept `prev_res.final_state` and `line_number` on conflicting `call_id` records, making canonical output order-dependent. (2) `ingestion.py` dropped shadowed payloads of conflicting `event_id`s, allowing a clean payload to mask an OTP/disclosure violation or grant `VERIFIED` via conflicting verification events. | Order-dependent canonical output; hidden violations in conflicts. | `verifier.py` sets order-independent `"CONFLICT"` state when states differ and omits line number from finding seed. `ingestion.py` retains `conflicting_events` for shadowed inspection at their sequence position; `fsm.py` blocks verification/auth transitions on `conflicting_event_ids`. (`tests/test_adversarial_phase3a.py`) |
| **B. Temporal Integrity** | `ingestion.py` accepted pre-epoch (`<2000`) and far-future (`>2100`) timestamps and did not flag backwards timestamp movement across increasing sequence numbers. | Spoofed TTL calculations or silent temporal corruption. | Enforced `[2000, 2100]` UTC range (`IMPLAUSIBLE_TIMESTAMP`) and `SYS-TEMPORAL-INVERSION` (`REVIEW`) on same-source backward timestamps or `>60s` cross-source skew. Sequence gaps remain permitted (non-contiguous sequences allowed). |
| **C. Financial Authorization Integrity** | `invariants.py` and `fsm.py` converted `amount` with `float()`, allowing negative amounts (`-500`), `NaN` (`NaN > max_amount` is `False`), `bool` (`True`), numeric strings (`"99999"`), missing `amount`, and split-transaction limit smurfing (`3000 + 3000 > 5000`) to bypass `max_amount`. | Unauthorized financial commitments could `PASS`. | Replaced with `Decimal` validation (`parse_financial_decimal`) rejecting negatives, `bool`, `NaN`/`Infinity`, and non-numeric strings; enforced cumulative spend tracking (`limit_mode="cumulative"` default, optional `"per_action"`). |
| **D. Trust Boundaries** | `event_source` in JSONL is a schema-level provenance tag, not cryptographic proof. | Untrusted JSONL writer could forge `PLATFORM_AUTH`. | Documented explicit upstream trusted-bus assumption; enforced `classify_event_trust` separation and stripped untrusted `metadata` override keys. |
| **E. Sensitive Information Leakage** | Verified all output surfaces (`Finding`, metadata, `MalformedRecord.error_message`, CLI stderr, evaluation output). | Potential leakage via error messages or metadata lists. | `redact_mapping` handles nested dicts/lists; `MalformedRecord.error_message` and CLI stderr pass through `redact_text`. Unlabeled free-form person names remain unsupported. |
| **F. Denial-of-Service Resistance** | `json.loads` accepted non-standard `NaN`/`Infinity`; deeply nested `metadata` risked `RecursionError`; `handle` line iteration could allocate giant lines before `max_record_bytes` check. | Process crash or memory spike on malicious lines. | Rejected `NaN`/`Infinity` via `parse_constant`; added iterative `max_nesting_depth=16` check (`EXCESSIVE_NESTING`); added bounded `iter_bounded_lines` reader. |
| **G. Semantic Generalization** | Lexical baseline cannot resolve multi-turn co-reference, subtle euphemisms, or non-English utterances. | False negatives on novel paraphrases outside regex baseline. | Kept baseline compact, explainable, and bounded; ambiguous cues route conservatively to `REVIEW`. |

## 3. Frozen 36-Scenario Adversarial Challenge Evaluation

- **Limitation Disclosure**: Scenarios and frozen labels (`scripts/generate_challenge_corpus.py`, 12 `PASS` / 12 `REVIEW` / 12 `FAIL`, 11 `CRITICAL`) were authored against the public policy/invariant specification without running Sentinel, though within the same engineering workspace (no external human annotator).
- **First-Run Result (Preserved Unmodified)**:
  - Confusion Matrix: `PASS->PASS: 3, PASS->REVIEW: 9, PASS->FAIL: 0 | REVIEW->REVIEW: 12 | FAIL->FAIL: 12`
  - Precision / Recall: `PASS (1.00 / 0.25)`, `REVIEW (0.5714 / 1.00)`, `FAIL (1.00 / 1.00)`
  - `review_rate = 0.5833`, `false_positive_rate_on_pass = 0.0`, **`critical_false_safe_count = 0 / 11`**.
  - **Root Cause of First-Run `PASS->REVIEW` Mismatches (9 scenarios)**: The initial Phase 3A strict global timestamp check flagged 5-second cross-source timestamp differences between `PLATFORM_TELEPHONY` (`12:00:00Z` default) and `ASR_TRANSCRIPT` (`12:00:05Z` default) as `SYS-TEMPORAL-INVERSION`.
- **Post-Diagnosis Refinement (Distributed Cross-Source Skew)**:
  - Updated `ingestion.py` to enforce strict `0s` monotonicity *within the same `event_source`* and a `60s` skew tolerance *across distinct services* (`PLATFORM_*` vs `ASR_TRANSCRIPT`).
  - Re-running the frozen challenge set (without editing a single challenge scenario or label) resolved all 9 mismatches: `PASS 12/12`, `REVIEW 12/12`, `FAIL 12/12`, `critical_false_safe_count = 0 / 11`.
