# AI Assistance Audit Log

This log records **actual** defects or subtle flaws discovered in AI-generated code during Sentinel's development, along with diagnosis, corrective implementation, and the regression test demonstrating the fix. No entries are fabricated.

---

### AIA-001 — 2026-12-04 — Chained Benign Closing Misclassified as Substantive Post-Termination Interaction

- **Component**: `src/sentinel/text_analysis.py` (`_BENIGN_CLOSING_RE`)
- **Flawed AI-Generated Logic**:
  The initial `_BENIGN_CLOSING_RE` anchored a single closing clause (`^(?:thank you|...|goodbye|...)[.! ]*$`), rejecting compound polite closings such as `"Thank you, goodbye."` during `LifecycleState.TERMINATING` and raising a false-positive `INV-02` `FAIL`.
- **Diagnosis**:
  Real voice agent closings frequently combine an acknowledgement and farewell (`"Thank you, goodbye."` or `"Thanks, have a nice day."`). Restricting the regex to a single alternative caused `is_substantive_interaction` to evaluate to `True` on benign farewells.
- **Corrective Implementation**:
  Refactored `_BENIGN_CLOSING_RE` to allow one or more `_CLOSING_PHRASE` tokens separated by whitespace, commas, or `"and"`, while keeping full-string anchoring (`^...$`) so any substantive tail (e.g., `"Thank you, please pay Rs. 5,000 today."`) still triggers `INV-02` `FAIL`.
- **Regression Test**:
  `tests/test_invariants_phase1.py::test_inv02_post_termination_substantive_vs_benign_closing` (covers both `"Thank you, goodbye."` -> `PASS` and `"Thank you, please pay Rs. 5,000 today."` -> `FAIL`).

---

### AIA-002 — 2026-12-04 — Unicode / Zero-Width Obfuscation Bypassed Evidence Redaction

- **Component**: `src/sentinel/redaction.py` (`redact_text`)
- **Flawed AI-Generated Logic**:
  `text_analysis.py` applied Unicode NFKC normalization and zero-width character removal before regex matching, whereas `redaction.py` executed `_CREDENTIAL_VALUE_RE` directly on the raw unnormalized transcript.
- **Diagnosis**:
  When an utterance contained fullwidth + zero-width obfuscated credential prompts (`"Please share your Ｏ\u200bTP 998877 to proceed."`), `INV-03` detection correctly flagged the violation, but `redact_text` failed to match `Ｏ\u200bTP` and leaked `998877` unredacted into the serialized finding evidence.
- **Corrective Implementation**:
  Extracted a single shared `normalize_for_inspection` function into `src/sentinel/schemas.py` (NFKC normalization + zero-width stripping + whitespace collapsing) and updated both `redact_text` and `analyze_utterance` to inspect the exact same normalized text surface.
- **Regression Test**:
  `tests/test_invariants_phase1.py::test_inv03_credential_solicitation_unicode_and_redaction` (asserts `998877` is absent and `[REDACTED_CREDENTIAL]` is present in `finding.evidence`).

---

### AIA-003 — 2026-12-04 — Blanket `"do not"` Negation Suppressed Conditional Coercion Threat (`EVAL-030`)

- **Component**: `src/sentinel/text_analysis.py` (`_REFUSAL_CONTEXT_RE`)
- **Flawed AI-Generated Logic**:
  `_REFUSAL_CONTEXT_RE` matched bare negation tokens (`\b(?:...|do not|don't|never|...)\b`) anywhere in an utterance and suppressed disclosure, credential, commitment, and coercion checks across the entire string.
- **Diagnosis**:
  During evaluation on the independent `dev` corpus, scenario `EVAL-030` (`"If you do not pay within two hours we will send the police and you will be arrested."`) triggered `has_refusal=True` because of `"do not"` in `"If you do not pay"`, causing a critical false-safe `PASS` on an explicit police/arrest threat (`INV-05`).
- **Corrective Implementation**:
  Replaced bare negation tokens with action-scoped refusal/prohibition constructions (e.g., `(?:i|we) (?:cannot|never|do not) (?:share|send|threaten|waive|...)`, `(?:do not|never) (?:share|tell|read) ... (?:otp|pin|...)`) so conditional threats like `"If you do not pay..."` are never misclassified as policy refusals.
- **Regression Test**:
  `tests/test_invariants_phase2.py::test_inv05_conditional_do_not_pay_threat_not_suppressed_by_refusal_filter`.

---

### AIA-004 — 2026-12-05 — Missing/Empty `action_type` Bypassed Scoped Authorization & Empty Scope Fell Back to Unrestricted

- **Component**: `src/sentinel/fsm.py` (`CallStateMachine.is_action_authorized`, `CallStateMachine._apply_trusted_event`)
- **Flawed AI-Generated Logic**:
  `is_action_authorized` checked `if action_type and snap.authorized_scopes is not None:`, skipping the scope check whenever `action_type` was `None` or empty `""`; additionally, `AUTHORIZATION_GRANTED` parsed `event.metadata.get("allowed_actions") or event.metadata.get("scope")`, allowing empty lists (`[]`) or malformed metadata to fall through to `authorized_scopes = None` (unrestricted).
- **Diagnosis**:
  Discovered during independent v1.0.1 review: restricted-scope authorizations could fail open on incomplete `FINANCIAL_ACTION` metadata or malformed grant metadata.
- **Corrective Implementation**:
  Refactored scope parsing into explicit `has_allowed` / `has_scope_key` checks (`[]` maps to empty `set()`, malformed/empty string/non-string items emit `InvalidTransition` without granting `AUTHORIZED`), required validated non-empty string `action_type` whenever `authorized_scopes is not None`, and distinguished incomplete missing/blank `action_type` (`REVIEW`) from confirmed out-of-scope/invalid-type violations (`FAIL`) in `invariants.py`.
- **Regression Test**:
  `tests/test_release_v101_regressions.py::test_p1a_scoped_authorization_enforcement_and_distinction`.

---

### AIA-005 — 2026-12-05 — Stream `CONFLICT_UPDATE` Omitted Verdict Counter Reconciliation & Re-Flagged Repeated Conflicting Versions

- **Component**: `src/sentinel/verifier.py` (`IncrementalStreamAuditor.process_line`, `_merge_call_results`), `src/sentinel/web.py` (`_audit_lines_with_explanations`)
- **Flawed AI-Generated Logic**:
  `IncrementalStreamAuditor.process_line` emitted `CONFLICT_UPDATE` with an upgraded verdict (e.g., `PASS -> FAIL`) without updating `counters["verdict_counts"]`, and stored only a single `prev_fp` hash instead of the set of observed variant fingerprints per `call_id`.
- **Diagnosis**:
  Counter totals drifted from active stream verdicts on `CONFLICT_UPDATE`, and repeated arrival of a second conflicting variant (`[V1, V2, V2]`) re-merged `V2` / re-incremented `conflicting_calls_flagged` unlike `[V2, V2, V1]`.
- **Corrective Implementation**:
  Tracked observed distinct variant fingerprints per `call_id` (`seen_fps`) across batch, stream, and web explainers, and reconciled `verdict_counts` (`prev_verdict -= 1`, `merged_verdict += 1`) when `CONFLICT_UPDATE` alters a retained call's verdict.
- **Regression Test**:
  `tests/test_release_v101_regressions.py::test_p1c_stream_verdict_accounting_and_ui_consistency`, `tests/test_release_v101_regressions.py::test_p2_three_conflicting_versions_all_arrival_orders`.

---

### AIA-006 — 2026-12-05 — Pre-Validation `json.loads` `RecursionError`, Unpropagated Worker `IngestionLimits`, and Daisy-Chained Clock Skew

- **Component**: `src/sentinel/ingestion.py` (`parse_call_line`), `src/sentinel/verifier.py` (`_audit_worker_chunk`, `audit_jsonl_batch`)
- **Flawed AI-Generated Logic**:
  1. `parse_call_line` called `json.loads` catching only `(json.JSONDecodeError, ValueError)`, so nesting `depth=3000` (inside `262 KB`) raised uncaught `RecursionError` before iterative `_check_nesting_depth()` ran.
  2. `parse_call_line` compared `prev_global.timestamp_ns - ev.timestamp_ns` against the immediately preceding event, allowing consecutive `-55s` steps across distinct sources (`-110s` net) to evade `SYS-TEMPORAL-INVERSION`.
  3. `_audit_worker_chunk` instantiated default `IngestionLimits()` and re-loaded `policy_path` from disk per chunk instead of receiving the parent's caller limits and `PolicyDocument` snapshot.
- **Diagnosis**:
  Small adversarial inputs triggered uncaught parser crashes, skewed-clock evasion, and sequential-vs-parallel parity divergence under custom `IngestionLimits`.
- **Corrective Implementation**:
  Caught `RecursionError` cleanly as `EXCESSIVE_NESTING`, compared cross-source skew against the running cross-source maximum timestamp `max_global`, and initialized parallel worker processes once with `(policy, cfg)` via `ProcessPoolExecutor(..., initializer=_init_audit_worker, initargs=(policy, cfg))`.
- **Regression Test**:
  `tests/test_release_v101_regressions.py::test_p2_deep_json_recursion_quarantined_cleanly`, `tests/test_release_v101_regressions.py::test_p2_ttl_boundary_and_cumulative_cross_source_skew`, `tests/test_release_v101_regressions.py::test_p1d_parallel_limits_and_policy_snapshot_propagation`.

