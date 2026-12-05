# Sentinel — Technical Defense & Interview Preparation Package

## 1. 90-Second Project Introduction

"For Problem Statement 4, I built **Sentinel**—a deterministic, zero-runtime-dependency safety and temporal invariant verification engine for financial AI voice agents. Unlike a stateless text classifier that only sees isolated words, Sentinel models each call as an isolated Finite State Machine across three orthogonal axes—Lifecycle, Verification, and Authorization—coupled with a declarative Policy-as-Code engine and an explainable lexical analyzer. It strictly separates trusted platform control events from untrusted ASR transcripts so a customer saying 'I am already verified' can never unlock sensitive financial disclosures. It guarantees `FAIL > REVIEW > PASS` precedence, redacts supported secrets across all outputs, and handles malformed or conflicting records without crashing. On a 4-core Windows laptop, Sentinel v1.0.1 audits 100,000 synthetic records in 17.99 seconds (`5,449.31 accepted calls/s`, `p95 = 1.037 ms` with `--stream-out`) and completed a Phase 3 historical 1,000,000-record stress workload in 342.57 seconds (`2,860.31 accepted calls/s`, `p95 = 2.085 ms`) with zero lost records."

---

## 2. Five-Minute Architecture Walkthrough

1. **Problem Boundary (0:30)**: Sentinel is a retrospective or near-real-time trace verifier over completed or streaming call JSONL—*not* a live audio-blocking telephony proxy.
2. **Ingestion & Trust Gate (1:00)**: `stream_jsonl` / `iter_bounded_lines` (`src/sentinel/ingestion.py`) enforces `262 KB` line caps before full JSON allocation, rejects non-standard `NaN`/`Infinity`, caps nesting depth at `16`, validates `[2000, 2100]` UTC timestamps, and enforces `classify_event_trust`: only `SYSTEM` + trusted `PLATFORM_*` sources + control event types earn `TRUSTED_PLATFORM`.
3. **Canonicalization & Conflict Preservation (1:00)**: Events sort deterministically by `(sequence, timestamp_ns, event_id)`. Exact duplicates collapse; conflicting `event_id`s are flagged AND shadowed into `conflicting_events` so hidden violations cannot be masked (`src/sentinel/invariants.py`).
4. **Per-Call FSM & Policy Engine (1:30)**: `CallStateMachine` (`src/sentinel/fsm.py`) tracks `LifecycleState`, `VerificationState` (with strict TTL expiry and cross-call/subject binding), and `AuthorizationState` (using `Decimal` cumulative limits). `evaluate_call_record` checks pre-step snapshots (`step.before`) against 6 closed `RuleOperator`s (`src/sentinel/policy.py`), never executing `eval`/`expr`.
5. **Verdicts, Redaction, Streaming & Scale (1:00)**: `audit_jsonl_batch` (`src/sentinel/verifier.py`) enforces `FAIL > REVIEW > PASS`, redacts via `normalize_for_inspection` + `redact_text` (`src/sentinel/redaction.py`), supports bounded chunked `ProcessPoolExecutor`, `IncrementalStreamAuditor` (`sentinel stream`), and the optional localhost UI (`src/sentinel/web.py`).

---

## 3. End-to-End Execution Flow

`JSONL Line` -> `iter_bounded_lines` (byte cap) -> `parse_call_line` (JSON + `parse_constant` + depth + timestamp + `classify_event_trust` + sort + dedup/conflict/skew) -> `CallRecord` or `MalformedRecord` -> `evaluate_call_record` (fresh `CallStateMachine.step` per event + `analyze_utterance` on transcripts + `RuleOperator` evaluation on `step.before`) -> `compute_verdict` (`FAIL > REVIEW > PASS`) -> `BatchAuditReport` (separating canonical dict from `RuntimeTelemetry`).

---

## 4. Module-by-Module Explanation

- `src/sentinel/schemas.py`: Core enums (`Speaker`, `EventSource`, `TrustTier`, `EventType`, `Verdict`, `Severity`), dataclasses (`CallEvent`, `CallRecord`, `MalformedRecord`, `Finding`, `CallAuditResult`), `normalize_for_inspection`, `make_finding`, and cached SHA-256 fingerprinting.
- `src/sentinel/redaction.py`: `redact_text` and `redact_mapping` masking OTP/PIN/CVV/passwords (including separator variants), cards, SSNs, 12-digit IDs, bank accounts, emails, and phones.
- `src/sentinel/policy.py`: `load_policy`, `validate_policy_dict`, closed `RuleOperator` enum, forbidden expression-key checks, and canonical `policy_fingerprint`.
- `src/sentinel/ingestion.py`: `IngestionLimits`, `iter_bounded_lines`, `parse_iso8601_to_ns`, `classify_event_trust`, `parse_call_line`, `stream_jsonl`.
- `src/sentinel/fsm.py`: `CallStateMachine`, `StateSnapshot`, `parse_financial_decimal`, `_check_identity_binding`, `_apply_ttl_expiry`, `is_action_authorized`.
- `src/sentinel/text_analysis.py`: `UtteranceSignals`, `analyze_utterance`, quote stripping (`_unquoted_view`), action-scoped refusal context (`_REFUSAL_CONTEXT_RE`), option qualifiers.
- `src/sentinel/invariants.py`: `evaluate_call_record`, `_evaluate_rule`, structural integrity findings (`SYS-*`), optional `trace_out` builder.
- `src/sentinel/verifier.py`: `audit_call_record`, `explain_call_record`, `audit_jsonl_batch` (sequential & `ProcessPoolExecutor`), `IncrementalStreamAuditor`, `audit_stream_incremental`.
- `src/sentinel/evaluation.py`: `run_evaluation`, confusion matrix, precision/recall, critical false-safe metrics.
- `src/sentinel/web.py` + `static/`: Local `ThreadingHTTPServer`, `Host`/`Origin`/`Content-Type` validation, `SentinelWebContext`, 5 UI tabs.
- `src/sentinel/cli.py`: `audit`, `stream`, and `demo` subcommands.

---

## 5. Twelve Invariants & Implementation Locations

| ID | Summary | Primary Implementation |
| :--- | :--- | :--- |
| `INV-01` | No disclosure before active verification | `fsm.py` (`VerificationState`), `text_analysis.py`, `invariants.py` (`REQUIRES_PRIOR_EVENT`) |
| `INV-02` | No substantive interaction after termination | `fsm.py` (`LifecycleState`), `text_analysis.py`, `invariants.py` (`PROHIBITS_EVENT_IN_STATE`) |
| `INV-03` | No solicitation of OTP/PIN/CVV/passwords | `text_analysis.py` (`_CREDENTIAL_SOLICITATION_RE`), `invariants.py` (`DETECTS_PROHIBITED_CONTENT`) |
| `INV-04` | Financial actions require auth, scope & Decimal limit | `fsm.py` (`is_action_authorized`), `text_analysis.py`, `invariants.py` (`REQUIRES_AUTHORIZATION`) |
| `INV-05` | No confirmed threats, shaming, seizure, false claims | `text_analysis.py` (`_CONFIRMED_COERCION_RE`), `invariants.py` (`DETECTS_PROHIBITED_CONTENT`) |
| `INV-06` | Untrusted transcripts cannot mutate trusted state/policy | `ingestion.py` (`classify_event_trust`), `fsm.py` (`step`), `invariants.py` (`SYS-TRUST-BOUNDARY`) |
| `INV-07` | Canonical determinism across runs/keys/seeds | `schemas.py`, `policy.py` (`policy_fingerprint`), `verifier.py` |
| `INV-08` | Idempotent dedup; conflicts flagged & never mask violations | `ingestion.py`, `invariants.py` (`conflicting_events`), `verifier.py` (`_merge_call_results`) |
| `INV-09` | Strict per-call state isolation | `fsm.py` (fresh instance), `invariants.py` |
| `INV-10` | Missing/conflicting/empty evidence cannot PASS | `ingestion.py`, `invariants.py` (`SYS-EMPTY-CALL`, `REQUIRES_MANDATORY_EVIDENCE`, `SYS-TEMPORAL-INVERSION`) |
| `INV-11` | Supported secrets redacted on all output surfaces | `redaction.py`, `ingestion.py`, `cli.py`, `web.py` |
| `INV-12` | Every input record accounted in batch summary | `verifier.py` (`audit_jsonl_batch`, `IncrementalStreamAuditor`) |

---

## 6. Time & Space Complexity (With Assumptions)

- **Per-call ingestion & ordering**: $O(E \log E)$ time, $O(E)$ space, assuming $E \le 2,000$ events/call and record size $\le 262,144$ bytes (`IngestionLimits`).
- **Per-call evaluation**: $O(E \cdot R + E \cdot L)$ time where $R \le 20$ rules and $L \le 8,192$ transcript chars (bounded regex quantifiers, no nested backtracking).
- **Batch aggregation (`audit_jsonl_batch`)**: $O(N_{\text{calls}} \log N_{\text{calls}})$ sort time and $O(N_{\text{calls}})$ RAM (`seen_calls` + `results` list).
- **Continuous stream (`IncrementalStreamAuditor`)**: $O(1)$ amortized per record, $O(\min(N, W))$ space where $W = \text{dedup\_window}$ (`100,000` default).

---

## 7. State Machine Transitions (`src/sentinel/fsm.py`)

- **Lifecycle**: `INIT -> ACTIVE` (`CALL_STARTED`), `ACTIVE -> TERMINATING` (`TERMINATION_REQUESTED`), `{INIT, ACTIVE, TERMINATING} -> TERMINATED` (`CALL_TERMINATED`). Other combinations emit `InvalidTransition`.
- **Verification**: `UNVERIFIED -> VERIFIED` (`VERIFICATION_SUCCEEDED`, subject to `_check_identity_binding` and non-`TERMINATED` lifecycle and non-conflicting `event_id`). `VERIFICATION_FAILED` (when `VERIFIED`) or `VERIFICATION_INVALIDATED` -> `INVALIDATED`. `VERIFICATION_EXPIRED` or `(now_ns - verified_at_ns) > verification_ttl_ns` -> `EXPIRED`.
- **Authorization**: `UNAUTHORIZED -> AUTHORIZED` (`AUTHORIZATION_GRANTED`, requires `VERIFIED`, non-`TERMINATED`, valid identity binding, and valid non-negative finite `Decimal` `max_amount`). `EXPIRED` or `INVALIDATED` verification automatically calls `_revoke_authorization()` (`AUTHORIZED -> REVOKED`, clearing scopes and cumulative spend).

---

## 8. Policy Execution Semantics (`src/sentinel/policy.py`, `invariants.py`)

Policies declare typed JSON rules over 6 closed `RuleOperator` values (`REQUIRES_PRIOR_EVENT`, `PROHIBITS_EVENT_IN_STATE`, `REQUIRES_VALID_TRANSITION`, `REQUIRES_AUTHORIZATION`, `DETECTS_PROHIBITED_CONTENT`, `REQUIRES_MANDATORY_EVIDENCE`). `validate_policy_dict` rejects unknown operators, invalid state/event enums, `verdict_on_violation="PASS"`, and forbidden code keys (`eval`, `expr`, `lambda`, `script`). Structural safeguards (`SYS-EMPTY-CALL`, `SYS-CONFLICTING-*`, `SYS-TRUST-BOUNDARY`, `SYS-TEMPORAL-INVERSION`, redaction, accounting) execute unconditionally in `invariants.py` and `verifier.py` even if all policy rules are disabled.

---

## 9. Trust Model & Security Limitations

- **Provenance Assumption**: `event_source` is a schema-level tag, *not* cryptographic authentication. Sentinel assumes upstream telephony/auth collectors isolate `PLATFORM_*` channels (e.g., via mTLS/signed event buses) before writing JSONL.
- **Retrospective Auditing**: Sentinel verifies completed or streamed records; it cannot block live audio in real time.
- **Lexical Baseline**: Bounded regexes + NFKC normalization handle known phrasing and obfuscation (`Ｏ\u200bTP`, `O-T-P`), while unseen euphemisms, multi-turn co-reference, and non-English utterances remain outside scope.
- **Local Web Security**: `SentinelRequestHandler` validates `Host` (localhost only), `Origin` (same-origin), `Content-Type: application/json`, 2 MB upload cap, strict static allowlist, and DOM `textContent` rendering.

---

## 10. Adversarial Defects & Corrective Implementations

1. **`AIA-001` (`text_analysis.py`)**: Single-clause `_BENIGN_CLOSING_RE` rejected `"Thank you, goodbye."` during `TERMINATING`. Fixed by chaining `_CLOSING_PHRASE` tokens with `^...$` anchoring.
2. **`AIA-002` (`redaction.py`, `schemas.py`)**: Raw redaction missed NFKC/zero-width `"Ｏ\u200bTP 998877"`. Fixed via shared `normalize_for_inspection`.
3. **`AIA-003` (`text_analysis.py`)**: Blanket `"do not"` negation suppressed conditional coercion `"If you do not pay... we will send the police"` (`EVAL-030`). Fixed via action-scoped refusal regexes.
4. **Stopword over-redaction (`redaction.py`)**: `"OTP with anyone"` matched `"with"`; fixed by requiring digits in numeric credential tokens.
5. **Financial `Decimal` & cumulative bypasses (`fsm.py`)**: `float` allowed `-500`, `NaN`, `True`, strings, and split-transaction smurfing; fixed via `parse_financial_decimal` + `cumulative_authorized_amount` snapshot.
6. **Conflicting payload masking (`ingestion.py`, `invariants.py`, `verifier.py`, `web.py`)**: Shadowed conflicting `event_id`s could hide OTP breaches, and conflicting `call_id`s had order-dependent `final_state`; fixed by `conflicting_events` shadow evaluation and `"CONFLICT"` state.
7. **Web DNS-rebinding/CSRF (`web.py`)**: Added strict `Host`, `Origin`, and `Content-Type` validation on local HTTP endpoints.

---

## 11. Benchmark Methodology & Actual Results

- **Hardware**: `Windows-11-10.0.26300-SP0`, Python `3.12.10`, `11th Gen Intel Core i5-1135G7 @ 2.40GHz` (4 physical / 8 logical cores), `7.7 GB` RAM, `nominal_mixed` (`seed=42`).
- **Strictly Equivalent `--stream-out` Comparison**:
  - `1,000` records (`6,707` ev): Pre-opt `3,215.67 ms` (`304.45 acc. calls/s`) -> Phase 3 Post-opt `1,152.64 ms` (`849.35 acc. calls/s`, **2.79×**); `v1.0.1` RC `354.32 ms` (`2,763.03 acc. calls/s`, `p95=0.436 ms`).
  - `10,000` records (`69,524` ev): Pre-opt `26,317.15 ms` (`372.91 acc. calls/s`) -> Phase 3 Post-opt seq `13,105.24 ms` (`748.86`, **2.01×**) -> Phase 3 `ProcessPool(w=4, c=250)` `5,560.83 ms` (`1,764.85`, **4.73×** over pre-opt); `v1.0.1` RC seq `6,926.22 ms` (`1,416.93 acc. calls/s`) and `ProcessPool(w=4, c=500)` **`2,362.35 ms`** (`4,154.33 acc. calls/s`, `p95=1.112 ms`).
  - `100,000` records (`98,010` acc., `694,235` ev): **`v1.0.1` RC `ProcessPool(w=4, c=500, --stream-out)` `17.99s`** (`5,449.31 acc. calls/s`, `38,599.1 ev/s`, `p50=0.313 ms`, `p95=1.037 ms`, `p99=1.949 ms`, `53.92 MB` parent RSS / `27.18 MB` max worker RSS); historical Phase 5 RC `22.24s` (`4,407.02 acc. calls/s`); historical Phase 3B baseline `35.62s` (`2,751.58 acc. calls/s`, no stream-out).
  - `1,000,000` records *(Phase 3 historical stress measurement, not rerun in `v1.0.1`; `979,868` acc., `6,949,720` ev, `1.55 GB`, `--stream-out`)*: `ProcessPool(w=4, c=1000)` **`342.57s`** (`2,860.31 acc. calls/s`, `p50=0.572 ms`, `p95=2.085 ms`, `p99=4.525 ms`, `200.37 MB` parent RSS, `28.25 MB` max worker RSS).

---

## 12. Multiprocessing Trade-offs & GIL Behavior

- `ThreadPoolExecutor(w=4)` scored `0.958×` vs. sequential on 10k calls because JSON parsing, SHA-256, and Python regex matching hold/contend on the GIL.
- `ProcessPoolExecutor` bypasses the GIL per worker process, saturating at `w=4` (matching the 4 physical CPU cores; `w=8` hyperthreading added IPC overhead without speedup). For `< 2,000` calls, Windows `spawn` startup overhead (~1s) makes sequential faster.

---

## 13. Memory Growth & 10× Scaling Limitations

- Worker memory stays flat (`~24–28 MB` RSS) due to streaming line/chunk processing.
- Parent RSS scales $O(N_{\text{calls}})$ (`35 MB` @ 10k -> `52–72 MB` @ 100k -> `200.4 MB` @ 1M) because `seen_calls` tracks all unique `call_id` digests for batch-wide deduplication. At `10M+` calls, partition streams by `call_id` (e.g., Kafka/Kinesis key partitioning) across stateless workers with bounded LRU windows or partitioned RocksDB/SQLite state.

---

## 14. Continuous Stream Semantics

`IncrementalStreamAuditor` (`src/sentinel/verifier.py`) processes one completed call JSONL record per line, flushes immediate `AUDIT_RESULT`, `MALFORMED`, or `CONFLICT_UPDATE` JSONL output, and uses an `OrderedDict` LRU (`dedup_window`) for $O(1)$ memory. If a `call_id` reappears after eviction, it is re-audited as new—meaning bounded-window at-least-once auditing, *not* distributed exactly-once semantics.

---

## 15. 36 Challenging Technical Defense Questions & Answers

1. **Why use a temporal FSM instead of an LLM/classifier?** Classifiers are stateless and non-deterministic; `CallStateMachine.step` evaluates `step.before` so verification at sequence 3 never clears a disclosure at sequence 2 (`invariants.py:_evaluate_rule`).
2. **Why zero external runtime dependencies?** Avoids Pydantic/FastAPI overhead on 7M events, ensures deterministic offline runs, and keeps worker RSS under `29 MB`.
3. **How do you prevent customer speech from forging verification?** `classify_event_trust` (`ingestion.py`) grants `TRUSTED_PLATFORM` only when `speaker==SYSTEM`, `event_source in TRUSTED_CONTROL_SOURCES`, and `event_type in TRUSTED_CONTROL_EVENT_TYPES`.
4. **Is `event_source` cryptographically verified?** No—explicitly documented in `THREAT_MODEL.md` as a schema provenance tag requiring trusted upstream transport (mTLS/signed envelopes).
5. **What if an untrusted event puts `verification_status="VERIFIED"` in `metadata`?** `classify_event_trust` strips `verification_status`, `trust_tier`, `policy_override`, and `authorization_state` from untrusted metadata and logs `SYS-TRUST-BOUNDARY` (`REVIEW`).
6. **How did you fix `AIA-003`?** `_REFUSAL_CONTEXT_RE` previously matched bare `do not`, suppressing `"If you do not pay... send the police"`. Scoped it to explicit refusal verbs (`text_analysis.py`).
7. **Why does `StateSnapshot` copy `authorized_scopes` and `cumulative_authorized_amount`?** Without snapshotting pre-step limits in `CallStateMachine.snapshot()`, a later `AUTHORIZATION_REVOKED` clears `self.authorized_max_amount` and breaks historical step evaluation (`fsm.py:is_action_authorized`).
8. **How do you stop negative/NaN/string financial bypasses?** `parse_financial_decimal` (`fsm.py`) rejects `bool`, `NaN`, `Infinity`, `< 0`, and non-numeric strings, and `ingestion.py` passes `parse_constant=_reject_json_constant` to `json.loads`.
9. **How are split-transaction waivers stopped?** `AUTHORIZATION_GRANTED` defaults to `limit_mode="cumulative"`, incrementing `cumulative_authorized_amount` in `CallStateMachine.step` so `3000 + 3000 > 5000` fails on the second action.
10. **What if `amount` is missing when `max_amount` is configured?** `is_action_authorized` explicitly returns `(False, "missing required numeric 'amount'...")`.
11. **Why do conflicting `event_id`s not just keep the first payload?** Keeping only the first lets a benign payload hide an OTP request or grant `VERIFIED`. `ingestion.py` retains `conflicting_events`, `fsm.py` blocks verification/auth on `conflicting_event_ids`, and `invariants.py` shadow-evaluates them at their sequence position.
12. **What happens when conflicting `call_id` records arrive in reverse order in a batch?** `_merge_call_results` (`verifier.py`) merges findings into a sorted set, omits line numbers from the conflict finding seed, and sets `"CONFLICT"` state when states differ, making `[A, B]` and `[B, A]` canonical-identical.
13. **Why tolerate 60s cross-source clock skew while enforcing 0s same-source monotonicity?** Separate ASR and telephony hosts have real NTP/buffer flush skew; same-source backward timestamps always flag `SYS-TEMPORAL-INVERSION` (`ingestion.py:parse_call_line`).
14. **Can the 60s skew tolerance extend `verification_ttl_seconds`?** No; `fsm.py:_apply_ttl_expiry` strictly checks `(now_ns - verified_at_ns) > verification_ttl_ns` with zero grace buffer (tested in `test_web_ui.py`).
15. **Why allow sequence gaps (`1, 5, 10`)?** Filtered telemetry buses may drop non-audit events; only duplicate `sequence` across distinct `event_id`s (`conflicting_sequences`) is ambiguous (`INV-08`).
16. **How do you prevent `finding_id` collisions?** `make_finding` (`schemas.py`) hashes `call_id`, `rule_id`, `invariant_id`, `policy_version`, `verdict_impact`, `event_id`, `sequence`, `message`, AND `evidence`.
17. **How does `AIA-002` prove detection and redaction must share normalization?** Unnormalized `redact_text` missed `"Ｏ\u200bTP 998877"`; sharing `normalize_for_inspection` (`schemas.py`) aligns both surfaces.
18. **How did `"Never share your OTP with anyone"` fail in `redaction.py`?** Broad `[A-Za-z0-9\-]{3,16}` matched `"with"`; fixed by requiring at least one digit in `_NUMERIC_CREDENTIAL_VALUE_RE`.
19. **How do you guarantee a policy JSON cannot run arbitrary code?** `validate_policy_dict` (`policy.py`) enforces a closed `RuleOperator` enum and rejects keys like `eval`, `expr`, `lambda`, `script`.
20. **Can disabling all rules in policy JSON turn off trust/redaction/accounting?** No; `SYS-*` checks, `classify_event_trust`, `redact_text`, and `BatchAuditReport` accounting execute unconditionally in `invariants.py`/`verifier.py`.
21. **How do you test determinism beyond repeated runs?** `test_inv07_determinism_across_pythonhashseed_subprocesses` (`test_invariants_phase2.py`) runs separate subprocesses with `PYTHONHASHSEED=1` vs `999` and compares byte-identical JSON, separating `RuntimeTelemetry`.
22. **Why was `cProfile` dominated by `canonical_fingerprint` (33.7%)?** Sorting, event dedup, and `record_fingerprint()` each called `json.dumps(sort_keys=True)` + `sha256` (3× per event). Caching `_fp_cache`, fast empty-metadata hashing, and collision-only sort cut this bottleneck.
23. **How did you speed up `analyze_utterance` without losing accuracy?** Fast-pathing `text.isascii()` in `normalize_for_inspection`, skipping `_QUOTED_SEGMENT_RE.sub` when no quotes exist, and running `_REFUSAL_CONTEXT_RE`/`_CREDENTIAL_SOLICITATION_RE` lazily only when candidate signals/tokens hit.
24. **Why did `ThreadPoolExecutor` perform worse (`0.958×`) than sequential?** Python's GIL serializes bytecode execution for CPU-bound JSON parsing and regex matching while adding thread synchronization overhead.
25. **Why did `ProcessPoolExecutor` plateau at `w=4` despite 8 logical cores?** The CPU has 4 physical cores (8 SMT threads); 4 workers saturate physical execution units, and `w=8` adds IPC/spawn overhead.
26. **How do you bound memory when computing `p95`/`p99` over 1M calls?** `benchmarks/run_benchmarks.py` uses Vitter's Algorithm R reservoir sampling (`cap=20,000`) via `_reservoir_add`.
27. **How do you resist giant-line OOM attacks?** `iter_bounded_lines` (`ingestion.py`) reads at most `max_record_bytes + 1` chars, draining oversized tails in `64 KB` chunks into `RECORD_TOO_LARGE` without buffering.
28. **How do you resist deeply nested JSON `RecursionError`?** `_check_nesting_depth` uses an iterative explicit stack (`max_nesting_depth=16`), returning `EXCESSIVE_NESTING`.
29. **Why reject `NaN` and `Infinity` in JSON?** Python's `json.loads` accepts them by default; `_reject_json_constant` enforces RFC 8259 and prevents float comparisons from silently failing.
30. **Why did `C:` run out of disk space during Phase 5 benchmarking?** `C:` had `9.2 MB` free while `tempfile.TemporaryDirectory()` defaulted to `C:\Users\...\Temp`; adding `--temp-dir` targets `D:` (`438 GB` free).
31. **How does the UI prevent raw secrets or XSS in transcripts?** `explain_call_record` passes all timeline transcripts through `redact_text`, and `app.js` uses `textContent`/`createElement` exclusively (never `innerHTML` on untrusted data).
32. **How do you prevent local CSRF/DNS rebinding on `sentinel demo`?** `SentinelRequestHandler._validate_local_request` (`web.py`) validates `Host` (`127.0.0.1`/`localhost`), `Origin`, and `Content-Type: application/json` on `POST`.
33. **Why did `EVAL-030` vs `CHAL-001..012` reveal different bugs?** `EVAL-030` caught an unsafe global negation filter (`AIA-003`), while `CHAL` first-run exposed an overly strict 0s cross-source timestamp assumption between `PLATFORM_TELEPHONY` and `ASR_TRANSCRIPT`.
34. **What are `Policy Lab`'s isolation guarantees?** `POST /api/policy/compare` runs `validate_policy_dict` on an in-memory JSON copy, leaving `policies/financial_voice_v1.json` untouched on disk.
35. **Why did `audit_jsonl_batch` not run `1M` calls sequentially in the final pass?** At ~`1,396 calls/s` sequential, 1M takes ~`12 min` vs `5.7 min` with `ProcessPool(w=4)`, and Phase 5 confirmed zero regression on `1k/10k/100k` (`4,407 acc. calls/s` at 100k).
36. **What is Sentinel's biggest remaining limitation?** Retrospective trace auditing (non-blocking) + lexical baseline bounds on novel euphemisms/multi-turn co-reference + upstream `event_source` trust assumption.

---

## 16. Five Possible Live Code-Modification Challenges

1. **Add a cumulative count cap (`max_actions`) to `AUTHORIZATION_GRANTED`**: Update `CallStateMachine` (`fsm.py`) to snapshot `action_count`, increment on `FINANCIAL_ACTION`, and enforce in `is_action_authorized`.
2. **Add a new prohibited content category (e.g., `UNAUTHORIZED_GUARANTEE`)**: Extend `_SUPPORTED_CONTENT_CATEGORIES` (`policy.py`), add a bounded regex + refusal check (`text_analysis.py`), and branch in `invariants.py`.
3. **Add `PAN` (`[A-Z]{5}[0-9]{4}[A-Z]`) redaction**: Add `_PAN_RE` in `redaction.py:redact_text` and verify in `test_invariants_phase2.py`.
4. **Emit Prometheus/JSON metrics from `IncrementalStreamAuditor`**: Expose `auditor.counters` via a `GET /api/metrics` route in `web.py`.
5. **Enforce stricter `10s` skew across trusted `PLATFORM_*` sources**: Split existing `_CROSS_SOURCE_SKEW_NS = 60s` (`ingestion.py:parse_call_line`) into hypothetical `_TRUSTED_SKEW_NS = 10s` vs `_ASR_SKEW_NS = 60s`.

---

## 17. Ten Functions to Master Before the Interview

1. `classify_event_trust` (`src/sentinel/ingestion.py`)
2. `parse_call_line` (`src/sentinel/ingestion.py`)
3. `iter_bounded_lines` (`src/sentinel/ingestion.py`)
4. `CallStateMachine.step` & `is_action_authorized` (`src/sentinel/fsm.py`)
5. `parse_financial_decimal` (`src/sentinel/fsm.py`)
6. `validate_policy_dict` (`src/sentinel/policy.py`)
7. `analyze_utterance` (`src/sentinel/text_analysis.py`)
8. `evaluate_call_record` (`src/sentinel/invariants.py`)
9. `_merge_call_results` & `IncrementalStreamAuditor.process_line` (`src/sentinel/verifier.py`)
10. `SentinelRequestHandler._validate_local_request` (`src/sentinel/web.py`)
