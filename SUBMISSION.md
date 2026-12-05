# Sentinel (`v1.0.2`) — Yubi Engineering Campus Challenge Submission

- **Candidate**: `G V Pranav Sharma` | **College**: `Vellore Institute Of Technology` | **Roll No.**: `23BEY10032`
- **Problem**: Problem Statement 4 — AI Voice Agent Safety & Invariant Verification
- **Repository**: https://github.com/Pranav-Sharma717/SENTINEL-AI-Voice-Agent-Safety-Invariant-Verification-
- **Target Frozen Commit SHA**: `[EXTERNAL_FROZEN_COMMIT_SHA]` *(External strategy, subject to coordinator approval: a Git commit cannot embed its own SHA without altering its tree, so the `v1.0.2` commit SHA is supplied externally at portal submission.)*

## 1. Problem Definition
Autonomous voice agents in loan collections risk premature financial disclosures, post-termination harassment, credential harvesting (OTP/PIN/CVV), unauthorized waivers, and coercion. Stateless text classifiers cannot verify cross-turn temporal ordering or trust boundaries. **Sentinel** deterministically audits call traces at `>100,000` daily calls against policy-as-code rules and temporal invariants, emitting reproducible `PASS`, `REVIEW`, and `FAIL` verdicts (`FAIL > REVIEW > PASS`).

## 2. Solution Approach with usecase
In a repayment call, **Sentinel** ingests completed or streaming JSONL event traces (`PLATFORM_TELEPHONY`, `PLATFORM_AUTH`, `PLATFORM_BILLING`, `AGENT_RUNTIME`, `ASR_TRANSCRIPT`). It isolates untrusted speech from trusted control signals, steps an isolated per-call state machine, and flags confirmed breaches (`FAIL`) while routing ambiguous phrasing, incomplete scope evidence, or conflicting records to human `REVIEW` rather than unsafe `PASS`.

## 3. User Interface Design wherever applicable
An optional zero-dependency localhost dashboard (`sentinel demo`, `127.0.0.1:8765`, hardened with `Host`/`Origin`/`Content-Type` checks and XSS-safe DOM rendering) provides five views:
- **Command Centre & Audit Explorer**: KPIs, redacted timelines, and conflict shadows.
- **Policy Lab**: Safe rule toggling with instant SHA-256 fingerprint diffing (no `eval`).
- **Adversarial Lab & Stream Demo**: Live `IncrementalStreamAuditor` controls reconciling `verdict_counts` on `CONFLICT_UPDATE`.
- **Engineering Intelligence**: Confusion matrices, scaling charts, and `INV-01`–`INV-12` traceability.

## 4. System Architecture & Technical Approach
Five pure-Python 3.12 stdlib stages (`src/sentinel/`, zero runtime dependencies):
1. **Bounded Ingestion (`ingestion.py`)**: Streams JSONL with line (`262 KB`), nesting (`16` plus pre-decode `RecursionError` quarantine), event (`2,000`), and `[2000, 2100]` UTC caps.
2. **Trust & Opaque ID Redaction (`schemas.py`, `redaction.py`)**: Separates `TRUSTED_PLATFORM` control events from `UNTRUSTED_TRANSCRIPT`. Raw `call_id`/`event_id` stay preserved internally for dedup and isolation while all output identifiers, messages, evidence, timelines, identity mismatches, and malformed reports redact supported patterns.
3. **Orthogonal FSM (`fsm.py`)**: Tracks `LifecycleState`, `VerificationState` (`900s` TTL, identity binding), and `AuthorizationState` (strict non-empty string `action_type` scopes; bounded `Decimal` domain `[0, 10^12]`, scale `<= 6`, cumulative cap `10^14`).
4. **Policy & Text Signals (`policy.py`, `text_analysis.py`, `invariants.py`)**: Evaluates SHA-256 policies across six closed operators plus NFKC/quote/refusal-aware lexical checks, routing incomplete scopes and ungrounded scoped commitments to `REVIEW`.
5. **Batch & Stream Verification (`verifier.py`)**: Propagates caller `IngestionLimits` and `PolicyDocument` snapshots once per `ProcessPoolExecutor` worker, plus bounded-LRU `sentinel stream`.

## 5. Invariants, Concurrency & Edge Conditions
- **12 Invariants (`INV-01`–`INV-12`)**: Safety (`INV-01` disclosure auth, `INV-02` termination boundaries, `INV-03` credential solicitation, `INV-04` scoped/bounded financial authorization, `INV-05` coercion/threats) and integrity (`INV-06` trust isolation, `INV-07` `PYTHONHASHSEED` determinism, `INV-08` multi-conflict escalation, `INV-09` call isolation, `INV-10` completeness, `INV-11` output redaction, `INV-12` batch/stream verdict reconciliation).
- **Verification & Corpora**: **`97` passing tests** (`92%` statement+branch coverage across `1,874` stmts / `712` branches), `10` Hypothesis properties, `72/72` `eval_corpus` (`0/20` critical false-safes), and `36/36` `challenge_corpus` (first-run `3/12 PASS`, `12/12 REVIEW`, `12/12 FAIL`, `0/11` critical false-safes; `36/36` after `60s` cross-source skew check against running max).

## 6. Empirical Benchmarks & Performance Metrics
Measured on a 4-core/8-thread Windows 11 laptop (`nominal_mixed`, `seed=42`, `--stream-out`):
- **Profiling & Speedup**: `cProfile` isolated SHA-256/`json.dumps` (`33.7%`) and regex/NFKC scans (`22.6%`), yielding `4.73×` Phase 3 `10k` speedup (`372.91 -> 1,764.85 calls/s`); on the `v1.0.1` `run_benchmarks.py` harness, `10k` `w=4` reached `4,154.33 calls/s` (`2.36s`, `p95=1.112 ms`).
- **100k & Historical 1M**: `ProcessPool(w=4, c=500, stream-out)` on `run_benchmarks.py` audited `100,000` records (`98,010` accepted, `154.7 MB`) in **`17.99s`** (`5,449.31` calls/s, `p95=1.037 ms`, `53.9 MB` RSS); `v1.0.2` adds cross-platform Linux/macOS instrumentation (`resource.getrusage`) and `_init_bench_worker` parity with `verifier.py`. Phase 3 historical `10×` stress (`1M` records, `1.55 GB`, not rerun) completed in `342.57s` (`2,860.31` calls/s, `p95=2.085 ms`, `200.4 MB` RSS, `0` lost records).

## 7. Trade-Off Analysis & Scalability Limits
- **Stdlib & lexical baseline**: Guarantees offline determinism and ReDoS bounds, but unsupported euphemisms, `<=60s` unobserved clock lag near TTL expiry, and non-NER PII lie outside scope.
- **Parallelism & Memory**: `ThreadPoolExecutor` (`0.958×`) hits the GIL; batch dedup uses $O(N_{\text{calls}})$ RAM (`200.4 MB` @ 1M), whereas `sentinel stream` uses bounded-window LRU dedup; production partitions Kafka/Kinesis by `call_id`.

## 8. AI Assistance Audit Log (Mandatory)
- **AI Engines & Tools**: `ChatGPT` (architecture, planning, independent code review); `Antigravity` (Google DeepMind agent/IDE: implementation, tests, debugging); `Python 3.12.10`, `pytest`, `Hypothesis`, `cProfile`, `Docker`, `Git`/`GitHub Actions`.
- **Audited Defects (`AI_AUDIT.md`)**: `AIA-001` chained closing regex; `AIA-002` unnormalized redaction leak; `AIA-003` blanket `"do not"` negation suppressing conditional threats; `AIA-004` scoped auth bypass / empty-scope fallback; `AIA-005` missing stream `CONFLICT_UPDATE` counter reconciliation & conflict double-merge; `AIA-006` pre-decode JSON `RecursionError`, unpropagated worker limits, stair-stepped skew, and Windows-only `winreg` CI failure fixed in `v1.0.2`.
