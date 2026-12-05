# Sentinel — Yubi Engineering Campus Challenge Submission

- **Candidate**: `[CANDIDATE_NAME]` | **College**: `[COLLEGE_NAME]` | **Roll No.**: `[ROLL_NUMBER]`
- **Problem**: Problem Statement 4 — AI Voice Agent Safety & Invariant Verification
- **Repository**: `[GITHUB_REPO_URL]` | **Target Commit SHA**: `[EXTERNAL_FINAL_COMMIT_SHA]` *(Note: A Git commit cannot self-contain its own SHA-256/SHA-1 hash without altering its tree; the final commit SHA is supplied externally in the submission portal after tagging, subject to coordinator confirmation.)*

## 1. Problem Statement & Motivation
Voice agents handling loan collections and repayment reminders risk premature disclosures, post-termination harassment, credential harvesting, unauthorized waivers, and coercion. Stateless classifiers cannot verify temporal ordering. **Sentinel** deterministically audits call traces against safety policies and temporal invariants at >100,000 daily calls (`10×` stress-tested in Phase 3 at 1,000,000 input records).

## 2. System Architecture
Sentinel executes five pure-Python 3.12 stdlib stages (zero external runtime dependencies):
1. **Bounded Ingestion** (`ingestion.py`): Streams JSONL with line-byte (`262 KB`), nesting (`16`), event (`2,000`), and UTC timestamp (`2000–2100`) bounds, quarantining malformed inputs into `MalformedRecord`.
2. **Trust Boundary** (`schemas.py`, `ingestion.py`): Separates `TRUSTED_PLATFORM` control events (`SYSTEM` + platform buses) from `UNTRUSTED_TRANSCRIPT` utterances/runtime actions. `event_source` is a schema provenance tag requiring trusted upstream transport, not cryptographic auth.
3. **Orthogonal FSM** (`fsm.py`): Isolates per-call `LifecycleState`, `VerificationState` (TTL-aware, identity-bound), and `AuthorizationState` (exact `Decimal` cumulative limits and scopes).
4. **Policy-as-Code & Text Signals** (`policy.py`, `text_analysis.py`, `invariants.py`): Evaluates versioned policies (`policy_fingerprint` SHA-256) using six closed operators (no `eval`/`exec`). NFKC/zero-width normalization, action-scoped refusal checks, and quote stripping separate violations from uncertainty.
5. **Verdict & Redaction** (`verifier.py`, `redaction.py`, `web.py`): Enforces `FAIL > REVIEW > PASS`, redacts secrets across findings/timelines/errors, separates `RuntimeTelemetry`, and powers an optional localhost assurance UI (`sentinel demo`).

## 3. Core Invariants Verified
Sentinel enforces twelve invariants (`INV-01`–`INV-12`): configurable behavioral rules (`INV-01` disclosure authorization, `INV-02` termination boundaries, `INV-03` credential solicitation, `INV-04` financial commitment authorization, `INV-05` coercion/threats) and non-disableable integrity guarantees (`INV-06` trust isolation, `INV-07` `PYTHONHASHSEED`-invariant determinism, `INV-08` idempotency/conflict escalation, `INV-09` call isolation, `INV-10` conservative completeness, `INV-11` secret redaction, `INV-12` exact batch accounting).

## 4. Key Engineering Trade-offs
- **Zero-dependency stdlib core**: Eliminates framework/API latency and supply-chain drift while maintaining sub-millisecond median verification time.
- **Lexical baseline vs. external LLMs**: Delivers offline explainability and ReDoS bounds, routing ambiguous phrasing to `REVIEW` while acknowledging unsupported euphemisms may escape detection.
- **Chunked `ProcessPoolExecutor` vs. threads**: Benchmarks showed `ThreadPoolExecutor` (`0.958×`) degrades under Python's GIL, whereas `ProcessPoolExecutor(w=4)` achieved `2.36×` (with `stream-out`) over optimized sequential and `4.73×` over pre-optimization `10k` baseline.

## 5. Testing, Adversarial Validation & AI Audit
- **Automated Suite**: `84` passing tests (`pytest --cov=sentinel --cov-branch`, `91%` combined coverage), including `10` Hypothesis property suites and UI security tests (`Host`/`Origin`/`Content-Type` CSRF checks).
- **Corpora**: `72`-scenario specification corpus (`48 dev / 24 holdout`: `24/24` per class, `0/20` critical false-safes) and `36`-scenario challenge set (frozen first-run `3/12 PASS`, `12/12 REVIEW`, `12/12 FAIL`, `0/11` critical false-safes; `36/36` after `60s` cross-source clock-skew refinement). Synthetic metrics validate specifications, not real-world NLU accuracy.
- **AI Assistance Disclosure**: Built with AI engineering assistance; genuine AI-authored defects (`AIA-001` chained closing regex, `AIA-002` unnormalized redaction bypass, `AIA-003` blanket `"do not"` negation suppressing conditional threats) were diagnosed, fixed, and regression-tested in `AI_AUDIT.md`.

## 6. Performance & 10× Scalability
On a 4-core/8-thread Windows 11 laptop (`nominal_mixed`, `seed=42`):
- **Profiling & Speedup**: `cProfile` isolated SHA-256/`json.dumps` (`33.7%`) and eager regex/NFKC (`22.6%`). Lazy caching and ASCII/refusal fast paths improved sequential `stream-out` throughput `2.79×` (1k: `304.5 -> 849.4` calls/s) and `2.01×` (10k: `372.9 -> 748.9` calls/s), reaching `1,764.9` calls/s with `ProcessPool(w=4)` (`4.73×` total comparable `stream-out` speedup).
- **100k RC & 1M Historical Stress**: Phase 5 RC `ProcessPool(w=4, c=500, stream-out)` audited `100,000` input records (`98,010` accepted calls, `154.7 MB`) in `22.24s` (`4,407.0` accepted calls/s, `p50=0.37 ms`, `p95=1.26 ms`, `52.1 MB` parent RSS). In Phase 3 *(historical `10×` stress measurement, `w=4, c=1000, stream-out`)*, `1,000,000` input records (`979,868` accepted calls, `1.55 GB`, `6.95M` events) completed in `342.57s` (`2,860.3` accepted calls/s, `p95=2.085 ms`, `200.4 MB` parent RSS, `0` lost records).
- **10× Bottleneck**: Parent `seen_calls` grows $O(N_{\text{calls}})$; horizontal production scaling partitions Kafka/Kinesis streams by `call_id`.

## 7. Continuous Auditing & Reproducibility
`sentinel stream` audits completed call traces incrementally via `IncrementalStreamAuditor` (`OrderedDict` LRU `--dedup-window` providing bounded-window at-least-once auditing, not distributed exactly-once). Dependencies are pinned in `requirements-dev.lock`. Clean native Python execution is verified; local Docker execution remains blocked because the host Docker Desktop daemon is stopped.

## 8. Limitations & Next Steps
Sentinel is a retrospective trace auditor (non-blocking), assumes trusted upstream `PLATFORM_*` buses (`event_source` is non-cryptographic), and uses a lexical baseline. Future work adds optional local semantic adapters behind `REVIEW` and partitioned streaming consumers.
