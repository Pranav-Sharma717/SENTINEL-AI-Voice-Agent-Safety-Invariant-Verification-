# Sentinel (`v1.0.2`) — Deterministic AI Voice Agent Safety & Invariant Verification Engine

Sentinel is a deterministic, zero-runtime-dependency verification framework for financial AI voice agents (repayment reminders, customer service, and loan collections). It ingests structured telephony/platform events and ASR transcripts, enforces trust boundaries, evaluates temporal finite-state invariants against versioned policy-as-code rules, redacts supported sensitive patterns across output surfaces, and emits reproducible `PASS`, `REVIEW`, and `FAIL` verdicts.

> **Disclaimer**: All sample policies (`policies/financial_voice_v1.json`) and datasets (`data/`) are synthetic demonstration artifacts. Sentinel is a retrospective / near-real-time trace verification engine, not an inline audio-blocking telephony proxy or a legal compliance certification tool.

---

## One-Command Execution (Fresh Checkout)

### Option A — Reproducible Docker Build & Offline Execution

Uses the immutable base image digest `python:3.12.10-slim@sha256:fd95fa221297a88e1cf49c55ec1828edd7c5a428187e67b5d1805692d11588db` (non-root user `sentinel`) and [.dockerignore](.dockerignore):

**Linux / macOS (`bash`)**:
```bash
docker build --no-cache -t sentinel:latest . && docker run --rm --network=none sentinel:latest
```

**Windows PowerShell 5.1**:
```powershell
docker build --no-cache -t sentinel:latest . ; if ($LASTEXITCODE -eq 0) { docker run --rm --network=none sentinel:latest }
```

- **Earlier Verified Manual Docker Result**: Prior manual validation on a working Docker daemon with pre-downloaded base layers completed the digest-pinned build plus offline `--network=none` sample audit in **`13.007 seconds`** running as non-root user `sentinel` and reproducing all seven sample verdicts (`PASS=2 REVIEW=2 FAIL=3`).
- **Later Attempts & Cross-Platform `v1.0.2` Container Verification**: Some sandboxed/host corporate-proxy environments blocked Docker Hub registry access (`auth.docker.io` `x509` TLS proxy error) or daemon socket access. Once Docker Desktop Linux containers were accessible outside the terminal sandbox, `v1.0.2` verified clean Linux container `docker build --no-cache` (with `python:3.12.10-slim@sha256:fd95fa22...`), non-root `uid=1000(sentinel)`, offline `--network=none` sample audit (`PASS=2 REVIEW=2 FAIL=3`), and Linux CI benchmark execution (`--sizes 1000 --reps 1 --workers 2`).

### Option B — Standard-Library Native Python 3.12 Fallback (No Virtual Environment Required)

Requires only Python `3.12` (zero external runtime packages):

**Linux / macOS (`bash`)**:
```bash
PYTHONPATH=src python3 -m sentinel audit --input data/sample_calls.jsonl --policy policies/financial_voice_v1.json --output out/sample_audit_report.json
```

**Windows PowerShell 5.1**:
```powershell
$env:PYTHONPATH="src"; python -m sentinel audit --input data/sample_calls.jsonl --policy policies/financial_voice_v1.json --output out/sample_audit_report.json
```

---

## Measured Results (`v1.0.1` / `v1.0.2`)

- **Test Suite & Evaluation (`v1.0.2`)**: All unit, property, adversarial, E2E, and cross-platform harness tests pass; `72/72` on `data/eval_corpus.jsonl` (`0/20` critical false-safes); `36/36` on `data/challenge_corpus.jsonl` (`0/11` critical false-safes).
- **100,000-Record Harness Benchmark (`v1.0.1`, `--stream-out`, `ProcessPool w=4, c=500`)**: **`5,449.31 accepted calls/sec`** (`98,010` accepted calls, `694,235` events, `17.99s`, `p50=0.313 ms` / `p95=1.037 ms` / `p99=1.949 ms`, `53.92 MB` parent RSS / `27.18 MB` max worker RSS) measured via `benchmarks/run_benchmarks.py` *(in `v1.0.2`, `run_benchmarks.py` also adds `_init_bench_worker` matching `verifier.py`'s `_init_audit_worker` path and cross-platform Linux/macOS instrumentation)*.
- **10,000-Record Equivalent `--stream-out` Comparison**: Phase 3 optimization delivered `4.73×` (`372.91 -> 1,764.85 calls/s`); `v1.0.1` harness `10k w=4` measured `4,154.33 accepted calls/sec` (`2.36s`, `p95=1.112 ms`).
- **1,000,000-Record Stress *(Phase 3 historical measurement, preserved; `--stream-out`, `w=4, c=1000`)***: `2,860.31 accepted calls/sec` (`979,868` accepted calls, `342.57s`, `1.55 GB` JSONL, `6.95M` events, `p95=2.085 ms`, `200.37 MB` parent RSS, `0` lost records).

## Architecture Overview

1. **Bounded Ingestion (`ingestion.py`)**: Streams JSONL with line (`262 KB`), nesting (`16` + JSON `RecursionError` quarantine), event (`2,000`), and `[2000, 2100]` UTC timestamp bounds; tracks running cross-source max timestamps (`60s` skew bound, `0s` same-source); separates `TRUSTED_PLATFORM` control events from `UNTRUSTED_TRANSCRIPT` text (`schemas.py`).
2. **Orthogonal Per-Call FSM (`fsm.py`)**: Isolates `LifecycleState`, `VerificationState` (strict TTL expiry, no skew grace), and `AuthorizationState` (enforces scoped actions requiring non-empty `action_type` and bounded exact `Decimal` arithmetic over `[0, 10^12]`, scale `<= 6`, cumulative cap `10^14`).
3. **Policy-as-Code & Text Analysis (`policy.py`, `text_analysis.py`, `invariants.py`)**: Evaluates SHA-256-fingerprinted JSON policies across six closed operators (no `eval`/`exec`) plus NFKC/zero-width normalization and quote/refusal-aware lexical checks, distinguishing confirmed violations (`FAIL`) from incomplete evidence (`REVIEW`).
4. **Deterministic Verdicts, Streaming & Redaction (`verifier.py`, `redaction.py`, `web.py`)**: Enforces `FAIL > REVIEW > PASS`, propagates caller `IngestionLimits` and `PolicyDocument` snapshots to worker pools, reconciles `verdict_counts` on streaming `CONFLICT_UPDATE`, preserves internal IDs for dedup/isolation while redacting supported patterns across all output surfaces, and serves `sentinel demo`.

## Known Limitations

- Retrospective / near-real-time trace auditing only (no inline telephony audio blocking).
- `event_source` is a schema provenance tag trusting upstream transport (not cryptographic signatures).
- Lexical NLU baseline may miss novel non-English/euphemistic idioms; scoped/capped transcript commitments lacking structured `FINANCIAL_ACTION` events route to `REVIEW`.
- Financial arithmetic supports finite Decimals (`[0, 10^12]`, scale `<= 6`, cumulative cap `10^14`), not unlimited arbitrary precision.
- Pattern-based redaction protects supported credential/PII shapes in output fields; it is **not** comprehensive NLP PII anonymization.
- Cross-source clock skew tolerance (`<= 60s`) cannot disambiguate a lagged `ASR_TRANSCRIPT` when verification expiry has not yet been explicitly observed.
- Batch deduplication holds $O(N_{\text{calls}})$ IDs/fingerprints in parent RAM (`200.37 MB` @ 1M); `sentinel stream` uses bounded-window LRU at-least-once deduplication.

---

## Development, Testing & Demo Commands

### Linux / macOS (`make` + `.venv`)
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.lock
make run               # Complete sample audit -> out/sample_audit_report.json
make test              # Run full unit, property, adversarial, and E2E suite
make coverage          # Run with statement + branch coverage
make eval              # Run 72-scenario eval + 36-scenario challenge metrics
make benchmark         # Run 1k and 10k sequential vs parallel benchmarks
make benchmark-stress  # Run 100k and 1M stress benchmarks
make stream-demo       # Continuous incremental JSONL stream demo
make demo              # Optional local enterprise assurance UI (http://127.0.0.1:8765)
```

### Windows PowerShell 5.1 (`.venv`)
```powershell
# Full test suite with branch coverage
.venv\Scripts\python.exe -m pytest -v --cov=sentinel --cov-branch --cov-report=term-missing

# Independent evaluation & challenge corpora
$env:PYTHONPATH="src"; .venv\Scripts\python.exe -c "import json; from sentinel.evaluation import run_evaluation; print(json.dumps({'eval_72': run_evaluation('data/eval_corpus.jsonl','data/eval_labels.json','policies/financial_voice_v1.json')['overall'], 'challenge_36': run_evaluation('data/challenge_corpus.jsonl','data/challenge_labels.json','policies/financial_voice_v1.json')['overall']}, indent=2))"

# Continuous streaming audit
$env:PYTHONPATH="src"; .venv\Scripts\python.exe -m sentinel stream --input data/sample_calls.jsonl --policy policies/financial_voice_v1.json --output out/stream_demo.jsonl

# Optional interactive web demonstration (http://127.0.0.1:8765)
$env:PYTHONPATH="src"; .venv\Scripts\python.exe -m sentinel demo --host 127.0.0.1 --port 8765
```

## Documentation Index

- [Architecture](docs/ARCHITECTURE.md) | [Invariant Specification (`INV-01`–`INV-12`)](docs/INVARIANTS.md) | [Threat Model](docs/THREAT_MODEL.md)
- [Performance & Scalability](docs/PERFORMANCE.md) | [Technical Defense](docs/TECHNICAL_DEFENSE.md) | [Final Release Review](docs/FINAL_RELEASE_REVIEW.md)
- [AI Assistance Audit Log](AI_AUDIT.md) | [Challenge Submission Summary](SUBMISSION.md)
