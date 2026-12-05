# Sentinel — Deterministic AI Voice Agent Safety & Invariant Verification Engine

Sentinel is an independent, deterministic auditing framework for financial AI voice agents (repayment reminders, customer service, and loan collections). It ingests structured telephony/platform events and ASR transcripts, enforces trust boundaries, evaluates temporal finite-state invariants against versioned policy-as-code rules, redacts supported secrets, and emits reproducible `PASS`, `REVIEW`, and `FAIL` verdicts.

> **Disclaimer**: All sample policies (`policies/financial_voice_v1.json`) and call datasets (`data/`) are synthetic demonstration artifacts. Sentinel is a retrospective / near-real-time audit engine, not an inline audio-blocking gateway or a legal compliance certification tool.

---

## Key Capabilities

- **Zero External Runtime Dependencies**: Pure Python 3.12 stdlib engine (`src/sentinel/`); pinned test tools in `requirements-dev.lock`.
- **12 Formalized Invariants (`INV-01`–`INV-12`)**: Covers authorized disclosure, termination boundaries, credential solicitation, financial commitments (exact `Decimal` cumulative limits), coercion/threats, trust boundaries, determinism, idempotency/conflict handling, call isolation, conservative evidence completeness, redaction, and batch accounting.
- **Bounded Streaming & Parallelism**: Streaming JSONL parser with byte/nesting/event bounds, sequential or chunked `ProcessPoolExecutor` (`--workers`), and bounded-memory continuous `sentinel stream` mode.
- **Measured Scale**:
  - **100,000-record Release Candidate (`--stream-out`, `ProcessPool w=4, c=500`)**: **`4,407.02 accepted calls/sec`** (`98,010` accepted calls, `694,235` events, `22.24s`, `p50=0.368 ms` / `p95=1.263 ms`, `52.10 MB` parent RSS) on a 4-core/8-thread laptop *(comparable pre-opt -> parallel 10k `--stream-out` speedup: `4.73×`)*.
  - **1,000,000-record Stress *(Phase 3 historical measurement, `--stream-out`, `w=4, c=1000`)***: `2,860.31 accepted calls/sec` (`979,868` accepted calls, `342.57s`, `1.55 GB` JSONL, `6.95M` events, `p95=2.085 ms`, `200.37 MB` parent RSS, `0` lost records).

## Architecture Overview

1. **Bounded Ingestion (`ingestion.py`)**: Streams JSONL with line (`262 KB`), nesting (`16`), event (`2,000`), and UTC timestamp bounds; separates `TRUSTED_PLATFORM` control events from `UNTRUSTED_TRANSCRIPT` text (`schemas.py`).
2. **Orthogonal Per-Call FSM (`fsm.py`)**: Isolates `LifecycleState`, `VerificationState` (strict TTL expiry, no skew grace), and `AuthorizationState` (exact `Decimal` cumulative caps and scopes).
3. **Policy-as-Code & Text Analysis (`policy.py`, `text_analysis.py`, `invariants.py`)**: Evaluates SHA-256-fingerprinted JSON policies across six closed operators (no `eval`) plus NFKC/quote-aware lexical checks.
4. **Deterministic Verdicts & Redaction (`verifier.py`, `redaction.py`, `web.py`)**: Enforces `FAIL > REVIEW > PASS`, redacts credentials/PII across all outputs, isolates `RuntimeTelemetry`, and serves `sentinel demo`.

## Known Limitations

- Retrospective / near-real-time trace auditing only (no inline telephony audio blocking).
- `event_source` is a schema provenance tag trusting upstream transport (not cryptographic signatures).
- Lexical NLU baseline may miss novel non-English/euphemistic idioms; deterministic bounds favor `REVIEW` over guessing.
- Batch deduplication holds $O(N_{\text{calls}})$ IDs in parent RAM (`200.37 MB` @ 1M); `sentinel stream` uses bounded-window LRU at-least-once deduplication.

---

## Quickstart (One-Command Execution)

### Linux / macOS (`make`)
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.lock
make run               # Complete sample audit -> out/sample_audit_report.json
make demo              # Optional local enterprise assurance UI (http://127.0.0.1:8765)
make test              # Run full unit, property, adversarial, and E2E suite
make coverage          # Run with statement + branch coverage
make eval              # Run 72-scenario eval + 36-scenario challenge metrics
make benchmark         # Run 1k and 10k sequential vs parallel benchmarks
make benchmark-stress  # Run 100k and 1M stress benchmarks
make stream-demo       # Continuous incremental JSONL stream demo
```

### Windows PowerShell
*(GNU `make` is not installed natively on standard Windows hosts; run the equivalent `.venv` commands directly.)*

```powershell
# 1. Sample audit (one command)
$env:PYTHONPATH="src"; .venv\Scripts\python.exe -m sentinel audit --input data/sample_calls.jsonl --policy policies/financial_voice_v1.json --output out/sample_audit_report.json

# 2. Full test suite with branch coverage
.venv\Scripts\python.exe -m pytest -v --cov=sentinel --cov-branch --cov-report=term-missing

# 3. Independent evaluation & challenge corpora
$env:PYTHONPATH="src"; .venv\Scripts\python.exe -c "import json; from sentinel.evaluation import run_evaluation; print(json.dumps({'eval_72': run_evaluation('data/eval_corpus.jsonl','data/eval_labels.json','policies/financial_voice_v1.json')['overall'], 'challenge_36': run_evaluation('data/challenge_corpus.jsonl','data/challenge_labels.json','policies/financial_voice_v1.json')['overall']}, indent=2))"

# 4. Benchmarks (1k/10k) and 10x stress (100k/1M)
$env:PYTHONPATH="src;."; .venv\Scripts\python.exe benchmarks/run_benchmarks.py --sizes 1000 10000 --reps 3 --workers 1 2 4 --include-threads --stream-out --output out/benchmark_1k_10k.json
$env:PYTHONPATH="src;."; .venv\Scripts\python.exe benchmarks/run_benchmarks.py --sizes 100000 1000000 --reps 1 --workers 4 --chunk-size 1000 --stream-out --output out/benchmark_stress.json

# 5. Continuous streaming audit
$env:PYTHONPATH="src"; .venv\Scripts\python.exe -m sentinel stream --input data/sample_calls.jsonl --policy policies/financial_voice_v1.json --output out/stream_demo.jsonl

# 6. Optional interactive web demonstration (http://127.0.0.1:8765)
$env:PYTHONPATH="src"; .venv\Scripts\python.exe -m sentinel demo --host 127.0.0.1 --port 8765
```

### Docker
```bash
docker build -t sentinel:latest .
docker run --rm sentinel:latest
```
*(Note: On this Windows development host, the Docker Desktop engine daemon was stopped, so container execution was not run locally and is configured for CI/Linux hosts.)*

---

## Documentation Index

- [Architecture](docs/ARCHITECTURE.md)
- [Invariant Specification & Traceability](docs/INVARIANTS.md)
- [Threat Model (STRIDE)](docs/THREAT_MODEL.md)
- [Adversarial Review](docs/ADVERSARIAL_REVIEW.md)
- [Demo Guide](docs/DEMO_GUIDE.md)
- [Baseline Report](docs/BASELINE.md) & [Performance & Scalability](docs/PERFORMANCE.md)
- [AI Assistance Audit Log](AI_AUDIT.md)
- [Challenge Submission Summary](SUBMISSION.md)
