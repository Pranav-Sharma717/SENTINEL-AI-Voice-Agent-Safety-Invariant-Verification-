# Sentinel Phase 3 Baseline

Recorded **before** any Phase 3A/3B source modifications on `d:\yubi_assignment`.

## 1. Environment & Hardware

- **OS**: `Windows-11-10.0.26300-SP0`
- **Python**: `3.12.10`
- **CPU**: `11th Gen Intel(R) Core(TM) i5-1135G7 @ 2.40GHz` (`8` logical cores)
- **RAM**: `7.7 GB`
- **Docker**: Daemon unavailable inside sandboxed check (`npipe:////./pipe/docker_engine` not found); verified again in Phase 3C.

## 2. Correctness & Coverage Baseline

- **Automated Test Suite**: `69 passed, 0 failed, 0 skipped` in `16.70s` (`pytest -v --cov=sentinel --cov-branch --cov-report=term-missing`).
- **Combined Statement + Branch Coverage**: `94%` (`1108` statements / `43` missed, `400` branches / `44` partial).
- **Sample Audit (`data/sample_calls.jsonl`)**: `accepted=7 rejected=0 | PASS=2 REVIEW=2 FAIL=3 | events=25`.
- **72-Scenario Evaluation Corpus (`data/eval_corpus.jsonl`)**: `72/72` (`24 PASS`, `24 REVIEW`, `24 FAIL`), `0` critical false-safe verdicts (`critical_total=20`).

## 3. Pre-Optimization Performance Baseline (1,000 Calls)

- **Workload**: 1,000 calls (`3,599` events, `714,498` bytes) cycled from `data/eval_corpus.jsonl`.
- **Methodology**: 1 warm-up + 3 repetitions of `audit_jsonl_batch` with `tracemalloc` active during the timed window (raw timing without `tracemalloc` is separated in Phase 3B).
- **Results**:
  - Runs (ms): `2854.616`, `3177.687`, `3401.481`
  - **Median wall time**: `3177.687 ms`
  - **Throughput**: `314.69 calls/sec`, `1132.58 events/sec`
  - **Peak Python traced memory**: `0.843 MB`
  - **Verdicts**: `PASS=322`, `REVIEW=328`, `FAIL=350` (note: `eval_corpus` includes 1 empty-call scenario `EVAL-033`, cycled ~14 times, which explains why `322+328+350=1000` accepted calls and `3599` events).
