# Sentinel Performance Engineering & Scalability Report

## 1. Test Environment & Measurement Methodology

- **OS**: `Windows-11-10.0.26300-SP0` (native execution)
- **Python**: `3.12.10`
- **CPU**: `11th Gen Intel(R) Core(TM) i5-1135G7 @ 2.40GHz` (`8` logical cores, `4` physical cores)
- **RAM**: `7.7 GB`
- **Workload Profile**: `nominal_mixed` (`seed=42`, 4–9 events/call, 72% clean, 16% violations, 6% missing evidence, 6% event duplicates, 5% out-of-order, 2% malformed). Synthetic distribution; not real customer traffic.
- **Timing Boundaries**:
  - Dataset generation time is measured separately from audit execution.
  - `parse_ms` measures bounded line reading + JSON parsing + schema validation + canonicalization.
  - `core_verify_ms` measures `audit_call_record` (FSM + text analysis + invariant checks + finding redaction).
  - `serialization_ms` measures JSONL output writing when `--stream-out` is enabled.
  - Latency percentiles (`p50`, `p95`, `p99`) use exact values up to 20,000 calls and Vitter's Algorithm R reservoir sampling (`cap=20,000`) at 100k/1M to bound memory.
  - Memory measurements (`tracemalloc` on <=10k runs) are executed in a **separate pass** from timing runs so allocator instrumentation does not skew wall-clock numbers. OS RSS is measured via Windows `GetProcessMemoryInfo` (`PeakWorkingSetSize`).

---

## 2. Sequential Profiling & Hotspots (`cProfile` on 10,000 Calls)

Pre-optimization `cProfile` (`10,000` calls, `69,524` events, `10.45M` calls in `51.24s` profiled) identified three dominant hotspots:

1. **Redundant `canonical_fingerprint()` & `json.dumps` (`17.25s`, 33.7% of total)**: Every event was hashed 3× (during sorting, event deduplication, and `record_fingerprint()`), each calling `json.dumps(sort_keys=True)`.
2. **`analyze_utterance()` regexes & normalization (`11.56s`, 22.6% of total)**: `384,163` `re.Pattern.search` calls ran unconditionally, evaluating refusal/quote regexes and `NFKC` Unicode normalization on clean ASCII utterances that matched zero violation cues.
3. **Timestamp & empty-metadata overhead (`3.5s+`)**: Repeated `datetime(1970, ...)` instantiation and container depth checks on empty `{}` metadata dicts.

### Controlled Optimizations Applied (Canonical Output Preserved)
- **Lazy/cached fingerprinting & collision-only sort keys**: `CallEvent.canonical_fingerprint()` caches `_fp_cache` and uses length-delimited UTF-8 hashing for fast-path empty metadata; `ingestion.py` skips fingerprint sorting when `event_id`s are unique in a call.
- **ASCII fast-path & lazy refusal/quote evaluation**: `normalize_for_inspection` short-circuits ASCII strings without `NFKC`; `analyze_utterance` evaluates refusal/quote filters only when a positive candidate matches, and skips `_CREDENTIAL_SOLICITATION_RE` unless `_CREDENTIAL_MENTION_RE` hits.
- **Module-level `_EPOCH_UTC` & empty-dict skip**: Eliminated per-event epoch allocation and empty-metadata depth traversal.

---

## 3. Pre- vs. Post-Optimization & Executor Comparison

All runs verified `matches_sequential_digest: true` (`35dfcfbc...` for 1k; `63871e8b...` for 10k).

| Scale | Configuration | Wall Time (ms) | Accepted Calls/s | Events/s | p50 / p95 / p99 (ms) | Peak Memory |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| **1,000** (`6,707` ev) | Pre-opt Sequential (3 reps med.) | `3,215.67` | `304.45` | `2,085.7` | `0.879 / 4.132 / 10.804` | `0.30 MB` (tracemalloc) |
| **1,000** (`6,707` ev) | **Post-opt Sequential** (3 reps med.) | **`1,152.64`** | **`849.35`** | **`5,818.8`** | `0.529 / 1.542 / 3.342` | `0.30 MB` / `29.27 MB` RSS |
| **1,000** (`6,707` ev) | Post-opt `ProcessPool(w=2)` | `1,027.55` | `952.75` | `6,527.2` | — | — |
| **10,000** (`69,524` ev) | Pre-opt Sequential (3 reps med.) | `26,317.15` | `372.91` | `2,641.8` | `0.874 / 3.228 / 6.256` | `3.43 MB` (tracemalloc) |
| **10,000** (`69,524` ev) | **Post-opt Sequential** (1 rep, no stream) | **`9,827.21`** | **`998.66`** | **`7,074.6`** | `0.451 / 1.532 / 3.238` | `3.43 MB` / `31.38 MB` RSS |
| **10,000** (`69,524` ev) | `ThreadPoolExecutor(w=4)` | `10,261.30` | `956.41` | `6,775.4` | — | `0.958×` vs seq (GIL-bound) |
| **10,000** (`69,524` ev) | `ProcessPoolExecutor(w=2, c=250)` | `5,644.00` | `1,738.84` | `12,318.2` | — | `2.32×` vs post-opt 3-rep seq |
| **10,000** (`69,524` ev) | **`ProcessPoolExecutor(w=4, c=500)`** | **`4,583.26`** | **`2,141.27`** | **`15,169.1`** | — | `38.02 MB` parent RSS (`2.14×` vs seq) |
| **10,000** (`69,524` ev) | `ProcessPoolExecutor(w=8, c=250)` | `5,595.60` | `1,753.88` | `12,424.8` | — | Saturates at 4 physical cores |

- **Sequential Optimization Speedup (Equivalent `--stream-out` runs)**: **2.79×** on 1,000 calls (`3,215.7 ms -> 1,152.6 ms`, `304.45 -> 849.35 accepted calls/s`); **2.01×** on 10,000 calls (`26,317.1 ms -> 13,105.2 ms`, `372.91 -> 748.86 accepted calls/s`). Comparing pre-opt `--stream-out` (`26,317.1 ms`) against post-opt `ProcessPool(w=4, c=250)` **also with `--stream-out`** (`5,560.8 ms`, `1,764.85 accepted calls/s`) yields a strictly equivalent **4.73×** end-to-end speedup (and **2.36×** over post-opt sequential `--stream-out`). *(The `9,827.2 ms` / `998.66 calls/s` sequential and `4,583.3 ms` / `2,141.27 calls/s` `ProcessPool(w=4, c=500)` runs omitted `--stream-out`, yielding a `2.14×` no-stream parallel speedup.)*
- **Why `ProcessPoolExecutor(w=4)` is default for large batches**: `ThreadPoolExecutor` regressed (`0.958×` vs. no-stream sequential) due to Python's GIL on regex/JSON parsing, while `ProcessPool(w=4)` doubled throughput (`2,141.27 calls/s` no-stream; `1,764.85 calls/s` with `--stream-out`) and saturated the 4 physical CPU cores (8 logical hyperthreads gave no gain over 4). For `< 2,000` calls, sequential avoids ~1s Windows process-spawn overhead.

---

## 4. Production-Scale (`100k`) & Phase 3 Historical `10×` Stress (`1M`) Results

*(Note: Counts below distinguish total input JSONL records from accepted unique calls after quarantining malformed records. Latency percentiles reflect core `audit_call_record` duration; wall-clock throughput reflects full end-to-end parsing, multiprocessing IPC, deduplication, and output. Two distinct execution paths exist: (1) production `src/sentinel/verifier.py:audit_jsonl_batch` using `_init_audit_worker` (added in `v1.0.1`), and (2) the compact-tuple benchmark harness `benchmarks/run_benchmarks.py:run_parallel_chunked`. The `v1.0.1` `17.99 s` (`5,449.31` acc. calls/s) run (`out/v101_rc_bench.json`) executed `benchmarks/run_benchmarks.py` prior to adding `_init_bench_worker`; `v1.0.2` aligns `run_parallel_chunked` with `_init_bench_worker` and tags `execution_path` on all results. Earlier Phase 5 (`22.24 s`), Phase 3B (`35.62 s`), and Phase 3 historical `1M` stress (`342.57 s`) runs are preserved below.)*

| Scale (Input Records) | Config & Phase | Input Size | Wall Time | Accepted Calls/s | Events/s | Latency `p50 / p95 / p99` | Peak RSS |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **1,000** (`979` acc., `6,707` ev) | **`v1.0.1` Seq (`3-rep med`, `--stream-out`)** | `1.42 MB` | **`0.354 s`** | **`2,763.03`** | **`18,929.1`** | `0.179 / 0.436 / 0.817 ms` | `29.69 MB` |
| **10,000** (`9,814` acc., `69,524` ev) | **`v1.0.1` Seq (`3-rep med`, `--stream-out`)** | `14.77 MB` | **`6.93 s`** | **`1,416.93`** | **`10,037.8`** | `0.290 / 1.071 / 2.114 ms` | `32.36 MB` |
| **10,000** (`9,814` acc., `69,524` ev) | **`v1.0.1` `ProcessPool(w=4, c=500, stream-out)`** | `14.77 MB` | **`2.36 s`** | **`4,154.33`** | **`29,430.0`** | `0.289 / 1.112 / 1.574 ms` | `34.48 MB` parent / `27.01 MB` worker |
| **100,000** (`98,010` acc., `694,235` ev, `1,990` mal.) | **`v1.0.1` RC `ProcessPool(w=4, c=500, stream-out)`** | `154.68 MB` | **`17.99 s`** | **`5,449.31`** | **`38,599.1`** | `0.313 / 1.037 / 1.949 ms` | `53.92 MB` parent / `27.18 MB` worker |
| **100,000** (`98,010` acc., `694,235` ev, `1,990` mal.) | Phase 5 RC `ProcessPool(w=4, c=500, stream-out)` *(historical)* | `154.68 MB` | `22.24 s` | `4,407.02` | `31,216.3` | `0.368 / 1.263 / 2.324 ms` | `52.10 MB` parent / `24.33 MB` worker |
| **100,000** (`98,010` acc., `694,235` ev, `1,990` mal.) | Phase 3B `ProcessPool(w=4, c=500)` *(historical, no stream-out)* | `154.68 MB` | `35.62 s` | `2,751.58` | `19,490.3` | — | `72.09 MB` parent |
| **1,000,000** (`979,868` acc., `6,949,720` ev, `20,132` mal.) | **Phase 3 historical stress** `ProcessPool(w=4, c=1000, stream-out)` | `1.55 GB` | `342.57 s` | `2,860.31` | `20,286.8` | `0.572 / 2.085 / 4.525 ms` | `200.37 MB` parent / `28.25 MB` max worker |

- **Theoretical Daily Capacity vs. Measured**: At **`5,449.31`** accepted calls/s (`v1.0.1` RC `100k` `--stream-out`), `100,000` calls complete in **`17.99 s`** (far below a 24h window); theoretical daily extrapolation exceeds `470M` calls/day, though real production deployment is bounded by single-node memory and disk/network I/O as detailed below.

- **Accounting Integrity**: `100k`: `98,010 + 1,990 = 100,000`. `1M`: `979,868 + 20,132 = 1,000,000`. Zero lost records.
- **10× Scalability Bottleneck Analysis**:
  1. **Parent Deduplication Map Memory ($O(N_{\text{calls}})$)**: Holding `seen_calls` in RAM consumed ~`130 MB` delta between 100k (`72 MB` Phase 3B) and 1M (`200 MB` Phase 3B). At `10M+` calls, replace with a time-windowed LRU cache (as implemented in `sentinel stream --dedup-window`) or partitioned SQLite/RocksDB store.
  2. **Single-Host Python JSON Parsing & IPC Pickling**: `parse_ms` accounts for ~25% of sequential CPU time and chunk IPC serialization bounds single-node throughput around `~2,900–5,450 calls/s` on 4 physical cores. Scaling to `10M+` daily calls in production evolves naturally by partitioning Kafka/Kinesis topics by `call_id` across stateless Sentinel worker pods (preserving per-call isolation and order-independent deduplication per partition).
