"""Reproducible benchmark harness for Sentinel (sequential, threaded, chunked multiprocessing, and stress)."""

from __future__ import annotations

import argparse
import ctypes
import heapq
import json
import os
import platform
import random
import subprocess
import sys
import tempfile
import time
import tracemalloc
import winreg
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path
from typing import Any

from benchmarks.workload_generator import config_for_profile, generate_workload_jsonl
from sentinel.ingestion import IngestionLimits, iter_bounded_lines, parse_call_line
from sentinel.policy import load_policy
from sentinel.schemas import MalformedRecord, Verdict, compute_sha256
from sentinel.verifier import audit_call_record, audit_jsonl_batch, compute_verdict


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("PageFaultCount", ctypes.c_ulong),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def get_hardware_metadata() -> dict[str, Any]:
    cpu = "unknown"
    try:
        k = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
        )
        cpu = winreg.QueryValueEx(k, "ProcessorNameString")[0].strip()
    except OSError:
        cpu = platform.processor() or "unknown"

    ram_gb = None
    try:
        mem = _MEMORYSTATUSEX(dwLength=ctypes.sizeof(_MEMORYSTATUSEX))
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem))
        ram_gb = round(mem.ullTotalPhys / (1024**3), 2)
    except Exception:
        pass

    commit = "uncommitted"
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            commit = proc.stdout.strip()
    except Exception:
        pass

    return {
        "os": platform.platform(),
        "python_version": platform.python_version(),
        "cpu_model": cpu,
        "logical_cores": os.cpu_count(),
        "ram_gb": ram_gb,
        "execution_environment": "native",
        "git_commit": commit,
    }


def get_process_peak_rss_mb() -> float | None:
    try:
        psapi = ctypes.WinDLL("psapi")
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        psapi.GetProcessMemoryInfo.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_PROCESS_MEMORY_COUNTERS),
            ctypes.c_ulong,
        ]
        psapi.GetProcessMemoryInfo.restype = ctypes.c_bool
        pmc = _PROCESS_MEMORY_COUNTERS(cb=ctypes.sizeof(_PROCESS_MEMORY_COUNTERS))
        handle = kernel32.GetCurrentProcess()
        if psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
            return round(pmc.PeakWorkingSetSize / (1024**2), 3)
    except Exception:
        pass
    return None


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = int(round((p / 100.0) * (len(sorted_vals) - 1)))
    return round(sorted_vals[max(0, min(idx, len(sorted_vals) - 1))], 4)


def _reservoir_add(
    sample: list[float], val: float, seen_count: int, cap: int, rng: random.Random
) -> None:
    if len(sample) < cap:
        sample.append(val)
    else:
        j = rng.randint(0, seen_count - 1)
        if j < cap:
            sample[j] = val


def run_sequential_timed(
    input_path: Path,
    policy_path: Path,
    *,
    stream_out_path: Path | None = None,
    sample_latencies: bool = True,
) -> dict[str, Any]:
    """Run sequential audit separating parse, core verification, and serialization timing."""
    policy = load_policy(policy_path)
    limits = IngestionLimits()
    rng = random.Random(12345)
    lat_sample: list[float] = []
    lat_cap = 20_000

    seen_calls: dict[str, tuple[str, Verdict]] = {}
    verdict_counts = {Verdict.PASS.value: 0, Verdict.REVIEW.value: 0, Verdict.FAIL.value: 0}
    total_lines = 0
    rejected = 0
    dup_calls = 0
    total_events = 0
    parse_ns = 0
    verify_ns = 0
    serialize_ns = 0

    out_handle = stream_out_path.open("w", encoding="utf-8", buffering=1024 * 1024) if stream_out_path else None
    t_wall_0 = time.perf_counter_ns()
    try:
        with input_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line_number, item in iter_bounded_lines(handle, limits.max_record_bytes):
                total_lines += 1
                tp0 = time.perf_counter_ns()
                if isinstance(item, MalformedRecord):
                    parse_ns += time.perf_counter_ns() - tp0
                    rejected += 1
                    continue
                parsed = parse_call_line(item, line_number=line_number, limits=limits)
                parse_ns += time.perf_counter_ns() - tp0

                if isinstance(parsed, MalformedRecord):
                    rejected += 1
                    continue

                tv0 = time.perf_counter_ns()
                res = audit_call_record(parsed, policy)
                dt_v = time.perf_counter_ns() - tv0
                verify_ns += dt_v
                if sample_latencies:
                    _reservoir_add(lat_sample, dt_v / 1_000_000.0, total_lines, lat_cap, rng)

                rec_fp = parsed.record_fingerprint()
                if parsed.call_id not in seen_calls:
                    seen_calls[parsed.call_id] = (rec_fp, res.verdict)
                    verdict_counts[res.verdict.value] += 1
                    total_events += res.events_processed
                    if out_handle is not None:
                        ts0 = time.perf_counter_ns()
                        out_handle.write(json.dumps(res.to_canonical_dict(), separators=(",", ":")) + "\n")
                        serialize_ns += time.perf_counter_ns() - ts0
                else:
                    prev_fp, prev_v = seen_calls[parsed.call_id]
                    dup_calls += 1
                    if rec_fp != prev_fp:
                        new_v = Verdict.FAIL if (prev_v == Verdict.FAIL or res.verdict == Verdict.FAIL) else Verdict.REVIEW
                        if new_v != prev_v:
                            verdict_counts[prev_v.value] -= 1
                            verdict_counts[new_v.value] += 1
                            seen_calls[parsed.call_id] = (prev_fp, new_v)
    finally:
        if out_handle is not None:
            out_handle.close()

    wall_ns = max(time.perf_counter_ns() - t_wall_0, 1)
    accepted = sum(verdict_counts.values())
    wall_s = wall_ns / 1e9
    lat_sample.sort()
    full_digest = compute_sha256(
        "|".join(f"{cid}:{v.value}" for cid, (_, v) in sorted(seen_calls.items()))
    ) if accepted <= 100_000 else f"counts:{verdict_counts}"
    return {
        "total_input_records": total_lines,
        "accepted_calls": accepted,
        "rejected_records": rejected,
        "duplicate_calls_skipped": dup_calls,
        "total_events_processed": total_events,
        "wall_clock_ms": round(wall_ns / 1e6, 3),
        "parse_ms": round(parse_ns / 1e6, 3),
        "core_verify_ms": round(verify_ns / 1e6, 3),
        "serialization_ms": round(serialize_ns / 1e6, 3),
        "records_per_second": round(total_lines / wall_s, 2),
        "accepted_calls_per_second": round(accepted / wall_s, 2),
        "events_per_second": round(total_events / wall_s, 2),
        "latency_ms": {
            "p50": _percentile(lat_sample, 50),
            "p95": _percentile(lat_sample, 95),
            "p99": _percentile(lat_sample, 99),
            "samples": len(lat_sample),
        },
        "verdict_counts": verdict_counts,
        "canonical_sample_digest": full_digest,
    }


def _process_chunk_worker(args: tuple[list[tuple[int, str]], str, bool]) -> dict[str, Any]:
    """Worker entrypoint for bounded ProcessPoolExecutor chunked execution (Windows spawn safe)."""
    chunk, policy_path_str, serialize_out = args
    policy = load_policy(policy_path_str)
    limits = IngestionLimits()

    results_min: list[tuple[str, bytes, str, int, str | None]] = []
    lat_ms: list[float] = []
    rejected = 0
    for idx, (line_no, raw_line) in enumerate(chunk):
        parsed = parse_call_line(raw_line, line_number=line_no, limits=limits)
        if isinstance(parsed, MalformedRecord):
            rejected += 1
            continue
        tv0 = time.perf_counter_ns()
        res = audit_call_record(parsed, policy)
        if idx % 20 == 0:
            lat_ms.append((time.perf_counter_ns() - tv0) / 1_000_000.0)
        out_line = json.dumps(res.to_canonical_dict(), separators=(",", ":")) if serialize_out else None
        results_min.append(
            (
                res.call_id,
                bytes.fromhex(parsed.record_fingerprint())[:16],
                res.verdict.value,
                res.events_processed,
                out_line,
            )
        )
    return {"items": results_min, "rejected": rejected, "lat_ms": lat_ms, "worker_rss_mb": get_process_peak_rss_mb()}


def run_parallel_chunked(
    input_path: Path,
    policy_path: Path,
    *,
    workers: int,
    chunk_size: int = 500,
    use_threads: bool = False,
    stream_out_path: Path | None = None,
) -> dict[str, Any]:
    """Bounded chunked parallel execution preserving deterministic call_id ordering."""
    limits = IngestionLimits()
    t0 = time.perf_counter_ns()
    pool_cls = ThreadPoolExecutor if use_threads else ProcessPoolExecutor
    max_in_flight = workers * 2
    serialize_out = stream_out_path is not None

    seen_calls: dict[str, tuple[bytes, str]] = {}
    verdict_counts = {Verdict.PASS.value: 0, Verdict.REVIEW.value: 0, Verdict.FAIL.value: 0}
    total_lines = 0
    rejected = 0
    dup_calls = 0
    total_events = 0
    lat_sample: list[float] = []
    max_worker_rss_mb = 0.0
    out_handle = stream_out_path.open("w", encoding="utf-8", buffering=1024 * 1024) if stream_out_path else None

    def _consume_result(res_dict: dict[str, Any]) -> None:
        nonlocal rejected, dup_calls, total_events, max_worker_rss_mb
        rejected += res_dict["rejected"]
        wrss = res_dict.get("worker_rss_mb")
        if wrss is not None and wrss > max_worker_rss_mb:
            max_worker_rss_mb = wrss
        if len(lat_sample) < 20_000:
            lat_sample.extend(res_dict["lat_ms"])
        for call_id, rec_fp, verdict_str, ev_cnt, out_line in res_dict["items"]:
            if call_id not in seen_calls:
                seen_calls[call_id] = (rec_fp, verdict_str)
                verdict_counts[verdict_str] += 1
                total_events += ev_cnt
                if out_handle is not None and out_line is not None:
                    out_handle.write(out_line + "\n")
            else:
                prev_fp, prev_v = seen_calls[call_id]
                dup_calls += 1
                if rec_fp != prev_fp:
                    new_v = "FAIL" if (prev_v == "FAIL" or verdict_str == "FAIL") else "REVIEW"
                    if new_v != prev_v:
                        verdict_counts[prev_v] -= 1
                        verdict_counts[new_v] += 1
                        seen_calls[call_id] = (prev_fp, new_v)

    try:
        with pool_cls(max_workers=workers) as pool:
            in_flight = []
            chunk: list[tuple[int, str]] = []
            with input_path.open("r", encoding="utf-8", errors="replace") as handle:
                for line_no, item in iter_bounded_lines(handle, limits.max_record_bytes):
                    total_lines += 1
                    if isinstance(item, MalformedRecord):
                        rejected += 1
                        continue
                    chunk.append((line_no, item))
                    if len(chunk) >= chunk_size:
                        in_flight.append(pool.submit(_process_chunk_worker, (chunk, str(policy_path), serialize_out)))
                        chunk = []
                        if len(in_flight) >= max_in_flight:
                            done_fut = in_flight.pop(0)
                            _consume_result(done_fut.result())
                if chunk:
                    in_flight.append(pool.submit(_process_chunk_worker, (chunk, str(policy_path), serialize_out)))
            for fut in in_flight:
                _consume_result(fut.result())
    finally:
        if out_handle is not None:
            out_handle.close()

    wall_ns = max(time.perf_counter_ns() - t0, 1)
    accepted = sum(verdict_counts.values())
    wall_s = wall_ns / 1e9
    lat_sample.sort()
    full_digest = compute_sha256(
        "|".join(f"{cid}:{v}" for cid, (_, v) in sorted(seen_calls.items()))
    ) if accepted <= 100_000 else f"counts:{verdict_counts}"
    return {
        "total_input_records": total_lines,
        "accepted_calls": accepted,
        "rejected_records": rejected,
        "duplicate_calls_skipped": dup_calls,
        "total_events_processed": total_events,
        "wall_clock_ms": round(wall_ns / 1e6, 3),
        "records_per_second": round(total_lines / wall_s, 2),
        "accepted_calls_per_second": round(accepted / wall_s, 2),
        "events_per_second": round(total_events / wall_s, 2),
        "latency_ms": {
            "p50": _percentile(lat_sample, 50),
            "p95": _percentile(lat_sample, 95),
            "p99": _percentile(lat_sample, 99),
            "samples": len(lat_sample),
        },
        "max_single_worker_peak_rss_mb": round(max_worker_rss_mb, 3),
        "verdict_counts": verdict_counts,
        "canonical_sample_digest": full_digest,
    }


def benchmark_suite(
    sizes: list[int],
    *,
    profile: str = "nominal_mixed",
    seed: int = 42,
    repetitions: int = 3,
    workers_list: list[int] | None = None,
    include_threads: bool = False,
    chunk_size: int = 500,
    skip_sequential_above: int = 10_000,
    stream_output: bool = False,
    temp_dir: str | Path | None = None,
) -> dict[str, Any]:
    policy_path = Path("policies/financial_voice_v1.json")
    hw = get_hardware_metadata()
    report: dict[str, Any] = {
        "hardware": hw,
        "profile": profile,
        "seed": seed,
        "repetitions": repetitions,
        "chunk_size": chunk_size,
        "benchmarks": [],
    }

    if temp_dir is not None:
        Path(temp_dir).mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(temp_dir) if temp_dir else None) as td:
        td_path = Path(td)
        for n_calls in sizes:
            wl_path = td_path / f"wl_{n_calls}.jsonl"
            t_gen0 = time.perf_counter()
            gen_meta = generate_workload_jsonl(wl_path, config_for_profile(profile, n_calls, seed=seed))
            gen_ms = round((time.perf_counter() - t_gen0) * 1000.0, 2)

            median_seq = None
            seq_runs = []
            if n_calls <= skip_sequential_above:
                if n_calls >= 1000:
                    _ = run_sequential_timed(wl_path, policy_path, sample_latencies=False)
                reps = repetitions if n_calls <= 10000 else 1
                for r_idx in range(reps):
                    out_jsonl = (td_path / f"out_{n_calls}_{r_idx}.jsonl") if stream_output else None
                    seq_runs.append(run_sequential_timed(wl_path, policy_path, stream_out_path=out_jsonl))
                seq_runs_sorted = sorted(seq_runs, key=lambda x: x["wall_clock_ms"])
                median_seq = seq_runs_sorted[len(seq_runs_sorted) // 2]

                tracemalloc.start()
                _ = run_sequential_timed(wl_path, policy_path, sample_latencies=False)
                _, peak_b = tracemalloc.get_traced_memory()
                tracemalloc.stop()
                median_seq = {
                    **median_seq,
                    "wall_ms_runs": [x["wall_clock_ms"] for x in seq_runs],
                    "python_tracemalloc_peak_mb": round(peak_b / (1024**2), 3),
                    "process_peak_rss_mb": get_process_peak_rss_mb(),
                }

            entry: dict[str, Any] = {
                "num_calls_requested": n_calls,
                "dataset_generation_ms": gen_ms,
                "input_bytes": gen_meta["total_bytes"],
                "sequential": median_seq,
                "parallel_comparisons": [],
            }

            if include_threads and n_calls <= 10_000:
                th_res = run_parallel_chunked(wl_path, policy_path, workers=4, chunk_size=chunk_size, use_threads=True)
                th_res["executor"] = "ThreadPoolExecutor"
                th_res["workers"] = 4
                if median_seq is not None:
                    th_res["speedup_vs_seq"] = round(
                        median_seq["wall_clock_ms"] / max(th_res["wall_clock_ms"], 0.001), 3
                    )
                    th_res["matches_sequential_digest"] = (
                        th_res["canonical_sample_digest"] == median_seq["canonical_sample_digest"]
                    )
                entry["parallel_comparisons"].append(th_res)

            if workers_list:
                for w in workers_list:
                    if w > (os.cpu_count() or 1):
                        continue
                    out_p = (td_path / f"par_out_{n_calls}_w{w}.jsonl") if stream_output else None
                    par_res = run_parallel_chunked(
                        wl_path, policy_path, workers=w, chunk_size=chunk_size, stream_out_path=out_p
                    )
                    par_res["executor"] = "ProcessPoolExecutor"
                    par_res["workers"] = w
                    par_res["parent_process_peak_rss_mb"] = get_process_peak_rss_mb()
                    if median_seq is not None:
                        par_res["speedup_vs_seq"] = round(
                            median_seq["wall_clock_ms"] / max(par_res["wall_clock_ms"], 0.001), 3
                        )
                        par_res["matches_sequential_digest"] = (
                            par_res["canonical_sample_digest"] == median_seq["canonical_sample_digest"]
                        )
                    entry["parallel_comparisons"].append(par_res)

            report["benchmarks"].append(entry)

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Sentinel reproducible benchmark runner")
    parser.add_argument("--sizes", nargs="+", type=int, default=[1000, 10000])
    parser.add_argument("--profile", default="nominal_mixed")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--workers", nargs="*", type=int, default=[])
    parser.add_argument("--include-threads", action="store_true")
    parser.add_argument("--chunk-size", type=int, default=500)
    parser.add_argument("--skip-seq-above", type=int, default=10000)
    parser.add_argument("--stream-out", action="store_true")
    parser.add_argument("--temp-dir", default=None, help="Optional directory for temporary benchmark files.")
    parser.add_argument("--output", default=None)
    args = parser.parse_args()

    res = benchmark_suite(
        args.sizes,
        profile=args.profile,
        seed=args.seed,
        repetitions=args.reps,
        workers_list=args.workers or None,
        include_threads=args.include_threads,
        chunk_size=args.chunk_size,
        skip_sequential_above=args.skip_seq_above,
        stream_output=args.stream_out,
        temp_dir=args.temp_dir,
    )
    rendered = json.dumps(res, indent=2)
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()
