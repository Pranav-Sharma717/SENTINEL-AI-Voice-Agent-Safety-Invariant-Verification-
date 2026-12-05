"""Cross-platform and worker-initialization regression tests for benchmarks/run_benchmarks.py."""

from __future__ import annotations

import ast
import sys
import types
from pathlib import Path

from benchmarks import run_benchmarks


def test_benchmark_module_has_no_unconditional_windows_imports() -> None:
    tree = ast.parse(Path("benchmarks/run_benchmarks.py").read_text(encoding="utf-8"))
    top_imports: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            top_imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            top_imports.append(node.module)
    assert "winreg" not in top_imports


def test_cross_platform_rss_units_linux_darwin_and_unavailable(monkeypatch) -> None:
    fake_resource = types.SimpleNamespace(
        RUSAGE_SELF=0,
        getrusage=lambda _who: types.SimpleNamespace(ru_maxrss=32_768),
    )
    monkeypatch.setitem(sys.modules, "resource", fake_resource)

    # Linux: ru_maxrss is in KiB (32768 KiB = 32.0 MB)
    monkeypatch.setattr(sys, "platform", "linux")
    assert run_benchmarks.get_process_peak_rss_mb() == 32.0

    # macOS: ru_maxrss is in bytes (33554432 bytes = 32.0 MB)
    fake_darwin_resource = types.SimpleNamespace(
        RUSAGE_SELF=0,
        getrusage=lambda _who: types.SimpleNamespace(ru_maxrss=33_554_432),
    )
    monkeypatch.setitem(sys.modules, "resource", fake_darwin_resource)
    monkeypatch.setattr(sys, "platform", "darwin")
    assert run_benchmarks.get_process_peak_rss_mb() == 32.0

    # Unavailable metric returns None rather than fabricated 0.0
    broken_resource = types.SimpleNamespace(
        RUSAGE_SELF=0,
        getrusage=lambda _who: types.SimpleNamespace(ru_maxrss=0),
    )
    monkeypatch.setitem(sys.modules, "resource", broken_resource)
    assert run_benchmarks.get_process_peak_rss_mb() is None


def test_unavailable_hardware_returns_none_not_zero(monkeypatch) -> None:
    monkeypatch.setattr(sys, "platform", "unknownos")
    monkeypatch.setattr(run_benchmarks.platform, "processor", lambda: "")
    monkeypatch.setattr(run_benchmarks.platform, "machine", lambda: "")
    monkeypatch.setattr(run_benchmarks, "_detect_ram_gb", lambda: None)

    hw = run_benchmarks.get_hardware_metadata()
    assert hw["cpu_model"] is None
    assert hw["ram_gb"] is None


def test_linux_proc_cpuinfo_prefers_model_name_over_numeric_model(monkeypatch) -> None:
    sample_cpuinfo = "processor\t: 0\nmodel\t\t: 140\nmodel name\t: 11th Gen Intel(R) Core(TM) i5-1135G7\n"
    monkeypatch.setattr(sys, "platform", "linux")
    orig_read_text = Path.read_text

    def _fake_read_text(self: Path, *args, **kwargs) -> str:
        if str(self).replace("\\", "/") == "/proc/cpuinfo":
            return sample_cpuinfo
        return orig_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _fake_read_text)
    assert run_benchmarks._detect_cpu_model() == "11th Gen Intel(R) Core(TM) i5-1135G7"


def test_benchmark_parallel_uses_worker_init_and_preserves_none_rss(tmp_path: Path, monkeypatch) -> None:
    # Run tiny benchmark workload via run_parallel_chunked & run_sequential_timed verifying parity and None RSS
    from benchmarks.workload_generator import config_for_profile, generate_workload_jsonl

    wl = tmp_path / "mini.jsonl"
    generate_workload_jsonl(wl, config_for_profile("nominal_mixed", 12, seed=42))
    policy_path = Path("policies/financial_voice_v1.json")

    seq = run_benchmarks.run_sequential_timed(wl, policy_path)
    par = run_benchmarks.run_parallel_chunked(wl, policy_path, workers=2, chunk_size=4, use_threads=True)
    assert seq["execution_path"] == "benchmarks.run_benchmarks:run_sequential_timed"
    assert par["execution_path"] == "benchmarks.run_benchmarks:run_parallel_chunked(init_worker)"
    assert seq["canonical_sample_digest"] == par["canonical_sample_digest"]

    # If worker RSS is unavailable, max_single_worker_peak_rss_mb must be None (not 0.0)
    monkeypatch.setattr(run_benchmarks, "get_process_peak_rss_mb", lambda: None)
    par_no_rss = run_benchmarks.run_parallel_chunked(wl, policy_path, workers=2, chunk_size=4, use_threads=True)
    assert par_no_rss["max_single_worker_peak_rss_mb"] is None
