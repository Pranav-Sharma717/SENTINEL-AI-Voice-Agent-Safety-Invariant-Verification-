# Sentinel (`v1.0.1`) — Corrective Release Manifest

**Project**: Sentinel — AI Voice Agent Safety & Invariant Verification (Yubi Engineering Campus Challenge, Problem Statement 4)  
**Baseline Release Commit (`v1.0.0`, preserved)**: `346ceca3fabbddc7975d06ba927d533ecd1ff707`  
**Corrective Target Tag**: `v1.0.1` *(do not overwrite `v1.0.0`; await user confirmation/authorization before commit/push)*  
**Release Recommendation**: **`CONDITIONAL GO`**

---

## 1. Release Verification Summary (`v1.0.1`)

| Check | Status | Exact Command / Artifact | Measured Result |
| :--- | :---: | :--- | :--- |
| GitHub Actions Workflow Fix | **VERIFIED** | [.github/workflows/ci.yml](../.github/workflows/ci.yml) | Updated to `runs-on: ubuntu-24.04`, `actions/checkout@v5`, `actions/setup-python@v6` (Node 24 compatible), preserving `python-version: "3.12.10"` & `requirements-dev.lock` |
| Automated Test Suite & Branch Coverage | **VERIFIED** | `.venv\Scripts\python.exe -m pytest -v --cov=sentinel --cov-branch --cov-report=term-missing` | `93 passed` in `22.31s` (`0` failed, `0` skipped); `92%` combined coverage (`1,874` stmts / `116` missed, `712` branches / `77` partial) |
| Evaluation & Challenge Corpora | **VERIFIED** | `run_evaluation(...)` on `eval_corpus` (72) & `challenge_corpus` (36) | `72/72` (`0/20` critical false-safes); `36/36` (`0/11` critical false-safes) |
| Release Benchmarks (`1k`, `10k`, `100k`) | **VERIFIED** | `benchmarks/run_benchmarks.py --sizes 1000 10000 100000 --reps 3 --workers 4 --chunk-size 500 --skip-seq-above 10000 --stream-out --temp-dir out/_bench_tmp --output out/v101_rc_bench.json` | `10k` seq `6.93s` (`1,416.93` calls/s), `10k` Proc `w=4` `2.36s` (`4,154.33` calls/s); **`100k` `w=4` `17.99s`** (`5,449.31` acc. calls/s, `p50=0.313 / p95=1.037 / p99=1.949 ms`, `53.92 MB` parent RSS); canonical digests preserved |
| Historical `1,000,000`-Record Stress | **VERIFIED** | `benchmarks/results.json -> stress_1m` | Preserved explicitly as **Phase 3 historical measurement** (`342.57s`, `2,860.31` calls/s, `p95=2.085 ms`, `200.37 MB` RSS, `0` lost records; not rerun in `v1.0.1`) |
| `SUBMISSION.md` Format & Word Count | **VERIFIED** | [SUBMISSION.md](../SUBMISSION.md) | Reorganized into exact 8 Yubi template sections (`< 800` words); candidate & AI engine placeholders await user confirmation |
| Reproducibility & Versioning | **VERIFIED** | [.dockerignore](../.dockerignore), [Dockerfile](../Dockerfile), [README.md](../README.md), [pyproject.toml](../pyproject.toml), [__init__.py](../src/sentinel/__init__.py) | Version reconciled to `1.0.1`; `.dockerignore` committed; `README.md` elevates Docker + stdlib fallback; earlier manual Docker result (`13.007s`) distinguished from current host blockage |
| Docker Clean Build & Offline Run (`v1.0.1`) | **BLOCKED** | Local `docker build` failed (`//./pipe/dockerDesktopLinuxEngine/_ping` HTTP 500 / prior `auth.docker.io` TLS proxy error) | Prior `v1.0.0` snapshot passed manually in `13.007s`; fresh `v1.0.1` container execution awaits remote CI or healthy Docker host |
| Remote GitHub Actions Execution (`v1.0.1`) | **NOT VERIFIED** | Remote workflow triggers after user authorizes commit & push of `v1.0.1` | Pending push |

---

## 2. User-Confirmed / Pending Information Before `v1.0.1` Commit & Push

Confirmed in [SUBMISSION.md](../SUBMISSION.md):
- **Candidate**: `G V Pranav Sharma` | **College**: `Vellore Institute Of Technology` | **Roll No.**: `23BEY10032`

Still pending user input / authorization before `v1.0.1` commit & push:
1. `[AI_ENGINES_AND_TOOLS_USED]` *(actual AI engines/models and IDE/CLI tools used across all phases)*
2. Explicit authorization to commit, tag `v1.0.1`, and push to `origin/main` + `origin/v1.0.1`
3. `[EXTERNAL_FROZEN_COMMIT_SHA]` *(will be the `v1.0.1` commit SHA once committed & tagged, supplied externally in the portal subject to coordinator approval)*

---

## 3. Corrective Release Commands (User-Authorized After Filling `SUBMISSION.md`)

Do **not** delete or overwrite tag `v1.0.0`:

```powershell
git status --short
git diff --stat
git add -A
git commit -m "fix(release): Sentinel v1.0.1 independent review corrections (PS4)"
git tag -a v1.0.1 -m "Sentinel v1.0.1 — Corrective Release (Yubi PS4)"
git rev-parse HEAD
git push origin main
git push origin v1.0.1
```
