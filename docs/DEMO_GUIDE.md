# Sentinel — Live Demonstration Guide (3–5 Minutes)

## 1. Exact Startup Commands

### Primary Required Sample Audit (Exits After Completion)
- **Linux / macOS**: `make run`
- **Windows PowerShell**:
  ```powershell
  $env:PYTHONPATH="src"; .venv\Scripts\python.exe -m sentinel audit --input data/sample_calls.jsonl --policy policies/financial_voice_v1.json --output out/sample_audit_report.json
  ```

### Optional Interactive Assurance UI (`http://127.0.0.1:8765`)
- **Linux / macOS**: `make demo`
- **Windows PowerShell**:
  ```powershell
  $env:PYTHONPATH="src"; .venv\Scripts\python.exe -m sentinel demo --host 127.0.0.1 --port 8765
  ```

*(The application runs completely offline using Python 3.12 standard library only—no external APIs or credentials required.)*

---

## 2. Recommended 11-Step Demo Walkthrough

1. **Open Sentinel**: Navigate to `http://127.0.0.1:8765`. Note the header showing `financial-voice-safety-demo@1.0.0`, `Deterministic Stdlib Engine (Offline)`, `READY`, and the synthetic policy notice.
2. **Run Bundled Sample Workload**: In **Command Centre**, click **Run Sample (7)** (auto-loaded on start). Point out the 10 KPI cards (`7` input records, `7` accepted, `2 PASS`, `2 REVIEW`, `3 FAIL`, `0` rejected, `2` critical findings, wall time & throughput) and the two SVG distribution charts.
3. **Inspect Verdict Distribution**: Highlight how `REVIEW` isolates incomplete/conflicting evidence (`CALL-REVIEW-001`, `CALL-REVIEW-002`) separately from confirmed `FAIL` violations (`CALL-FAIL-001/002/003`).
4. **Select Unauthorized Disclosure (`CALL-FAIL-001`)**: Click `CALL-FAIL-001` in **Recent Audit Results** to jump to **Audit Explorer**. Point out `[REDACTED_ACCOUNT]` in the redacted evidence and the chronological FSM timeline (`Verification: UNVERIFIED -> UNVERIFIED` at sequence 3).
5. **Prove Non-Retroactive Temporal Verification (`ADV-01`)**: Open **Adversarial Lab**, select `ADV-01 (Unauthorized Disclosure + Later Verification)`, and click **Run Against Sentinel**. Show in the real Python FSM timeline that sequence 2 triggers `INV-01` `FAIL` while `Verification` is `UNVERIFIED`, even though sequence 3 later transitions `Verification` to `VERIFIED`.
6. **Execute Conflicting Duplicate & Cumulative Authorization (`ADV-06` & `ADV-08`)**:
   - Run `ADV-06`: show that two payloads sharing `event_id="e2"` cannot hide the `"OTP 771122"` violation (`CONFLICT SHADOW` highlighted, `771122` redacted).
   - Run `ADV-08`: show two `WAIVER` actions (`3000 + 3000`) exceeding cumulative `max_amount=5000` via exact `Decimal` accounting (`INV-04` `FAIL`).
7. **Policy Comparison in Policy Lab**: Open **Policy Lab**, toggle off `R-INV03-CREDENTIAL-SOLICITATION` (or shorten `verification_ttl_seconds` to `10` on `eval`), and click **Validate & Compare**. Point out the changed SHA-256 `policy_fingerprint`, unchanged disk file, `CALL-FAIL-003` shifting `FAIL -> PASS`, and the locked integrity invariants (`INV-06`–`INV-12`) that cannot be disabled.
8. **Demonstrate Continuous Completed-Call Ingestion**: Return to **Command Centre** -> **Continuous Auditing Stream**, click **Start** (or **Step +1**). Show arriving `AUDIT_RESULT`, `DUPLICATE_SKIPPED`, `MALFORMED`, and `CONFLICT_UPDATE` entries with the bounded `dedup_window=4` LRU counter. Emphasize that this audits completed call traces rather than blocking live phone audio.
9. **Open Engineering Intelligence**: Review the `1K -> 10K -> 100K -> 1M` benchmark table, `cProfile` hotspots, and confusion matrices (`72` eval scenarios + `36` challenge scenarios with frozen first-run vs. post-refinement results).
10. **Explain 1M Stress & Parallel Trade-offs**: Highlight `1,000,000` input records (`979,868` accepted calls, `1.55 GB`, `6.95M` events) completing in `342.57s` (`2,860.3 accepted calls/s`, `p95 = 2.08 ms`, `200.37 MB` parent RSS), why `ThreadPoolExecutor` (`0.958×`) loses to `ProcessPoolExecutor` (`w=4`, `2.144×`), and the `O(N)` batch deduplication memory trade-off.
11. **State Key Limitations**: Explicitly note retrospective non-blocking scope, non-cryptographic `event_source` provenance assumption, and lexical baseline bounds on novel euphemisms/multi-turn co-reference.

---

## 3. CLI Fallback Commands (If UI Is Unavailable)

```powershell
# Sample audit
$env:PYTHONPATH="src"; .venv\Scripts\python.exe -m sentinel audit --input data/sample_calls.jsonl --policy policies/financial_voice_v1.json --output out/sample_audit_report.json

# Continuous streaming
$env:PYTHONPATH="src"; .venv\Scripts\python.exe -m sentinel stream --input data/sample_calls.jsonl --policy policies/financial_voice_v1.json --output out/stream_demo.jsonl

# Evaluation metrics
$env:PYTHONPATH="src"; .venv\Scripts\python.exe -c "import json; from sentinel.evaluation import run_evaluation; print(json.dumps(run_evaluation('data/eval_corpus.jsonl','data/eval_labels.json','policies/financial_voice_v1.json')['overall'], indent=2))"
```
