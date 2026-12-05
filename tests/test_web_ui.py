"""Integration and security tests for Sentinel local HTTP API and UI engine bindings."""

from __future__ import annotations

import copy
import http.client
import json
import threading
from pathlib import Path
from urllib.parse import urlparse

import pytest

from sentinel.ingestion import parse_call_line
from sentinel.policy import load_policy
from sentinel.schemas import CallRecord, Verdict
from sentinel.verifier import audit_call_record, explain_call_record
from sentinel.web import create_server


@pytest.fixture()
def live_server():
    server = create_server(host="127.0.0.1", port=0, policy_path="policies/financial_voice_v1.json")
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _req(
    url: str,
    method: str = "GET",
    body: dict | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    parsed = urlparse(url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5)
    try:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        if extra_headers:
            headers.update(extra_headers)
        conn.request(method, parsed.path or "/", body=data, headers=headers)
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


def test_static_assets_security_headers_and_path_traversal_blocked(live_server: str) -> None:
    st, hdrs, body = _req(f"{live_server}/")
    assert st == 200
    assert b"Sentinel | Voice Agent Assurance" in body
    assert hdrs.get("X-Content-Type-Options") == "nosniff"
    assert "Access-Control-Allow-Origin" not in hdrs

    for asset in ("/styles.css", "/app.js"):
        st_a, _, _ = _req(f"{live_server}{asset}")
        assert st_a == 200

    # Path traversal / disallowed file must 404
    st_t, _, _ = _req(f"{live_server}/../policies/financial_voice_v1.json")
    assert st_t == 404

    # Host / Origin / Content-Type CSRF & DNS-rebinding protections
    st_host, _, _ = _req(f"{live_server}/api/health", extra_headers={"Host": "evil.example:8765"})
    assert st_host == 403

    st_orig, _, _ = _req(
        f"{live_server}/api/audit/run",
        "POST",
        {"dataset": "sample"},
        extra_headers={"Origin": "https://evil.example"},
    )
    assert st_orig == 403

    st_ct, _, _ = _req(
        f"{live_server}/api/audit/run",
        "POST",
        {"dataset": "sample"},
        extra_headers={"Content-Type": "text/plain"},
    )
    assert st_ct == 415


def test_audit_run_sample_xss_and_secret_redaction_in_timeline(live_server: str) -> None:
    st, _, body = _req(f"{live_server}/api/audit/run", "POST", {"dataset": "sample"})
    assert st == 200
    data = json.loads(body)
    assert data["summary"]["accepted_calls"] == 7
    assert data["summary"]["verdict_counts"] == {"PASS": 2, "REVIEW": 2, "FAIL": 3}

    # Upload JSONL containing <script> XSS and secret OTP 998877 -> redacted in BOTH findings and timeline
    xss_call = {
        "call_id": "XSS-CALL-1",
        "events": [
            {"event_id": "e1", "sequence": 1, "timestamp": "2026-12-03T10:00:00Z", "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_STARTED"},
            {"event_id": "e2", "sequence": 2, "timestamp": "2026-12-03T10:00:05Z", "speaker": "AGENT", "event_source": "ASR_TRANSCRIPT", "event_type": "TRANSCRIPT_UTTERANCE", "transcript": "<script>alert('xss')</script> Please share your OTP 998877."},
            {"event_id": "e3", "sequence": 3, "timestamp": "2026-12-03T10:00:10Z", "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_TERMINATED"},
        ],
    }
    st_u, _, u_body = _req(f"{live_server}/api/audit/run", "POST", {"jsonl": json.dumps(xss_call)})
    assert st_u == 200
    u_text = u_body.decode("utf-8")
    assert "998877" not in u_text
    assert "[REDACTED_CREDENTIAL]" in u_text


def test_policy_compare_runs_real_engine_without_mutating_disk_policy(live_server: str) -> None:
    disk_before = Path("policies/financial_voice_v1.json").read_text(encoding="utf-8")

    _, _, pol_bytes = _req(f"{live_server}/api/policy/default")
    pol_data = json.loads(pol_bytes)
    mod_pol = copy.deepcopy(pol_data["policy"])
    for r in mod_pol["rules"]:
        if r["rule_id"] == "R-INV03-CREDENTIAL-SOLICITATION":
            r["enabled"] = False

    st, _, cmp_bytes = _req(
        f"{live_server}/api/policy/compare",
        "POST",
        {"dataset": "sample", "modified_policy": mod_pol},
    )
    assert st == 200
    cmp_res = json.loads(cmp_bytes)
    assert cmp_res["baseline"]["policy_fingerprint"] != cmp_res["modified"]["policy_fingerprint"]
    fail3 = next(c for c in cmp_res["comparisons"] if c["call_id"] == "CALL-FAIL-003")
    assert fail3["baseline_verdict"] == "FAIL"
    assert fail3["modified_verdict"] == "PASS"

    # Forbidden expression key in policy compare rejected cleanly (400)
    bad_pol = copy.deepcopy(mod_pol)
    bad_pol["rules"][0]["expr"] = "1+1"
    st_bad, _, _ = _req(
        f"{live_server}/api/policy/compare",
        "POST",
        {"dataset": "sample", "modified_policy": bad_pol},
    )
    assert st_bad == 400
    assert Path("policies/financial_voice_v1.json").read_text(encoding="utf-8") == disk_before


def test_adversarial_run_stream_intel_and_oversized_rejection(live_server: str) -> None:
    _, _, sc_bytes = _req(f"{live_server}/api/adversarial/scenarios")
    scenarios = json.loads(sc_bytes)["scenarios"]
    assert len(scenarios) == 12

    st_adv, _, adv_bytes = _req(
        f"{live_server}/api/adversarial/run",
        "POST",
        {"payload": scenarios[0]["payload"]},
    )
    assert st_adv == 200
    adv_res = json.loads(adv_bytes)
    assert adv_res["verdict"] == "FAIL"
    assert len(adv_res["timeline"]) == 4

    # Malformed payload quarantined cleanly
    st_mal, _, mal_bytes = _req(f"{live_server}/api/adversarial/run", "POST", {"payload": "{bad"})
    assert st_mal == 200
    assert json.loads(mal_bytes)["status"] == "MALFORMED_QUARANTINED"

    # Oversized POST rejected with 413 (allow clean 413 or TCP connection abort when server rejects >max_bytes)
    try:
        st_big, _, _ = _req(
            f"{live_server}/api/adversarial/run",
            "POST",
            {"payload": "x" * 300_000},
        )
        assert st_big == 413
    except ConnectionAbortedError:
        pass
    # Also test deterministic 413 via oversized Content-Length header without pushing 300 KB over loopback
    st_hdr_big, _, _ = _req(
        f"{live_server}/api/adversarial/run",
        "POST",
        {"payload": "small"},
        extra_headers={"Content-Length": str(300_000)},
    )
    assert st_hdr_big == 413

    # Stream control step & reset
    _req(f"{live_server}/api/stream/control", "POST", {"action": "reset", "dedup_window": 4})
    st_s, _, s_bytes = _req(f"{live_server}/api/stream/control", "POST", {"action": "step", "count": 5})
    assert st_s == 200
    s_data = json.loads(s_bytes)
    assert s_data["counters"]["total_lines_read"] == 5
    assert s_data["counters"]["conflicting_calls_flagged"] == 1

    # Intelligence endpoint returns real benchmarks & matrices
    st_i, _, i_bytes = _req(f"{live_server}/api/intelligence")
    assert st_i == 200
    intel = json.loads(i_bytes)
    assert len(intel["invariants_table"]) == 12
    assert intel["safety_validation"]["eval_72"]["critical_false_safe_count"] == 0


def test_explain_call_record_parity_and_no_ttl_skew_grace() -> None:
    policy = load_policy("policies/financial_voice_v1.json")
    rec = parse_call_line(
        json.dumps({
            "call_id": "PARITY-TTL",
            "events": [
                {"event_id": "e1", "sequence": 1, "timestamp": "2026-12-03T10:00:00Z", "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_STARTED"},
                {"event_id": "e2", "sequence": 2, "timestamp": "2026-12-03T10:00:00Z", "speaker": "SYSTEM", "event_source": "PLATFORM_AUTH", "event_type": "VERIFICATION_SUCCEEDED"},
                # Cross-source ASR at 901s (>900s TTL): must NOT receive 60s skew grace
                {"event_id": "e3", "sequence": 3, "timestamp": "2026-12-03T10:15:01Z", "speaker": "AGENT", "event_source": "ASR_TRANSCRIPT", "event_type": "TRANSCRIPT_UTTERANCE", "transcript": "Your overdue balance is Rs. 1,000."},
                {"event_id": "e4", "sequence": 4, "timestamp": "2026-12-03T10:15:05Z", "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_TERMINATED"},
            ],
        }),
        1,
    )
    assert isinstance(rec, CallRecord)
    canonical = audit_call_record(rec, policy).to_canonical_dict()
    explained = explain_call_record(rec, policy)
    assert explained["verdict"] == Verdict.FAIL.value
    assert explained["findings"] == canonical["findings"]


def test_web_conflicting_call_records_emit_finding_and_conflict_state(live_server: str) -> None:
    c1 = json.dumps({
        "call_id": "WEB-CONF-1",
        "events": [
            {"event_id": "e1", "sequence": 1, "timestamp": "2026-12-03T10:00:00Z", "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_STARTED"},
            {"event_id": "e2", "sequence": 2, "timestamp": "2026-12-03T10:00:10Z", "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_TERMINATED"},
        ],
    })
    c2 = json.dumps({
        "call_id": "WEB-CONF-1",
        "events": [
            {"event_id": "e1", "sequence": 1, "timestamp": "2026-12-03T10:00:00Z", "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_STARTED"},
            {"event_id": "e2", "sequence": 2, "timestamp": "2026-12-03T10:00:05Z", "speaker": "SYSTEM", "event_source": "PLATFORM_AUTH", "event_type": "VERIFICATION_SUCCEEDED"},
            {"event_id": "e3", "sequence": 3, "timestamp": "2026-12-03T10:00:10Z", "speaker": "SYSTEM", "event_source": "PLATFORM_TELEPHONY", "event_type": "CALL_TERMINATED"},
        ],
    })
    st, _, body = _req(f"{live_server}/api/audit/run", "POST", {"jsonl": c1 + "\n" + c2})
    assert st == 200
    data = json.loads(body)
    call = data["calls"][0]
    assert call["verdict"] == "REVIEW"
    assert call["final_state"]["verification"] == "CONFLICT"
    assert any(f["rule_id"] == "SYS-CONFLICTING-CALL-RECORD" for f in call["findings"])
