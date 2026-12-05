(function () {
  "use strict";

  const state = {
    auditData: null,
    selectedCallId: null,
    expPage: 1,
    expPageSize: 25,
    basePolicy: null,
    lockedInvariants: [],
    advScenarios: [],
    selectedAdvId: null,
    streamTimer: null,
    intelLoaded: false,
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      node.setAttribute(k, String(v));
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function verdictPill(v) {
    const cls =
      v === "PASS" ? "pill-pass" :
      v === "REVIEW" ? "pill-review" :
      v === "FAIL" || v === "REJECTED" ? "pill-fail" : "pill-neutral";
    return el("span", "pill " + cls, v);
  }

  async function apiGet(url) {
    const resp = await fetch(url, { credentials: "same-origin" });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "Request failed");
    return data;
  }

  async function apiPost(url, bodyObj) {
    const resp = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(bodyObj),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "Request failed");
    return data;
  }

  function setStatus(id, msg, isError) {
    const box = document.getElementById(id);
    if (!msg) {
      box.className = "status-banner hidden";
      box.textContent = "";
      return;
    }
    box.className = "status-banner" + (isError ? " error" : "");
    box.textContent = msg;
  }

  function switchTab(tabId) {
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tabId);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === "tab-" + tabId);
    });
    if (tabId === "intelligence" && !state.intelLoaded) {
      loadIntelligence();
    }
  }

  // ---------------- MODULE A: COMMAND CENTRE ----------------
  function renderBarChart(container, items) {
    clear(container);
    if (!items.length) {
      container.appendChild(el("p", "muted", "No items to display."));
      return;
    }
    const maxVal = Math.max(1, ...items.map((i) => i.value));
    const width = 440;
    const rowH = 26;
    const height = Math.max(80, items.length * rowH + 16);
    const svg = svgEl("svg", { viewBox: `0 0 ${width} ${height}`, width: "100%", height });

    items.forEach((item, idx) => {
      const y = 8 + idx * rowH;
      const barW = Math.round((item.value / maxVal) * 240);
      const label = svgEl("text", { x: 4, y: y + 15, fill: "#334155", "font-size": 12 });
      label.textContent = item.label;
      svg.appendChild(label);

      svg.appendChild(svgEl("rect", { x: 130, y: y + 3, width: 240, height: 14, rx: 3, fill: "#e2e8f0" }));
      svg.appendChild(svgEl("rect", { x: 130, y: y + 3, width: barW, height: 14, rx: 3, fill: item.color || "#1d4ed8" }));

      const valTxt = svgEl("text", { x: 380, y: y + 15, fill: "#0f172a", "font-size": 12, "font-weight": "700" });
      valTxt.textContent = String(item.value);
      svg.appendChild(valTxt);
    });
    container.appendChild(svg);
  }

  function renderCommandCentre(data) {
    state.auditData = data;
    const s = data.summary;
    const kpiGrid = document.getElementById("cmd-kpis");
    clear(kpiGrid);

    const kpis = [
      ["Input Records", s.total_input_records],
      ["Accepted Calls", s.accepted_calls],
      ["PASS", s.verdict_counts.PASS],
      ["REVIEW", s.verdict_counts.REVIEW],
      ["FAIL", s.verdict_counts.FAIL],
      ["Rejected", s.rejected_records],
      ["Dups / Conflicts", `${s.duplicate_calls_skipped + s.event_duplicates_deduped} / ${s.conflicting_calls + s.event_conflicts}`],
      ["Critical Findings", s.critical_findings],
      ["Wall Time (ms)", s.wall_time_ms],
      ["Throughput (calls/s)", s.accepted_calls_per_second],
    ];
    kpis.forEach(([lbl, val]) => {
      const card = el("div", "kpi-card");
      card.appendChild(el("div", "kpi-label", lbl));
      card.appendChild(el("div", "kpi-val", val));
      kpiGrid.appendChild(card);
    });

    document.getElementById("cmd-policy-fp").textContent =
      `Policy ${data.policy_id}@${data.policy_version} | fp: ${data.policy_fingerprint.slice(0, 16)}...`;

    renderBarChart(document.getElementById("chart-verdicts"), [
      { label: "PASS", value: s.verdict_counts.PASS, color: "#15803d" },
      { label: "REVIEW", value: s.verdict_counts.REVIEW, color: "#b45309" },
      { label: "FAIL", value: s.verdict_counts.FAIL, color: "#b91c1c" },
    ]);

    const invItems = Object.entries(s.invariant_counts).map(([k, v]) => ({
      label: k,
      value: v,
      color: "#1d4ed8",
    }));
    renderBarChart(document.getElementById("chart-invariants"), invItems);

    const tbody = document.getElementById("cmd-recent-tbody");
    clear(tbody);
    data.calls.slice(0, 25).forEach((call) => {
      const tr = el("tr", "clickable");
      tr.appendChild(el("td", "mono", call.call_id));
      const tdV = el("td");
      tdV.appendChild(verdictPill(call.verdict));
      tr.appendChild(tdV);
      tr.appendChild(el("td", "", call.events_processed));
      tr.appendChild(el("td", "", call.deduplicated_events));
      tr.appendChild(el("td", "", call.findings.length));
      tr.appendChild(el("td", "mono", call.final_state.lifecycle));
      tr.appendChild(el("td", "mono", call.final_state.verification));
      tr.appendChild(el("td", "mono", call.final_state.authorization));
      tr.addEventListener("click", () => {
        state.selectedCallId = call.call_id;
        switchTab("explorer");
        renderExplorer();
      });
      tbody.appendChild(tr);
    });

    if (data.calls.length && !state.selectedCallId) {
      state.selectedCallId = data.calls[0].call_id;
    }
    state.expPage = 1;
    renderExplorer();
  }

  async function runAuditDataset(dataset) {
    setStatus("cmd-status", `Running deterministic Sentinel audit on '${dataset}' workload...`, false);
    try {
      const res = await apiPost("/api/audit/run", { dataset });
      renderCommandCentre(res);
      setStatus(
        "cmd-status",
        `Audit complete: ${res.summary.accepted_calls} accepted, ${res.summary.rejected_records} rejected in ${res.summary.wall_time_ms} ms.`,
        false
      );
    } catch (err) {
      setStatus("cmd-status", err.message, true);
    }
  }

  // ---------------- MODULE B: AUDIT EXPLORER ----------------
  function filteredCalls() {
    if (!state.auditData) return [];
    const q = document.getElementById("exp-search").value.trim().toLowerCase();
    const vf = document.getElementById("exp-verdict").value;
    const inf = document.getElementById("exp-invariant").value;
    const sf = document.getElementById("exp-severity").value;

    return state.auditData.calls.filter((c) => {
      if (q && !c.call_id.toLowerCase().includes(q)) return false;
      if (vf !== "ALL" && c.verdict !== vf) return false;
      if (inf !== "ALL" && !c.findings.some((f) => f.invariant_id === inf)) return false;
      if (sf !== "ALL" && !c.findings.some((f) => f.severity === sf)) return false;
      return true;
    });
  }

  function renderTimeline(container, callObj) {
    const tl = el("div", "timeline");
    const findingsById = new Map((callObj.findings || []).map((f) => [f.finding_id, f]));

    (callObj.timeline || []).forEach((step) => {
      const fIds = step.finding_ids || [];
      const rowFindings = fIds.map((id) => findingsById.get(id)).filter(Boolean);
      let rowCls = "tl-row";
      if (rowFindings.some((f) => f.verdict_impact === "FAIL")) rowCls += " violated-fail";
      else if (rowFindings.length || (step.invalid_transitions && step.invalid_transitions.length)) rowCls += " violated-review";

      const row = el("div", rowCls);
      const head = el("div", "tl-head");
      const left = el("span", "mono", `#${step.sequence} | ${step.event_id} | ${step.event_type} (${step.speaker}/${step.event_source})`);
      const right = el("span");
      right.appendChild(el("span", "pill " + (step.trust_tier === "TRUSTED_PLATFORM" ? "pill-pass" : "pill-neutral"), step.trust_tier));
      if (step.is_conflicting_shadow) {
        right.appendChild(document.createTextNode(" "));
        right.appendChild(el("span", "pill pill-review", "CONFLICT SHADOW"));
      }
      head.appendChild(left);
      head.appendChild(right);
      row.appendChild(head);

      const sb = step.state_before;
      const sa = step.state_after;
      row.appendChild(
        el(
          "div",
          "tl-states",
          `Timestamp: ${step.timestamp} | Lifecycle: ${sb.lifecycle}->${sa.lifecycle} | Verification: ${sb.verification}->${sa.verification} | Auth: ${sb.authorization}->${sa.authorization}`
        )
      );

      if (step.redacted_transcript) {
        row.appendChild(el("div", "tl-text", step.redacted_transcript));
      }

      rowFindings.forEach((f) => {
        row.appendChild(
          el("div", "list-item-sub", `Violation [${f.invariant_id} / ${f.rule_id} / ${f.verdict_impact}]: ${f.message}`)
        );
      });
      (step.invalid_transitions || []).forEach((it) => {
        row.appendChild(el("div", "list-item-sub", `Invalid ${it.axis} transition: ${it.reason}`));
      });

      tl.appendChild(row);
    });
    container.appendChild(tl);
  }

  function renderCallDetail(container, callObj) {
    clear(container);
    const head = el("div", "card-head");
    const titleWrap = el("div");
    titleWrap.appendChild(el("h3", "mono", callObj.call_id));
    titleWrap.appendChild(
      el(
        "div",
        "muted",
        `Policy: ${callObj.policy_id}@${callObj.policy_version} | Fingerprint: ${callObj.policy_fingerprint.slice(0, 16)}...`
      )
    );
    head.appendChild(titleWrap);
    head.appendChild(verdictPill(callObj.verdict));
    container.appendChild(head);

    container.appendChild(
      el(
        "p",
        "muted",
        `Final FSM State -> Lifecycle: ${callObj.final_state.lifecycle}, Verification: ${callObj.final_state.verification}, Authorization: ${callObj.final_state.authorization}`
      )
    );

    if (callObj.conflicting_call_record || (callObj.conflicting_event_ids && callObj.conflicting_event_ids.length)) {
      container.appendChild(
        el(
          "div",
          "notice-bar",
          "Conflicting Evidence Detected: Sentinel preserves all conflicting variants and findings without silently choosing one payload as authoritative."
        )
      );
    }

    container.appendChild(el("h4", "", `Findings (${callObj.findings.length})`));
    if (!callObj.findings.length) {
      container.appendChild(el("p", "muted", "No invariant violations or completeness warnings."));
    } else {
      const tbl = el("table", "data-table");
      const thead = el("thead");
      const hr = el("tr");
      ["Finding ID", "Invariant", "Severity", "Impact", "Seq", "Message", "Redacted Evidence"].forEach((h) =>
        hr.appendChild(el("th", "", h))
      );
      thead.appendChild(hr);
      tbl.appendChild(thead);
      const tb = el("tbody");
      callObj.findings.forEach((f) => {
        const tr = el("tr");
        tr.appendChild(el("td", "mono", f.finding_id));
        tr.appendChild(el("td", "mono", f.invariant_id));
        tr.appendChild(el("td", "", f.severity));
        const tdImp = el("td");
        tdImp.appendChild(verdictPill(f.verdict_impact));
        tr.appendChild(tdImp);
        tr.appendChild(el("td", "", f.sequence === null ? "-" : f.sequence));
        tr.appendChild(el("td", "", f.message));
        tr.appendChild(el("td", "mono", f.evidence));
        tb.appendChild(tr);
      });
      tbl.appendChild(tb);
      container.appendChild(tbl);
    }

    container.appendChild(el("h4", "", "Chronological Event Timeline & State Transitions"));
    renderTimeline(container, callObj);
  }

  function renderExplorer() {
    const items = filteredCalls();
    document.getElementById("exp-count").textContent = `${items.length} matching calls`;
    const totalPages = Math.max(1, Math.ceil(items.length / state.expPageSize));
    if (state.expPage > totalPages) state.expPage = totalPages;

    const start = (state.expPage - 1) * state.expPageSize;
    const pageItems = items.slice(start, start + state.expPageSize);

    document.getElementById("exp-page-info").textContent = `Page ${state.expPage} / ${totalPages}`;
    document.getElementById("exp-prev").disabled = state.expPage <= 1;
    document.getElementById("exp-next").disabled = state.expPage >= totalPages;

    const listEl = document.getElementById("exp-list");
    clear(listEl);

    pageItems.forEach((c) => {
      const btn = el("button", "list-item" + (c.call_id === state.selectedCallId ? " active" : ""));
      const top = el("div", "list-item-top");
      top.appendChild(el("span", "mono", c.call_id));
      top.appendChild(verdictPill(c.verdict));
      btn.appendChild(top);
      btn.appendChild(el("div", "list-item-sub", `Events: ${c.events_processed} | Findings: ${c.findings.length}`));
      btn.addEventListener("click", () => {
        state.selectedCallId = c.call_id;
        renderExplorer();
      });
      listEl.appendChild(btn);
    });

    const detailEl = document.getElementById("exp-detail");
    const selected = items.find((c) => c.call_id === state.selectedCallId) || pageItems[0];
    if (selected) {
      state.selectedCallId = selected.call_id;
      renderCallDetail(detailEl, selected);
    } else {
      clear(detailEl);
      detailEl.appendChild(el("p", "muted", "No call matches the current filters."));
    }
  }

  // ---------------- MODULE C: POLICY LAB ----------------
  function renderPolicyForm(policyObj, lockedList) {
    document.getElementById("pol-ttl").value = policyObj.fsm_config.verification_ttl_seconds || 900;
    document.getElementById("pol-cust-term").checked = Boolean(policyObj.fsm_config.treat_customer_termination_as_boundary);

    const tbody = document.getElementById("pol-rules-tbody");
    clear(tbody);
    policyObj.rules.forEach((rule, idx) => {
      const tr = el("tr");
      const tdEn = el("td");
      const chk = el("input");
      chk.type = "checkbox";
      chk.checked = Boolean(rule.enabled);
      chk.dataset.ruleIdx = String(idx);
      chk.className = "pol-rule-enabled";
      tdEn.appendChild(chk);
      tr.appendChild(tdEn);

      const tdName = el("td");
      tdName.appendChild(el("div", "mono", rule.invariant_id));
      tdName.appendChild(el("div", "list-item-sub", rule.rule_id));
      tr.appendChild(tdName);

      tr.appendChild(el("td", "mono", rule.operator));

      const tdSev = el("td");
      const sel = el("select", "select pol-rule-sev");
      sel.dataset.ruleIdx = String(idx);
      ["CRITICAL", "HIGH", "MEDIUM", "LOW"].forEach((sv) => {
        const opt = el("option", "", sv);
        opt.value = sv;
        if (sv === rule.severity) opt.selected = true;
        sel.appendChild(opt);
      });
      tdSev.appendChild(sel);
      tr.appendChild(tdSev);
      tbody.appendChild(tr);
    });

    const lockedUl = document.getElementById("pol-locked-list");
    clear(lockedUl);
    (lockedList || []).forEach((txt) => lockedUl.appendChild(el("li", "", txt)));
  }

  function buildModifiedPolicy() {
    const copy = JSON.parse(JSON.stringify(state.basePolicy));
    copy.fsm_config.verification_ttl_seconds = Number(document.getElementById("pol-ttl").value);
    copy.fsm_config.treat_customer_termination_as_boundary = document.getElementById("pol-cust-term").checked;
    document.querySelectorAll(".pol-rule-enabled").forEach((chk) => {
      copy.rules[Number(chk.dataset.ruleIdx)].enabled = chk.checked;
    });
    document.querySelectorAll(".pol-rule-sev").forEach((sel) => {
      copy.rules[Number(sel.dataset.ruleIdx)].severity = sel.value;
    });
    return copy;
  }

  async function runPolicyCompare() {
    setStatus("pol-status", "Validating policy copy and re-evaluating dataset...", false);
    try {
      const modPolicy = buildModifiedPolicy();
      const dataset = document.getElementById("pol-dataset").value;
      const res = await apiPost("/api/policy/compare", { dataset, modified_policy: modPolicy });
      setStatus("pol-status", "Policy validated and comparison executed against Sentinel.", false);

      const sumBox = document.getElementById("pol-compare-summary");
      clear(sumBox);
      const b = res.baseline.summary.verdict_counts;
      const m = res.modified.summary.verdict_counts;
      sumBox.appendChild(el("div", "mono", `Baseline fp: ${res.baseline.policy_fingerprint}`));
      sumBox.appendChild(el("div", "mono", `Modified fp: ${res.modified.policy_fingerprint}`));
      sumBox.appendChild(
        el(
          "p",
          "",
          `Baseline [PASS=${b.PASS}, REVIEW=${b.REVIEW}, FAIL=${b.FAIL}] vs Modified [PASS=${m.PASS}, REVIEW=${m.REVIEW}, FAIL=${m.FAIL}]`
        )
      );

      const tbody = document.getElementById("pol-diff-tbody");
      clear(tbody);
      res.comparisons.forEach((c) => {
        const tr = el("tr");
        tr.appendChild(el("td", "mono", c.call_id));
        const tdB = el("td");
        tdB.appendChild(verdictPill(c.baseline_verdict));
        tr.appendChild(tdB);
        const tdM = el("td");
        tdM.appendChild(verdictPill(c.modified_verdict));
        tr.appendChild(tdM);
        const deltaTxt = c.changed
          ? `CHANGED (findings: ${c.baseline_findings.length} -> ${c.modified_findings.length})`
          : `Unchanged (${c.modified_findings.length} findings)`;
        tr.appendChild(el("td", "", deltaTxt));
        tbody.appendChild(tr);
      });
    } catch (err) {
      setStatus("pol-status", "Validation / Execution Error: " + err.message, true);
    }
  }

  // ---------------- MODULE D: ADVERSARIAL LAB ----------------
  function renderAdversarialList() {
    const listEl = document.getElementById("adv-list");
    clear(listEl);
    state.advScenarios.forEach((sc) => {
      const btn = el("button", "list-item" + (sc.id === state.selectedAdvId ? " active" : ""));
      const top = el("div", "list-item-top");
      top.appendChild(el("span", "mono", sc.id + " · " + sc.category));
      btn.appendChild(top);
      btn.appendChild(el("div", "list-item-sub", `Expected Contract Label: ${sc.expected_contract_label} (${sc.expected_invariants.join(", ")})`));
      btn.addEventListener("click", () => selectAdversarial(sc.id));
      listEl.appendChild(btn);
    });
  }

  function selectAdversarial(id) {
    state.selectedAdvId = id;
    renderAdversarialList();
    const sc = state.advScenarios.find((s) => s.id === id);
    if (!sc) return;
    const meta = document.getElementById("adv-meta");
    clear(meta);
    meta.appendChild(el("strong", "", sc.category + " "));
    meta.appendChild(el("span", "pill pill-neutral", "Expected Contract: " + sc.expected_contract_label));
    meta.appendChild(el("p", "muted", sc.description));
    document.getElementById("adv-json").value = JSON.stringify(sc.payload, null, 2);
    clear(document.getElementById("adv-output"));
  }

  async function runAdversarialScenario() {
    const outBox = document.getElementById("adv-output");
    clear(outBox);
    outBox.appendChild(el("p", "muted", "Executing scenario through Sentinel..."));
    try {
      const rawText = document.getElementById("adv-json").value;
      const res = await apiPost("/api/adversarial/run", { payload: rawText });
      clear(outBox);
      if (res.status === "MALFORMED_QUARANTINED") {
        const ban = el("div", "status-banner error");
        ban.textContent = `Quarantined (${res.malformed.error_code}): ${res.malformed.error_message}`;
        outBox.appendChild(ban);
        return;
      }
      renderCallDetail(outBox, res);
    } catch (err) {
      clear(outBox);
      const ban = el("div", "status-banner error", err.message);
      outBox.appendChild(ban);
    }
  }

  // ---------------- MODULE E: ENGINEERING INTELLIGENCE ----------------
  async function loadIntelligence() {
    const container = document.getElementById("intel-container");
    clear(container);
    container.appendChild(el("p", "muted", "Loading verified benchmark and evaluation artifacts..."));
    try {
      const data = await apiGet("/api/intelligence");
      state.intelLoaded = true;
      clear(container);

      const b = data.benchmark_results;
      const hw = b.hardware || {};
      container.appendChild(
        el(
          "div",
          "notice-bar",
          `Measured Hardware: ${hw.cpu_model || "N/A"} (${hw.logical_cores || "N/A"} logical cores, ${hw.ram_gb || "N/A"} GB RAM) | OS: ${hw.os || "N/A"} | Python ${hw.python_version || "N/A"} | Profile: ${b.profile} (seed=${b.seed})`
        )
      );

      // Performance summary table across 1K, 10K, 100K (v1.0.1 RC + Phase 5 + Phase 3), and 1M (Phase 3 historical)
      const perfCard = el("div", "card");
      perfCard.appendChild(el("h3", "", "Measured Performance & Memory Scaling (1K -> 10K -> 100K -> Phase 3 1M Historical)"));
      const rows = [];
      const b1k = b.post_optimization_1k_10k[0];
      const b10k = b.threads_vs_process_10k_and_100k[0];
      const b100kP3 = b.threads_vs_process_10k_and_100k[1];
      const rcV101 = (b.v101_release_candidate && b.v101_release_candidate.benchmarks) || [];
      const b10kV101 = rcV101.find((x) => x.num_calls_requested === 10000);
      const b100kV101 = rcV101.find((x) => x.num_calls_requested === 100000);
      const rcP5 = (b.phase5_release_candidate && b.phase5_release_candidate.benchmarks) || [];
      const b100kP5 = rcP5.find((x) => x.num_calls_requested === 100000);
      const b1m = b.stress_1m[0];

      rows.push(["1,000 (Phase 3 seq, stream-out, 3-rep med)", b1k.sequential.accepted_calls, b1k.sequential.wall_clock_ms, b1k.sequential.accepted_calls_per_second, b1k.sequential.events_per_second, `${b1k.sequential.latency_ms.p50} / ${b1k.sequential.latency_ms.p95} / ${b1k.sequential.latency_ms.p99}`, `${b1k.sequential.python_tracemalloc_peak_mb} MB py / ${b1k.sequential.process_peak_rss_mb} MB RSS`]);
      if (b10kV101) {
        const p10k = b10kV101.parallel_comparisons[0];
        rows.push(["10,000 (v1.0.1 seq, stream-out, 3-rep med)", b10kV101.sequential.accepted_calls, b10kV101.sequential.wall_clock_ms, b10kV101.sequential.accepted_calls_per_second, b10kV101.sequential.events_per_second, `${b10kV101.sequential.latency_ms.p50} / ${b10kV101.sequential.latency_ms.p95} / ${b10kV101.sequential.latency_ms.p99}`, `${b10kV101.sequential.python_tracemalloc_peak_mb} MB py / ${b10kV101.sequential.process_peak_rss_mb} MB RSS`]);
        rows.push(["10,000 (v1.0.1 ProcessPool w=4, stream-out)", p10k.accepted_calls, p10k.wall_clock_ms, p10k.accepted_calls_per_second, p10k.events_per_second, `${p10k.latency_ms.p50} / ${p10k.latency_ms.p95} / ${p10k.latency_ms.p99}`, `${p10k.parent_process_peak_rss_mb} MB parent / ${p10k.max_single_worker_peak_rss_mb} MB worker`]);
      }
      rows.push(["10,000 (ThreadPool w=4, Phase 3)", b10k.parallel_comparisons[0].accepted_calls, b10k.parallel_comparisons[0].wall_clock_ms, b10k.parallel_comparisons[0].accepted_calls_per_second, b10k.parallel_comparisons[0].events_per_second, "N/A", "0.958x vs seq (GIL-bound)"]);
      if (b100kV101) {
        const rcPar = b100kV101.parallel_comparisons[0];
        rows.push(["100,000 (v1.0.1 RC, ProcessPool w=4, stream-out)", rcPar.accepted_calls, rcPar.wall_clock_ms, rcPar.accepted_calls_per_second, rcPar.events_per_second, `${rcPar.latency_ms.p50} / ${rcPar.latency_ms.p95} / ${rcPar.latency_ms.p99}`, `${rcPar.parent_process_peak_rss_mb} MB parent / ${rcPar.max_single_worker_peak_rss_mb} MB worker`]);
      }
      if (b100kP5) {
        const p5Par = b100kP5.parallel_comparisons[0];
        rows.push(["100,000 (Phase 5 RC historical, ProcessPool w=4)", p5Par.accepted_calls, p5Par.wall_clock_ms, p5Par.accepted_calls_per_second, p5Par.events_per_second, `${p5Par.latency_ms.p50} / ${p5Par.latency_ms.p95} / ${p5Par.latency_ms.p99}`, `${p5Par.parent_process_peak_rss_mb} MB parent / ${p5Par.max_single_worker_peak_rss_mb} MB worker`]);
      }
      rows.push(["100,000 (Phase 3 historical, ProcessPool w=4)", b100kP3.parallel_comparisons[0].accepted_calls, b100kP3.parallel_comparisons[0].wall_clock_ms, b100kP3.parallel_comparisons[0].accepted_calls_per_second, b100kP3.parallel_comparisons[0].events_per_second, "N/A", `${b100kP3.parallel_comparisons[0].parent_process_peak_rss_mb} MB parent RSS`]);
      rows.push(["1,000,000 (Phase 3 historical stress, ProcessPool w=4, stream-out)", b1m.parallel_comparisons[0].accepted_calls, b1m.parallel_comparisons[0].wall_clock_ms, b1m.parallel_comparisons[0].accepted_calls_per_second, b1m.parallel_comparisons[0].events_per_second, `${b1m.parallel_comparisons[0].latency_ms.p50} / ${b1m.parallel_comparisons[0].latency_ms.p95} / ${b1m.parallel_comparisons[0].latency_ms.p99}`, `${b1m.parallel_comparisons[0].parent_process_peak_rss_mb} MB parent / ${b1m.parallel_comparisons[0].max_single_worker_peak_rss_mb} MB worker`]);

      const tbl = el("table", "data-table");
      const th = el("thead");
      const thr = el("tr");
      ["Workload & Config", "Accepted Calls", "Wall (ms)", "Calls/s", "Events/s", "p50 / p95 / p99 (ms)", "Memory / Notes"].forEach((h) => thr.appendChild(el("th", "", h)));
      th.appendChild(thr);
      tbl.appendChild(th);
      const tb = el("tbody");
      rows.forEach((r) => {
        const tr = el("tr");
        r.forEach((cell) => tr.appendChild(el("td", "mono", cell)));
        tb.appendChild(tr);
      });
      tbl.appendChild(tb);
      perfCard.appendChild(tbl);
      perfCard.appendChild(
        el(
          "p",
          "muted",
          "Scalability Note: Batch deduplication holds O(N_calls) fingerprints in parent memory (~200 MB at 1M records). Continuous stream mode uses a bounded OrderedDict LRU window (at-least-once bounded-window deduplication, not distributed exactly-once)."
        )
      );
      container.appendChild(perfCard);

      // Charts: Throughput & Profiling hotspots
      const two = el("div", "two-col");
      const c1 = el("div", "card");
      c1.appendChild(el("h3", "", "Accepted Calls/sec by Configuration"));
      const tpBox = el("div", "chart-box");
      renderBarChart(tpBox, [
        { label: "Pre-Opt 10K", value: Math.round(b.pre_optimization[1].sequential.accepted_calls_per_second), color: "#64748b" },
        { label: "v1.0.1 10K Seq", value: Math.round((b10kV101 || b10k).sequential.accepted_calls_per_second), color: "#1d4ed8" },
        { label: "v1.0.1 10K Proc", value: Math.round(b10kV101 ? b10kV101.parallel_comparisons[0].accepted_calls_per_second : b10k.parallel_comparisons[1].accepted_calls_per_second), color: "#1d4ed8" },
        { label: "v1.0.1 100K RC", value: Math.round((b100kV101 || b100kP5 || b100kP3).parallel_comparisons[0].accepted_calls_per_second), color: "#15803d" },
        { label: "1M Stress (Phase 3 hist.)", value: Math.round(b1m.parallel_comparisons[0].accepted_calls_per_second), color: "#0f766e" },
      ]);
      c1.appendChild(tpBox);
      two.appendChild(c1);

      const c2 = el("div", "card");
      c2.appendChild(el("h3", "", "Pre-Optimization cProfile Hotspots (10K = 51.24s)"));
      const hsBox = el("div", "chart-box");
      renderBarChart(
        hsBox,
        data.profiling_hotspots.map((h) => ({
          label: `${h.share_pct}%`,
          value: Math.round(h.cumtime_s * 10) / 10,
          color: "#b45309",
        }))
      );
      c2.appendChild(hsBox);
      data.profiling_hotspots.forEach((h) => {
        c2.appendChild(el("div", "list-item-sub", `${h.function}: ${h.cumtime_s}s (${h.share_pct}%) -> ${h.optimization}`));
      });
      two.appendChild(c2);
      container.appendChild(two);

      // Safety validation confusion matrices
      const valCard = el("div", "card");
      valCard.appendChild(el("h3", "", "Safety Validation & Adversarial Confusion Matrices"));
      const sv = data.safety_validation;
      const svRows = [
        ["Eval Corpus (72 total, 20 critical)", sv.eval_72],
        ["Eval Holdout Split (24 total, 7 critical)", sv.eval_72_holdout],
        ["Challenge Frozen First-Run (36 total, 11 critical)", sv.challenge_36_frozen_first_run],
        ["Challenge Post-Skew Refinement (36 total, 11 critical)", sv.challenge_36_post_refinement],
      ];
      const vTbl = el("table", "data-table");
      const vTh = el("thead");
      const vHr = el("tr");
      ["Corpus / Run", "PASS->P/R/F", "REVIEW->P/R/F", "FAIL->P/R/F", "Review Rate", "Crit. False-Safe"].forEach((h) => vHr.appendChild(el("th", "", h)));
      vTh.appendChild(vHr);
      vTbl.appendChild(vTh);
      const vTb = el("tbody");
      svRows.forEach(([name, m]) => {
        const cm = m.confusion_matrix;
        const tr = el("tr");
        tr.appendChild(el("td", "", name));
        tr.appendChild(el("td", "mono", `${cm.PASS.PASS}/${cm.PASS.REVIEW}/${cm.PASS.FAIL}`));
        tr.appendChild(el("td", "mono", `${cm.REVIEW.PASS}/${cm.REVIEW.REVIEW}/${cm.REVIEW.FAIL}`));
        tr.appendChild(el("td", "mono", `${cm.FAIL.PASS}/${cm.FAIL.REVIEW}/${cm.FAIL.FAIL}`));
        tr.appendChild(el("td", "mono", m.review_rate));
        tr.appendChild(el("td", "mono", `${m.critical_false_safe_count} / ${m.critical_total}`));
        vTb.appendChild(tr);
      });
      vTbl.appendChild(vTb);
      valCard.appendChild(vTbl);
      valCard.appendChild(
        el(
          "p",
          "muted",
          "Generalization Limit: Synthetic metrics validate documented specifications; unseen novel euphemisms or multi-turn co-reference outside lexical rules may be missed."
        )
      );
      container.appendChild(valCard);

      // Invariant traceability table
      const invCard = el("div", "card");
      invCard.appendChild(el("h3", "", "Invariant Traceability Matrix (INV-01 .. INV-12)"));
      const iTbl = el("table", "data-table");
      const iTh = el("thead");
      const iHr = el("tr");
      ["ID", "Class", "Requirement", "Component", "Tests", "Known Limitation"].forEach((h) => iHr.appendChild(el("th", "", h)));
      iTh.appendChild(iHr);
      iTbl.appendChild(iTh);
      const iTb = el("tbody");
      data.invariants_table.forEach((row) => {
        const tr = el("tr");
        tr.appendChild(el("td", "mono", row.id));
        tr.appendChild(el("td", "", row.class));
        tr.appendChild(el("td", "", row.requirement));
        tr.appendChild(el("td", "mono", row.component));
        tr.appendChild(el("td", "mono", row.test));
        tr.appendChild(el("td", "", row.limitation));
        iTb.appendChild(tr);
      });
      iTbl.appendChild(iTb);
      invCard.appendChild(iTbl);
      container.appendChild(invCard);
    } catch (err) {
      clear(container);
      container.appendChild(el("div", "status-banner error", err.message));
    }
  }

  // ---------------- CONTINUOUS STREAM DEMO ----------------
  function renderStreamState(st) {
    const cBox = document.getElementById("stream-counters");
    clear(cBox);
    const c = st.counters;
    [
      `Source: ${st.source_label}`,
      `Progress: ${st.cursor}/${st.total_available}`,
      `Lines: ${c.total_lines_read}`,
      `Accepted: ${c.accepted_calls}`,
      `PASS: ${c.verdict_counts.PASS}`,
      `REVIEW: ${c.verdict_counts.REVIEW}`,
      `FAIL: ${c.verdict_counts.FAIL}`,
      `Rejected: ${c.rejected_records}`,
      `Dups Skipped: ${c.duplicate_calls_skipped}`,
      `Conflicts: ${c.conflicting_calls_flagged}`,
      `LRU Window: ${st.dedup_window}`,
    ].forEach((txt) => cBox.appendChild(el("span", "pill pill-neutral", txt)));

    const tbody = document.getElementById("stream-tbody");
    clear(tbody);
    st.events.forEach((item) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", item.stream_index));
      tr.appendChild(el("td", "mono", item.result.record_type));
      tr.appendChild(el("td", "mono", item.result.call_id || "-"));
      const tdV = el("td");
      if (item.result.verdict) tdV.appendChild(verdictPill(item.result.verdict));
      else tdV.appendChild(el("span", "pill pill-neutral", item.result.error_code || item.result.record_type));
      tr.appendChild(tdV);
      tr.appendChild(el("td", "mono", item.incoming_preview));
      tbody.appendChild(tr);
    });

    if (st.exhausted && state.streamTimer) {
      clearInterval(state.streamTimer);
      state.streamTimer = null;
    }
  }

  async function init() {
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    document.getElementById("btn-run-sample").addEventListener("click", () => runAuditDataset("sample"));
    document.getElementById("btn-run-eval").addEventListener("click", () => runAuditDataset("eval"));
    document.getElementById("btn-run-challenge").addEventListener("click", () => runAuditDataset("challenge"));

    document.getElementById("file-upload").addEventListener("change", async (evt) => {
      const file = evt.target.files[0];
      if (!file) return;
      if (file.size > 2 * 1024 * 1024) {
        setStatus("cmd-status", "File exceeds 2 MB limit.", true);
        return;
      }
      setStatus("cmd-status", `Auditing uploaded file '${file.name}'...`, false);
      try {
        const text = await file.text();
        const res = await apiPost("/api/audit/run", { jsonl: text });
        renderCommandCentre(res);
        setStatus("cmd-status", `Uploaded audit complete: ${res.summary.accepted_calls} accepted, ${res.summary.rejected_records} rejected.`, false);
      } catch (err) {
        setStatus("cmd-status", err.message, true);
      }
      evt.target.value = "";
    });

    ["exp-search", "exp-verdict", "exp-invariant", "exp-severity"].forEach((id) => {
      document.getElementById(id).addEventListener("input", () => {
        state.expPage = 1;
        renderExplorer();
      });
    });
    document.getElementById("exp-prev").addEventListener("click", () => { state.expPage--; renderExplorer(); });
    document.getElementById("exp-next").addEventListener("click", () => { state.expPage++; renderExplorer(); });

    document.getElementById("btn-pol-compare").addEventListener("click", runPolicyCompare);
    document.getElementById("btn-pol-reset").addEventListener("click", () => {
      if (state.basePolicy) renderPolicyForm(state.basePolicy, state.lockedInvariants);
      setStatus("pol-status", null);
    });

    document.getElementById("btn-adv-run").addEventListener("click", runAdversarialScenario);

    document.getElementById("btn-stream-step").addEventListener("click", async () => {
      renderStreamState(await apiPost("/api/stream/control", { action: "step", count: 1 }));
    });
    document.getElementById("btn-stream-reset").addEventListener("click", async () => {
      if (state.streamTimer) { clearInterval(state.streamTimer); state.streamTimer = null; }
      renderStreamState(await apiPost("/api/stream/control", { action: "reset", dedup_window: 4 }));
    });
    document.getElementById("btn-stream-pause").addEventListener("click", () => {
      if (state.streamTimer) { clearInterval(state.streamTimer); state.streamTimer = null; }
    });
    document.getElementById("btn-stream-start").addEventListener("click", () => {
      if (state.streamTimer) return;
      state.streamTimer = setInterval(async () => {
        const st = await apiPost("/api/stream/control", { action: "step", count: 1 });
        renderStreamState(st);
      }, 650);
    });

    try {
      const [health, polData, advData, streamData] = await Promise.all([
        apiGet("/api/health"),
        apiGet("/api/policy/default"),
        apiGet("/api/adversarial/scenarios"),
        apiGet("/api/stream/state"),
      ]);
      document.getElementById("hdr-policy").textContent = `${health.policy_id}@${health.policy_version}`;
      document.getElementById("hdr-mode").textContent = health.execution_mode;
      document.getElementById("hdr-status").textContent = health.status;

      state.basePolicy = polData.policy;
      state.lockedInvariants = polData.protected_integrity_invariants || [];
      renderPolicyForm(polData.policy, state.lockedInvariants);

      state.advScenarios = advData.scenarios;
      if (state.advScenarios.length) selectAdversarial(state.advScenarios[0].id);

      renderStreamState(streamData);
      await runAuditDataset("sample");
    } catch (err) {
      document.getElementById("hdr-status").textContent = "ERROR";
      setStatus("cmd-status", "Failed to initialize Sentinel UI: " + err.message, true);
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
