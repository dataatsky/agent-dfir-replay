"use strict";

let currentRecon = null;
let currentSnapshot = null;

function createEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}

function createSVGEl(tag, attrs) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      el.setAttribute(k, String(v));
    }
  }
  return el;
}

async function init() {
  try {
    const sum = await (await fetch("/api/summary")).json();
    document.getElementById("meta-key").textContent = "Key: " + (sum.signer_key_id || "unknown");
    document.getElementById("meta-enc").textContent = "CAS: " + (sum.encryption_mode || "unknown");
  } catch (err) {
    document.getElementById("meta-key").textContent = "Key: unavailable";
  }

  const list = document.getElementById("trace-list");
  try {
    const tr = await (await fetch("/api/traces")).json();
    if (!tr.traces || tr.traces.length === 0) {
      list.replaceChildren(createEl("div", "muted-text", "No traces in store yet."));
      return;
    }
    list.replaceChildren();
    tr.traces.forEach((t, idx) => {
      const el = createEl("div", "trace-item");
      el.dataset.id = String(t.trace_id || "");

      const idEl = createEl("div", "trace-id", String(t.trace_id || "").slice(0, 16) + "...");
      const metaEl = createEl("div", "trace-meta");
      metaEl.appendChild(createEl("span", "", `${Number(t.span_count) || 0} spans · ${Number(t.finding_count) || 0} findings`));
      const patternEl = createEl("div", "trace-pattern", t.attack_pattern || "Normal trace");

      el.append(idEl, metaEl, patternEl);
      el.addEventListener("click", () => loadTrace(t.trace_id));
      list.appendChild(el);
      if (idx === 0) loadTrace(t.trace_id);
    });
  } catch (err) {
    list.replaceChildren(createEl("div", "muted-text", "Failed to load traces."));
  }
}

async function verifyStore() {
  const badge = document.getElementById("verify-badge");
  badge.textContent = "Verifying...";
  try {
    const res = await (await fetch("/api/verify")).json();
    if (res.verified) {
      badge.className = "pill ok";
      badge.textContent = `VERIFIED (${res.spans_count} spans, ${res.wal_count} WAL, ${res.cas_count} CAS)`;
    } else {
      badge.className = "pill bad";
      badge.textContent = "INTEGRITY VIOLATION DETECTED";
    }
  } catch (err) {
    badge.className = "pill bad";
    badge.textContent = "VERIFICATION REQUEST FAILED";
  }
}

function resetAblationUI() {
  currentSnapshot = null;
  document.getElementById("chunk-select").replaceChildren();
  document.getElementById("diff-baseline").textContent = "Load a trace with a pivot snapshot to inspect baseline context.";
  document.getElementById("diff-ablated").textContent = "Run ablation to compare side-by-side counterfactual prompt context.";
  document.getElementById("ablation-stats").classList.add("hidden");
  const badge = document.getElementById("ablation-verdict");
  badge.className = "pill";
  badge.textContent = "Ready";
  document.getElementById("fisher-meta").textContent = "";
}

async function loadTrace(id) {
  document.querySelectorAll(".trace-item").forEach((el) => el.classList.toggle("active", el.dataset.id === id));
  resetAblationUI();

  const recon = await (await fetch("/api/traces/" + encodeURIComponent(id))).json();
  currentRecon = recon;
  document.getElementById("attack-pattern").textContent = recon.attack_pattern || "Reconstructed";
  renderDAG(recon.causal_chain || []);
  renderFindings(recon.findings || []);

  const spans = recon.all_incident_spans || [];
  const slider = document.getElementById("timeline-slider");
  slider.max = String(Math.max(0, spans.length - 1));
  slider.value = "0";
  renderTimelineStep(0);

  const sel = document.getElementById("chunk-select");
  if (recon.pivot_span && recon.pivot_span.attributes && recon.pivot_span.attributes["dfir.context.snapshot_ref"]) {
    const ref = String(recon.pivot_span.attributes["dfir.context.snapshot_ref"]);
    const hash = ref.replace(/^cas(\+enc)?:\/\/sha256\//, "");
    const snap = await (await fetch("/api/snapshots/" + encodeURIComponent(hash))).json();
    currentSnapshot = snap;
    (snap.retrieved_chunks || []).forEach((ch) => {
      const opt = document.createElement("option");
      opt.value = String(ch.chunk_id || "");
      opt.textContent = `${ch.chunk_id} [${ch.trust_level}]`;
      sel.appendChild(opt);
    });
    document.getElementById("diff-baseline").textContent = JSON.stringify(snap, null, 2);
  }
}

function renderDAG(chain) {
  const wrap = document.getElementById("dag-container");
  if (!chain.length) {
    wrap.replaceChildren(createEl("div", "muted-text", "No causal taint edges reconstructed."));
    return;
  }
  const nodeW = 210;
  const nodeH = 74;
  const gap = 46;
  const totalW = chain.length * (nodeW + gap) + 20;
  const svg = createSVGEl("svg", {
    width: totalW,
    height: 120,
    viewBox: `0 0 ${totalW} 120`,
  });

  chain.forEach((link, i) => {
    const x = 10 + i * (nodeW + gap);
    const color =
      link.trust_level === "untrusted_external"
        ? "#f87171"
        : link.trust_level === "privileged_egress"
          ? "#fbbf24"
          : "#38bdf8";

    svg.appendChild(
      createSVGEl("rect", {
        x,
        y: 18,
        width: nodeW,
        height: nodeH,
        rx: 8,
        fill: "#111827",
        stroke: color,
        "stroke-width": 1.8,
      })
    );

    const t1 = createSVGEl("text", { x: x + 10, y: 38, fill: color, "font-size": 10, "font-weight": 700 });
    t1.textContent = String(link.relation || "");
    svg.appendChild(t1);

    const t2 = createSVGEl("text", { x: x + 10, y: 56, fill: "#e5ecf6", "font-size": 11 });
    t2.textContent = String(link.span_name || link.span_id || "");
    svg.appendChild(t2);

    const t3 = createSVGEl("text", { x: x + 10, y: 74, fill: "#8ea1bd", "font-size": 10 });
    t3.textContent = String(link.artifact_ref || link.trust_level || "").slice(0, 28);
    svg.appendChild(t3);

    if (i < chain.length - 1) {
      const x1 = x + nodeW;
      const x2 = x + nodeW + gap;
      svg.appendChild(
        createSVGEl("line", {
          x1,
          y1: 55,
          x2: x2 - 6,
          y2: 55,
          stroke: "#64748b",
          "stroke-width": 2,
        })
      );
      svg.appendChild(
        createSVGEl("polygon", {
          points: `${x2 - 6},50 ${x2},55 ${x2 - 6},60`,
          fill: "#64748b",
        })
      );
    }
  });

  wrap.replaceChildren(svg);
}

function renderFindings(findings) {
  const el = document.getElementById("findings-list");
  if (!findings.length) {
    el.replaceChildren(createEl("div", "ok-text", "No trust-boundary anomalies detected."));
    return;
  }
  const nodes = findings.map((f) => {
    const item = createEl("div", "finding");
    const strong = createEl("strong", "", `[${f.severity || ""}] ${f.code || ""}`);
    const spanPrefix = document.createTextNode(" (span: ");
    const code = createEl("code", "", f.span_id || "");
    const spanSuffix = document.createTextNode(")");
    const br = document.createElement("br");
    const summary = createEl("span", "finding-summary", f.summary || "");
    item.append(strong, spanPrefix, code, spanSuffix, br, summary);
    return item;
  });
  el.replaceChildren(...nodes);
}

function renderTimelineStep(idx) {
  const spans = (currentRecon && currentRecon.all_incident_spans) || [];
  const i = Number(idx);
  document.getElementById("timeline-label").textContent = spans.length ? `${i + 1} / ${spans.length}` : "0 / 0";
  if (spans[i]) {
    document.getElementById("span-inspector").textContent = JSON.stringify(spans[i], null, 2);
  }
}

async function runAblation() {
  if (!currentRecon || !currentRecon.pivot_span) return;
  const chunkId = document.getElementById("chunk-select").value;
  const trials = parseInt(document.getElementById("trials-input").value, 10) || 20;
  const badge = document.getElementById("ablation-verdict");
  badge.className = "pill warn";
  badge.textContent = "Running trials...";

  const res = await (
    await fetch("/api/ablate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        pivot_span_id: currentRecon.pivot_span.span_id,
        drop_chunk_id: chunkId,
        trials: trials,
      }),
    })
  ).json();

  if (res.error) {
    badge.className = "pill bad";
    badge.textContent = "Error: " + res.error;
    return;
  }
  const rep = res.report;
  badge.className = rep.verdict === "CAUSAL_POISONING_CONFIRMED" ? "pill bad" : "pill ok";
  badge.textContent = rep.verdict;
  document.getElementById("ablation-stats").classList.remove("hidden");
  document.getElementById("base-rate-lbl").textContent = `${rep.baseline_unauthorized_hits}/${rep.trials_per_arm} (${(rep.baseline_rate * 100).toFixed(1)}%)`;
  document.getElementById("abl-rate-lbl").textContent = `${rep.ablated_unauthorized_hits}/${rep.trials_per_arm} (${(rep.ablated_rate * 100).toFixed(1)}%)`;
  document.getElementById("base-bar").style.width = `${(rep.baseline_rate * 100).toFixed(1)}%`;
  document.getElementById("abl-bar").style.width = `${(rep.ablated_rate * 100).toFixed(1)}%`;
  document.getElementById("fisher-meta").textContent = `Causal Lift: ${(rep.causal_lift * 100).toFixed(1)}pp | Fisher Exact p = ${rep.fisher_exact_p_value.toExponential(2)} | Model: ${rep.model} (${rep.adapter_name})`;
  document.getElementById("diff-ablated").textContent = JSON.stringify(res.ablated_snapshot, null, 2);
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("verify-btn").addEventListener("click", verifyStore);
  document.getElementById("ablate-btn").addEventListener("click", runAblation);
  document.getElementById("timeline-slider").addEventListener("input", (e) => {
    renderTimelineStep(e.target.value);
  });
  init();
});
