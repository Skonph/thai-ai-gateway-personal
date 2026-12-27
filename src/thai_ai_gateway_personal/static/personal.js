"use strict";

let currentLang = "en";

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function safeUrl(raw, fallback) {
  try {
    const parsed = new URL(String(raw || ""), window.location.origin);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.href;
    }
  } catch (_) {
    // ignore invalid URL
  }
  return fallback || "#";
}

function showTab(name) {
  document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
  document.querySelectorAll("nav button").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === name);
  });
  const panel = document.getElementById("tab-" + name);
  if (panel) panel.classList.add("active");
  if (name === "policies") loadPolicies();
  if (name === "finops") loadFinops();
  if (name === "kb") loadKbDocs();
}

function toggleLang() {
  currentLang = currentLang === "en" ? "th" : "en";
  loadPolicies();
}

function reportRule(ruleId) {
  document.getElementById("fbCategory").value = "policy_proposal";
  document.getElementById("fbRuleId").value = ruleId;
  document.getElementById("fbTitle").value = "Policy feedback for " + ruleId;
  showTab("companion");
}

async function loadStatus() {
  const res = await fetch("/v1/personal/status", { credentials: "same-origin" });
  if (!res.ok) return;
  const data = await res.json();
  document.getElementById("kpiPii").textContent = data.protection_counters.pii_masked_total;
  document.getElementById("kpiBlocked").textContent = data.protection_counters.threats_blocked_total;
  document.getElementById("kpiQuarantined").textContent = data.protection_counters.chunks_quarantined_total;
  document.getElementById("kpiDocs").textContent = data.kb_stats.documents;
  document.getElementById("openWebUiLink").href = safeUrl(data.openwebui_url, "http://localhost:3000");

  const pb = document.getElementById("policyBadge");
  pb.textContent = `${data.policy_bundle.bundle_version} · ${data.policy_bundle.status}`;
  pb.className = "pill " + (data.policy_bundle.verified ? "ok" : "bad");

  const rows = (data.providers || []).map((p) => `
    <tr>
      <td><strong>${esc(p.name)}</strong></td>
      <td><span class="pill ${p.mode === "direct_api" ? "blue" : "warn"}">${p.mode === "direct_api" ? "Direct API" : "Safe Companion"}</span></td>
      <td><code>${esc(p.model)}</code><br/><span class="sub">${esc(p.endpoint)}</span></td>
      <td>${esc(p.residency)}<br/><span class="pill ${p.configured ? "ok" : "warn"}">${p.configured ? "Ready" : "Key Optional"}</span></td>
    </tr>`).join("");
  document.getElementById("providersBody").innerHTML = rows;
  loadFinops(true);
}

function renderFinopsData(data) {
  const er = data.exchange_rate || { thb_per_usd: 34.5, default_thb_per_usd: 34.5, is_custom: false };
  const cb = data.chargeback || {};
  const rateMeta = document.getElementById("exchangeRateMeta");
  if (rateMeta) {
    rateMeta.textContent = `Exchange rate: 1 USD = ${Number(er.thb_per_usd).toFixed(2)} THB (${er.is_custom ? "custom" : "default"}) · Default: ${Number(er.default_thb_per_usd).toFixed(2)}`;
  }
  const rateInput = document.getElementById("thbRateInput");
  if (rateInput && !rateInput.value) {
    rateInput.placeholder = `${Number(er.default_thb_per_usd).toFixed(2)} (Enter for default)`;
  }

  const kpiSav = document.getElementById("kpiSavings");
  const kpiSavSub = document.getElementById("kpiSavingsSub");
  if (kpiSav) kpiSav.textContent = `${Number(cb.cost_savings_pct || 0).toFixed(1)}%`;
  if (kpiSavSub) kpiSavSub.textContent = `$${Number(cb.cost_saved_usd || 0).toFixed(4)} / ฿${Number(cb.cost_saved_thb || 0).toFixed(2)}`;

  document.getElementById("finActualUsd").textContent = `$${Number(cb.actual_cost_usd || 0).toFixed(4)}`;
  document.getElementById("finActualThb").textContent = `฿${Number(cb.actual_cost_thb || 0).toFixed(2)} THB`;
  document.getElementById("finBaselineUsd").textContent = `$${Number(cb.baseline_cost_usd || 0).toFixed(4)}`;
  document.getElementById("finBaselineThb").textContent = `฿${Number(cb.baseline_cost_thb || 0).toFixed(2)} THB`;
  document.getElementById("finSavedPct").textContent = `${Number(cb.cost_savings_pct || 0).toFixed(1)}%`;
  document.getElementById("finSavedAmt").textContent = `$${Number(cb.cost_saved_usd || 0).toFixed(4)} / ฿${Number(cb.cost_saved_thb || 0).toFixed(2)} THB`;
  document.getElementById("finTokensPct").textContent = `${Number(cb.token_savings_pct || 0).toFixed(1)}%`;
  document.getElementById("finTokensSub").textContent = `${esc(cb.tokens_saved || 0)} / ${esc(cb.baseline_prompt_tokens || 0)} baseline tokens`;
  document.getElementById("finCachePct").textContent = `${Number(cb.cache_hit_rate_pct || 0).toFixed(1)}%`;
  document.getElementById("finReqSub").textContent = `${esc(cb.requests || 0)} requests (${esc(cb.cache_hits || 0)} hits)`;

  const iqTel = (data.input_quality && data.input_quality.telemetry) || {};
  document.getElementById("finIqScore").textContent = Number(iqTel.avg_score ?? 1.0).toFixed(2);
  document.getElementById("finIqChars").textContent = `${esc(iqTel.total_chars_saved || 0)} noise chars cleaned`;

  const mRows = (data.by_model || []).map((m) => {
    const bt = m.billing_type || "cloud_billed";
    const badge = bt === "cache_hit"
      ? `<span class="pill ok">Cache ($0)</span>`
      : bt === "local_free"
        ? `<span class="pill ok">Local ($0)</span>`
        : bt === "simulated_demo"
          ? `<span class="pill warn">Demo ($0)</span>`
          : `<span class="pill blue">Cloud</span>`;
    return `
    <tr>
      <td>${esc(m.provider)} ${badge}</td>
      <td><code>${esc(m.model)}</code></td>
      <td>${esc(m.requests)}</td>
      <td>${esc(m.total_tokens)}</td>
      <td>$${Number(m.cost_usd || 0).toFixed(6)}</td>
      <td>฿${Number(m.cost_thb || 0).toFixed(4)}</td>
    </tr>`;
  }).join("");
  document.getElementById("finModelsBody").innerHTML =
    mRows || `<tr><td colspan="6" class="sub">No usage recorded yet. Send a chat message to populate chargeback.</td></tr>`;

  document.getElementById("optStagesContainer").innerHTML = (data.optimizer_stages || []).map((s) => `
    <label style="display:flex;gap:8px;align-items:flex-start;margin-bottom:10px;font-weight:400;color:var(--ink)">
      <input type="checkbox" data-opt-key="${esc(s.key)}" ${s.enabled ? "checked" : ""} style="width:auto;margin-top:4px" />
      <span><strong>${esc(s.stage)}: ${esc(s.title_en)}</strong><br/><span class="sub">${esc(s.desc_en)}</span></span>
    </label>`).join("");

  document.getElementById("iqFlagsContainer").innerHTML = ((data.input_quality && data.input_quality.flags) || []).map((f) => `
    <label style="display:flex;gap:8px;align-items:flex-start;margin-bottom:10px;font-weight:400;color:var(--ink)">
      <input type="checkbox" data-iq-key="${esc(f.key)}" ${f.enabled ? "checked" : ""} style="width:auto;margin-top:4px" />
      <span><strong>${esc(f.title_en)}</strong><br/><span class="sub">${esc(f.desc_en)}</span></span>
    </label>`).join("");
}

async function loadFinops(silent) {
  const res = await fetch("/v1/personal/finops/summary", { credentials: "same-origin" });
  if (!res.ok) return;
  const data = await res.json();
  renderFinopsData(data);
  if (!silent) {
    const el = document.getElementById("rateStatus");
    if (el) el.textContent = "";
  }
}

async function saveExchangeRate(forceReset) {
  const el = document.getElementById("rateStatus");
  const raw = (document.getElementById("thbRateInput").value || "").trim();
  const payload = (forceReset || !raw)
    ? { reset_exchange_rate: true }
    : { thb_per_usd: parseFloat(raw) };
  const res = await fetch("/v1/personal/optimizer/settings", {
    method: "PUT",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (!res.ok) {
    el.textContent = data.detail || "Invalid exchange rate (enter 1.0–1000.0)";
    el.className = "toast err";
    return;
  }
  renderFinopsData(data);
  el.className = "toast";
  el.textContent = `Applied 1 USD = ${Number(data.exchange_rate.thb_per_usd).toFixed(2)} THB (${data.exchange_rate.is_custom ? "custom" : "default"}).`;
  if (forceReset || !raw) document.getElementById("thbRateInput").value = "";
}

async function saveOptimizerSettings() {
  const optimizer = {};
  document.querySelectorAll("input[data-opt-key]").forEach((cb) => {
    optimizer[cb.dataset.optKey] = cb.checked;
  });
  const input_quality = {};
  document.querySelectorAll("input[data-iq-key]").forEach((cb) => {
    input_quality[cb.dataset.iqKey] = cb.checked;
  });
  const res = await fetch("/v1/personal/optimizer/settings", {
    method: "PUT",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ optimizer, input_quality }),
  });
  const data = await res.json();
  const el = document.getElementById("optSaveStatus");
  if (!res.ok) {
    el.textContent = data.detail || "Error saving settings";
    el.className = "toast err";
    return;
  }
  renderFinopsData(data);
  el.className = "toast";
  el.textContent = "Saved!";
}

async function previewOptimizer() {
  const target = document.getElementById("optPreviewResult");
  const text = (document.getElementById("optPreviewInput").value || "").trim();
  if (!text) {
    target.innerHTML = `<div class="err">Enter sample text first.</div>`;
    return;
  }
  const res = await fetch("/v1/personal/optimizer/preview", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text }),
  });
  const data = await res.json();
  if (!res.ok) {
    target.innerHTML = `<div class="err">${esc(data.detail || "Preview failed")}</div>`;
    return;
  }
  const ops = (data.operations_applied || []).join(", ") || "none needed";
  target.innerHTML = `
    <div class="pill ok">Saved ${esc(data.tokens_saved)} tokens (${Number(data.token_savings_pct).toFixed(1)}%) · $${Number(data.cost_saved_usd).toFixed(6)} / ฿${Number(data.cost_saved_thb).toFixed(4)} · PII masked: ${esc(data.pii_masked_count)}</div>
    <div class="sub" style="margin-top:6px">Operations: <code>${esc(ops)}</code> · Quality Score: <code>${Number(data.input_quality_score).toFixed(2)}</code></div>
    <div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(280px,1fr));margin-top:8px">
      <div><div class="sub">Before (PII-safe, ${esc(data.tokens_before)} tok)</div><pre>${esc(data.before_text)}</pre></div>
      <div><div class="sub">After Lossless (${esc(data.tokens_after)} tok)</div><pre>${esc(data.after_text)}</pre></div>
    </div>`;
}

async function loadPolicies() {
  const res = await fetch(`/v1/personal/policies/readable?lang=${encodeURIComponent(currentLang)}`, {
    credentials: "same-origin",
  });
  if (!res.ok) return;
  const data = await res.json();
  document.getElementById("bundleMeta").textContent =
    `${data.bundle.bundle_id} · ${data.bundle.bundle_version} · ${data.bundle.verified_packs_count}/${data.bundle.total_packs} packs SHA-256 verified`;
  const pill = document.getElementById("bundleStatusPill");
  pill.textContent = data.bundle.status;
  pill.className = "pill " + (data.bundle.verified ? "ok" : "bad");

  const html = (data.categories || []).map((cat) => `
    <div class="card">
      <h3 style="margin-top:0">${esc(cat.title)}</h3>
      <p class="sub">${esc(cat.subtitle)}</p>
      ${cat.rules.map((r) => `
        <div class="rule-card" id="policy-${esc(r.rule_id)}">
          <div class="rule-head">
            <div>
              <strong>${esc(r.title)}</strong>
              <span class="pill ${r.action === "BLOCK" ? "bad" : (r.action === "MASK" || r.action === "QUARANTINE" ? "warn" : "ok")}">${esc(r.action)}</span>
              <span class="sub">· ${esc(r.trigger_count)} hits</span>
            </div>
            <button class="btn secondary small" type="button" data-action="report-rule" data-rule-id="${esc(r.rule_id)}">Report / Suggest Policy</button>
          </div>
          <div style="font-size:13px;margin-top:4px">${esc(r.description)}</div>
          ${r.example ? `<div class="sub" style="margin-top:4px">Example: <code>${esc(r.example)}</code></div>` : ""}
          <details><summary>Technical Details</summary><pre>${esc(JSON.stringify(r.technical_details, null, 2))}</pre></details>
        </div>`).join("")}
    </div>`).join("");
  document.getElementById("policiesContainer").innerHTML = html;
}

async function loadKbDocs() {
  const res = await fetch("/v1/kb/documents", { credentials: "same-origin" });
  if (!res.ok) return;
  const data = await res.json();
  const rows = (data.documents || []).map((d) => `
    <tr>
      <td><strong>${esc(d.title)}</strong><br/><span class="sub">${esc(d.source_uri)}</span></td>
      <td>${esc(d.source_type)}</td>
      <td>${esc(d.chunk_count)}</td>
      <td>${d.quarantined_chunks > 0 ? `<span class="pill warn">${esc(d.quarantined_chunks)}</span>` : 0}</td>
      <td>${esc(d.pii_redacted_count)}</td>
      <td><button class="btn danger small" type="button" data-action="delete-doc" data-doc-id="${esc(d.doc_id)}">Delete</button></td>
    </tr>`).join("");
  document.getElementById("kbDocsBody").innerHTML =
    rows || `<tr><td colspan="6" class="sub">No documents indexed yet.</td></tr>`;
}

async function crawlPath() {
  const el = document.getElementById("crawlPathStatus");
  el.textContent = "Crawling...";
  el.className = "toast";
  const res = await fetch("/v1/kb/crawl/path", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ path: document.getElementById("crawlPathInput").value }),
  });
  const data = await res.json();
  if (!res.ok) {
    el.textContent = data.detail || "Error";
    el.className = "toast err";
    return;
  }
  el.textContent = `Indexed ${data.pages_indexed} file(s), ${data.chunks_indexed} chunk(s) (${data.chunks_quarantined} quarantined).`;
  loadKbDocs();
  loadStatus();
}

async function crawlUrl() {
  const el = document.getElementById("crawlUrlStatus");
  el.textContent = "Crawling...";
  el.className = "toast";
  const res = await fetch("/v1/kb/crawl/url", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      url: document.getElementById("crawlUrlInput").value,
      max_depth: parseInt(document.getElementById("crawlDepth").value || "1", 10),
      max_pages: parseInt(document.getElementById("crawlPages").value || "10", 10),
    }),
  });
  const data = await res.json();
  if (!res.ok) {
    el.textContent = data.detail || "Error";
    el.className = "toast err";
    return;
  }
  el.textContent = `Indexed ${data.pages_indexed} page(s), ${data.chunks_indexed} chunk(s) (${data.chunks_quarantined} quarantined).`;
  loadKbDocs();
  loadStatus();
}

async function deleteDoc(docId) {
  await fetch(`/v1/kb/documents/${encodeURIComponent(docId)}`, {
    method: "DELETE",
    credentials: "same-origin",
  });
  loadKbDocs();
  loadStatus();
}

async function searchKb() {
  const res = await fetch("/v1/kb/search", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ query: document.getElementById("kbSearchInput").value, top_k: 5 }),
  });
  const data = await res.json();
  document.getElementById("kbSearchResults").innerHTML = (data.hits || []).map((h, i) => `
    <div class="rule-card"><strong>[${i + 1}] ${esc(h.title)}</strong> <span class="sub">(${esc(h.score)}) · ${esc(h.source_uri)}</span><div style="font-size:13px;margin-top:4px">${esc(h.content)}</div></div>
  `).join("") || `<div class="sub">No matching excerpts found.</div>`;
}

async function prepareCompanion() {
  const res = await fetch("/v1/personal/companion/prepare", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      prompt: document.getElementById("companionPrompt").value,
      use_local_rag: document.getElementById("companionRag").checked,
    }),
  });
  const data = await res.json();
  const target = document.getElementById("companionResult");
  if (!res.ok) {
    target.innerHTML = `<div class="err">${esc(data.detail)}</div>`;
    return;
  }
  if (data.blocked) {
    target.innerHTML = `<div class="pill bad">BLOCKED: ${esc((data.block_reasons || []).join(", "))}</div>`;
    return;
  }
  target.innerHTML = `
    <div class="pill ok">Safe to paste · PII masked: ${esc(data.pii_masked_count)} · Citations: ${esc((data.citations || []).length)}</div>
    <pre id="safePromptBox">${esc(data.safe_prompt)}</pre>
    <button class="btn secondary small" type="button" data-action="copy-safe-prompt">Copy Safe Prompt</button>`;
}

async function prepareFeedback() {
  const res = await fetch("/v1/personal/feedback/prepare", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      category: document.getElementById("fbCategory").value,
      rule_id: document.getElementById("fbRuleId").value || null,
      title: document.getElementById("fbTitle").value,
      description: document.getElementById("fbDesc").value,
    }),
  });
  const data = await res.json();
  const target = document.getElementById("fbResult");
  if (!res.ok) {
    target.innerHTML = `<div class="err">${esc(data.detail)}</div>`;
    return;
  }
  const issueHref = safeUrl(data.github_issue_url, "#");
  target.innerHTML = `
    <div class="pill ok">PII scrubbed: ${esc(data.pii_scrubbed_count)} · Saved offline: ${esc(data.saved_draft_filename)}</div>
    <div style="margin-top:8px"><a class="btn small" href="${esc(issueHref)}" target="_blank" rel="noopener noreferrer">Open Pre-Filled GitHub Issue</a></div>
    <pre>${esc(data.markdown_body)}</pre>`;
}

async function copySetupPrompt() {
  const res = await fetch("/v1/personal/setup-prompt", { credentials: "same-origin" });
  const data = await res.json();
  await navigator.clipboard.writeText(data.content || "");
  document.getElementById("setupCopyStatus").textContent = "Copied AI_INSTALL_PROMPT.md!";
}

async function handleHashNavigation() {
  const hash = window.location.hash || "";
  if (hash === "#policies") {
    showTab("policies");
    return;
  }
  if (hash === "#finops") {
    showTab("finops");
    return;
  }
  if (hash.startsWith("#policy-")) {
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    document.querySelectorAll("nav button").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === "policies");
    });
    const panel = document.getElementById("tab-policies");
    if (panel) panel.classList.add("active");
    await loadPolicies();
    document.querySelectorAll(".rule-card.highlight").forEach((el) => el.classList.remove("highlight"));
    const target = document.getElementById(hash.slice(1));
    if (target) {
      target.classList.add("highlight");
      target.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("nav button[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => showTab(btn.dataset.tab));
  });
  document.getElementById("langBtn").addEventListener("click", toggleLang);
  document.getElementById("copySetupBtn").addEventListener("click", copySetupPrompt);
  document.getElementById("crawlPathBtn").addEventListener("click", crawlPath);
  document.getElementById("crawlUrlBtn").addEventListener("click", crawlUrl);
  document.getElementById("kbSearchBtn").addEventListener("click", searchKb);
  document.getElementById("prepareCompanionBtn").addEventListener("click", prepareCompanion);
  document.getElementById("prepareFeedbackBtn").addEventListener("click", prepareFeedback);
  document.getElementById("applyRateBtn").addEventListener("click", () => saveExchangeRate(false));
  document.getElementById("resetRateBtn").addEventListener("click", () => saveExchangeRate(true));
  document.getElementById("thbRateInput").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      saveExchangeRate(false);
    }
  });
  document.getElementById("saveOptBtn").addEventListener("click", saveOptimizerSettings);
  document.getElementById("optPreviewBtn").addEventListener("click", previewOptimizer);

  document.addEventListener("click", (ev) => {
    const btn = ev.target.closest("button[data-action]");
    if (!btn) return;
    const action = btn.dataset.action;
    if (action === "report-rule") reportRule(btn.dataset.ruleId || "");
    if (action === "delete-doc") deleteDoc(btn.dataset.docId || "");
    if (action === "copy-safe-prompt") {
      const box = document.getElementById("safePromptBox");
      if (box) navigator.clipboard.writeText(box.textContent || "");
    }
  });

  window.addEventListener("hashchange", handleHashNavigation);
  loadStatus();
  handleHashNavigation();
});
