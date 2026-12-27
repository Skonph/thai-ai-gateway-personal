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
