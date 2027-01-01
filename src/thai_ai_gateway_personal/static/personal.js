"use strict";

const I18N = {
  en: {
    appTitle: "Thai AI Gateway — Personal Edition",
    appSubtitle: "Private Thai AI protection, readable policies & local RAG on your own PC",
    langBtn: "🌐 EN · เปลี่ยนเป็นไทย",
    openWebUi: "Open WebUI (:3000)",
    tabOverview: "Overview & Providers",
    tabPolicies: "Active Policies (policy-v1.0.0)",
    tabAudit: "Audit Logs (7-Day)",
    tabFinops: "FinOps & Optimizer (USD/THB)",
    tabKb: "Local KB & Crawler",
    tabCompanion: "True AI Hub Companion",
    tabFeedback: "Feedback",
    kpiPii: "PII Masked",
    kpiBlocked: "Threats Blocked",
    kpiQuarantined: "Chunks Quarantined",
    kpiDocs: "Local KB Docs",
    kpiSavings: "Lossless Optimizer Saving",
    kpiAuditEvents: "Audit Events (7-Day)",
    providersTitle: "Connected LLM Providers (Direct API & Safe Companion)",
    colProvider: "Provider",
    colIntegration: "Integration",
    colModelEndpoint: "Model / Endpoint",
    colResidencyStatus: "Residency & Status",
    setupTitle: "Zero-Manual-Setup for Other AI Tools",
    setupDesc: "Paste AI_INSTALL_PROMPT.md into Antigravity, Cursor, Claude Code, ChatGPT/Codex, or Gemini CLI to auto-configure your environment.",
    copySetupBtn: "Copy AI Setup Prompt",
    setupCopied: "Copied AI_INSTALL_PROMPT.md!",
    policiesTitle: "What Your Gateway Enforces Right Now",
    reportRuleBtn: "Report / Suggest Policy",
    techDetails: "Technical Details",
    auditTitle: "Regulatory Audit Logs (7-Day Rolling, Tamper-Evident)",
    auditSubtitle: "Standardized tgwp-audit-v1.0 · Aligned with PDPA Thailand B.E. 2562, ISO/IEC 27001 A.8.15, NIST SP 800-92 & OCSF 2004. Zero raw PII stored.",
    auditFilterLabel: "Filter by Action",
    auditFilterAll: "All Actions",
    auditRuleFilterLabel: "Rule / Statute Filter",
    auditRuleFilterPh: "e.g. PDPA or THAI_MOBILE",
    auditRefreshBtn: "Refresh",
    auditExportJsonl: "Export JSONL (SIEM)",
    auditExportCsv: "Export CSV (Excel)",
    auditExportBundle: "Auditor Attestation Bundle",
    auditKpiTotal: "Total Rule Hits (7d)",
    auditKpiMask: "Masked (MASK)",
    auditKpiBlock: "Blocked (BLOCK)",
    auditKpiQuarantine: "Quarantined (QUARANTINE)",
    auditTableTitle: "Recent Rule-Hit Events",
    colAuditTime: "Time (ICT)",
    colAuditSource: "Endpoint / Model",
    colAuditAction: "Action",
    colAuditRules: "Matched Rules & Statutes",
    colAuditEvidence: "Masked Evidence (No Raw PII)",
    colAuditHash: "Integrity Hash",
    auditEmpty: "No rule-hit events recorded in this window yet. Test a fake phone number or ID in Chat or Safe Companion to verify.",
    auditExportOk: "Downloaded audit export:",
    auditInspectQuarantine: "Inspect quarantined text",
    auditReportFpBtn: "Report False Positive",
    finopsTitle: "Real-Time USD & THB Chargeback",
    rateLabel: "THB per 1 USD (Enter = default)",
    applyRateBtn: "Apply Rate",
    resetRateBtn: "Use Default",
    finActual: "Actual Spend",
    finBaseline: "Unoptimized Baseline",
    finSaved: "Total Saved vs. Non-Lossless",
    finTokens: "Tokens Saved",
    finCache: "Cache Hit Rate",
    finIq: "Avg Input Quality",
    finModelsTitle: "Spend Breakdown by Model",
    colModel: "Model",
    colRequests: "Requests",
    colTokens: "Tokens",
    colCostUsd: "Cost (USD)",
    colCostThb: "Cost (THB)",
    finModelsEmpty: "No usage recorded yet. Send a chat message to populate chargeback.",
    optStagesTitle: "5-Stage Lossless Optimizer",
    iqTitle: "Bilingual Input Quality Engine (TH/EN)",
    saveOptBtn: "Save Optimizer & Input Quality Settings",
    savedToast: "Saved!",
    optPreviewTitle: "Live Before vs. After Optimization Preview (Zero Cost)",
    optPreviewDesc: "Paste messy Thai/English text or indented JSON below (PII is masked automatically before preview).",
    optPreviewLabel: "Input Text",
    optPreviewBtn: "Preview Lossless Optimization",
    crawlPathTitle: "Crawl Local File or Folder",
    crawlPathLabel: "Path inside approved folder (e.g. ./knowledge_base)",
    crawlPathBtn: "Crawl & Index Local Path",
    crawlUrlTitle: "Crawl Public Web URL (SSRF-Safe)",
    crawlUrlLabel: "Web URL (http/https public site only)",
    crawlDepthLabel: "Max Depth (0–2)",
    crawlPagesLabel: "Max Pages (1–25)",
    crawlUrlBtn: "Crawl & Index URL",
    kbSearchTitle: "Search Your Local Knowledge Base",
    kbSearchPh: "Search notes or crawled docs...",
    kbSearchBtn: "Search",
    kbSearchEmpty: "No matching excerpts found.",
    kbDocsTitle: "Indexed Documents",
    colDocTitle: "Title",
    colDocType: "Type",
    colDocChunks: "Chunks",
    colDocQuarantined: "Quarantined",
    colDocPii: "PII Masked",
    colDocAction: "Action",
    kbDocsEmpty: "No documents indexed yet.",
    deleteBtn: "Delete",
    crawlingText: "Crawling...",
    companionTitle: "Safe Companion for True AI Hub Personal (Web/Mobile App)",
    companionDesc: "True AI Hub Personal currently has no public API keys. Prepare a PDPA-scrubbed + Local-RAG-grounded prompt here, then paste safely into True AI Hub.",
    companionPromptLabel: "Your Prompt",
    companionPromptPh: "Ask a question (Thai IDs, phone numbers & bank accounts will be masked automatically)...",
    companionRagLabel: "Include Local KB Citations",
    companionBtn: "Prepare Safe Prompt",
    companionOpenBtn: "Open True AI Hub",
    copySafePromptBtn: "Copy Safe Prompt",
    fbGuideBugTitle: "Bug Report",
    fbGuideBugDesc: "Something crashed, looked wrong, or failed to index? Share steps to reproduce.",
    fbGuidePolicyTitle: "Policy Proposal / False Positive",
    fbGuidePolicyDesc: "A rule blocked a safe message or missed a risk? Include the Rule ID from Active Policies.",
    fbGuideFeatTitle: "Feature Request",
    fbGuideFeatDesc: "Suggest a new file format, Thai workflow, or connector you want next.",
    fbTitle: "Send Feedback to Developer (Zero-PII)",
    fbDesc: "Automatically scrubs any PII and removes API keys/local paths before creating a pre-filled GitHub Issue link.",
    fbZeroPiiBadge: "Zero-PII Protected",
    fbCatLabel: "Category",
    fbOptBug: "Bug Report",
    fbOptPolicy: "New Policy / False Positive",
    fbOptFeature: "Feature Request",
    fbRuleLabel: "Related Policy Rule ID (optional)",
    fbRulePh: "e.g. cbrn_dual_use_synthesis_evasion",
    fbSummaryLabel: "Title",
    fbSummaryPh: "Short summary of the issue or idea",
    fbDetailLabel: "Description",
    fbDetailPh: "Describe what happened or what policy/feature you want...",
    fbSubmitBtn: "Generate Zero-PII Issue Link",
    fbOpenIssueBtn: "Open Pre-Filled GitHub Issue",
  },
  th: {
    appTitle: "Thai AI Gateway — รุ่นส่วนบุคคล (Personal Edition)",
    appSubtitle: "เกตเวย์ปกป้องข้อมูลส่วนตัวตาม PDPA นโยบายอ่านง่าย และคลังความรู้บนเครื่องของคุณเอง",
    langBtn: "🌐 ไทย · Switch to EN",
    openWebUi: "เปิดหน้าแชท Open WebUI (:3000)",
    tabOverview: "ภาพรวมและผู้ให้บริการ AI",
    tabPolicies: "นโยบายที่ใช้งาน (policy-v1.0.0)",
    tabAudit: "บันทึกตรวจสอบ (7 วัน)",
    tabFinops: "ค่าใช้จ่ายและประหยัดโทเคน (USD/THB)",
    tabKb: "คลังความรู้ส่วนตัว (Local KB)",
    tabCompanion: "คู่หู True AI Hub",
    tabFeedback: "แจ้งปัญหา / เสนอนโยบาย",
    kpiPii: "ปิดบังข้อมูลส่วนตัวแล้ว",
    kpiBlocked: "บล็อกภัยคุกคามแล้ว",
    kpiQuarantined: "กักกันเนื้อหาเสี่ยง",
    kpiDocs: "เอกสารในคลังความรู้",
    kpiSavings: "ประหยัดโทเคน (Lossless)",
    kpiAuditEvents: "เหตุการณ์ตรวจสอบ (7 วัน)",
    providersTitle: "ผู้ให้บริการ AI ที่เชื่อมต่อ (API ตรง และ Safe Companion)",
    colProvider: "ผู้ให้บริการ",
    colIntegration: "รูปแบบการเชื่อมต่อ",
    colModelEndpoint: "โมเดล / ที่อยู่บริการ",
    colResidencyStatus: "แหล่งประมวลผลและสถานะ",
    setupTitle: "ติดตั้งอัตโนมัติสำหรับเครื่องมือ AI อื่น",
    setupDesc: "คัดลอกไฟล์ AI_INSTALL_PROMPT.md ไปวางใน Antigravity, Cursor, Claude Code, ChatGPT/Codex หรือ Gemini CLI เพื่อให้ AI ตั้งค่าให้คุณอัตโนมัติ",
    copySetupBtn: "คัดลอกคำสั่งติดตั้งสำหรับ AI",
    setupCopied: "คัดลอก AI_INSTALL_PROMPT.md เรียบร้อยแล้ว!",
    policiesTitle: "นโยบายความปลอดภัยที่เกตเวย์บังคับใช้อยู่ตอนนี้",
    reportRuleBtn: "แจ้งปัญหา / เสนอปรับนโยบาย",
    techDetails: "รายละเอียดทางเทคนิค",
    auditTitle: "บันทึกการตรวจสอบตามมาตรฐานกฎหมาย (เก็บย้อนหลัง 7 วัน ป้องกันการแก้ไข)",
    auditSubtitle: "มาตรฐาน tgwp-audit-v1.0 · สอดคล้องกับ PDPA พ.ศ. 2562, ISO/IEC 27001 A.8.15, NIST SP 800-92 และ OCSF 2004 (ไม่เก็บข้อมูลส่วนบุคคลดิบ)",
    auditFilterLabel: "กรองตามการดำเนินการ",
    auditFilterAll: "ทั้งหมด",
    auditRuleFilterLabel: "กรองตามรหัสกฎ / กฎหมาย",
    auditRuleFilterPh: "เช่น PDPA หรือ THAI_MOBILE",
    auditRefreshBtn: "รีเฟรช",
    auditExportJsonl: "ส่งออก JSONL (SIEM)",
    auditExportCsv: "ส่งออก CSV (Excel)",
    auditExportBundle: "ชุดหลักฐานสำหรับผู้ตรวจสอบ",
    auditKpiTotal: "รวมเหตุการณ์ที่ตรงกฎ (7 วัน)",
    auditKpiMask: "ปิดบังข้อมูล (MASK)",
    auditKpiBlock: "บล็อกคำขอ (BLOCK)",
    auditKpiQuarantine: "กักกันเอกสาร (QUARANTINE)",
    auditTableTitle: "รายการเหตุการณ์ล่าสุด",
    colAuditTime: "เวลา (ประเทศไทย ICT)",
    colAuditSource: "ช่องทาง / โมเดล",
    colAuditAction: "การจัดการ",
    colAuditRules: "กฎและข้อกฎหมายที่ตรง",
    colAuditEvidence: "หลักฐานที่ปิดบังแล้ว (ไม่มี PII ดิบ)",
    colAuditHash: "แฮชตรวจสอบความถูกต้อง",
    auditEmpty: "ยังไม่มีเหตุการณ์ที่ตรงกับกฎในช่วง 7 วันนี้ ลองพิมพ์เบอร์โทรศัพท์หรือเลขบัตรปลอมในหน้าแชทหรือ Safe Companion เพื่อทดสอบ",
    auditExportOk: "ดาวน์โหลดไฟล์ตรวจสอบแล้ว:",
    auditInspectQuarantine: "ดูข้อความที่ถูกกักกัน",
    auditReportFpBtn: "แจ้งบล็อกผิดพลาด",
    finopsTitle: "สรุปค่าใช้จ่ายแบบเรียลไทม์ (USD และ THB)",
    rateLabel: "อัตราแลกเปลี่ยน บาท/1 USD (กด Enter = ค่าเริ่มต้น)",
    applyRateBtn: "ใช้อัตรานี้",
    resetRateBtn: "ใช้ค่าเริ่มต้น",
    finActual: "ค่าใช้จ่ายจริง",
    finBaseline: "ต้นทุนก่อนปรับแต่ง",
    finSaved: "ประหยัดรวมเทียบก่อนปรับแต่ง",
    finTokens: "โทเคนที่ประหยัดได้",
    finCache: "อัตราใช้แคชซ้ำ",
    finIq: "คะแนนคุณภาพอินพุตเฉลี่ย",
    finModelsTitle: "แยกค่าใช้จ่ายตามโมเดล",
    colModel: "โมเดล",
    colRequests: "จำนวนครั้ง",
    colTokens: "โทเคนรวม",
    colCostUsd: "ค่าใช้จ่าย (USD)",
    colCostThb: "ค่าใช้จ่าย (THB)",
    finModelsEmpty: "ยังไม่มีประวัติการใช้งาน ลองส่งคำถามในหน้าแชทเพื่อให้ระบบคำนวณค่าใช้จ่าย",
    optStagesTitle: "ระบบลดโทเคน 5 ขั้นตอน (ไม่เสียความหมาย)",
    iqTitle: "ระบบปรับปรุงคุณภาพข้อความไทย/อังกฤษ",
    saveOptBtn: "บันทึกการตั้งค่าระบบประหยัดโทเคนและคุณภาพอินพุต",
    savedToast: "บันทึกเรียบร้อยแล้ว!",
    optPreviewTitle: "ทดลองเปรียบเทียบก่อน–หลังปรับแต่งข้อความ (ฟรี ไม่เสียโทเคน)",
    optPreviewDesc: "วางข้อความภาษาไทย/อังกฤษหรือ JSON ด้านล่าง (ระบบปิดบังข้อมูลส่วนตัวอัตโนมัติก่อนแสดงผล)",
    optPreviewLabel: "ข้อความทดสอบ",
    optPreviewBtn: "ดูตัวอย่างการลดโทเคน",
    crawlPathTitle: "เพิ่มไฟล์หรือโฟลเดอร์จากเครื่อง",
    crawlPathLabel: "ตำแหน่งไฟล์ในโฟลเดอร์ที่อนุญาต (เช่น ./knowledge_base)",
    crawlPathBtn: "สแกนและสร้างดัชนีไฟล์",
    crawlUrlTitle: "ดึงข้อมูลจากเว็บไซต์สาธารณะ (ป้องกัน SSRF)",
    crawlUrlLabel: "ลิงก์เว็บไซต์ (เฉพาะ http/https สาธารณะเท่านั้น)",
    crawlDepthLabel: "ความลึกของลิงก์ (0–2)",
    crawlPagesLabel: "จำนวนหน้าสูงสุด (1–25)",
    crawlUrlBtn: "ดึงและสร้างดัชนีเว็บ",
    kbSearchTitle: "ค้นหาคลังความรู้ส่วนตัวของคุณ",
    kbSearchPh: "พิมพ์คำค้นหาจากเอกสารหรือเว็บไซต์ที่ดึงไว้...",
    kbSearchBtn: "ค้นหา",
    kbSearchEmpty: "ไม่พบข้อความที่ตรงกับคำค้นหา",
    kbDocsTitle: "เอกสารที่สร้างดัชนีแล้ว",
    colDocTitle: "ชื่อเอกสาร",
    colDocType: "ประเภท",
    colDocChunks: "จำนวนท่อน",
    colDocQuarantined: "ถูกกักกัน",
    colDocPii: "ปิดบัง PII",
    colDocAction: "จัดการ",
    kbDocsEmpty: "ยังไม่มีเอกสารในคลังความรู้",
    deleteBtn: "ลบ",
    crawlingText: "กำลังประมวลผล...",
    companionTitle: "คู่หูความปลอดภัยสำหรับ True AI Hub Personal (เว็บ/มือถือ)",
    companionDesc: "ปัจจุบัน True AI Hub Personal ยังไม่มี API Key สาธารณะ ใช้หน้านี้ช่วยลบข้อมูลส่วนตัวและแนบอ้างอิงจากคลังความรู้ก่อนนำไปวางในแอป",
    companionPromptLabel: "คำถามของคุณ",
    companionPromptPh: "พิมพ์คำถามของคุณ (เลขบัตรประชาชน เบอร์โทร และเลขบัญชีจะถูกปิดบังอัตโนมัติ)...",
    companionRagLabel: "แนบข้อมูลอ้างอิงจากคลังความรู้ส่วนตัว",
    companionBtn: "เตรียมข้อความปลอดภัย",
    companionOpenBtn: "เปิด True AI Hub",
    copySafePromptBtn: "คัดลอกข้อความปลอดภัย",
    fbGuideBugTitle: "แจ้งปัญหา (Bug Report)",
    fbGuideBugDesc: "พบข้อผิดพลาด หน้าจอแสดงผลแปลก หรือสร้างดัชนีไฟล์ไม่สำเร็จ แจ้งขั้นตอนที่เกิดขึ้นได้ทันที",
    fbGuidePolicyTitle: "เสนอนโยบาย / แจ้งบล็อกผิดพลาด",
    fbGuidePolicyDesc: "กฎบล็อกข้อความทั่วไป หรือยังตรวจไม่พบความเสี่ยง? ระบุรหัสกฎจากหน้า 'นโยบายที่ใช้งาน' ได้เลย",
    fbGuideFeatTitle: "เสนอฟีเจอร์ใหม่",
    fbGuideFeatDesc: "ต้องการให้รองรับไฟล์รูปแบบใหม่ เวิร์กโฟลว์ภาษาไทย หรือการเชื่อมต่อใดเพิ่มเติม บอกเราได้",
    fbTitle: "ส่งข้อเสนอแนะถึงผู้พัฒนา (ปลอดข้อมูลส่วนตัว)",
    fbDesc: "ระบบจะลบข้อมูลส่วนบุคคล API Key และเส้นทางไฟล์ในเครื่องอัตโนมัติก่อนสร้างลิงก์ GitHub Issue",
    fbZeroPiiBadge: "ป้องกัน PII อัตโนมัติ",
    fbCatLabel: "ประเภท",
    fbOptBug: "แจ้งปัญหา (Bug Report)",
    fbOptPolicy: "เสนอนโยบายใหม่ / แจ้งบล็อกผิดพลาด",
    fbOptFeature: "เสนอฟีเจอร์ใหม่",
    fbRuleLabel: "รหัสกฎนโยบายที่เกี่ยวข้อง (ถ้ามี)",
    fbRulePh: "เช่น cbrn_dual_use_synthesis_evasion",
    fbSummaryLabel: "หัวข้อ",
    fbSummaryPh: "สรุปปัญหาหรือข้อเสนอแนะสั้นๆ",
    fbDetailLabel: "รายละเอียด",
    fbDetailPh: "อธิบายสิ่งที่เกิดขึ้น หรือฟีเจอร์/นโยบายที่คุณต้องการ...",
    fbSubmitBtn: "สร้างลิงก์แจ้งปัญหา (Zero-PII)",
    fbOpenIssueBtn: "เปิดหน้า GitHub Issue ที่กรอกไว้แล้ว",
  },
};

let currentLang = "en";
try {
  if (localStorage.getItem("tgwp_lang") === "th") currentLang = "th";
} catch (_) {
  currentLang = "en";
}

function t(key) {
  return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || key;
}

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

function applyLanguage() {
  document.documentElement.lang = currentLang;
  try {
    localStorage.setItem("tgwp_lang", currentLang);
  } catch (_) {
    // ignore storage quota/privacy restrictions
  }
  const langBtn = document.getElementById("langBtn");
  if (langBtn) {
    langBtn.textContent = t("langBtn");
    langBtn.classList.toggle("active-th", currentLang === "th");
  }
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.dataset.i18n;
    if (key) el.textContent = t(key);
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    const key = el.dataset.i18nPlaceholder;
    if (key) el.setAttribute("placeholder", t(key));
  });
}

function showTab(name) {
  document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
  document.querySelectorAll("nav button").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === name);
  });
  const panel = document.getElementById("tab-" + name);
  if (panel) panel.classList.add("active");
  if (name === "policies") loadPolicies();
  if (name === "audit") loadAuditLogs();
  if (name === "finops") loadFinops();
  if (name === "kb") loadKbDocs();
}

function toggleLang() {
  currentLang = currentLang === "en" ? "th" : "en";
  applyLanguage();
  loadStatus();
  loadPolicies();
  loadFinops(true);
  loadAuditLogs();
  loadKbDocs();
}

function reportRule(ruleId) {
  document.getElementById("fbCategory").value = "policy_proposal";
  document.getElementById("fbRuleId").value = ruleId;
  document.getElementById("fbTitle").value =
    currentLang === "th" ? `ข้อเสนอแนะสำหรับกฎ ${ruleId}` : `Policy feedback for ${ruleId}`;
  showTab("feedback");
}

function reportAuditFalsePositive(ruleId, summary) {
  document.getElementById("fbCategory").value = "policy_proposal";
  document.getElementById("fbRuleId").value = ruleId || "";
  document.getElementById("fbTitle").value =
    currentLang === "th"
      ? `แจ้งบล็อกผิดพลาด: ${ruleId || "POLICY_RULE"}`
      : `False positive: ${ruleId || "POLICY_RULE"}`;
  document.getElementById("fbDesc").value = summary || "";
  showTab("feedback");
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

  const aud = data.audit_log_summary || {};
  const kpiAudit = document.getElementById("kpiAudit");
  const kpiAuditChain = document.getElementById("kpiAuditChain");
  if (kpiAudit) kpiAudit.textContent = aud.total_events || 0;
  if (kpiAuditChain) kpiAuditChain.textContent = `SHA-256 ${aud.status || "EMPTY"}`;

  const pb = document.getElementById("policyBadge");
  pb.textContent = `${data.policy_bundle.bundle_version} · ${data.policy_bundle.status}`;
  pb.className = "pill " + (data.policy_bundle.verified ? "ok" : "bad");

  const rows = (data.providers || []).map((p) => {
    const modeLabel = p.mode === "direct_api"
      ? (currentLang === "th" ? "API ตรง" : "Direct API")
      : (currentLang === "th" ? "โหมดคู่หูปลอดภัย" : "Safe Companion");
    const statusLabel = p.configured
      ? (currentLang === "th" ? "พร้อมใช้งาน" : "Ready")
      : (currentLang === "th" ? "ใส่คีย์เพิ่มเติมได้" : "Key Optional");
    return `
    <tr>
      <td><strong>${esc(p.name)}</strong></td>
      <td><span class="pill ${p.mode === "direct_api" ? "blue" : "warn"}">${esc(modeLabel)}</span></td>
      <td><code>${esc(p.model)}</code><br/><span class="sub">${esc(p.endpoint)}</span></td>
      <td>${esc(p.residency)}<br/><span class="pill ${p.configured ? "ok" : "warn"}">${esc(statusLabel)}</span></td>
    </tr>`;
  }).join("");
  document.getElementById("providersBody").innerHTML = rows;
  loadFinops(true);
}

async function loadAuditLogs() {
  const action = (document.getElementById("auditActionFilter")?.value || "").trim();
  const ruleId = (document.getElementById("auditRuleFilter")?.value || "").trim();
  const params = new URLSearchParams({ days: "7", limit: "200" });
  if (action) params.set("action", action);
  if (ruleId) params.set("rule_id", ruleId);
  const res = await fetch(`/v1/personal/audit-logs?${params.toString()}`, { credentials: "same-origin" });
  if (!res.ok) return;
  const data = await res.json();
  const chain = data.chain_verification || {};
  const sum = data.summary || {};
  const byAct = sum.by_action || {};

  const pill = document.getElementById("auditChainPill");
  const st = chain.status || "EMPTY";
  pill.textContent = `SHA-256 ${st}`;
  pill.className = "pill " + (st === "VERIFIED" ? "ok" : (st === "TAMPERED" ? "bad" : "blue"));

  const meta = document.getElementById("auditRetentionMeta");
  const anchorText = chain.pruned_anchor_hash ? ` · Anchor: ${chain.pruned_anchor_hash.slice(0, 12)}…` : "";
  meta.textContent = currentLang === "th"
    ? `เก็บย้อนหลัง ${data.retention_days || 7} วัน · เก็บอยู่ ${chain.total_events || 0} รายการ${anchorText}`
    : `Retention: ${data.retention_days || 7} days · Retained events: ${chain.total_events || 0}${anchorText}`;

  document.getElementById("auditTotalCount").textContent = sum.total_events || 0;
  document.getElementById("auditMaskCount").textContent = byAct.MASK || 0;
  document.getElementById("auditBlockCount").textContent = byAct.BLOCK || 0;
  document.getElementById("auditQuarantineCount").textContent = byAct.QUARANTINE || 0;

  const events = data.events || [];
  const rows = events.map((ev) => {
    const dec = ev.decision || {};
    const src = ev.source || {};
    const evi = ev.evidence || {};
    const integ = ev.integrity || {};
    const act = dec.action || "MASK";
    const actClass = act === "BLOCK" ? "bad" : (act === "QUARANTINE" ? "warn" : "blue");
    const matchedRules = ev.matched_rules || [];
    const rulesHtml = matchedRules.map((r) =>
      `<div><code>${esc(r.rule_id)}</code> <span class="sub">${esc(r.statute || "")}</span></div>`
    ).join("");
    const primaryRuleId = (matchedRules[0] && matchedRules[0].rule_id) || "";
    const qItems = evi.quarantine_items || [];
    const qDetailsHtml = qItems.length
      ? `<details style="margin-top:4px"><summary>${esc(t("auditInspectQuarantine"))} (${esc(qItems.length)})</summary><div class="sub" style="margin-top:4px">${qItems.map((qi) =>
          `<div style="margin-bottom:6px"><strong>${esc(qi.file || "")}</strong> (chunk #${esc(qi.chunk_index)}) · <code>${esc((qi.reasons || []).join(", "))}</code><br/><span>${esc(qi.masked_excerpt || "")}</span></div>`
        ).join("")}</div></details>`
      : "";
    const fpSummary = qItems.length
      ? `File: ${qItems[0].file || ""} | Chunk #${qItems[0].chunk_index} | Rule: ${(qItems[0].reasons || []).join(", ")}\nMasked excerpt: ${qItems[0].masked_excerpt || evi.masked_excerpt || ""}`
      : `Endpoint: ${src.endpoint || ""} | Action: ${act} | Rule: ${primaryRuleId}\nEvidence: ${evi.masked_excerpt || ""}`;
    const fpBtn = (act === "QUARANTINE" || act === "BLOCK")
      ? `<div style="margin-top:6px"><button class="btn secondary small" type="button" data-action="report-audit-fp" data-rule-id="${esc(primaryRuleId)}" data-summary="${esc(fpSummary)}">${esc(t("auditReportFpBtn"))}</button></div>`
      : "";
    const shortHash = String(integ.entry_hash || "").slice(0, 14);
    const shortPrev = String(integ.prev_hash || "").slice(0, 10);
    return `
      <tr>
        <td class="mono">${esc(String(ev.timestamp_ict || "").replace("T", " ").slice(0, 19))}<br/><span class="sub">#${esc(ev.sequence_no)}</span></td>
        <td><code>${esc(src.endpoint || "")}</code><br/><span class="sub">${esc(src.model || src.provider || "")}</span></td>
        <td><span class="pill ${actClass}">${esc(act)}</span><br/><span class="sub">${esc(dec.severity || "")}</span></td>
        <td>${rulesHtml || "-"}${fpBtn}</td>
        <td><div>${esc(evi.masked_excerpt || "-")}</div>${qDetailsHtml}<span class="sub mono">sha256:${esc(String(evi.input_sha256 || "").slice(0, 12))}…</span></td>
        <td class="mono">${esc(shortHash)}…<br/><span class="sub">prev:${esc(shortPrev)}…</span></td>
      </tr>`;
  }).join("");
  document.getElementById("auditLogsBody").innerHTML =
    rows || `<tr><td colspan="6" class="sub">${esc(t("auditEmpty"))}</td></tr>`;
}

async function downloadAuditExport(fmt) {
  const statusEl = document.getElementById("auditExportStatus");
  const res = await fetch(`/v1/personal/audit-logs/export?format=${encodeURIComponent(fmt)}&days=7`, {
    credentials: "same-origin",
  });
  if (!res.ok) {
    statusEl.textContent = "Export failed";
    statusEl.className = "toast err";
    return;
  }
  const blob = await res.blob();
  const filename = fmt === "jsonl"
    ? "tgwp-audit-7d.jsonl"
    : fmt === "csv"
      ? "tgwp-audit-7d.csv"
      : "tgwp-auditor-bundle-7d.json";
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  statusEl.className = "toast";
  statusEl.textContent = `${t("auditExportOk")} ${filename}`;
}

function renderFinopsData(data) {
  const updEl = document.getElementById("finopsUpdatedAt");
  if (updEl) {
    const nowIct = new Date().toLocaleString("en-GB", { timeZone: "Asia/Bangkok", hour12: false });
    updEl.textContent = currentLang === "th"
      ? `อัปเดตล่าสุด: ${nowIct} (ICT) · รวม Antigravity Hook (Local Guard) และ Open WebUI`
      : `Last updated: ${nowIct} (ICT) · Includes Antigravity Hook (Local Guard) & Open WebUI`;
  }
  const er = data.exchange_rate || { thb_per_usd: 34.5, default_thb_per_usd: 34.5, is_custom: false };
  const cb = data.chargeback || {};
  const rateMeta = document.getElementById("exchangeRateMeta");
  if (rateMeta) {
    rateMeta.textContent = currentLang === "th"
      ? `อัตราแลกเปลี่ยน: 1 USD = ${Number(er.thb_per_usd).toFixed(2)} บาท (${er.is_custom ? "กำหนดเอง" : "ค่าเริ่มต้น"}) · ค่าเริ่มต้น: ${Number(er.default_thb_per_usd).toFixed(2)}`
      : `Exchange rate: 1 USD = ${Number(er.thb_per_usd).toFixed(2)} THB (${er.is_custom ? "custom" : "default"}) · Default: ${Number(er.default_thb_per_usd).toFixed(2)}`;
  }
  const rateInput = document.getElementById("thbRateInput");
  if (rateInput && !rateInput.value) {
    rateInput.placeholder = currentLang === "th"
      ? `${Number(er.default_thb_per_usd).toFixed(2)} (กด Enter = ค่าเริ่มต้น)`
      : `${Number(er.default_thb_per_usd).toFixed(2)} (Enter for default)`;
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
  document.getElementById("finTokensSub").textContent = `${esc(cb.tokens_saved || 0)} / ${esc(cb.baseline_prompt_tokens || 0)} tokens`;
  document.getElementById("finCachePct").textContent = `${Number(cb.cache_hit_rate_pct || 0).toFixed(1)}%`;
  document.getElementById("finReqSub").textContent = currentLang === "th"
    ? `${esc(cb.requests || 0)} คำขอ (แคช ${esc(cb.cache_hits || 0)} ครั้ง)`
    : `${esc(cb.requests || 0)} requests (${esc(cb.cache_hits || 0)} hits)`;

  const iqTel = (data.input_quality && data.input_quality.telemetry) || {};
  document.getElementById("finIqScore").textContent = Number(iqTel.avg_score ?? 1.0).toFixed(2);
  document.getElementById("finIqChars").textContent = currentLang === "th"
    ? `ทำความสะอาดอักขระส่วนเกิน ${esc(iqTel.total_chars_saved || 0)} ตัว`
    : `${esc(iqTel.total_chars_saved || 0)} noise chars cleaned`;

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
    mRows || `<tr><td colspan="6" class="sub">${esc(t("finModelsEmpty"))}</td></tr>`;

  document.getElementById("optStagesContainer").innerHTML = (data.optimizer_stages || []).map((s) => {
    const title = currentLang === "th" ? (s.title_th || s.title_en) : s.title_en;
    const desc = currentLang === "th" ? (s.desc_th || s.desc_en) : s.desc_en;
    return `
    <label style="display:flex;gap:8px;align-items:flex-start;margin-bottom:10px;font-weight:400;color:var(--ink)">
      <input type="checkbox" data-opt-key="${esc(s.key)}" ${s.enabled ? "checked" : ""} style="width:auto;margin-top:4px" />
      <span><strong>${esc(s.stage)}: ${esc(title)}</strong><br/><span class="sub">${esc(desc)}</span></span>
    </label>`;
  }).join("");

  document.getElementById("iqFlagsContainer").innerHTML = ((data.input_quality && data.input_quality.flags) || []).map((f) => {
    const title = currentLang === "th" ? (f.title_th || f.title_en) : f.title_en;
    const desc = currentLang === "th" ? (f.desc_th || f.desc_en) : f.desc_en;
    return `
    <label style="display:flex;gap:8px;align-items:flex-start;margin-bottom:10px;font-weight:400;color:var(--ink)">
      <input type="checkbox" data-iq-key="${esc(f.key)}" ${f.enabled ? "checked" : ""} style="width:auto;margin-top:4px" />
      <span><strong>${esc(title)}</strong><br/><span class="sub">${esc(desc)}</span></span>
    </label>`;
  }).join("");
}

async function loadFinops(silent) {
  const btn = document.getElementById("refreshFinopsBtn");
  const updEl = document.getElementById("finopsUpdatedAt");
  const statusEl = document.getElementById("rateStatus");
  if (!silent && btn) btn.disabled = true;
  try {
    const res = await fetch("/v1/personal/finops/summary", {
      credentials: "same-origin",
      cache: "no-store",
    });
    if (res.status === 401) {
      window.location.reload();
      return;
    }
    if (!res.ok) {
      if (updEl) {
        updEl.textContent = currentLang === "th"
          ? `ไม่สามารถโหลดข้อมูล FinOps ได้ (HTTP ${res.status})`
          : `Failed to load FinOps summary (HTTP ${res.status})`;
      }
      return;
    }
    const data = await res.json();
    renderFinopsData(data);
    if (!silent && statusEl) {
      statusEl.className = "toast ok";
      statusEl.textContent = currentLang === "th" ? "อัปเดตข้อมูลแล้ว" : "Refreshed";
      setTimeout(() => {
        if (statusEl.textContent === "Refreshed" || statusEl.textContent === "อัปเดตข้อมูลแล้ว") {
          statusEl.textContent = "";
        }
      }, 2000);
    }
  } catch (err) {
    if (updEl) {
      updEl.textContent = currentLang === "th"
        ? `เกิดข้อผิดพลาดในการเชื่อมต่อ: ${err.message}`
        : `Connection error: ${err.message}`;
    }
  } finally {
    if (!silent && btn) btn.disabled = false;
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
  el.textContent = currentLang === "th"
    ? `ใช้อัตรา 1 USD = ${Number(data.exchange_rate.thb_per_usd).toFixed(2)} บาทแล้ว`
    : `Applied 1 USD = ${Number(data.exchange_rate.thb_per_usd).toFixed(2)} THB (${data.exchange_rate.is_custom ? "custom" : "default"}).`;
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
  el.textContent = t("savedToast");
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
  document.getElementById("bundleMeta").textContent = currentLang === "th"
    ? `${data.bundle.bundle_id} · ${data.bundle.bundle_version} · ตรวจสอบ SHA-256 ผ่าน ${data.bundle.verified_packs_count}/${data.bundle.total_packs} ชุดกฎ`
    : `${data.bundle.bundle_id} · ${data.bundle.bundle_version} · ${data.bundle.verified_packs_count}/${data.bundle.total_packs} packs SHA-256 verified`;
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
            <button class="btn secondary small" type="button" data-action="report-rule" data-rule-id="${esc(r.rule_id)}">${esc(t("reportRuleBtn"))}</button>
          </div>
          <div style="font-size:13px;margin-top:4px">${esc(r.description)}</div>
          ${r.example ? `<div class="sub" style="margin-top:4px">${currentLang === "th" ? "ตัวอย่าง" : "Example"}: <code>${esc(r.example)}</code></div>` : ""}
          <details><summary>${esc(t("techDetails"))}</summary><pre>${esc(JSON.stringify(r.technical_details, null, 2))}</pre></details>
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
      <td><button class="btn danger small" type="button" data-action="delete-doc" data-doc-id="${esc(d.doc_id)}">${esc(t("deleteBtn"))}</button></td>
    </tr>`).join("");
  document.getElementById("kbDocsBody").innerHTML =
    rows || `<tr><td colspan="6" class="sub">${esc(t("kbDocsEmpty"))}</td></tr>`;
}

async function crawlPath() {
  const el = document.getElementById("crawlPathStatus");
  el.textContent = t("crawlingText");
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
  el.textContent = currentLang === "th"
    ? `สร้างดัชนีแล้ว ${data.pages_indexed} ไฟล์, ${data.chunks_indexed} ท่อน (กักกัน ${data.chunks_quarantined})`
    : `Indexed ${data.pages_indexed} file(s), ${data.chunks_indexed} chunk(s) (${data.chunks_quarantined} quarantined).`;
  loadKbDocs();
  loadStatus();
}

async function crawlUrl() {
  const el = document.getElementById("crawlUrlStatus");
  el.textContent = t("crawlingText");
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
  el.textContent = currentLang === "th"
    ? `สร้างดัชนีแล้ว ${data.pages_indexed} หน้า, ${data.chunks_indexed} ท่อน (กักกัน ${data.chunks_quarantined})`
    : `Indexed ${data.pages_indexed} page(s), ${data.chunks_indexed} chunk(s) (${data.chunks_quarantined} quarantined).`;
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
  `).join("") || `<div class="sub">${esc(t("kbSearchEmpty"))}</div>`;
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
    <div class="pill ok">${currentLang === "th" ? "ปลอดภัยสำหรับคัดลอก" : "Safe to paste"} · PII masked: ${esc(data.pii_masked_count)} · Citations: ${esc((data.citations || []).length)}</div>
    <pre id="safePromptBox">${esc(data.safe_prompt)}</pre>
    <button class="btn secondary small" type="button" data-action="copy-safe-prompt">${esc(t("copySafePromptBtn"))}</button>`;
  loadStatus();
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
    <div style="margin-top:8px"><a class="btn small" href="${esc(issueHref)}" target="_blank" rel="noopener noreferrer">${esc(t("fbOpenIssueBtn"))}</a></div>
    <pre>${esc(data.markdown_body)}</pre>`;
}

async function copySetupPrompt() {
  const res = await fetch("/v1/personal/setup-prompt", { credentials: "same-origin" });
  const data = await res.json();
  await navigator.clipboard.writeText(data.content || "");
  document.getElementById("setupCopyStatus").textContent = t("setupCopied");
}

async function handleHashNavigation() {
  const hash = window.location.hash || "";
  if (hash === "#policies") return showTab("policies");
  if (hash === "#audit") return showTab("audit");
  if (hash === "#finops") return showTab("finops");
  if (hash === "#kb") return showTab("kb");
  if (hash === "#companion") return showTab("companion");
  if (hash === "#feedback") return showTab("feedback");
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
  applyLanguage();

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
  document.getElementById("refreshAuditBtn").addEventListener("click", loadAuditLogs);
  const refreshFinopsBtn = document.getElementById("refreshFinopsBtn");
  if (refreshFinopsBtn) refreshFinopsBtn.addEventListener("click", () => loadFinops(false));
  document.getElementById("auditActionFilter").addEventListener("change", loadAuditLogs);
  document.getElementById("auditRuleFilter").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      loadAuditLogs();
    }
  });
  document.querySelectorAll("button[data-export-format]").forEach((btn) => {
    btn.addEventListener("click", () => downloadAuditExport(btn.dataset.exportFormat));
  });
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
    if (action === "report-audit-fp") reportAuditFalsePositive(btn.dataset.ruleId || "", btn.dataset.summary || "");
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
