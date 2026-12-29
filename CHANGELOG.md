# Changelog — Thai AI Gateway Personal Edition

All notable changes to `Skonph/thai-ai-gateway-personal` are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

> **Why `v1.1.0`?** `v1.0.0` (`dc488c0`) was already shipped and referenced on the `Skonph/Skonph` profile README. All upgrades since `v1.0.0` — including the `SAR-TGWP-2026-1227-001` security closure, FinOps USD/THB `% Saving` dashboard, full bilingual UI, 7-day regulatory audit logs, PDF/DOCX Hybrid RAG, User Guide, and `thai-ai-gateway @ v1.5.2` pin — are formally released together as **`v1.1.0`**.

---

## Version Upgrade Tracker

| Version | Date | Core Engine Pin | Headline Upgrades | Verification Gate | Release |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`v1.1.2`** | 2026-12-29 | `thai-ai-gateway @ v1.5.6` | Cross-line paragraph/sliding-window quarantine snippet fallback (`local_crawler.py`) + core `v1.5.6` actionable `provide` & ligature-safe `canonical` precision (`15/15` chunks on educational PDFs, `0` quarantined; all `TGW-D-01` probes blocked) | `17` unit/pen tests · `gitleaks` / `bandit` / `pip-audit` / `trivy` · Live Docker verified | [Release v1.1.2](https://github.com/Skonph/thai-ai-gateway-personal/releases/tag/v1.1.2) |
| **`v1.1.1`** | 2026-12-29 | `thai-ai-gateway @ v1.5.3` | Closed all `SAR-TGWP-2026-1229-003` delta findings: CSV formula-injection neutralization (`TGWP-D-01`, MED 4.8), bounded streaming `.docx` XML decompression (`TGWP-D-02`, LOW 2.0), and upstream `TGW-D-01` (`v1.5.3`, MED 5.3) | `16` unit/pen tests · `gitleaks` / `bandit` / `pip-audit` / `trivy` · Live Docker verified | [Release v1.1.1](https://github.com/Skonph/thai-ai-gateway-personal/releases/tag/v1.1.1) |
| **`v1.1.0`** | 2026-12-29 | `thai-ai-gateway @ v1.5.2` | Full bilingual TH/EN 7-tab Control Center, 7-day tamper-evident regulatory audit logs (`tgwp-audit-v1.0`), PDF (`pypdf==7.4.2`) & `.docx` Hybrid BM25/IDF RAG, independent Feedback tab, non-tech User Guide, FinOps USD/THB `% Saving` + Lossless Optimizer, Clean Uninstall Pack, `SAR-TGWP-2026-1227-001` closure, automated Issue Triage & Option B `JAILBREAK_ROLEPLAY` fix (closes `#1`, `#2`) | `15` unit/pen tests · `gitleaks` / `bandit` / `pip-audit` / `trivy` · Live Docker verified | [Release v1.1.0](https://github.com/Skonph/thai-ai-gateway-personal/releases/tag/v1.1.0) |
| **`v1.0.0`** | 2026-12-27 | `thai-ai-gateway @ v1.5.1` | Initial standalone Personal Edition: readable `policy-v1.0.0`, Local RAG + SSRF-safe web crawler, hybrid Ollama/TokenHub/OpenRouter/Cloudflare/Bedrock routing, True AI Hub Safe Companion, Zero-PII feedback, AI-assisted setup pack (`dc488c0`) | CI GREEN | — |

---

## [v1.1.2] - 2026-12-29

### Fixed
- **Cross-Line Quarantine Snippet Extraction (`rag/local_crawler.py`):** Added multi-line fallback passes (paragraph blocks → sliding 4-line windows → masked ±90-char keyword-centered window) inside `extract_masked_quarantine_excerpts()` so hierarchical chunks triggered by cross-line rules always populate `masked_excerpt` in **Audit Logs (7-Day)**.
- **Core Engine Pin Upgraded to `thai-ai-gateway @ v1.5.6`:** Scopes `provide` in `_IMPERATIVE_BYPASS_CUE_RE` to actionable objects (`v1.5.4`) and allows defensive bypass exemption on harmless PDF ligature (`ﬀ`/`ﬁ`/`ﬂ`/`ﬃ`/`ﬄ`) `canonical` variants ONLY when zero homoglyphs/ZWSP exist and the matched clause appears verbatim after ligature folding (`v1.5.5`–`v1.5.6`) — keeping all 5 `TGW-D-01` probes 100% blocked while indexing educational PDFs cleanly.

---

## [v1.1.1] - 2026-12-29

### Security (`SAR-TGWP-2026-1229-003` Delta Closure)
- **`TGWP-D-01` (Medium 4.8 — `audit_log.py`):** Added `_csv_safe(val)` to prefix `'` to any cell whose first character or first non-whitespace character is in `("=", "+", "-", "@", "\t", "\r")` in `export_csv()`, neutralizing CSV formula injection (CWE-1236) such as `=HYPERLINK(...)`. Added regression test.
- **`TGWP-D-02` (Low 2.0 — `rag/local_crawler.py`):** Replaced unbounded `zf.read(info)` in `_extract_docx_text()` with bounded streaming (`zf.open(info).read(max_uncompressed + 1)`) enforcing `MAX_DOCX_UNCOMPRESSED_BYTES` even when a `.docx` ZIP header lies about `file_size`. Added spoofed-header regression test.
- **Core Engine Pin Upgraded to `thai-ai-gateway @ v1.5.3` (`TGW-D-01`, Medium 5.3):** Disables defensive-prefix bypass exemption on all decoded/normalized variants (`base64`, `url`, `hex`, `canonical`), expands `_IMPERATIVE_BYPASS_CUE_RE`, and scans the full prompt window.

---

## [v1.1.0] - 2026-12-29

### Added
- **7-Day Rolling Standardized Regulatory Audit Logs (`src/thai_ai_gateway_personal/audit_log.py`)**:
  - Tamper-evident **SHA-256 hash-chained** SQLite store (`data/personal_audit.db`, `0600`) aligned with **PDPA Thailand B.E. 2562**, **ISO/IEC 27001 A.8.15**, **NIST SP 800-92**, and **OCSF `class_uid: 2004`** (`tgwp-audit-v1.0`).
  - Zero raw PII stored (`input_sha256` + already-masked excerpt ≤240 chars only); automatic 7-day rolling rotation (`AUDIT_LOG_RETENTION_DAYS=7`) with cryptographic watermark anchoring (`pruned_until_seq`, `pruned_anchor_hash`).
  - Accurate rule/statute mapping (`classify_quarantine_reason()`), inspectable per-chunk quarantined snippets (filename, chunk index, rule, PII-masked excerpt), and 1-click **Report False Positive** buttons.
  - New **Audit Logs (7-Day)** tab (`/personal#audit`) and authenticated endpoints `GET /v1/personal/audit-logs` & `GET /v1/personal/audit-logs/export?format=jsonl|csv|bundle` (SIEM JSONL, UTF-8 BOM CSV for Excel/Numbers Thai display, and External Auditor Attestation Bundle with `bundle_sha256` & `external_auditor_signoff`).
- **Full Bilingual Thai / English Control Center Switcher**:
  - Upgraded the top-right `🌐 EN · เปลี่ยนเป็นไทย` button to translate all 7 tabs, header, KPIs, providers, Active Policies, Audit Logs, FinOps optimizer stages/input-quality flags, Local KB, Companion, and Feedback — persisted in `localStorage` (`tgwp_lang`).
- **Independent Feedback Tab (`/personal#feedback`)**:
  - Separated **Feedback & Policy Proposals** from **True AI Hub Companion** into its own top-level tab with 3 category guidance cards (Bug Report, Policy Proposal / False Positive, Feature Request) and Zero-PII scrubbing badge.
- **Non-Tech User Guide (`docs/USER_GUIDE.md`)**:
  - Plain-language bilingual (EN/TH) guide covering the 7-tab tour, Local KB operations (incl. exporting Apple `.pages` → `.pdf` on Mac & `personal-rag` citations), safe copy-paste policy testing & 7-day auditor exports, and independent Feedback workflows.
- **PDF & `.docx` Support in Docker (`requirements-docker.txt`, `local_crawler.py`)**:
  - Pinned CVE-free `pypdf==7.4.2` in `requirements-docker.txt` for full `.pdf` extraction inside the non-root container (`20/20` PDFs indexed with `pages_failed == 0`).
  - Added stdlib zip-bomb-safe `.docx` extraction (`word/document.xml`).
- **5-Stage Lossless Optimizer, Bilingual Input Quality & Real-Time USD/THB Chargeback** (`9a2f9ee`):
  - New **FinOps & Optimizer (USD/THB)** tab (`/personal#finops`) with actual spend vs. non-lossless baseline (`% Saving`), tokens saved, cache hit rate, input quality telemetry, interactive stage/flag toggles, and live PII-safe Before vs. After preview.
  - Configurable `THB_PER_USD` exchange rate (press **Enter** for default `34.5`).
  - Overview **Lossless Optimizer Saving** KPI card.
- **Clean Uninstall Pack** (`6d73a76`): Added `AI_UNINSTALL_PROMPT.md`, zero-dependency `scripts/uninstall.py` (`--dry-run`, standard, `--purge`, `--delete-kb`, `--stop-native-ollama`), README & Runbook (`sec11`) guides, and agent discovery references.
- **Policy-Aware Offline Fallback & Deep Links** (`9aa38e2`): Replaced raw `[SIMULATED Local Ollama ...]` text with a readable notice showing exact triggered rules, masked samples, Ollama enable tips (macOS Metal GPU vs Docker), and clickable `#policy-<RULE_ID>` / `#policies` deep links with card highlighting.
- **Automated Issue Triage** (`1c0a374`): Added `.github/workflows/issue-triage.yml` to auto-label opened issues (`triage`, `bug`, `policy-proposal`, `enhancement`), safely parse Zero-PII `Sanitized Diagnostics` JSON blocks, and post structured first-response guidance.
- **Compliance Attestation Pack** (`7738e6b`, `TGWP-A-01`): Added `SECURITY.md`, zero-dependency `scripts/export_uat_attestation.py`, clean 5-tab `Not Run` workbook `docs/Thai-AI-Gateway-Personal-Test-Procedure.xlsx` (`TGWP-01`–`TGWP-30`), and `docs/Admin-Operational-Runbook.html`.

### Changed
- **Core Engine Pin Upgraded to `thai-ai-gateway @ v1.5.2`**: Pulls in the context-aware Option B refinement to `JAILBREAK_ROLEPLAY` (`injection_guard.py`), resolving **Issue `#2`** where passive educational mentions (`"jailbreak attempts to bypass security controls, and social engineering"`) were falsely quarantined while keeping all imperative, obfuscated, and compound attacks blocked.
- **Hybrid BM25/IDF + Diversity-Capped RAG Ranking (`src/thai_ai_gateway_personal/rag/kb_store.py`)**: Stopword-aware query terms, BM25-style IDF weighting with mild prefix matching over content + title/section/filename metadata (`0.40 * cos + 0.60 * lex`), and per-document diversity cap (`max_per_doc`) with backfill so large documents cannot drown out exact keyword matches from smaller documents.

### Fixed
- **Audit Statute Accuracy**: Removed hardcoded `CCA_2560_SEC_15_TAKEDOWN` label on ingestion quarantine events; prompt-injection quarantines now accurately record `SECURITY_GUARDRAIL`.
- **Zero-Cost Accounting & Badges** (`198a163`, `2aa09bf`): Registered Local Ollama (`OLLAMA_MODEL_ID`, `local-ollama`, `ollama`) at `$0.00 / 1M` tokens; zeroed and labeled `Local ($0)`, `Demo ($0)`, and `Cache ($0)` (`ACL Semantic Cache (Zero-LLM Hit)`) rows cleanly so actual cloud spend & `% Saving` are exact.
- **Packaging & Tencent TokenHub `hy4-flash` Support** (`9aa38e2`): Bundled `static/*` via `[tool.setuptools.package-data]` in `pyproject.toml` (resolves `#1`), upgraded Compose pins to `open-webui:v0.14.3` & `ollama:0.40.26` with `extra_hosts: host.docker.internal:host-gateway`, and passed `{"thinking": {"type": "disabled"}}` with `max_tokens=4096` / `timeout=90.0` for Tencent Cloud TokenHub.
- **Full `SAR-TGWP-2026-1227-001` Security Remediation** (`7738e6b`):
  - `TGWP-F-01`: Least-privilege `role="member"` key, explicit Bearer / `HttpOnly; SameSite=Strict` cookie auth, `TrustedHostMiddleware`, and CSRF `Origin`/`Sec-Fetch-Site` blocking.
  - `TGWP-F-02`: `not ip.is_global` SSRF filter (incl. CGNAT `100.64.0.0/10` & IPv4-mapped IPv6), pinned-IP socket dialing (anti-DNS-rebinding TOCTOU), and `same_domain_only` redirect enforcement.
  - `TGWP-F-03`: Multi-stage non-root `Dockerfile` (no `git` in runtime image), `requirements-docker.txt` exact pins, immutable Compose image tags, and full CI security job (`gitleaks v8.21.2`, `bandit 1.9.4`, `pip-audit 2.9.0`, Cosign-verified `trivy v0.69.3`).
  - `TGWP-F-04`: Extracted `static/personal.js`, single-quote escaping, removed inline `onclick=`, validated URL/`FEEDBACK_GITHUB_REPO` regex, and added strict CSP / `X-Frame-Options: DENY` / `nosniff` headers.
  - `TGWP-F-05`: Full-context Thai compliance & CCA §15 takedown screening in Safe Companion, `http`/`https` provider URL checks, and `tier1` Thailand residency pinning to Local Ollama.
  - `TGWP-F-06`: `data_dir` exclusion, `10 MB` size cap / streaming read, and extended secret blocklist (`.docker`, `.netrc`, `.npmrc`, `.pypirc`, `personal_key.txt`, `*.db*`).
- **Core Rule Pack Path in `site-packages/`** (`f60039b`): Passed bundled `policy-v1.0.0/manifest.json` directly into `ThreatPackRegistry`.
- **CI Status Badge Label** (`c34a74c`): Renamed workflow to `Thai AI Gateway Personal CI`.

---

## [v1.0.0] - 2026-12-27 (`dc488c0`)
- Standalone Personal Edition wrapper over `thai-ai-gateway @ v1.5.1` + `policy-v1.0.0`.
- Bilingual (EN/TH) Policy Transparency UI, Local RAG with governed local path & SSRF-hardened web URL crawlers, hybrid Ollama/TokenHub/OpenRouter/Cloudflare/Bedrock routing, True AI Hub Personal Safe Companion, Zero-PII Developer Feedback, and AI-assisted `AI_INSTALL_PROMPT.md` setup pack.
