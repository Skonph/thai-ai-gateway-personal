# Changelog — Thai AI Gateway Personal Edition

All notable changes to `Skonph/thai-ai-gateway-personal` are documented in this file.

## [Unreleased / main]

### Added
- **Automated Issue Triage** (`.github/workflows/issue-triage.yml`): Auto-labels opened issues (`triage`, `bug`, `policy-proposal`, `enhancement`), safely parses Zero-PII `Sanitized Diagnostics` JSON blocks, and posts structured first-response guidance.
- **5-Stage Lossless Optimizer, Bilingual Input Quality & Real-Time USD/THB Chargeback** (`9a2f9ee`):
  - New **FinOps & Optimizer (USD/THB)** tab (`/personal#finops`) with actual spend vs. non-lossless baseline (`% Saving`), tokens saved, cache hit rate, input quality telemetry, interactive stage/flag toggles, and live PII-safe Before vs. After preview.
  - Configurable `THB_PER_USD` exchange rate (press **Enter** for default `34.5`).
  - Overview **Lossless Optimizer Saving** KPI card.
- **Clean Uninstall Pack** (`6d73a76`): Added `AI_UNINSTALL_PROMPT.md`, zero-dependency `scripts/uninstall.py` (`--dry-run`, standard, `--purge`, `--delete-kb`, `--stop-native-ollama`), README & Runbook (`sec11`) guides, and agent discovery references.
- **Policy-Aware Offline Fallback & Deep Links** (`9aa38e2`): Replaced raw `[SIMULATED Local Ollama ...]` text with a readable notice showing exact triggered rules, masked samples, Ollama enable tips (macOS Metal GPU vs Docker), and clickable `#policy-<RULE_ID>` / `#policies` deep links with card highlighting.
- **Compliance Attestation Pack** (`7738e6b`, `TGWP-A-01`): Added `SECURITY.md`, zero-dependency `scripts/export_uat_attestation.py`, clean 5-tab `Not Run` workbook `docs/Thai-AI-Gateway-Personal-Test-Procedure.xlsx` (`TGWP-01`–`TGWP-30`), and `docs/Admin-Operational-Runbook.html`.

### Fixed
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

## [v1.0.0] — Initial Release (`dc488c0`)
- Standalone Personal Edition wrapper over `thai-ai-gateway @ v1.5.1` + `policy-v1.0.0`.
- Bilingual (EN/TH) Policy Transparency UI, Local RAG with governed local path & SSRF-hardened web URL crawlers, hybrid Ollama/TokenHub/OpenRouter/Cloudflare/Bedrock routing, True AI Hub Personal Safe Companion, Zero-PII Developer Feedback, and AI-assisted `AI_INSTALL_PROMPT.md` setup pack.
