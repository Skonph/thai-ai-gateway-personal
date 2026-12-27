# Thai AI Gateway — Personal Edition

A simplified, sovereign Thai AI workstation for **individual PC users** — built as a lightweight wrapper over the audited enterprise engine **`Skonph/thai-ai-gateway` (`v1.5.1`)** and **`policy-v1.0.0`**.

- **Readable `policy-v1.0.0` Transparency (TH/EN):** Plain-language cards explaining every active PDPA, Thai CCA B.E. 2560, Frontier Safety (`cbrn_bio`, `crypto_pqc_hndl`), and Crawler guardrail — with SHA-256 verification and live local trigger counts.
- **Local RAG + Governed Crawlers:** Index approved local folders/files **and** crawl public web URLs (SSRF-hardened, bounded depth/pages, `robots.txt` respected). Every chunk is PDPA-masked and screened against `policy-v1.0.0` & indirect prompt injection before entering SQLite.
- **Open WebUI Pre-Wired (`:3000`):** Use `personal-rag` for grounded `[1]..[K]` citations or `personal-auto` for seamless local/cloud routing.
- **Hybrid Local & Cloud LLMs:**
  - **Local Ollama** (100% offline, `$0.00`)
  - **Tencent Cloud TokenHub** (Direct API — Singapore `https://tokenhub-intl.tencentcloudmaas.com/v1`)
  - **OpenRouter**, **Cloudflare Workers AI**, **Amazon Bedrock (`ap-southeast-7`)**
  - **True AI Hub Personal** — **Safe Companion Mode** (PDPA-scrubbed + Local-RAG prompt builder ready for 1-click paste into True AI Hub web/mobile packages) + future-ready `TRUE_AI_HUB_API_KEY` slot.
- **1-Click Zero-PII Feedback:** Report bugs, false positives, or new policy ideas straight from any rule card with PII automatically scrubbed.
- **AI-Assisted Zero-Manual Setup:** Don't want to touch terminals? Paste `AI_INSTALL_PROMPT.md` into your existing AI assistant (**Antigravity, Cursor, Claude Code, ChatGPT/Codex, or Gemini CLI**) and let it set everything up for you.

## Quick Start

### Option 1 — Let Your AI Tool Install It (Recommended for Non-Tech Users)
Open this folder in **Antigravity / Cursor / Claude Code** (or paste [`AI_INSTALL_PROMPT.md`](AI_INSTALL_PROMPT.md) into your AI chat) and say:
> *"Read `AI_INSTALL_PROMPT.md` and set up Thai AI Gateway Personal on my computer."*

### Option 2 — 1-Command Docker Compose
```bash
cp .env.example .env
docker compose --profile ollama up -d --build   # includes local offline Ollama
# OR without bundled Ollama (for cloud APIs / host Ollama):
docker compose up -d --build
```
Then open:
- **Personal Control Center:** http://localhost:8000/personal
- **Open WebUI Chat:** http://localhost:3000

## Clean Uninstall
- **AI-Assisted (Recommended):** Open this folder in your AI assistant and say:
  > *"Read `AI_UNINSTALL_PROMPT.md` and cleanly uninstall Thai AI Gateway Personal."*
- **CLI (Safe Preview First):**
  ```bash
  python3 scripts/uninstall.py --dry-run           # preview standard uninstall (keeps data & KB)
  python3 scripts/uninstall.py --yes               # stop/remove containers, local image & .venv
  python3 scripts/uninstall.py --purge --dry-run   # preview full wipe (keeps ./knowledge_base/)
  python3 scripts/uninstall.py --purge --yes       # also remove Docker volumes, ./data/ & .env
  ```
  *(Optional flags: `--stop-native-ollama` to stop Homebrew Ollama, `--delete-kb` to also remove `./knowledge_base/`.)*

## Enterprise Edition
Looking for multi-tenant Postgres/Redis, OU/RBAC FinOps, MCP HITL governance, signed compliance attestation PDFs, and Terraform? See **`Skonph/thai-ai-gateway`**.

## License
Apache-2.0
