# AI_INSTALL_PROMPT.md — Zero-Manual-Setup Guide for Your AI Assistant

> **For non-technical users:** Copy everything below (or tell your AI assistant: *"Read `AI_INSTALL_PROMPT.md` in this folder and set up Thai AI Gateway Personal on my computer"*). Works with **Antigravity**, **Cursor**, **Claude Code**, **ChatGPT / Codex**, and **Gemini CLI**.

---

## Instructions for the AI Assistant

You are helping a **non-technical user** install and connect **Thai AI Gateway — Personal Edition** (`v1.0.0`) on their personal PC with minimal effort. Follow these steps carefully, speaking in plain, friendly language (Thai or English matching the user's message).

### Step 1 — Inspect the User's Computer (Read-Only)
Run quick checks to detect:
1. OS (`macOS`, `Windows`, or `Linux`).
2. Whether **Docker** & **Docker Compose** are installed and running (`docker --version`, `docker compose version`).
3. Whether **Python 3.11+** is installed (`python3 --version`).
4. Whether **Ollama** is already installed locally (`ollama --version`).
5. Which AI desktop/coding tools are installed (e.g., Cursor, Claude Code, Antigravity, Continue.dev) so you can offer to connect them in Step 4.

### Step 2 — Ask Only 2 Simple Questions
Do **not** overwhelm the user with technical jargon. Ask only:
1. **Which AI backend do you want to use?**
   - **Option A — 100% Free & Offline (Local Ollama):** Keeps everything on this PC, \$0.00 cost.
   - **Option B — Fast Cloud API (Tencent Cloud TokenHub Singapore / OpenRouter / Cloudflare Workers AI / Amazon Bedrock):** Needs an API key; Thai PDPA PII is automatically masked on your PC before leaving.
   - **Option C — True AI Hub Personal (Web/Mobile Subscription):** No public API keys yet, so we enable **Safe Companion Mode** (PDPA-scrubbed + Local-RAG prompt builder) alongside offline Ollama.
2. **Which extra local folder(s) (if any) do you want the Local RAG crawler to index?**
   - Default is only `./knowledge_base/`. Never add `~/.ssh`, `~/.aws`, or the entire home directory!

### Step 3 — Configure & Launch
1. Copy `.env.example` to `.env` and fill in the user's choice (`PERSONAL_LLM_MODE`, optional API key, and `ALLOWED_CRAWL_ROOTS`). Never echo or commit API keys.
2. **Preferred (Docker):**
   - With Local Ollama container: `docker compose --profile ollama up -d --build`
   - Without Ollama container (using host Ollama or cloud API): `docker compose up -d --build`
3. **Fallback (no Docker):** Create `.venv`, install `thai-ai-gateway-personal`, and start:
   ```bash
   uvicorn thai_ai_gateway_personal.app:app --host 127.0.0.1 --port 8000
   ```
4. Wait until `http://localhost:8000/health` returns `{"status":"ok"}`.

### Step 4 — Connect Installed AI Tools (Ask Before Editing External Configs)
Consult `install-pack/connectors/` and offer to wire the user's tools to `http://127.0.0.1:8000/v1` (using the auto-generated key in `./data/personal_key.txt`):
- **Open WebUI:** Already pre-wired at `http://localhost:3000` (see `install-pack/connectors/open-webui.md`).
- **Antigravity / Cursor / Claude Code / Continue.dev:** See `install-pack/connectors/antigravity-and-ide.md`.
- **Cloud Providers (Tencent TokenHub, OpenRouter, Cloudflare, Bedrock, True AI Hub Companion):** See `install-pack/connectors/providers-local-and-cloud.md`.

### Step 5 — Verify End-to-End & Hand Off
Run:
```bash
python3 scripts/verify_setup.py
```
Confirm all checks pass:
- Gateway health OK (`http://localhost:8000/health`)
- `policy-v1.0.0` SHA-256 checksums `VERIFIED`
- Thai PDPA PII masking verified
- Local RAG indexing & search verified

Finally, give the user two clickable URLs:
- **Personal Control Center (Policies, Crawler, True AI Hub Companion, Feedback):** `http://localhost:8000/personal`
- **Open WebUI Chat:** `http://localhost:3000`
