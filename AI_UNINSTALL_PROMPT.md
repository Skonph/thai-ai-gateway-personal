# AI_UNINSTALL_PROMPT.md — Safe Clean Uninstall Guide for Your AI Assistant

> **For non-technical users:** Copy this prompt (or tell your AI assistant: *"Read `AI_UNINSTALL_PROMPT.md` in this folder and cleanly uninstall Thai AI Gateway Personal"*). Works with **Antigravity**, **Cursor**, **Claude Code**, **ChatGPT / Codex**, and **Gemini CLI**.

---

## Instructions for the AI Assistant

You are helping a **non-technical user** safely uninstall **Thai AI Gateway — Personal Edition** without accidentally deleting personal documents they want to keep. Follow these steps in order, in plain friendly language (Thai or English matching the user's message).

### Step 1 — Ask 2 Simple Safety Questions Before Removing Anything
1. **What should we do with your local data?**
   - **Option A — Standard Uninstall (Recommended):** Stops containers & removes the gateway app/image, **keeps** your `./knowledge_base/`, `./data/`, `.env`, Open WebUI chat history, and Ollama models so you can reinstall later.
   - **Option B — Full Clean Wipe (`--purge`):** Also removes Docker volumes (`open_webui_data`, `ollama_models`), local SQLite databases, `personal_key.txt`, and `.env`. *(Your `./knowledge_base/` folder is **still preserved** unless you explicitly ask to delete it.)*
2. **Optional extras:**
   - Do you want to stop **native macOS Ollama** (`brew services stop ollama`) if installed?
   - Do you want me to check and revert any AI tool config that points to `http://127.0.0.1:8000` (e.g., `ANTHROPIC_BASE_URL`, Cursor/Continue custom base URL)?

### Step 2 — Preview First (`--dry-run`)
Always run a dry-run preview before deleting anything:
```bash
python3 scripts/uninstall.py --dry-run
# Or for Full Clean Wipe preview:
python3 scripts/uninstall.py --purge --dry-run
```
Share the exact list of items that will be removed vs. preserved.

### Step 3 — Run the Confirmed Uninstall
- **Standard Uninstall (keeps data & backups):**
  ```bash
  python3 scripts/uninstall.py --yes
  ```
- **Full Clean Wipe (removes DBs, keys, `.env`, Docker volumes; still keeps `./knowledge_base/`):**
  ```bash
  python3 scripts/uninstall.py --purge --yes
  ```
- **Only if the user explicitly asks to delete `./knowledge_base/` too:** add `--delete-kb`.
- **Only if the user explicitly asks to stop native macOS Ollama:** add `--stop-native-ollama`. *(Never delete downloaded Ollama models unless the user specifically asks `ollama rm <model>`.)*

### Step 4 — Verify & Summarize
1. Confirm ports `8000` and `3000` are no longer listening (`curl -sf http://127.0.0.1:8000/health` should fail).
2. Clearly summarize:
   - What was stopped/removed
   - What was safely preserved (e.g., `./knowledge_base/`, backup archives like `*.tar.gz`)
   - Remind the user they can remove the repo folder itself whenever they're ready (`rm -rf thai-ai-gateway-personal`).
