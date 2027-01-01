# Antigravity, Cursor, Claude Code & IDE Connector

Point any OpenAI-compatible or Anthropic-compatible AI tool on your PC to your local Personal Edition gateway:

- **Base URL (OpenAI-compatible):** `http://127.0.0.1:8000/v1`
- **API Key:** Contents of `./data/personal_key.txt` (auto-created on first run, chmod `0600`)
- **Model:** `personal-auto` or `personal-rag`

## Tool-Specific Snippets

### Cursor / Continue.dev / OpenAI SDK
- Override OpenAI Base URL: `http://127.0.0.1:8000/v1`
- API Key: value from `./data/personal_key.txt`
- Model Name: `personal-auto` (or `personal-rag` for Local KB grounding)

### Claude Code / Anthropic-compatible
```bash
export ANTHROPIC_BASE_URL="http://127.0.0.1:8000"
export ANTHROPIC_API_KEY="$(cat ./data/personal_key.txt)"
```

### Antigravity (Native PreInvocation & PreToolUse Lifecycle Hooks)
Antigravity's built-in Gemini backend does not use `OPENAI_BASE_URL`. Instead, wire the bundled zero-dependency hook bridge (`install-pack/hooks/antigravity_guard.py`) into `~/.gemini/config/hooks.json` so every prompt is PDPA/`policy-v1.0.0`-screened **before** leaving your Mac and counted on `/personal#finops` + `#audit`:

```json
{
  "thai-ai-gateway-guard": {
    "enabled": true,
    "PreInvocation": [
      {
        "type": "command",
        "command": "python3 /path/to/thai-ai-gateway-personal/install-pack/hooks/antigravity_guard.py",
        "timeout": 8
      }
    ],
    "PreToolUse": [
      {
        "matcher": "run_command",
        "hooks": [
          {
            "type": "command",
            "command": "python3 /path/to/thai-ai-gateway-personal/install-pack/hooks/antigravity_guard.py",
            "timeout": 8
          }
        ]
      }
    ]
  }
}
```

- **Strict PDPA (`PreInvocation`):** Blocks turns containing raw PII and prints the safe masked prompt ready to copy & send.
- **Tool Guard (`PreToolUse`):** Denies commands attempting to exfiltrate `.env`, `personal_key.txt`, SSH/AWS keys, or private keys.
- **Offline UX:** Fails open with a 1-line warning banner if Docker (`127.0.0.1:8000`) is stopped.
- For local RAG / offline Qwen tasks, continue routing explicitly to `http://127.0.0.1:8000/v1/chat/completions`.
