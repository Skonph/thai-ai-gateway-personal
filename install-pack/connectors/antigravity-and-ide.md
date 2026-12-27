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

### Antigravity / Coding Agents
Ask your agent to call `http://127.0.0.1:8000/v1/chat/completions` for sensitive Thai documents so PII is masked and `policy-v1.0.0` is enforced locally before reaching any cloud model.
