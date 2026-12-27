# LLM Provider Setup Guide (Local & Cloud)

## 1. Local Ollama (100% Offline, `$0.00`)
- **macOS (Recommended — Apple Metal GPU & full RAM):**
```bash
brew install ollama && brew services start ollama && ollama pull qwen2.5:7b
```
```env
PERSONAL_LLM_MODE=ollama
OLLAMA_BASE_URL=http://host.docker.internal:11434
OLLAMA_MODEL_ID=qwen2.5:7b
```
- **Docker (`--profile ollama`, Linux / ≥8 GB RAM Docker VM):**
```env
PERSONAL_LLM_MODE=ollama
OLLAMA_BASE_URL=http://ollama:11434
OLLAMA_MODEL_ID=qwen2.5:7b
```
Start bundled Ollama (`ollama/ollama:0.40.26`) via `docker compose --profile ollama up -d`, then pull a model:
```bash
docker exec -it thai-ai-gateway-personal-ollama ollama pull qwen2.5:7b
```

## 2. Tencent Cloud TokenHub (Direct API — Singapore Default)
- **Endpoint (Singapore):** `https://tokenhub-intl.tencentcloudmaas.com/v1`
- **Other Regions:** Guangzhou (`https://tokenhub.tencentcloudmaas.com/v1`), Silicon Valley (`https://tokenhub-us.tencentcloudmaas.tech/v1`)
- **Popular Models:** `hy4-flash`, `hy4`, `deepseek-v4.1-flash`, `deepseek-v4-pro`, `glm-5.3-flash`
```env
PERSONAL_LLM_MODE=tencent_tokenhub
TENCENT_TOKENHUB_API_KEY=your-tokenhub-api-key
TENCENT_TOKENHUB_BASE_URL=https://tokenhub-intl.tencentcloudmaas.com/v1
TENCENT_TOKENHUB_MODEL_ID=hy4-flash
```
*(Note: Use a **TokenHub API key** from the TokenHub console, not a Tencent Cloud CAM SecretId/SecretKey. The gateway automatically passes `{"thinking": {"type": "disabled"}}` with `max_tokens=4096` so `hy4-flash` returns crisp final answers instead of spending tokens on internal reasoning.)*

## 3. OpenRouter (Direct API)
```env
PERSONAL_LLM_MODE=openrouter
OPENROUTER_API_KEY=your-openrouter-api-key
OPENROUTER_MODEL_ID=anthropic/claude-3.5-haiku
```

## 4. Cloudflare Workers AI (Direct API)
```env
PERSONAL_LLM_MODE=cloudflare
CLOUDFLARE_ACCOUNT_ID=your-cf-account-id
CLOUDFLARE_API_TOKEN=your-cf-api-token
```

## 5. Amazon Bedrock (`ap-southeast-7` Thailand)
```env
PERSONAL_LLM_MODE=bedrock
AWS_REGION=ap-southeast-7
```

## 6. True AI Hub Personal (`trueaihub.ai/packages/personal`)
- **Today (No Public API Keys):** True AI Hub Personal Starter/Standard/Pro plans are web/mobile apps without external API keys. Use the **True AI Hub Companion** tab in `http://localhost:8000/personal` to scrub Thai PDPA PII, attach Local KB `[1]..[K]` citations, and copy a safe prompt directly into True AI Hub.
- **Future-Ready API Slot:** If True AI Hub launches API keys (or provides an enterprise/beta OpenAI-compatible endpoint), set these in `.env` to enable direct routing with zero code changes:
```env
TRUE_AI_HUB_API_KEY=your-key-when-available
TRUE_AI_HUB_BASE_URL=https://api.trueaihub.ai/v1
TRUE_AI_HUB_MODEL_ID=default
```
