# Open WebUI Connector (`http://localhost:3000`)

When started via `docker compose up -d`, **Open WebUI is already pre-wired** to `thai-ai-gateway-personal`:
- `OPENAI_API_BASE_URL=http://thai-ai-gateway-personal:8000/v1`
- `RAG_OPENAI_API_BASE_URL=http://thai-ai-gateway-personal:8000/v1` (routes Open WebUI native embeddings through `/v1/embeddings`)

## Recommended Models in Open WebUI
- **`personal-rag`** — automatically searches your governed Local Knowledge Base (local files + crawled web URLs) and attaches `[1]..[K]` citations.
- **`personal-auto`** — routes to your active provider (Local Ollama / Tencent TokenHub / OpenRouter / Cloudflare / Bedrock) with PDPA + `policy-v1.0.0` protection.
- **`local-ollama`** — forces 100% offline inference (`$0.00`).
- **`tencent-tokenhub`** — routes to Tencent Cloud TokenHub Singapore (`hy4-flash` / `deepseek-v4.1-flash`).
- **`openrouter`** — routes to OpenRouter multi-model aggregator.

Note: Open WebUI background title/tag/follow-up prompts (`### Task:`) automatically skip Local KB injection.
