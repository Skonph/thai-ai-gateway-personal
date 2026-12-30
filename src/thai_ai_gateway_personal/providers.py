"""Hybrid LLM Provider Invoker for Thai AI Gateway Personal Edition.

Supports:
  - Local Ollama (100% offline, $0.00)
  - Tencent Cloud TokenHub (Singapore default: https://tokenhub-intl.tencentcloudmaas.com/v1)
  - OpenRouter (https://openrouter.ai/api/v1)
  - True AI Hub API (future-ready OpenAI-compatible slot; Safe Companion works today without API keys)
  - OpenAI-compatible custom endpoint
  - Fallback to pinned thai-ai-gateway native router (Bedrock / Cloudflare / deterministic simulation)
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional

from thai_ai_gateway.optimizer.token_optimizer import estimate_tokens
from thai_ai_gateway.routing.providers import ProviderResult, _simulate_answer

from .config import PersonalSettings

HttpPostFn = Callable[[str, Dict[str, Any], Dict[str, str], float], Dict[str, Any]]


def _default_http_post_json(
    url: str,
    payload: Dict[str, Any],
    headers: Dict[str, str],
    timeout: float = 90.0,
) -> Dict[str, Any]:
    parsed = urllib.parse.urlsplit((url or "").strip())
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Disallowed provider URL scheme '{parsed.scheme}'. Only http/https are permitted.")
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req_headers = {"Content-Type": "application/json", **headers}
    req = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
        raw = resp.read().decode("utf-8", errors="replace")
    return json.loads(raw)


def _normalize_openai_base_url(base_url: str) -> str:
    clean = base_url.rstrip("/")
    if clean.endswith("/chat/completions"):
        return clean
    if clean.endswith("/v1"):
        return f"{clean}/chat/completions"
    return f"{clean}/v1/chat/completions"


def _build_openai_messages(messages: List[Dict[str, str]], system_prompt: str) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    if system_prompt.strip():
        out.append({"role": "system", "content": system_prompt})
    for m in messages:
        role = m.get("role", "user")
        content = m.get("content", "")
        if role in ("system", "user", "assistant"):
            out.append({"role": role, "content": content})
    return out


class PersonalHybridInvoker:
    """Callable compatible with `thai_ai_gateway.main.create_app(provider_invoker=...)`."""

    def __init__(
        self,
        settings: PersonalSettings,
        http_post_fn: Optional[HttpPostFn] = None,
        timeout: float = 90.0,
    ) -> None:
        self.settings = settings
        self.http_post_fn: HttpPostFn = http_post_fn or _default_http_post_json
        self.timeout = timeout

    def _invoke_openai_compatible(
        self,
        *,
        provider_label: str,
        endpoint_url: str,
        model: str,
        tier: str,
        residency: str,
        messages: List[Dict[str, str]],
        system_prompt: str,
        api_key: str = "",
        extra_headers: Optional[Dict[str, str]] = None,
        extra_payload: Optional[Dict[str, Any]] = None,
        temperature: float = 0.2,
        max_tokens: int = 4096,
    ) -> ProviderResult:
        headers: Dict[str, str] = {}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        if extra_headers:
            headers.update(extra_headers)
        payload: Dict[str, Any] = {
            "model": model,
            "messages": _build_openai_messages(messages, system_prompt),
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": False,
        }
        if self.settings.strict_stateless_egress and provider_label != "Local Ollama":
            payload["store"] = False
        if extra_payload:
            payload.update(extra_payload)
        data = self.http_post_fn(endpoint_url, payload, headers, self.timeout)
        choices = data.get("choices") or []
        content = ""
        if choices and isinstance(choices[0], dict):
            msg = choices[0].get("message") or {}
            content = str(msg.get("content") or msg.get("reasoning_content") or "")
        usage = data.get("usage") or {}
        p_toks = int(
            usage.get("prompt_tokens")
            or (estimate_tokens(system_prompt) + sum(estimate_tokens(m.get("content", "")) for m in messages))
        )
        c_toks = int(usage.get("completion_tokens") or estimate_tokens(content))
        return ProviderResult(
            answer=content,
            provider=provider_label,
            model=str(data.get("model") or model),
            tier=tier,
            residency=residency,
            prompt_tokens=p_toks,
            completion_tokens=c_toks,
            is_live=True,
        )

    def _resolve_target(self, requested_model: str) -> str:
        req = (requested_model or "").strip().lower()
        if req in ("local-ollama", "ollama") or req.startswith("ollama/"):
            return "ollama"
        if req in ("tencent-tokenhub", "tokenhub") or req.startswith("tokenhub/"):
            return "tencent_tokenhub"
        if req == "openrouter" or req.startswith("openrouter/"):
            return "openrouter"
        if req in ("true-ai-hub", "true_ai_hub") or req.startswith("trueaihub/"):
            return "true_ai_hub"
        if req in ("personal-openai", "openai"):
            return "openai"

        mode = self.settings.llm_mode
        if mode in ("ollama", "tencent_tokenhub", "openrouter", "true_ai_hub", "openai"):
            return mode
        if mode == "hybrid":
            # Prefer configured cloud key if user explicitly set one, otherwise try local Ollama, else simulate.
            if self.settings.tencent_tokenhub_api_key:
                return "tencent_tokenhub"
            if self.settings.openrouter_api_key:
                return "openrouter"
            if self.settings.true_ai_hub_api_key and self.settings.true_ai_hub_base_url:
                return "true_ai_hub"
            if self.settings.openai_api_key:
                return "openai"
            return "ollama"
        return "simulate"

    def _strip_alias_prefix(self, requested_model: str, prefix: str, default_model: str) -> str:
        if requested_model.startswith(prefix):
            trimmed = requested_model[len(prefix) :].strip()
            return trimmed or default_model
        return default_model

    def __call__(
        self,
        messages: List[Dict[str, str]],
        system_prompt: str,
        model: str,
        tier: str,
    ) -> ProviderResult:
        target = self._resolve_target(model)
        # Honor Thailand PDPA residency pin (tier1) — never egress to global cloud endpoints
        # unless headless VPS explicitly opts into redacted-only cloud routing.
        if (
            (tier or "").lower() == "tier1"
            and target in ("openrouter", "openai", "true_ai_hub", "tencent_tokenhub")
            and not self.settings.allow_tier1_redacted_cloud
        ):
            target = "ollama"
        s = self.settings

        if target == "ollama":
            target_model = self._strip_alias_prefix(model, "ollama/", s.ollama_model_id)
            endpoint = _normalize_openai_base_url(s.ollama_base_url)
            try:
                return self._invoke_openai_compatible(
                    provider_label="Local Ollama",
                    endpoint_url=endpoint,
                    model=target_model,
                    tier="tier1",
                    residency="100% Local PC (Offline)",
                    messages=messages,
                    system_prompt=system_prompt,
                )
            except (urllib.error.URLError, TimeoutError, OSError, ValueError, RuntimeError):
                if self.settings.disable_simulation_fallback:
                    raise RuntimeError("Local Ollama unreachable and simulation fallback is disabled.")
                return _simulate_answer(
                    messages,
                    system_prompt,
                    target_model,
                    "tier1",
                    "Local Ollama (Offline/Demo)",
                    "100% Local PC (Offline)",
                )

        if target == "tencent_tokenhub":
            target_model = self._strip_alias_prefix(model, "tokenhub/", s.tencent_tokenhub_model_id)
            if not s.tencent_tokenhub_api_key:
                if self.settings.disable_simulation_fallback:
                    raise RuntimeError(
                        "TENCENT_TOKENHUB_API_KEY not configured and simulation fallback is disabled."
                    )
                return _simulate_answer(
                    messages,
                    system_prompt,
                    target_model,
                    "tier2",
                    "Tencent Cloud TokenHub (Set TENCENT_TOKENHUB_API_KEY)",
                    "Tencent Cloud TokenHub (Singapore)",
                )
            endpoint = _normalize_openai_base_url(s.tencent_tokenhub_base_url)
            return self._invoke_openai_compatible(
                provider_label="Tencent Cloud TokenHub",
                endpoint_url=endpoint,
                model=target_model,
                tier="tier2",
                residency="Tencent Cloud TokenHub (Singapore)",
                messages=messages,
                system_prompt=system_prompt,
                api_key=s.tencent_tokenhub_api_key,
                extra_payload={"thinking": {"type": "disabled"}},
            )

        if target == "openrouter":
            target_model = self._strip_alias_prefix(model, "openrouter/", s.openrouter_model_id)
            if not s.openrouter_api_key:
                return _simulate_answer(
                    messages,
                    system_prompt,
                    target_model,
                    "tier2",
                    "OpenRouter (Set OPENROUTER_API_KEY)",
                    "OpenRouter Global (PII-Redacted)",
                )
            endpoint = _normalize_openai_base_url(s.openrouter_base_url)
            return self._invoke_openai_compatible(
                provider_label="OpenRouter",
                endpoint_url=endpoint,
                model=target_model,
                tier="tier2",
                residency="OpenRouter Global (PII-Redacted)",
                messages=messages,
                system_prompt=system_prompt,
                api_key=s.openrouter_api_key,
                extra_headers={
                    "HTTP-Referer": "https://github.com/Skonph/thai-ai-gateway-personal",
                    "X-Title": "Thai AI Gateway Personal Edition",
                },
            )

        if target == "true_ai_hub":
            target_model = self._strip_alias_prefix(model, "trueaihub/", s.true_ai_hub_model_id)
            if not (s.true_ai_hub_api_key and s.true_ai_hub_base_url):
                return _simulate_answer(
                    messages,
                    system_prompt,
                    target_model,
                    "tier2",
                    "True AI Hub (Use Safe Companion Mode — No Public API Key Yet)",
                    "True AI Hub Web/Mobile Companion",
                )
            endpoint = _normalize_openai_base_url(s.true_ai_hub_base_url)
            return self._invoke_openai_compatible(
                provider_label="True AI Hub API",
                endpoint_url=endpoint,
                model=target_model,
                tier="tier2",
                residency="True AI Hub API (PII-Redacted)",
                messages=messages,
                system_prompt=system_prompt,
                api_key=s.true_ai_hub_api_key,
            )

        if target == "openai":
            if not s.openai_api_key:
                return _simulate_answer(
                    messages,
                    system_prompt,
                    s.openai_model_id,
                    "tier2",
                    "OpenAI (Set OPENAI_API_KEY)",
                    "OpenAI Global (PII-Redacted)",
                )
            endpoint = _normalize_openai_base_url(s.openai_base_url)
            return self._invoke_openai_compatible(
                provider_label="OpenAI",
                endpoint_url=endpoint,
                model=s.openai_model_id,
                tier="tier2",
                residency="OpenAI Global (PII-Redacted)",
                messages=messages,
                system_prompt=system_prompt,
                api_key=s.openai_api_key,
            )

        return _simulate_answer(
            messages,
            system_prompt,
            model,
            tier,
            "Personal Local Demo",
            "100% Local PC",
        )


def list_personal_models(settings: PersonalSettings) -> List[Dict[str, Any]]:
    created = int(time.time())
    return [
        {
            "id": "personal-auto",
            "object": "model",
            "created": created,
            "owned_by": "thai-ai-gateway-personal",
            "description": "Auto-selects your active local/cloud provider with PDPA + policy-v1.0.0 protection.",
        },
        {
            "id": "personal-rag",
            "object": "model",
            "created": created,
            "owned_by": "thai-ai-gateway-personal",
            "description": "Auto-injects grounded [1]..[K] citations from your Local Knowledge Base before answering.",
        },
        {
            "id": "local-ollama",
            "object": "model",
            "created": created,
            "owned_by": "ollama",
            "description": f"100% offline local inference via Ollama ({settings.ollama_model_id}, $0.00).",
        },
        {
            "id": "tencent-tokenhub",
            "object": "model",
            "created": created,
            "owned_by": "tencent-cloud-tokenhub",
            "description": f"Tencent Cloud TokenHub Singapore ({settings.tencent_tokenhub_model_id}).",
        },
        {
            "id": "openrouter",
            "object": "model",
            "created": created,
            "owned_by": "openrouter",
            "description": f"OpenRouter multi-model aggregator ({settings.openrouter_model_id}).",
        },
        {
            "id": "true-ai-hub",
            "object": "model",
            "created": created,
            "owned_by": "true-ai-hub",
            "description": "True AI Hub Personal (Safe Companion mode today; direct API slot when keys launch).",
        },
    ]


def provider_status_summary(settings: PersonalSettings) -> List[Dict[str, Any]]:
    return [
        {
            "id": "ollama",
            "name": "Local Ollama",
            "mode": "direct_api",
            "configured": True,
            "endpoint": settings.ollama_base_url,
            "model": settings.ollama_model_id,
            "residency": "100% Local PC (Offline, $0.00)",
        },
        {
            "id": "tencent_tokenhub",
            "name": "Tencent Cloud TokenHub",
            "mode": "direct_api",
            "configured": bool(settings.tencent_tokenhub_api_key),
            "endpoint": settings.tencent_tokenhub_base_url,
            "model": settings.tencent_tokenhub_model_id,
            "residency": "Singapore (Low-latency SEA)",
        },
        {
            "id": "openrouter",
            "name": "OpenRouter",
            "mode": "direct_api",
            "configured": bool(settings.openrouter_api_key),
            "endpoint": settings.openrouter_base_url,
            "model": settings.openrouter_model_id,
            "residency": "Global (PII-Redacted)",
        },
        {
            "id": "cloudflare",
            "name": "Cloudflare Workers AI",
            "mode": "direct_api",
            "configured": bool(settings.cloudflare_account_id and settings.cloudflare_api_token),
            "endpoint": "https://api.cloudflare.com/client/v4",
            "model": "Edge open-weights",
            "residency": "Global Edge (PII-Redacted)",
        },
        {
            "id": "bedrock",
            "name": "Amazon Bedrock",
            "mode": "direct_api",
            "configured": settings.llm_mode == "bedrock",
            "endpoint": f"AWS {settings.aws_region}",
            "model": "Nova / Claude",
            "residency": f"Thailand / APAC ({settings.aws_region})",
        },
        {
            "id": "true_ai_hub",
            "name": "True AI Hub Personal",
            "mode": "direct_api" if (settings.true_ai_hub_api_key and settings.true_ai_hub_base_url) else "safe_companion",
            "configured": True,
            "endpoint": settings.true_ai_hub_base_url or settings.true_ai_hub_web_url,
            "model": settings.true_ai_hub_model_id if settings.true_ai_hub_api_key else "Web/Mobile App Safe Copy",
            "residency": "Thailand THB Subscription (Safe Copy & Verify)",
            "note": (
                "Direct API slot active."
                if (settings.true_ai_hub_api_key and settings.true_ai_hub_base_url)
                else "True AI Hub Personal currently has no public API keys; use the Safe Companion tab for PDPA-scrubbed + Local-RAG prompts, or set TRUE_AI_HUB_API_KEY & TRUE_AI_HUB_BASE_URL when available."
            ),
        },
    ]
