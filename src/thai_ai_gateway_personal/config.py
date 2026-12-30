"""Simplified configuration loader for Thai AI Gateway Personal Edition."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

VALID_LLM_MODES = (
    "hybrid",
    "ollama",
    "tencent_tokenhub",
    "openrouter",
    "cloudflare",
    "bedrock",
    "openai",
    "true_ai_hub",
)


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class PersonalSettings:
    llm_mode: str = "hybrid"
    # Local Ollama (100% offline, $0.00)
    ollama_base_url: str = "http://localhost:11434"
    ollama_model_id: str = "qwen2.5:7b"
    # Tencent Cloud TokenHub (Singapore default for Thailand)
    tencent_tokenhub_api_key: str = ""
    tencent_tokenhub_base_url: str = "https://tokenhub-intl.tencentcloudmaas.com/v1"
    tencent_tokenhub_model_id: str = "hy4-flash"
    # OpenRouter (multi-model cloud aggregator)
    openrouter_api_key: str = ""
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    openrouter_model_id: str = "anthropic/claude-3.5-haiku"
    # True AI Hub Personal (Safe Companion active today; future-ready API slot)
    true_ai_hub_api_key: str = ""
    true_ai_hub_base_url: str = ""
    true_ai_hub_model_id: str = "default"
    true_ai_hub_web_url: str = "https://trueaihub.ai/packages/personal"
    # Other cloud backends handled by pinned thai-ai-gateway
    cloudflare_account_id: str = ""
    cloudflare_api_token: str = ""
    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    openai_model_id: str = "gpt-4o-mini"
    aws_region: str = "ap-southeast-7"
    # Paths & governance
    data_dir: Path = field(default_factory=lambda: _repo_root() / "data")
    kb_dir: Path = field(default_factory=lambda: _repo_root() / "knowledge_base")
    policy_dir: Path = field(default_factory=lambda: _repo_root() / "config" / "policy-v1.0.0")
    allowed_crawl_roots: List[Path] = field(default_factory=list)
    feedback_github_repo: str = "Skonph/thai-ai-gateway-personal"
    auto_inject_kb: bool = False
    openwebui_url: str = "http://localhost:3000"
    public_url: str = "http://localhost:8000"
    show_policy_footer: bool = True
    thb_per_usd: float = 34.5
    audit_retention_days: int = 7
    personal_host: str = "127.0.0.1"
    personal_port: int = 8000
    # Headless VPS & strict stateless egress controls (default False preserves MacBook behavior)
    allow_tier1_redacted_cloud: bool = False
    disable_simulation_fallback: bool = False
    strict_stateless_egress: bool = False

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir).expanduser().resolve()
        self.kb_dir = Path(self.kb_dir).expanduser().resolve()
        self.policy_dir = Path(self.policy_dir).expanduser().resolve()
        mode = (self.llm_mode or "hybrid").strip().lower()
        self.llm_mode = mode if mode in VALID_LLM_MODES else "hybrid"
        roots = [Path(r).expanduser().resolve() for r in self.allowed_crawl_roots]
        if self.kb_dir not in roots:
            roots.insert(0, self.kb_dir)
        # Deduplicate while preserving order
        seen: set[Path] = set()
        deduped: List[Path] = []
        for r in roots:
            if r not in seen:
                seen.add(r)
                deduped.append(r)
        # Clamp/validate THB_PER_USD safely
        try:
            rate = float(self.thb_per_usd)
        except (TypeError, ValueError):
            rate = 34.5
        self.thb_per_usd = round(rate, 4) if (1.0 <= rate <= 1000.0) else 34.5
        try:
            ret_days = int(self.audit_retention_days)
        except (TypeError, ValueError):
            ret_days = 7
        self.audit_retention_days = max(1, min(ret_days, 7))
        self.allowed_crawl_roots = deduped

    @property
    def gateway_db_path(self) -> Path:
        return self.data_dir / "gateway.db"

    @property
    def kb_db_path(self) -> Path:
        return self.data_dir / "personal_kb.db"

    @property
    def audit_db_path(self) -> Path:
        return self.data_dir / "personal_audit.db"

    @property
    def personal_key_path(self) -> Path:
        return self.data_dir / "personal_key.txt"

    @property
    def feedback_drafts_dir(self) -> Path:
        return self.data_dir / "feedback_drafts"

    @classmethod
    def from_env(cls) -> "PersonalSettings":
        root = _repo_root()
        raw_roots = os.getenv("ALLOWED_CRAWL_ROOTS", "").strip()
        extra_roots = [Path(p.strip()) for p in raw_roots.split(",") if p.strip()]
        raw_rate = os.getenv("THB_PER_USD", "").strip()
        try:
            parsed_rate = float(raw_rate) if raw_rate else 34.5
        except ValueError:
            parsed_rate = 34.5
        raw_ret = os.getenv("AUDIT_LOG_RETENTION_DAYS", "").strip()
        try:
            parsed_ret = int(raw_ret) if raw_ret else 7
        except ValueError:
            parsed_ret = 7
        return cls(
            llm_mode=os.getenv("PERSONAL_LLM_MODE", "hybrid"),
            ollama_base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/"),
            ollama_model_id=os.getenv("OLLAMA_MODEL_ID", "qwen2.5:7b"),
            tencent_tokenhub_api_key=os.getenv("TENCENT_TOKENHUB_API_KEY", "").strip(),
            tencent_tokenhub_base_url=os.getenv(
                "TENCENT_TOKENHUB_BASE_URL", "https://tokenhub-intl.tencentcloudmaas.com/v1"
            ).rstrip("/"),
            tencent_tokenhub_model_id=os.getenv("TENCENT_TOKENHUB_MODEL_ID", "hy4-flash").strip(),
            openrouter_api_key=os.getenv("OPENROUTER_API_KEY", "").strip(),
            openrouter_base_url=os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1").rstrip("/"),
            openrouter_model_id=os.getenv("OPENROUTER_MODEL_ID", "anthropic/claude-3.5-haiku").strip(),
            true_ai_hub_api_key=os.getenv("TRUE_AI_HUB_API_KEY", "").strip(),
            true_ai_hub_base_url=os.getenv("TRUE_AI_HUB_BASE_URL", "").strip().rstrip("/"),
            true_ai_hub_model_id=os.getenv("TRUE_AI_HUB_MODEL_ID", "default").strip(),
            true_ai_hub_web_url=os.getenv("TRUE_AI_HUB_WEB_URL", "https://trueaihub.ai/packages/personal").strip(),
            cloudflare_account_id=os.getenv("CLOUDFLARE_ACCOUNT_ID", "").strip(),
            cloudflare_api_token=os.getenv("CLOUDFLARE_API_TOKEN", "").strip(),
            openai_api_key=os.getenv("OPENAI_API_KEY", "").strip(),
            openai_base_url=os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/"),
            openai_model_id=os.getenv("OPENAI_MODEL_ID", "gpt-4o-mini").strip(),
            aws_region=os.getenv("AWS_REGION", "ap-southeast-7").strip(),
            data_dir=Path(os.getenv("PERSONAL_DATA_DIR", str(root / "data"))),
            kb_dir=Path(os.getenv("PERSONAL_KB_DIR", str(root / "knowledge_base"))),
            policy_dir=Path(os.getenv("PERSONAL_POLICY_DIR", str(root / "config" / "policy-v1.0.0"))),
            allowed_crawl_roots=extra_roots,
            feedback_github_repo=os.getenv("FEEDBACK_GITHUB_REPO", "Skonph/thai-ai-gateway-personal").strip(),
            auto_inject_kb=_parse_bool(os.getenv("PERSONAL_AUTO_INJECT_KB"), False),
            openwebui_url=os.getenv("OPENWEBUI_URL", "http://localhost:3000").strip(),
            public_url=os.getenv("PERSONAL_PUBLIC_URL", "http://localhost:8000").strip().rstrip("/"),
            show_policy_footer=_parse_bool(os.getenv("PERSONAL_SHOW_POLICY_FOOTER"), True),
            thb_per_usd=parsed_rate,
            audit_retention_days=parsed_ret,
            personal_host=os.getenv("PERSONAL_HOST", "127.0.0.1").strip(),
            personal_port=int(os.getenv("PERSONAL_PORT", "8000")),
            allow_tier1_redacted_cloud=_parse_bool(os.getenv("PERSONAL_ALLOW_TIER1_REDACTED_CLOUD"), False),
            disable_simulation_fallback=_parse_bool(os.getenv("PERSONAL_DISABLE_SIMULATION_FALLBACK"), False),
            strict_stateless_egress=_parse_bool(os.getenv("GATEWAY_STRICT_STATELESS_EGRESS"), False),
        )
