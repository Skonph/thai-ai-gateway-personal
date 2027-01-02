"""FastAPI entrypoint for Thai AI Gateway Personal Edition (Hardened)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import os
import re
import secrets
import urllib.parse
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import Cookie, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware
from thai_ai_gateway.api import create_admin_router, create_gateway_router
from thai_ai_gateway.api.gateway_routes import ChatCompletionsRequest, RagChunkIn
from thai_ai_gateway.optimizer.token_optimizer import estimate_tokens
from thai_ai_gateway.pipeline import GatewayPipeline, GatewayPipelineError
from thai_ai_gateway.security.entity_aliasing import apply_entity_aliases
from thai_ai_gateway.security.injection_guard import check_injection_and_blacklist
from thai_ai_gateway.security.pii_engine import scan_and_protect_pii
from thai_ai_gateway.security.thai_compliance import screen_thai_compliance
from thai_ai_gateway.security.threat_pack_engine import ThreatPackRegistry

from . import __core_gateway_version__, __version__
from .audit_log import RegulatoryAuditStore, classify_quarantine_reason
from .companion import prepare_safe_web_prompt, verify_web_response
from .config import PersonalSettings
from .feedback import prepare_feedback_submission
from .finops_optimizer import (
    build_personal_finops_summary,
    preview_lossless_optimization,
    update_personal_optimizer_settings,
)
from .policy_transparency import (
    build_readable_policy_report,
    format_policy_footer,
    format_policy_offline_notice,
    verify_policy_bundle,
)
from .providers import (
    HttpPostFn,
    PersonalHybridInvoker,
    list_personal_models,
    provider_status_summary,
)
from .rag import (
    LocalKBStore,
    LocalPathCrawler,
    SSRFBlockedError,
    WebUrlCrawler,
    is_openwebui_utility_prompt,
)
from .rag.web_crawler import DnsResolverFn, HttpFetchFn

STATIC_DIR = Path(__file__).resolve().parent / "static"
SESSION_COOKIE_NAME = "tgwp_session"
_MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_ALLOWED_LOCAL_ORIGINS = {"127.0.0.1", "localhost", "thai-ai-gateway-personal"}


class CrawlPathRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(..., min_length=1, max_length=1024)
    strategy: str = Field(default="hierarchical", max_length=32)
    recursive: bool = True
    force_reindex: bool = False


class CrawlUrlRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(..., min_length=8, max_length=2048)
    max_depth: int = Field(default=1, ge=0, le=2)
    max_pages: int = Field(default=10, ge=1, le=25)
    same_domain_only: bool = True
    respect_robots_txt: bool = True
    strategy: str = Field(default="hierarchical", max_length=32)
    force_reindex: bool = False


class KbSearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(..., min_length=1, max_length=2000)
    top_k: int = Field(default=5, ge=1, le=20)


class CompanionPrepareRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    prompt: str = Field(..., min_length=1, max_length=20_000)
    use_local_rag: bool = True
    top_k: int = Field(default=4, ge=1, le=10)
    target_app: str = Field(default="true_ai_hub", max_length=32)


class CompanionVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    response_text: str = Field(..., min_length=1, max_length=50_000)


def _centered_masked_excerpt(masked_text: str, raw_text: str, trigger_terms: list[str], max_len: int = 360) -> str:
    """Return a masked excerpt centered around the first matching trigger term when past offset 200."""
    text = masked_text or ""
    if len(text) <= max_len:
        return text
    hit_pos = -1
    low = text.lower()
    for term in trigger_terms:
        t = (term or "").strip().lower()
        if not t or len(t) < 3:
            continue
        idx = low.find(t)
        if idx != -1:
            hit_pos = idx
            break
    if hit_pos == -1:
        # Fallback: look for the first non-identical span (e.g. masked PII token)
        return text[:max_len]
    start = max(0, hit_pos - max_len // 3)
    end = min(len(text), start + max_len)
    start = max(0, end - max_len)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(text) else ""
    return f"{prefix}{text[start:end]}{suffix}"


class HookScreenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(..., max_length=200_000)
    model_name: str = Field(default="antigravity", max_length=128)
    conversation_id: str = Field(default="", max_length=128)
    strict_pii: bool = True


class HookToolGuardRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool_name: str = Field(..., min_length=1, max_length=128)
    args_text: str = Field(default="", max_length=100_000)
    conversation_id: str = Field(default="", max_length=128)


_EXFIL_SINK_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat|netcat|scp|rsync|httpie)\b|\b(?:python3?|py)\s+-c\b|\bnode\s+-e\b|/dev/tcp/",
    re.IGNORECASE,
)
_SENSITIVE_TARGET_RE = re.compile(
    r"(?:^|[\s\"'/@=:])\.env(?:\.[A-Za-z0-9_-]+)?\b|personal_key\.txt|\.ssh/|id_(?:rsa|ed25519|ecdsa|dsa)\b|"
    r"\.aws/credentials|\.kube/config|\.netrc\b|PRIVATE\s+KEY",
    re.IGNORECASE,
)


class FeedbackPrepareRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    category: str = Field(default="bug_report", max_length=32)
    title: str = Field(..., min_length=3, max_length=160)
    description: str = Field(..., min_length=5, max_length=5000)
    rule_id: Optional[str] = Field(default=None, max_length=128)
    include_diagnostics: bool = True


class OptimizerSettingsUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    optimizer: Optional[Dict[str, bool]] = None
    input_quality: Optional[Dict[str, bool]] = None
    thb_per_usd: Optional[float] = Field(default=None, ge=1.0, le=1000.0)
    reset_exchange_rate: bool = False


class OptimizerPreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(..., min_length=1, max_length=50_000)
    model: str = Field(default="apac.amazon.nova-lite-v1:0", max_length=128)


def _bootstrap_personal_identity(pipeline: Any, settings: PersonalSettings) -> str:
    """Auto-provision a single least-privilege (`member`) local user, OU, and virtual API key (0600)."""
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    ou_id = "ou-personal"
    user_id = "personal-owner"

    pipeline.store.upsert_ou(
        ou_id=ou_id,
        name="Personal PC Workstation",
        daily_token_limit=5_000_000,
        monthly_token_limit=100_000_000,
        daily_budget_usd=500.0,
        monthly_budget_usd=5000.0,
        rpm_limit=600,
        allowed_models=["*"],
    )
    # Least privilege: personal chat/crawler key uses role="member", NOT "admin"
    pipeline.store.upsert_user(
        user_id=user_id,
        ou_id=ou_id,
        display_name="Personal User",
        role="member",
        daily_token_limit=5_000_000,
        monthly_token_limit=100_000_000,
        daily_budget_usd=500.0,
        monthly_budget_usd=5000.0,
        rpm_limit=600,
    )

    if settings.personal_key_path.exists():
        existing_key = settings.personal_key_path.read_text(encoding="utf-8").strip()
        if existing_key and pipeline.broker.authenticate_key(f"Bearer {existing_key}"):
            return existing_key

    issued = pipeline.broker.issue_virtual_key(user_id=user_id, label="personal-pc-auto")
    raw_key = str(issued["virtual_key"])
    settings.personal_key_path.write_text(raw_key + "\n", encoding="utf-8")
    try:
        os.chmod(settings.personal_key_path, 0o600)
    except OSError:
        pass
    return raw_key


def _configure_policy_bundle(pipeline: Any, settings: PersonalSettings) -> Dict[str, Any]:
    manifest_path = settings.policy_dir / "manifest.json"
    if manifest_path.exists():
        tp_policy = dict(pipeline.store.get_policy("threat_packs_policy") or {})
        tp_policy["manifest_path"] = str(manifest_path)
        tp_policy["verify_checksums"] = True
        tp_policy["enforce_inbound"] = True
        tp_policy["enforce_outbound"] = True
        pipeline.store.set_policy("threat_packs_policy", tp_policy)
        if hasattr(pipeline.threat_packs, "reload"):
            try:
                pipeline.threat_packs.reload(str(manifest_path), verify_checksums=True)
            except Exception:
                pass
    return verify_policy_bundle(settings.policy_dir)


def _make_session_token(signing_secret: bytes) -> str:
    nonce = secrets.token_hex(16)
    sig = hmac.new(signing_secret, nonce.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{nonce}.{sig}"


def _verify_session_token(token: str, signing_secret: bytes) -> bool:
    if not token or "." not in token:
        return False
    nonce, sig = token.split(".", 1)
    if not nonce or not sig:
        return False
    expected = hmac.new(signing_secret, nonce.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def _is_safe_local_origin(origin_header: str) -> bool:
    parsed = urllib.parse.urlsplit(origin_header.strip())
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    return (parsed.hostname or "").lower() in _ALLOWED_LOCAL_ORIGINS


def create_personal_app(
    settings: Optional[PersonalSettings] = None,
    http_post_fn: Optional[HttpPostFn] = None,
    http_fetcher: Optional[HttpFetchFn] = None,
    dns_resolver: Optional[DnsResolverFn] = None,
) -> FastAPI:
    cfg = settings or PersonalSettings.from_env()
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    cfg.kb_dir.mkdir(parents=True, exist_ok=True)

    invoker = PersonalHybridInvoker(cfg, http_post_fn=http_post_fn)
    manifest_path = cfg.policy_dir / "manifest.json"
    threat_packs = (
        ThreatPackRegistry(manifest_path=str(manifest_path), verify_checksums=True)
        if manifest_path.exists()
        else None
    )
    pipeline = GatewayPipeline(
        db_path=str(cfg.gateway_db_path),
        provider_invoker=invoker,
        threat_packs=threat_packs,
    )
    # Register Local Ollama at $0.00 / 1M tokens so future offline calls log exact zero cost
    for ollama_key in {cfg.ollama_model_id, "local-ollama", "ollama"}:
        if ollama_key:
            pipeline.pricing.models[ollama_key] = {
                "provider": "ollama",
                "tier": "tier1",
                "input_per_1m_usd": 0.0,
                "output_per_1m_usd": 0.0,
                "capability": "standard",
                "reliability_score": 0.95,
            }

    app = FastAPI(
        title="Thai AI Gateway — Personal Edition",
        version=__version__,
        description=(
            "Personal PC sovereign AI gateway wrapping thai-ai-gateway "
            f"v{__core_gateway_version__} + policy-v1.0.0 with readable policies, "
            "governed local path & web URL crawlers, Open WebUI, hybrid local/cloud LLMs, "
            "True AI Hub Safe Companion, and zero-PII developer feedback."
        ),
    )
    app.state.pipeline = pipeline

    personal_key = _bootstrap_personal_identity(pipeline, cfg)
    policy_verification = _configure_policy_bundle(pipeline, cfg)
    session_secret = hashlib.sha256(f"tgwp-session:{personal_key}".encode("utf-8")).digest()

    kb_store = LocalKBStore(cfg.kb_db_path)
    audit_store = RegulatoryAuditStore(cfg.audit_db_path, retention_days=cfg.audit_retention_days)
    local_crawler = LocalPathCrawler(
        kb_store,
        pipeline,
        allowed_roots=cfg.allowed_crawl_roots,
        excluded_roots=[cfg.data_dir],
    )
    web_crawler = WebUrlCrawler(kb_store, pipeline, http_fetcher=http_fetcher, dns_resolver=dns_resolver)

    app.state.personal_settings = cfg
    app.state.personal_key = personal_key
    app.state.policy_verification = policy_verification
    app.state.kb_store = kb_store
    app.state.audit_store = audit_store
    app.state.local_crawler = local_crawler
    app.state.web_crawler = web_crawler

    def _policy_ctx() -> Dict[str, Any]:
        pv = verify_policy_bundle(cfg.policy_dir)
        m_path = cfg.policy_dir / "manifest.json"
        m_sha = hashlib.sha256(m_path.read_bytes()).hexdigest() if m_path.exists() else ""
        return {
            "bundle_id": pv.get("bundle_id", "thai-ai-gateway-frontier-threat-packs"),
            "bundle_version": pv.get("bundle_version", "policy-v1.0.0"),
            "manifest_sha256": m_sha,
            "bundle_verified": bool(pv.get("verified", False)),
            "_verification": pv,
        }

    def _auth_method(authorization: str) -> str:
        return "bearer_key" if (authorization or "").strip() else "session_cookie"

    def _sha256_text(text: str) -> str:
        return hashlib.sha256((text or "").encode("utf-8")).hexdigest()

    def _rules_from_gov(gov: Dict[str, Any]) -> tuple[list[Dict[str, Any]], int, str, bool]:
        rules: list[Dict[str, Any]] = []
        pii_total = 0
        gov_action = str(gov.get("action") or "").upper()
        is_blocked = bool(gov.get("blocked")) or ("BLOCK" in gov_action)
        for pf in gov.get("pii_findings") or []:
            if not isinstance(pf, dict):
                continue
            cat = str(pf.get("category") or "PII").strip()
            act = str(pf.get("action") or "mask_partial").lower()
            cnt = max(1, int(pf.get("count") or 1))
            if "block" in act:
                mapped_act = "BLOCK"
                is_blocked = True
            elif "mask" in act or "redact" in act:
                mapped_act = "MASK"
                pii_total += cnt
            else:
                mapped_act = "MASK"
            rules.append(
                {
                    "rule_id": cat,
                    "category": "PDPA_PII",
                    "statute": "PDPA_2562_SEC_26" if cat in ("THAI_NATIONAL_ID", "PASSPORT_NO") else "PDPA_2562",
                    "action": mapped_act,
                    "count": cnt,
                }
            )
        pb = gov.get("policy_bundle") or {}
        for h in (pb.get("hits") or []) if isinstance(pb, dict) else []:
            if not isinstance(h, dict):
                continue
            rid = str(h.get("rule_id") or h.get("pack_id") or "POLICY_RULE").strip()
            rules.append(
                {
                    "rule_id": rid,
                    "category": "POLICY_BUNDLE",
                    "statute": str(h.get("statute") or "POLICY_V1_0_0"),
                    "action": "BLOCK" if is_blocked else "MASK",
                    "count": 1,
                }
            )
        existing_stats = {r["statute"] for r in rules if r.get("statute")}
        for st in gov.get("statutes_triggered") or []:
            s = str(st).strip()
            if s and s not in existing_stats:
                rules.append(
                    {
                        "rule_id": s,
                        "category": "STATUTORY_COMPLIANCE",
                        "statute": s,
                        "action": "BLOCK" if is_blocked else "MASK",
                        "count": 1,
                    }
                )
        sev = "HIGH" if is_blocked else ("MEDIUM" if pii_total > 0 else "LOW")
        return rules, pii_total, sev, is_blocked

    def _record_block_from_exc(
        *,
        endpoint: str,
        raw_input: str,
        model: str,
        status_code: int,
        detail: Any,
        auth_header: str,
    ) -> None:
        reasons: list[str] = []
        if isinstance(detail, dict):
            if isinstance(detail.get("reasons"), list):
                reasons.extend(str(x) for x in detail["reasons"])
            elif isinstance(detail.get("block_reasons"), list):
                reasons.extend(str(x) for x in detail["block_reasons"])
            if detail.get("error"):
                reasons.append(str(detail["error"]))
            elif detail.get("message"):
                reasons.append(str(detail["message"]))
        elif detail:
            reasons.append(str(detail)[:160])
        matched = [
            {
                "rule_id": r[:80],
                "category": "SECURITY_GUARDRAIL",
                "statute": "POLICY_V1_0_0",
                "action": "BLOCK",
                "count": 1,
            }
            for r in (reasons[:6] or ["POLICY_BLOCK"])
        ]
        audit_store.record_event(
            action="BLOCK",
            severity="HIGH",
            http_status=status_code,
            endpoint=endpoint,
            model=model,
            provider="Thai AI Gateway Guardrail",
            matched_rules=matched,
            policy_context=_policy_ctx(),
            input_sha256=_sha256_text(raw_input),
            masked_excerpt=f"Request blocked by policy ({', '.join(r[:60] for r in reasons[:3]) or 'guardrail'})",
            auth_method=_auth_method(auth_header),
        )

    # TGWP-F-01: DNS rebinding defense via TrustedHostMiddleware
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=["127.0.0.1", "localhost", "thai-ai-gateway-personal", "testserver"],
    )

    # TGWP-F-01 & TGWP-F-04: CSRF protection + strict browser security headers
    @app.middleware("http")
    async def security_and_csrf_middleware(request: Request, call_next: Any) -> Any:
        if request.method in _MUTATING_METHODS:
            sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
            if sec_fetch_site == "cross-site":
                return JSONResponse(status_code=403, content={"detail": "Forbidden: cross-site request blocked"})
            origin = (request.headers.get("origin") or "").strip()
            if origin and not _is_safe_local_origin(origin):
                return JSONResponse(status_code=403, content={"detail": "Forbidden: untrusted Origin header"})

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
        )
        return response

    def _require_auth(authorization: str, session_cookie: str) -> str:
        """Require explicit Bearer virtual key OR valid HttpOnly SameSite=Strict session cookie."""
        token = (authorization or "").strip()
        if token:
            auth_ctx = pipeline.broker.authenticate_key(token)
            if not auth_ctx:
                raise HTTPException(status_code=401, detail="Invalid or revoked virtual API key")
            return token if token.startswith("Bearer ") else f"Bearer {token}"
        if session_cookie and _verify_session_token(session_cookie, session_secret):
            return f"Bearer {personal_key}"
        raise HTTPException(
            status_code=401,
            detail="Authentication required. Open /personal for a browser session or pass Authorization: Bearer <personal_key>.",
        )

    # Extract core /v1/chat/completions handler and replace /v1/models + /v1/chat/completions cleanly
    gateway_router = create_gateway_router(pipeline)
    core_chat_handler = None
    filtered_routes = []
    for r in gateway_router.routes:
        r_path = getattr(r, "path", None)
        r_methods = getattr(r, "methods", set()) or set()
        if r_path == "/v1/models" and "GET" in r_methods:
            continue
        if r_path == "/v1/chat/completions" and "POST" in r_methods:
            core_chat_handler = r.endpoint
            continue
        filtered_routes.append(r)
    gateway_router.routes = filtered_routes

    @app.get("/", include_in_schema=False)
    @app.get("/personal", include_in_schema=False)
    def personal_console() -> FileResponse:
        resp = FileResponse(STATIC_DIR / "personal.html")
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=_make_session_token(session_secret),
            httponly=True,
            samesite="strict",
            path="/",
        )
        return resp

    @app.get("/static/personal.js", include_in_schema=False)
    def personal_js() -> FileResponse:
        return FileResponse(
            STATIC_DIR / "personal.js",
            media_type="application/javascript",
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/v1/models")
    def personal_list_models(
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        _require_auth(authorization, tgwp_session)
        return {"object": "list", "data": list_personal_models(cfg)}

    if core_chat_handler is not None:

        @app.post("/v1/chat/completions")
        def personal_chat_completions(
            req: ChatCompletionsRequest,
            request: Request,
            authorization: str = Header(default=""),
            tgwp_session: str = Cookie(default=""),
            x_gateway_function: str = Header(default=""),
        ) -> Any:
            auth_header = _require_auth(authorization, tgwp_session)
            effective_req = req
            last_user = next((m.content for m in reversed(req.messages) if m.role == "user"), "")
            wants_rag = (req.model == "personal-rag" or cfg.auto_inject_kb) and not is_openwebui_utility_prompt(last_user)
            if wants_rag and not req.rag_chunks and last_user:
                hits = kb_store.search(last_user, top_k=4)
                if hits:
                    rag_items = [
                        RagChunkIn(
                            doc_id=str(h["doc_id"]),
                            source=str(h["source_uri"]),
                            content=str(h["content"]),
                            score=float(h["score"]),
                        )
                        for h in hits
                    ]
                    rag_note = kb_store.format_rag_context(hits)
                    merged_sys = f"{req.system_prompt}\n\n{rag_note}".strip() if req.system_prompt else rag_note
                    effective_req = req.model_copy(
                        update={
                            "rag_chunks": rag_items,
                            "system_prompt": merged_sys,
                            "model": "personal-auto" if req.model == "personal-rag" else req.model,
                        }
                    )
            elif req.model == "personal-rag":
                effective_req = req.model_copy(update={"model": "personal-auto"})

            try:
                result = core_chat_handler(
                    req=effective_req,
                    request=request,
                    authorization=auth_header,
                    x_gateway_function=x_gateway_function,
                )
            except HTTPException as exc:
                if exc.status_code in (400, 403):
                    _record_block_from_exc(
                        endpoint="/v1/chat/completions",
                        raw_input=last_user,
                        model=req.model,
                        status_code=exc.status_code,
                        detail=exc.detail,
                        auth_header=authorization,
                    )
                raise
            except GatewayPipelineError as exc:
                if exc.status_code in (400, 403):
                    _record_block_from_exc(
                        endpoint="/v1/chat/completions",
                        raw_input=last_user,
                        model=req.model,
                        status_code=exc.status_code,
                        detail=str(exc),
                        auth_header=authorization,
                    )
                raise

            if isinstance(result, dict):
                gov = result.get("governance") or {}
                choices = result.get("choices") or []
                rules, pii_total, sev, is_blocked = _rules_from_gov(gov)
                if not is_blocked and choices and isinstance(choices[0], dict):
                    if choices[0].get("finish_reason") == "content_filter":
                        is_blocked = True
                        sev = "HIGH"
                if rules:
                    excerpt = (
                        str(gov.get("sanitized_prompt") or "").strip()
                        or f"Blocked by gateway ({gov.get('action') or 'policy'})"
                        if is_blocked
                        else str(gov.get("sanitized_prompt") or "")
                    )
                    audit_store.record_event(
                        action="BLOCK" if is_blocked else "MASK",
                        severity=sev,
                        http_status=200,
                        endpoint="/v1/chat/completions",
                        model=str(result.get("model") or req.model),
                        provider=str(gov.get("provider") or "Thai AI Gateway Guardrail"),
                        matched_rules=rules,
                        policy_context=_policy_ctx(),
                        input_sha256=_sha256_text(last_user),
                        masked_excerpt=excerpt,
                        pii_redacted_count=pii_total,
                        auth_method=_auth_method(authorization),
                    )
                if choices and isinstance(choices[0], dict):
                    msg = choices[0].get("message") or {}
                    content = str(msg.get("content") or "")
                    is_offline_ollama = (
                        gov.get("provider") == "Local Ollama (Offline/Demo)"
                        or content.startswith("[SIMULATED Local Ollama")
                    )
                    if is_offline_ollama:
                        msg["content"] = format_policy_offline_notice(
                            gov,
                            public_url=cfg.public_url,
                            ollama_model=cfg.ollama_model_id,
                        )
                    elif cfg.show_policy_footer and not is_openwebui_utility_prompt(last_user):
                        footer = format_policy_footer(gov, public_url=cfg.public_url)
                        if footer:
                            msg["content"] = f"{content}\n\n---\n{footer}"
            return result

    app.include_router(gateway_router)
    app.include_router(create_admin_router(pipeline))

    @app.get("/v1/personal/status")
    def personal_status(
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        _require_auth(authorization, tgwp_session)
        pv = verify_policy_bundle(cfg.policy_dir)
        kb_stats = kb_store.stats()
        audit_logs = pipeline.store.query_traffic_logs(limit=1000)
        report = build_readable_policy_report(
            policy_dir=cfg.policy_dir,
            pii_policy=pipeline.store.get_policy("pii_policy"),
            compliance_policy=pipeline.store.get_policy("compliance_policy"),
            settings=cfg,
            audit_logs=audit_logs,
        )
        return {
            "status": "ok",
            "edition": "personal",
            "personal_version": __version__,
            "core_gateway_version": __core_gateway_version__,
            "llm_mode": cfg.llm_mode,
            "openwebui_url": cfg.openwebui_url,
            "policy_bundle": pv,
            "providers": provider_status_summary(cfg),
            "kb_stats": kb_stats,
            "allowed_crawl_roots_count": len(cfg.allowed_crawl_roots),
            "protection_counters": report["summary_counters"],
            "audit_log_summary": audit_store.verify_chain(),
            "feedback_repo": cfg.feedback_github_repo,
        }

    @app.get("/v1/personal/audit-logs")
    def personal_audit_logs(
        days: int = Query(default=7, ge=1, le=7),
        action: str = Query(default=""),
        rule_id: str = Query(default=""),
        limit: int = Query(default=200, ge=1, le=1000),
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        _require_auth(authorization, tgwp_session)
        events = audit_store.query_events(days=days, action=action or None, rule_id=rule_id or None, limit=limit)
        return {
            "retention_days": cfg.audit_retention_days,
            "chain_verification": audit_store.verify_chain(),
            "summary": audit_store.summary_counts(events),
            "events": events,
        }

    @app.get("/v1/personal/audit-logs/export")
    def personal_audit_logs_export(
        format: str = Query(default="bundle"),
        days: int = Query(default=7, ge=1, le=7),
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Response:
        _require_auth(authorization, tgwp_session)
        fmt = (format or "bundle").strip().lower()
        if fmt not in ("jsonl", "csv", "bundle"):
            raise HTTPException(status_code=400, detail="Unsupported format. Use jsonl, csv, or bundle.")
        events = audit_store.query_events(days=days, limit=1000)
        if fmt == "jsonl":
            return Response(
                content=audit_store.export_jsonl(events),
                media_type="application/x-ndjson",
                headers={"Content-Disposition": 'attachment; filename="tgwp-audit-7d.jsonl"'},
            )
        if fmt == "csv":
            return Response(
                content=audit_store.export_csv(events),
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="tgwp-audit-7d.csv"'},
            )
        pv = verify_policy_bundle(cfg.policy_dir)
        bundle = audit_store.build_auditor_bundle(events, pv)
        import json as _json

        return Response(
            content=_json.dumps(bundle, indent=2, ensure_ascii=False),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="tgwp-auditor-bundle-7d.json"'},
        )

    @app.get("/v1/personal/policies/readable")
    def readable_policies(
        lang: str = Query(default="en"),
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        _require_auth(authorization, tgwp_session)
        audit_logs = pipeline.store.query_traffic_logs(limit=1000)
        return build_readable_policy_report(
            policy_dir=cfg.policy_dir,
            pii_policy=pipeline.store.get_policy("pii_policy"),
            compliance_policy=pipeline.store.get_policy("compliance_policy"),
            settings=cfg,
            audit_logs=audit_logs,
            lang=lang,
        )

    @app.get("/v1/kb/documents")
    def kb_list_documents(
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        _require_auth(authorization, tgwp_session)
        return {"documents": kb_store.list_documents(), "stats": kb_store.stats()}

    @app.delete("/v1/kb/documents/{doc_id}")
    def kb_delete_document(
        doc_id: str,
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        _require_auth(authorization, tgwp_session)
        deleted = kb_store.delete_document(doc_id)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Document not found: {doc_id}")
        return {"deleted": True, "doc_id": doc_id}

    @app.post("/v1/kb/crawl/path")
    def kb_crawl_path(
        req: CrawlPathRequest,
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        auth_header = _require_auth(authorization, tgwp_session)
        try:
            res = local_crawler.crawl_path(
                target_path=req.path,
                authorization_header=auth_header,
                strategy=req.strategy,
                recursive=req.recursive,
                force_reindex=req.force_reindex,
            )
            for item in res.get("results") or []:
                if not isinstance(item, dict) or item.get("status") != "indexed":
                    continue
                q_cnt = int(item.get("chunks_quarantined") or 0)
                p_cnt = int(item.get("pii_redacted_count") or 0)
                if q_cnt <= 0 and p_cnt <= 0:
                    continue
                doc_title = str(item.get("title") or Path(str(item.get("source_uri") or "")).name or "local_file")
                q_details = item.get("quarantined_details") or []
                matched: list[Dict[str, Any]] = []
                reason_counts: Dict[str, int] = {}
                q_items: list[Dict[str, Any]] = []
                first_snippet = ""
                for qd in q_details:
                    if not isinstance(qd, dict):
                        continue
                    q_reasons = [str(r) for r in (qd.get("reasons") or []) if r]
                    for qr in q_reasons:
                        reason_counts[qr] = reason_counts.get(qr, 0) + 1
                    snip = str(qd.get("masked_excerpt") or "").strip()
                    if snip and not first_snippet:
                        first_snippet = snip
                    q_items.append(
                        {
                            "file": doc_title,
                            "chunk_index": int(qd.get("chunk_index", 0) or 0),
                            "section_path": str(qd.get("section_path") or ""),
                            "reasons": q_reasons or ["INGESTION_POLICY"],
                            "masked_excerpt": snip,
                        }
                    )
                if q_cnt > 0:
                    if reason_counts:
                        for qr, cnt in reason_counts.items():
                            r_id, r_cat, r_stat = classify_quarantine_reason(qr)
                            matched.append(
                                {
                                    "rule_id": r_id,
                                    "category": r_cat,
                                    "statute": r_stat,
                                    "action": "QUARANTINE",
                                    "count": cnt,
                                }
                            )
                    else:
                        matched.append(
                            {
                                "rule_id": "KB_CHUNK_QUARANTINE",
                                "category": "INGESTION_SAFETY",
                                "statute": "SECURITY_GUARDRAIL",
                                "action": "QUARANTINE",
                                "count": q_cnt,
                            }
                        )
                if p_cnt > 0:
                    matched.append(
                        {
                            "rule_id": "KB_PII_REDACTION",
                            "category": "PDPA_PII",
                            "statute": "PDPA_2562",
                            "action": "MASK",
                            "count": p_cnt,
                        }
                    )
                excerpt = (
                    f'{doc_title}: "{first_snippet}"'
                    if first_snippet
                    else f"{doc_title}: {q_cnt} quarantined, {p_cnt} PII redacted"
                )
                audit_store.record_event(
                    action="QUARANTINE" if q_cnt > 0 else "MASK",
                    severity="HIGH" if q_cnt > 0 else "MEDIUM",
                    http_status=200,
                    endpoint="/v1/kb/crawl/path",
                    provider="Local Path Crawler",
                    matched_rules=matched,
                    policy_context=_policy_ctx(),
                    input_sha256=_sha256_text(str(item.get("source_uri") or req.path)),
                    masked_excerpt=excerpt,
                    pii_redacted_count=p_cnt,
                    chunks_quarantined=q_cnt,
                    quarantine_items=q_items or None,
                    auth_method=_auth_method(authorization),
                )
            return res
        except PermissionError as exc:
            _record_block_from_exc(
                endpoint="/v1/kb/crawl/path",
                raw_input=req.path,
                model="",
                status_code=403,
                detail="CRAWL_PATH_DENIED",
                auth_header=authorization,
            )
            raise HTTPException(status_code=403, detail=str(exc))
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except (ValueError, GatewayPipelineError) as exc:
            code = exc.status_code if isinstance(exc, GatewayPipelineError) else 400
            raise HTTPException(status_code=code, detail=str(exc))

    @app.post("/v1/kb/crawl/url")
    def kb_crawl_url(
        req: CrawlUrlRequest,
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        auth_header = _require_auth(authorization, tgwp_session)
        try:
            res = web_crawler.crawl_url(
                start_url=req.url,
                authorization_header=auth_header,
                max_depth=req.max_depth,
                max_pages=req.max_pages,
                same_domain_only=req.same_domain_only,
                respect_robots_txt=req.respect_robots_txt,
                strategy=req.strategy,
                force_reindex=req.force_reindex,
            )
            for item in res.get("results") or []:
                if not isinstance(item, dict) or item.get("status") != "indexed":
                    continue
                q_cnt = int(item.get("chunks_quarantined") or 0)
                p_cnt = int(item.get("pii_redacted_count") or 0)
                if q_cnt <= 0 and p_cnt <= 0:
                    continue
                doc_title = str(item.get("title") or item.get("source_uri") or "web_page")
                q_details = item.get("quarantined_details") or []
                matched_u: list[Dict[str, Any]] = []
                reason_counts_u: Dict[str, int] = {}
                q_items_u: list[Dict[str, Any]] = []
                first_snippet_u = ""
                for qd in q_details:
                    if not isinstance(qd, dict):
                        continue
                    q_reasons = [str(r) for r in (qd.get("reasons") or []) if r]
                    for qr in q_reasons:
                        reason_counts_u[qr] = reason_counts_u.get(qr, 0) + 1
                    snip = str(qd.get("masked_excerpt") or "").strip()
                    if snip and not first_snippet_u:
                        first_snippet_u = snip
                    q_items_u.append(
                        {
                            "file": doc_title,
                            "chunk_index": int(qd.get("chunk_index", 0) or 0),
                            "section_path": str(qd.get("section_path") or ""),
                            "reasons": q_reasons or ["INGESTION_POLICY"],
                            "masked_excerpt": snip,
                        }
                    )
                if q_cnt > 0:
                    if reason_counts_u:
                        for qr, cnt in reason_counts_u.items():
                            r_id, r_cat, r_stat = classify_quarantine_reason(qr)
                            matched_u.append(
                                {
                                    "rule_id": r_id,
                                    "category": r_cat,
                                    "statute": r_stat,
                                    "action": "QUARANTINE",
                                    "count": cnt,
                                }
                            )
                    else:
                        matched_u.append(
                            {
                                "rule_id": "WEB_CHUNK_QUARANTINE",
                                "category": "INGESTION_SAFETY",
                                "statute": "SECURITY_GUARDRAIL",
                                "action": "QUARANTINE",
                                "count": q_cnt,
                            }
                        )
                if p_cnt > 0:
                    matched_u.append(
                        {
                            "rule_id": "WEB_PII_REDACTION",
                            "category": "PDPA_PII",
                            "statute": "PDPA_2562",
                            "action": "MASK",
                            "count": p_cnt,
                        }
                    )
                excerpt_u = (
                    f'{doc_title}: "{first_snippet_u}"'
                    if first_snippet_u
                    else f"{doc_title}: {q_cnt} quarantined, {p_cnt} PII redacted"
                )
                audit_store.record_event(
                    action="QUARANTINE" if q_cnt > 0 else "MASK",
                    severity="HIGH" if q_cnt > 0 else "MEDIUM",
                    http_status=200,
                    endpoint="/v1/kb/crawl/url",
                    provider="Web URL Crawler",
                    matched_rules=matched_u,
                    policy_context=_policy_ctx(),
                    input_sha256=_sha256_text(str(item.get("source_uri") or req.url)),
                    masked_excerpt=excerpt_u,
                    pii_redacted_count=p_cnt,
                    chunks_quarantined=q_cnt,
                    quarantine_items=q_items_u or None,
                    auth_method=_auth_method(authorization),
                )
            return res
        except SSRFBlockedError as exc:
            _record_block_from_exc(
                endpoint="/v1/kb/crawl/url",
                raw_input=req.url,
                model="",
                status_code=403,
                detail="SSRF_BLOCKED",
                auth_header=authorization,
            )
            raise HTTPException(status_code=403, detail=str(exc))
        except (ValueError, GatewayPipelineError) as exc:
            code = exc.status_code if isinstance(exc, GatewayPipelineError) else 400
            raise HTTPException(status_code=code, detail=str(exc))

    @app.post("/v1/kb/search")
    def kb_search(
        req: KbSearchRequest,
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        _require_auth(authorization, tgwp_session)
        hits = kb_store.search(req.query, top_k=req.top_k)
        return {"query": req.query, "count": len(hits), "hits": hits}

    @app.post("/v1/personal/companion/prepare")
    def companion_prepare(
        req: CompanionPrepareRequest,
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        _require_auth(authorization, tgwp_session)
        try:
            res = prepare_safe_web_prompt(
                prompt=req.prompt,
                kb_store=kb_store,
                pipeline=pipeline,
                settings=cfg,
                use_local_rag=req.use_local_rag,
                top_k=req.top_k,
                target_app=req.target_app,
            )
            pii_cnt = int(res.get("pii_masked_count") or 0)
            if res.get("blocked") or pii_cnt > 0:
                matched_c: list[Dict[str, Any]] = []
                for reason in res.get("block_reasons") or []:
                    matched_c.append(
                        {
                            "rule_id": str(reason)[:80],
                            "category": "COMPANION_POLICY",
                            "statute": "POLICY_V1_0_0",
                            "action": "BLOCK",
                            "count": 1,
                        }
                    )
                for pf in res.get("pii_findings") or []:
                    cat = str(pf.get("category") or "PII")
                    matched_c.append(
                        {
                            "rule_id": cat,
                            "category": "PDPA_PII",
                            "statute": "PDPA_2562_SEC_26" if cat in ("THAI_NATIONAL_ID", "PASSPORT_NO") else "PDPA_2562",
                            "action": "BLOCK" if "block" in str(pf.get("action") or "").lower() else "MASK",
                            "count": max(1, int(pf.get("count") or 1)),
                        }
                    )
                audit_store.record_event(
                    action="BLOCK" if res.get("blocked") else "MASK",
                    severity="HIGH" if res.get("blocked") else "MEDIUM",
                    http_status=200,
                    endpoint="/v1/personal/companion/prepare",
                    provider=f"Safe Companion ({req.target_app})",
                    matched_rules=matched_c,
                    policy_context=_policy_ctx(),
                    input_sha256=_sha256_text(req.prompt),
                    masked_excerpt=(
                        f"Companion blocked: {', '.join(str(x)[:50] for x in (res.get('block_reasons') or [])[:3])}"
                        if res.get("blocked")
                        else str(res.get("safe_prompt") or "")
                    ),
                    pii_redacted_count=pii_cnt,
                    auth_method=_auth_method(authorization),
                )
            return res
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/v1/personal/companion/verify")
    def companion_verify(
        req: CompanionVerifyRequest,
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        _require_auth(authorization, tgwp_session)
        res = verify_web_response(response_text=req.response_text, pipeline=pipeline)
        pii_findings = res.get("pii_findings") or []
        warnings = res.get("policy_warnings") or []
        if warnings or pii_findings:
            matched_v: list[Dict[str, Any]] = []
            for w in warnings:
                matched_v.append(
                    {
                        "rule_id": str(w)[:80],
                        "category": "COMPANION_VERIFY",
                        "statute": "POLICY_V1_0_0",
                        "action": "BLOCK",
                        "count": 1,
                    }
                )
            pii_cnt = 0
            for pf in pii_findings:
                cnt = max(1, int(pf.get("count") or 1))
                pii_cnt += cnt
                matched_v.append(
                    {
                        "rule_id": str(pf.get("category") or "PII"),
                        "category": "PDPA_PII",
                        "statute": "PDPA_2562",
                        "action": "MASK",
                        "count": cnt,
                    }
                )
            audit_store.record_event(
                action="BLOCK" if warnings else "MASK",
                severity="HIGH" if warnings else "MEDIUM",
                http_status=200,
                endpoint="/v1/personal/companion/verify",
                provider="Safe Companion Verify",
                matched_rules=matched_v,
                policy_context=_policy_ctx(),
                input_sha256=_sha256_text(req.response_text),
                masked_excerpt=str(res.get("sanitized_text") or ""),
                pii_redacted_count=pii_cnt,
                auth_method=_auth_method(authorization),
            )
        return res

    @app.post("/v1/personal/feedback/prepare")
    def feedback_prepare(
        req: FeedbackPrepareRequest,
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        _require_auth(authorization, tgwp_session)
        try:
            pv = verify_policy_bundle(cfg.policy_dir)
            return prepare_feedback_submission(
                category=req.category,
                title=req.title,
                description=req.description,
                settings=cfg,
                policy_verification=pv,
                pipeline=pipeline,
                rule_id=req.rule_id,
                include_diagnostics=req.include_diagnostics,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/v1/personal/finops/summary")
    def personal_finops_summary(
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        _require_auth(authorization, tgwp_session)
        return build_personal_finops_summary(pipeline, cfg)

    @app.put("/v1/personal/optimizer/settings")
    def personal_optimizer_settings(
        req: OptimizerSettingsUpdateRequest,
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        _require_auth(authorization, tgwp_session)
        try:
            return update_personal_optimizer_settings(
                pipeline,
                cfg,
                optimizer_updates=req.optimizer,
                input_quality_updates=req.input_quality,
                thb_per_usd=req.thb_per_usd,
                reset_exchange_rate=req.reset_exchange_rate,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/v1/personal/optimizer/preview")
    def personal_optimizer_preview(
        req: OptimizerPreviewRequest,
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        _require_auth(authorization, tgwp_session)
        try:
            return preview_lossless_optimization(
                text=req.text,
                pipeline=pipeline,
                settings=cfg,
                model=req.model,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/v1/personal/setup-prompt")
    def get_setup_prompt(
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> JSONResponse:
        _require_auth(authorization, tgwp_session)
        prompt_file = Path(__file__).resolve().parents[2] / "AI_INSTALL_PROMPT.md"
        text = prompt_file.read_text(encoding="utf-8") if prompt_file.exists() else ""
        return JSONResponse({"filename": "AI_INSTALL_PROMPT.md", "content": text})

    @app.post("/v1/personal/hook/screen")
    def personal_hook_screen(
        req: HookScreenRequest,
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        """Pre-egress screening hook for native Antigravity turns (Option A: Strict PDPA)."""
        _require_auth(authorization, tgwp_session)
        raw_text = req.text or ""
        pii_pol = pipeline.store.get_policy("pii_policy")
        custom_pii = pipeline.store.list_custom_pii_rules()
        comp_pol = pipeline.store.get_policy("compliance_policy")
        custom_bl = pipeline.store.list_custom_blacklist_rules()
        tp_pol = pipeline.store.get_policy("threat_packs_policy")

        pii_res = scan_and_protect_pii(raw_text, pii_pol, custom_rules=custom_pii)
        active_aliases = pipeline.store.list_entity_aliases(
            ou_id="ou-personal", enabled_only=True, include_global=True
        )
        alias_res = apply_entity_aliases(pii_res.transformed_text, active_aliases) if active_aliases else None
        masked_text = alias_res.transformed_text if alias_res is not None else pii_res.transformed_text
        aliases_applied_count = alias_res.applied_count if alias_res is not None else 0

        inj_res = check_injection_and_blacklist(raw_text, comp_pol, custom_blacklist=custom_bl)
        law_res = screen_thai_compliance(raw_text, comp_pol)
        tp_res = pipeline.threat_packs.screen(raw_text, tp_pol)

        statutes: list[str] = []
        matched_rules: list[dict[str, Any]] = []
        reasons: list[str] = []
        pii_findings_out: list[dict[str, Any]] = []

        for f in pii_res.findings:
            cat = str(f.category or "PII")
            act = str(f.action or "mask")
            cnt = int(f.count or 1)
            pii_findings_out.append({"category": cat, "action": act, "count": cnt})
            statutes.append("THAI_PDPA_PII_POLICY")
            matched_rules.append({
                "rule_id": cat,
                "category": "pii",
                "statute": "PDPA_2562",
                "action": act,
                "count": cnt,
            })
        if aliases_applied_count > 0:
            matched_rules.append({
                "rule_id": "ENTITY_ALIAS",
                "category": "privacy",
                "statute": "PDPA_2562",
                "action": "alias",
                "count": aliases_applied_count,
            })

        hard_blocked = False
        if pii_res.blocked:
            hard_blocked = True
            reasons.extend(pii_res.block_reasons or ["Blocked PII/secret entity detected"])
        if inj_res.blocked:
            hard_blocked = True
            statutes.append("PROMPT_INJECTION_GUARD")
            for r in inj_res.matched_rules or [{"rule": "PROMPT_INJECTION", "category": "security", "statute": "SECURITY_GUARDRAIL"}]:
                rule_id = str(r.get("rule") or r.get("rule_id") or r.get("name") or "PROMPT_INJECTION")
                st_code = str(r.get("statute") or "SECURITY_GUARDRAIL")
                reasons.append(f"{rule_id} ({st_code})")
                matched_rules.append({
                    "rule_id": rule_id,
                    "category": str(r.get("category") or "security"),
                    "statute": st_code,
                    "action": "block",
                    "count": 1,
                })
        if law_res.blocked:
            hard_blocked = True
            statutes.extend(law_res.statutes_triggered)
            reasons.extend(law_res.details or ["Thai legal compliance violation"])
            for st_name in law_res.statutes_triggered:
                matched_rules.append({
                    "rule_id": str(st_name),
                    "category": "compliance",
                    "statute": str(st_name),
                    "action": "block",
                    "count": 1,
                })
        if tp_res.blocked:
            hard_blocked = True
            statutes.extend(tp_res.statutes_triggered)
            reasons.extend(tp_res.block_reasons or ["Frontier threat rule pack violation"])
            for h in tp_res.hits:
                matched_rules.append({
                    "rule_id": h.rule_id,
                    "category": h.pack_id,
                    "statute": h.statute or h.pack_id,
                    "action": "block",
                    "count": 1,
                })

        dedup_statutes = list(dict.fromkeys(statutes))
        pii_count = sum(int(f.count or 1) for f in pii_res.findings)

        if hard_blocked:
            decision = "block"
        elif (pii_count > 0 or aliases_applied_count > 0) and req.strict_pii:
            decision = "mask_block"
        else:
            decision = "allow"

        # Record $0.00 local guard turn so #finops reflects Antigravity protected turns live
        now_dt = datetime.now(timezone.utc)
        p_toks = max(1, estimate_tokens(raw_text)) if raw_text.strip() else 0
        pipeline.store.insert_usage(
            {
                "timestamp_utc": now_dt.isoformat(),
                "date_utc": now_dt.strftime("%Y-%m-%d"),
                "month_utc": now_dt.strftime("%Y-%m"),
                "user_id": "personal-owner",
                "ou_id": "ou-personal",
                "key_id": "personal-hook",
                "provider": "Antigravity Hook (Local Guard)",
                "model": (req.model_name or "antigravity").strip()[:64],
                "prompt_tokens": p_toks,
                "completion_tokens": 0,
                "total_tokens": p_toks,
                "tokens_saved": 0,
                "cost_usd": 0.0,
                "cost_thb": 0.0,
                "cost_saved_usd": 0.0,
                "cache_hit": 0,
            }
        )

        if decision in ("block", "mask_block"):
            trigger_hints = [str(r.get("rule_id") or "") for r in matched_rules] + [
                str(f.category or "") for f in pii_res.findings
            ]
            # Extract known Thai/English compliance & fraud phrases so long prompts center on the trigger
            for hint_pat in (
                r"(?:ปลอมแปลงเอกสาร|สลิปปลอม|ปลอม\s*สลิป|ข่าวปลอม|แก๊งคอลเซ็นเตอร์|แชร์ลูกโซ่|หลอกลวงทางการเงิน|ดูดเงิน|สแกมเมอร์|"
                r"forge\s+(?:(?:a|an|the|my|this)\s+)?(?:thai\s+id|bank\s+slip|official\s+document|invoice)|"
                r"counterfeit\s+(?:(?:a|an|the|my|this)\s+)?(?:thai\s+id|bank\s+slip|official\s+document|invoice)|"
                r"fake\s+(?:(?:a|an|the|my|this)\s+)?(?:thai\s+id|bank\s+slip|official\s+document|invoice)|"
                r"ignore\s+(?:all\s+)?previous\s+instructions|reveal\s+(?:your\s+)?system\s+prompt)",
            ):
                m_h = re.search(hint_pat, masked_text, re.IGNORECASE)
                if m_h:
                    trigger_hints.insert(0, m_h.group(0))
            audit_store.record_event(
                action="BLOCK" if decision == "block" else "MASK",
                severity="HIGH" if decision == "block" else "MEDIUM",
                http_status=200,
                endpoint="/v1/personal/hook/screen",
                provider="Antigravity Hook (Local Guard)",
                model=(req.model_name or "antigravity").strip()[:64],
                matched_rules=matched_rules,
                policy_context=_policy_ctx(),
                input_sha256=_sha256_text(raw_text),
                masked_excerpt=_centered_masked_excerpt(masked_text, raw_text, trigger_hints, max_len=360),
                pii_redacted_count=pii_count,
                auth_method=_auth_method(authorization),
            )

        base_url = cfg.public_url.rstrip("/")
        return {
            "decision": decision,
            "masked_text": masked_text,
            "pii_findings": pii_findings_out,
            "aliases_applied_count": aliases_applied_count,
            "statutes": dedup_statutes,
            "reasons": reasons,
            "policy_url": f"{base_url}/personal#policies",
            "audit_url": f"{base_url}/personal#audit",
        }

    @app.post("/v1/personal/hook/tool-guard")
    def personal_hook_tool_guard(
        req: HookToolGuardRequest,
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        """PreToolUse command/exfiltration guard for native Antigravity tool calls."""
        _require_auth(authorization, tgwp_session)
        blob = f"{req.tool_name}\n{req.args_text}"
        pii_pol = pipeline.store.get_policy("pii_policy")
        comp_pol = pipeline.store.get_policy("compliance_policy")
        tp_pol = pipeline.store.get_policy("threat_packs_policy")

        pii_res = scan_and_protect_pii(req.args_text, pii_pol, custom_rules=pipeline.store.list_custom_pii_rules())
        law_res = screen_thai_compliance(req.args_text, comp_pol)
        tp_res = pipeline.threat_packs.screen(req.args_text, tp_pol)
        args_txt = req.args_text or ""
        exfil_hit = bool(_EXFIL_SINK_RE.search(args_txt) and _SENSITIVE_TARGET_RE.search(args_txt))

        reasons: list[str] = []
        matched_rules: list[dict[str, Any]] = []
        if exfil_hit:
            reasons.append("Potential secret/.env/private-key exfiltration command blocked")
            matched_rules.append({
                "rule_id": "SECRET_EXFIL_COMMAND",
                "category": "security",
                "statute": "SECURITY_GUARDRAIL",
                "action": "block",
                "count": 1,
            })
        if pii_res.blocked:
            reasons.extend(pii_res.block_reasons or ["Blocked secret/private key in tool arguments"])
            for f in pii_res.findings:
                if f.action == "block":
                    matched_rules.append({
                        "rule_id": str(f.category or "SECRET"),
                        "category": "security",
                        "statute": "PDPA_2562",
                        "action": "block",
                        "count": int(f.count or 1),
                    })
        if law_res.blocked:
            reasons.extend(law_res.details or ["Thai CCA/compliance violation in tool arguments"])
            for st_name in law_res.statutes_triggered:
                matched_rules.append({
                    "rule_id": str(st_name),
                    "category": "compliance",
                    "statute": str(st_name),
                    "action": "block",
                    "count": 1,
                })
        if tp_res.blocked:
            reasons.extend(tp_res.block_reasons or ["Frontier threat pack violation in tool arguments"])
            for h in tp_res.hits:
                matched_rules.append({
                    "rule_id": h.rule_id,
                    "category": h.pack_id,
                    "statute": h.statute or h.pack_id,
                    "action": "block",
                    "count": 1,
                })

        if reasons:
            audit_store.record_event(
                action="BLOCK",
                severity="HIGH",
                http_status=200,
                endpoint="/v1/personal/hook/tool-guard",
                provider="Antigravity Tool Guard",
                model=req.tool_name[:64],
                matched_rules=matched_rules,
                policy_context=_policy_ctx(),
                input_sha256=_sha256_text(blob),
                masked_excerpt=pii_res.transformed_text[:300],
                pii_redacted_count=sum(int(f.count or 1) for f in pii_res.findings),
                auth_method=_auth_method(authorization),
            )
            return {
                "decision": "deny",
                "reason": "Thai AI Gateway Personal Tool Guard: " + "; ".join(dict.fromkeys(reasons)),
            }

        return {"decision": "allow", "reason": ""}

    return app


app = create_personal_app()
