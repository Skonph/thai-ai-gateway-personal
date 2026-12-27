"""FastAPI entrypoint for Thai AI Gateway Personal Edition (Hardened)."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import urllib.parse
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import Cookie, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware
from thai_ai_gateway.api import create_admin_router, create_gateway_router
from thai_ai_gateway.api.gateway_routes import ChatCompletionsRequest, RagChunkIn
from thai_ai_gateway.pipeline import GatewayPipeline, GatewayPipelineError
from thai_ai_gateway.security.threat_pack_engine import ThreatPackRegistry

from . import __core_gateway_pin__, __version__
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
            f"v{__core_gateway_pin__} + policy-v1.0.0 with readable policies, "
            "governed local path & web URL crawlers, Open WebUI, hybrid local/cloud LLMs, "
            "True AI Hub Safe Companion, and zero-PII developer feedback."
        ),
    )
    app.state.pipeline = pipeline

    personal_key = _bootstrap_personal_identity(pipeline, cfg)
    policy_verification = _configure_policy_bundle(pipeline, cfg)
    session_secret = hashlib.sha256(f"tgwp-session:{personal_key}".encode("utf-8")).digest()

    kb_store = LocalKBStore(cfg.kb_db_path)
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
    app.state.local_crawler = local_crawler
    app.state.web_crawler = web_crawler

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
        return FileResponse(STATIC_DIR / "personal.js", media_type="application/javascript")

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

            result = core_chat_handler(
                req=effective_req,
                request=request,
                authorization=auth_header,
                x_gateway_function=x_gateway_function,
            )
            if isinstance(result, dict):
                gov = result.get("governance") or {}
                choices = result.get("choices") or []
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
            "core_gateway_version": __core_gateway_pin__,
            "llm_mode": cfg.llm_mode,
            "openwebui_url": cfg.openwebui_url,
            "policy_bundle": pv,
            "providers": provider_status_summary(cfg),
            "kb_stats": kb_stats,
            "allowed_crawl_roots_count": len(cfg.allowed_crawl_roots),
            "protection_counters": report["summary_counters"],
            "feedback_repo": cfg.feedback_github_repo,
        }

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
            return local_crawler.crawl_path(
                target_path=req.path,
                authorization_header=auth_header,
                strategy=req.strategy,
                recursive=req.recursive,
                force_reindex=req.force_reindex,
            )
        except PermissionError as exc:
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
            return web_crawler.crawl_url(
                start_url=req.url,
                authorization_header=auth_header,
                max_depth=req.max_depth,
                max_pages=req.max_pages,
                same_domain_only=req.same_domain_only,
                respect_robots_txt=req.respect_robots_txt,
                strategy=req.strategy,
                force_reindex=req.force_reindex,
            )
        except SSRFBlockedError as exc:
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
            return prepare_safe_web_prompt(
                prompt=req.prompt,
                kb_store=kb_store,
                pipeline=pipeline,
                settings=cfg,
                use_local_rag=req.use_local_rag,
                top_k=req.top_k,
                target_app=req.target_app,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/v1/personal/companion/verify")
    def companion_verify(
        req: CompanionVerifyRequest,
        authorization: str = Header(default=""),
        tgwp_session: str = Cookie(default=""),
    ) -> Dict[str, Any]:
        _require_auth(authorization, tgwp_session)
        return verify_web_response(response_text=req.response_text, pipeline=pipeline)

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

    return app


app = create_personal_app()
