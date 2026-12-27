"""FastAPI entrypoint for Thai AI Gateway Personal Edition."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from thai_ai_gateway.api import create_admin_router, create_gateway_router
from thai_ai_gateway.api.gateway_routes import ChatCompletionsRequest, RagChunkIn
from thai_ai_gateway.pipeline import GatewayPipeline, GatewayPipelineError
from thai_ai_gateway.security.threat_pack_engine import ThreatPackRegistry

from . import __core_gateway_pin__, __version__
from .companion import prepare_safe_web_prompt, verify_web_response
from .config import PersonalSettings
from .feedback import prepare_feedback_submission
from .policy_transparency import build_readable_policy_report, verify_policy_bundle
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


def _bootstrap_personal_identity(pipeline: Any, settings: PersonalSettings) -> str:
    """Auto-provision a single local personal user, OU, and virtual API key (0600)."""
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
    pipeline.store.upsert_user(
        user_id=user_id,
        ou_id=ou_id,
        display_name="Personal User",
        role="admin",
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
        # Attempt reload into pipeline ThreatPackRegistry if supported
        if hasattr(pipeline.threat_packs, "reload"):
            try:
                pipeline.threat_packs.reload(str(manifest_path), verify_checksums=True)
            except Exception:
                pass
    return verify_policy_bundle(settings.policy_dir)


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

    kb_store = LocalKBStore(cfg.kb_db_path)
    local_crawler = LocalPathCrawler(kb_store, pipeline, allowed_roots=cfg.allowed_crawl_roots)
    web_crawler = WebUrlCrawler(kb_store, pipeline, http_fetcher=http_fetcher, dns_resolver=dns_resolver)

    app.state.personal_settings = cfg
    app.state.personal_key = personal_key
    app.state.policy_verification = policy_verification
    app.state.kb_store = kb_store
    app.state.local_crawler = local_crawler
    app.state.web_crawler = web_crawler

    # Extract core /v1/chat/completions handler and remove /v1/models + /v1/chat/completions
    # from the core APIRouter cleanly (compatible across all FastAPI versions incl. 0.168+ _IncludedRouter).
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

    def _auth_or_personal_default(auth_header: str) -> str:
        # Convenience for localhost personal UI while still accepting explicit Bearer keys
        return auth_header.strip() if auth_header and auth_header.strip() else f"Bearer {personal_key}"

    @app.get("/", include_in_schema=False)
    @app.get("/personal", include_in_schema=False)
    def personal_console() -> FileResponse:
        return FileResponse(STATIC_DIR / "personal.html")

    @app.get("/v1/models")
    def personal_list_models() -> Dict[str, Any]:
        return {"object": "list", "data": list_personal_models(cfg)}

    if core_chat_handler is not None:
        @app.post("/v1/chat/completions")
        def personal_chat_completions(
            req: ChatCompletionsRequest,
            request: Request,
            authorization: str = Header(default=""),
            x_gateway_function: str = Header(default=""),
        ) -> Any:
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

            return core_chat_handler(
                req=effective_req,
                request=request,
                authorization=_auth_or_personal_default(authorization),
                x_gateway_function=x_gateway_function,
            )

    app.include_router(gateway_router)
    app.include_router(create_admin_router(pipeline))

    @app.get("/v1/personal/status")
    def personal_status() -> Dict[str, Any]:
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
    def readable_policies(lang: str = Query(default="en")) -> Dict[str, Any]:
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
    def kb_list_documents() -> Dict[str, Any]:
        return {"documents": kb_store.list_documents(), "stats": kb_store.stats()}

    @app.delete("/v1/kb/documents/{doc_id}")
    def kb_delete_document(doc_id: str) -> Dict[str, Any]:
        deleted = kb_store.delete_document(doc_id)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Document not found: {doc_id}")
        return {"deleted": True, "doc_id": doc_id}

    @app.post("/v1/kb/crawl/path")
    def kb_crawl_path(
        req: CrawlPathRequest,
        authorization: str = Header(default=""),
    ) -> Dict[str, Any]:
        try:
            return local_crawler.crawl_path(
                target_path=req.path,
                authorization_header=_auth_or_personal_default(authorization),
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
    ) -> Dict[str, Any]:
        try:
            return web_crawler.crawl_url(
                start_url=req.url,
                authorization_header=_auth_or_personal_default(authorization),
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
    def kb_search(req: KbSearchRequest) -> Dict[str, Any]:
        hits = kb_store.search(req.query, top_k=req.top_k)
        return {"query": req.query, "count": len(hits), "hits": hits}

    @app.post("/v1/personal/companion/prepare")
    def companion_prepare(req: CompanionPrepareRequest) -> Dict[str, Any]:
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
    def companion_verify(req: CompanionVerifyRequest) -> Dict[str, Any]:
        return verify_web_response(response_text=req.response_text, pipeline=pipeline)

    @app.post("/v1/personal/feedback/prepare")
    def feedback_prepare(req: FeedbackPrepareRequest) -> Dict[str, Any]:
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

    @app.get("/v1/personal/setup-prompt")
    def get_setup_prompt() -> JSONResponse:
        prompt_file = Path(__file__).resolve().parents[2] / "AI_INSTALL_PROMPT.md"
        text = prompt_file.read_text(encoding="utf-8") if prompt_file.exists() else ""
        return JSONResponse({"filename": "AI_INSTALL_PROMPT.md", "content": text})

    return app


app = create_personal_app()
