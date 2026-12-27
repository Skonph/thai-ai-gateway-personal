"""Safe Companion Mode for web/mobile-only AI subscriptions (e.g., True AI Hub Personal).

True AI Hub Personal currently offers THB web/mobile packages without public API keys.
Safe Companion Mode lets users:
  1. Attach grounded [1]..[K] excerpts from their Local Knowledge Base.
  2. Automatically scrub Thai PDPA PII and screen against policy-v1.0.0 & Thai law.
  3. Copy a safe, ready-to-paste prompt directly into True AI Hub (and optionally verify the reply).
"""

from __future__ import annotations

from typing import Any, Dict, List

from thai_ai_gateway.security.injection_guard import check_injection_and_blacklist
from thai_ai_gateway.security.pii_engine import scan_and_protect_pii
from thai_ai_gateway.security.thai_compliance import screen_thai_compliance

from .config import PersonalSettings
from .rag.kb_store import LocalKBStore

_TARGET_URLS = {
    "true_ai_hub": "https://trueaihub.ai/packages/personal",
    "chatgpt_web": "https://chatgpt.com",
    "claude_web": "https://claude.ai",
    "gemini_web": "https://gemini.google.com",
}


def prepare_safe_web_prompt(
    *,
    prompt: str,
    kb_store: LocalKBStore,
    pipeline: Any,
    settings: PersonalSettings,
    use_local_rag: bool = True,
    top_k: int = 4,
    target_app: str = "true_ai_hub",
) -> Dict[str, Any]:
    """Scrub PII, enforce policy-v1.0.0, and optionally attach Local RAG citations."""
    raw_prompt = (prompt or "").strip()
    if not raw_prompt:
        raise ValueError("Prompt cannot be empty")

    pii_policy = pipeline.store.get_policy("pii_policy")
    compliance_policy = pipeline.store.get_policy("compliance_policy")
    threat_packs_policy = pipeline.store.get_policy("threat_packs_policy")
    custom_pii = pipeline.store.list_custom_pii_rules(enabled_only=True)
    custom_bl = pipeline.store.list_custom_blacklist_rules(enabled_only=True)

    citations: List[Dict[str, Any]] = []
    rag_block = ""
    if use_local_rag:
        hits = kb_store.search(raw_prompt, top_k=top_k)
        if hits:
            rag_block = kb_store.format_rag_context(hits)
            citations = [
                {
                    "index": i,
                    "title": h.get("title", ""),
                    "source_uri": h.get("source_uri", ""),
                    "score": h.get("score", 0.0),
                }
                for i, h in enumerate(hits, start=1)
            ]

    combined = f"{rag_block}\n\nUser Question:\n{raw_prompt}" if rag_block else raw_prompt

    # Screen compliance + injection + policy-v1.0.0
    block_reasons: List[str] = []
    inj = check_injection_and_blacklist(combined, compliance_policy, custom_blacklist=custom_bl)
    if inj.blocked:
        block_reasons.extend(
            str(r.get("rule") or r.get("name") or "PROMPT_INJECTION") for r in inj.matched_rules
        )
    law = screen_thai_compliance(raw_prompt, compliance_policy)
    if law.blocked:
        block_reasons.extend(law.details or list(law.statutes_triggered))
    tp = pipeline.threat_packs.screen(combined, threat_packs_policy)
    if tp.blocked:
        block_reasons.extend(tp.block_reasons or list(tp.statutes_triggered))

    pii_res = scan_and_protect_pii(combined, pii_policy, custom_pii)
    if pii_res.blocked:
        block_reasons.extend(list(pii_res.block_reasons))

    pii_masked_count = sum(int(f.count) for f in pii_res.findings)
    target_key = (target_app or "true_ai_hub").strip().lower()
    target_url = settings.true_ai_hub_web_url if target_key == "true_ai_hub" else _TARGET_URLS.get(target_key, settings.true_ai_hub_web_url)

    blocked = bool(block_reasons)
    return {
        "target_app": target_key,
        "target_url": target_url,
        "blocked": blocked,
        "block_reasons": block_reasons,
        "safe_prompt": "" if blocked else pii_res.transformed_text,
        "pii_masked_count": pii_masked_count,
        "pii_findings": [
            {"category": f.category, "action": f.action, "count": f.count} for f in pii_res.findings
        ],
        "citations": citations,
    }


def verify_web_response(
    *,
    response_text: str,
    pipeline: Any,
) -> Dict[str, Any]:
    """Check a response pasted back from a web AI app for accidental PII or policy issues."""
    text = (response_text or "").strip()
    if not text:
        return {"safe": True, "pii_findings": [], "policy_warnings": [], "sanitized_text": ""}

    pii_policy = pipeline.store.get_policy("pii_policy")
    compliance_policy = pipeline.store.get_policy("compliance_policy")
    threat_packs_policy = pipeline.store.get_policy("threat_packs_policy")
    custom_pii = pipeline.store.list_custom_pii_rules(enabled_only=True)

    pii_res = scan_and_protect_pii(text, pii_policy, custom_pii)
    law = screen_thai_compliance(text, compliance_policy)
    tp = pipeline.threat_packs.screen(text, threat_packs_policy)

    warnings: List[str] = []
    if law.blocked:
        warnings.extend(law.details or list(law.statutes_triggered))
    if tp.blocked:
        warnings.extend(tp.block_reasons or list(tp.statutes_triggered))
    if pii_res.blocked:
        warnings.extend(list(pii_res.block_reasons))

    return {
        "safe": not warnings and not pii_res.blocked,
        "pii_findings": [
            {"category": f.category, "action": f.action, "count": f.count} for f in pii_res.findings
        ],
        "policy_warnings": warnings,
        "sanitized_text": pii_res.transformed_text,
    }
