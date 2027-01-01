"""Real-Time USD/THB Chargeback, % Saving, 5-Stage Lossless Optimizer & Bilingual Input Quality."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from thai_ai_gateway.optimizer.token_optimizer import (
    compact_whitespace,
    estimate_tokens,
    minify_embedded_json,
)
from thai_ai_gateway.quality.input_quality import clean_text, merge_input_quality_policy
from thai_ai_gateway.security.pii_engine import scan_and_protect_pii

from .config import PersonalSettings

DEFAULT_THB_PER_USD = 34.5

ALLOWED_OPTIMIZER_TOGGLES = (
    "semantic_cache_enabled",
    "minify_json",
    "compact_whitespace",
    "dedup_rag_chunks",
    "compress_history",
    "complexity_routing_enabled",
)

ALLOWED_INPUT_QUALITY_TOGGLES = (
    "enabled",
    "strip_html",
    "normalize_thai_typography",
    "repair_pdf_linebreaks",
    "normalize_thai_digits",
    "collapse_repeated_noise",
    "clean_rag_chunks",
)

_OPTIMIZER_STAGE_META: List[Dict[str, str]] = [
    {
        "stage": "Stage 1",
        "key": "semantic_cache_enabled",
        "title_en": "ACL-Scoped Semantic Cache",
        "title_th": "แคชความหมายแบบแยกสิทธิ์ (Semantic Cache)",
        "desc_en": "Reuses cached replies for near-identical low-temperature prompts (0 extra tokens & instant reply).",
        "desc_th": "นำคำตอบที่เคยถามคล้ายกันกลับมาใช้ทันที ประหยัดโทเคนเป็น 0 และตอบไวขึ้น",
    },
    {
        "stage": "Stage 2",
        "key": "minify_json",
        "title_en": "Lossless JSON Minification",
        "title_th": "บีบอัด JSON แบบไม่เสียข้อมูล",
        "desc_en": "Removes redundant spaces/newlines inside embedded JSON payloads losslessly.",
        "desc_th": "ตัดช่องว่างและการขึ้นบรรทัดใหม่ที่เกินจำเป็นใน JSON โดยข้อมูลครบถ้วน 100%",
    },
    {
        "stage": "Stage 2b",
        "key": "compact_whitespace",
        "title_en": "Whitespace Compaction",
        "title_th": "ย่อช่องว่างและบรรทัดซ้ำ",
        "desc_en": "Collapses excessive blank lines and trailing spaces while preserving meaning.",
        "desc_th": "ยุบบรรทัดว่างและช่องว่างส่วนเกินโดยไม่ทำให้ความหมายของข้อความเปลี่ยน",
    },
    {
        "stage": "Stage 3",
        "key": "dedup_rag_chunks",
        "title_en": "RAG Chunk Deduplication",
        "title_th": "ตัดท่อนเอกสาร RAG ที่ซ้ำกัน",
        "desc_en": "Removes overlapping or near-duplicate RAG excerpts before sending to the LLM.",
        "desc_th": "ตัดข้อความจากคลังความรู้ที่ซ้ำหรือทับซ้อนกันก่อนส่งให้โมเดล AI",
    },
    {
        "stage": "Stage 4",
        "key": "compress_history",
        "title_en": "Sliding-Window History Compression",
        "title_th": "บีบอัดประวัติแชทเก่า",
        "desc_en": "Keeps recent turns verbatim while summarizing stale older turns.",
        "desc_th": "เก็บข้อความล่าสุดไว้ครบถ้วน และย่อบทสนทนาเก่าเพื่อลดจำนวนโทเคน",
    },
    {
        "stage": "Stage 5",
        "key": "complexity_routing_enabled",
        "title_en": "Complexity-Aware Model Routing",
        "title_th": "เลือกโมเดลตามความซับซ้อนของคำถาม",
        "desc_en": "Routes simple queries to lower-cost fast models automatically.",
        "desc_th": "ส่งคำถามทั่วไปไปยังโมเดลที่เร็วและประหยัดค่าใช้จ่ายโดยอัตโนมัติ",
    },
]

_INPUT_QUALITY_META: List[Dict[str, str]] = [
    {
        "key": "enabled",
        "title_en": "Enable Bilingual Input Quality Engine",
        "title_th": "เปิดใช้งานตัวปรับปรุงคุณภาพข้อความไทย/อังกฤษ",
        "desc_en": "Master toggle for cleaning Thai + English inputs strictly after PDPA/security screening.",
        "desc_th": "สวิตช์หลักสำหรับจัดระเบียบข้อความไทย/อังกฤษ โดยทำงานหลังการตรวจคัดกรอง PDPA เสมอ",
    },
    {
        "key": "strip_html",
        "title_en": "Strip HTML / Script Tags",
        "title_th": "ลบแท็ก HTML / Script ส่วนเกิน",
        "desc_en": "Removes stray HTML markup and invisible script noise pasted from web pages.",
        "desc_th": "ล้างโค้ด HTML และสคริปต์ที่ไม่จำเป็นเมื่อคัดลอกข้อความมาจากหน้าเว็บ",
    },
    {
        "key": "normalize_thai_typography",
        "title_en": "Thai Typography Normalization (เเ → แ)",
        "title_th": "แก้ตัวอักษรภาษาไทยพิมพ์ซ้ำ (เเ → แ)",
        "desc_en": "Fixes double Sara E (เเ→แ), duplicate tone marks, and preserves Sara Am (U+0E33).",
        "desc_th": "แก้สระเอสองตัว (เเ→แ) วรรณยุกต์ซ้อน และคงรูปสระอำ (U+0E33) ให้ถูกต้อง",
    },
    {
        "key": "repair_pdf_linebreaks",
        "title_en": "Repair PDF Line-Wrap Breaks",
        "title_th": "ต่อบรรทัดที่ขาดจากการคัดลอก PDF",
        "desc_en": "Rejoins mid-sentence line breaks copied from PDF documents.",
        "desc_th": "เชื่อมประโยคที่ถูกตัดขึ้นบรรทัดใหม่ผิดตำแหน่งเมื่อนำมาจากไฟล์ PDF",
    },
    {
        "key": "collapse_repeated_noise",
        "title_en": "Collapse Repeated Noise (Preserves * PII Masks)",
        "title_th": "ลดเครื่องหมายซ้ำ (คงเครื่องหมาย * ปิดบัง PII)",
        "desc_en": "Reduces spammy repeated punctuation while keeping `*` redaction masks intact.",
        "desc_th": "ลดเครื่องหมายวรรคตอนที่พิมพ์ซ้ำจำนวนมาก โดยรักษาเครื่องหมาย * ของระบบปิดบัง PII ไว้",
    },
    {
        "key": "normalize_thai_digits",
        "title_en": "Convert Thai Digits (๐-๙ → 0-9)",
        "title_th": "แปลงเลขไทยเป็นเลขอารบิก (๐-๙ → 0-9)",
        "desc_en": "Optional conversion of Thai numerals to Arabic numerals.",
        "desc_th": "ตัวเลือกเสริมสำหรับแปลงตัวเลขไทยเป็นเลขอารบิกก่อนส่งประมวลผล",
    },
    {
        "key": "clean_rag_chunks",
        "title_en": "Clean Retrieved RAG Chunks",
        "title_th": "ทำความสะอาดข้อความจากคลังความรู้ (RAG)",
        "desc_en": "Applies the same Thai/EN hygiene rules to Local KB excerpts before prompt assembly.",
        "desc_th": "ใช้กฎปรับปรุงคุณภาพภาษาไทย/อังกฤษชุดเดียวกันกับข้อความที่ดึงจากคลังความรู้ส่วนตัว",
    },
]


def _validate_rate(value: Any) -> float:
    rate = float(value)
    if not (1.0 <= rate <= 1000.0):
        raise ValueError("thb_per_usd must be between 1.0 and 1000.0")
    return round(rate, 4)


def get_active_thb_per_usd(pipeline: Any, settings: PersonalSettings) -> tuple[float, bool]:
    """Return `(active_thb_per_usd, is_custom)`."""
    stored = pipeline.store.get_policy("personal_finops_policy") or {}
    raw = stored.get("thb_per_usd")
    if raw is not None:
        try:
            rate = _validate_rate(raw)
            return rate, abs(rate - settings.thb_per_usd) > 1e-6
        except (TypeError, ValueError):
            pass
    return float(settings.thb_per_usd), False


def _extract_input_quality_telemetry(pipeline: Any) -> Dict[str, Any]:
    logs = pipeline.store.query_traffic_logs(limit=500)
    scores: List[float] = []
    chars_saved = 0
    for row in logs:
        meta = row.get("metadata") or {}
        if not isinstance(meta, dict):
            continue
        iq = meta.get("input_quality")
        if isinstance(iq, dict):
            if iq.get("input_quality_score") is not None:
                try:
                    scores.append(float(iq["input_quality_score"]))
                except (TypeError, ValueError):
                    pass
            try:
                chars_saved += int(iq.get("chars_saved") or 0)
            except (TypeError, ValueError):
                pass
    avg_score = round(sum(scores) / len(scores), 4) if scores else 1.0
    return {
        "samples": len(scores),
        "avg_score": avg_score,
        "total_chars_saved": chars_saved,
    }


def _classify_billing_type(provider: str) -> str:
    low = (provider or "").lower()
    if "semantic cache" in low or "zero-llm hit" in low:
        return "cache_hit"
    if "(offline/demo)" in low or "(set " in low or "personal local demo" in low:
        return "simulated_demo"
    if "local ollama" in low or "antigravity hook" in low or "local guard" in low:
        return "local_free"
    return "cloud_billed"


def build_personal_finops_summary(pipeline: Any, settings: PersonalSettings) -> Dict[str, Any]:
    """Compute real-time USD & THB chargeback, % saving vs unoptimized baseline, and active toggles."""
    agg = pipeline.store.get_finops_aggregations()
    totals = agg.get("totals") or {}
    rate, is_custom = get_active_thb_per_usd(pipeline, settings)

    by_model = []
    real_cloud_cost_usd = 0.0
    for row in agg.get("by_model") or []:
        prov = str(row.get("provider") or "")
        billing_type = _classify_billing_type(prov)
        raw_usd = float(row.get("cost_usd") or 0.0)
        c_usd = 0.0 if billing_type != "cloud_billed" else round(raw_usd, 6)
        real_cloud_cost_usd += c_usd
        by_model.append(
            {
                "provider": prov,
                "model": str(row.get("model") or ""),
                "billing_type": billing_type,
                "requests": int(row.get("requests") or 0),
                "total_tokens": int(row.get("total_tokens") or 0),
                "cost_usd": c_usd,
                "cost_thb": round(c_usd * rate, 4),
            }
        )

    actual_cost_usd = round(real_cloud_cost_usd, 6)
    cost_saved_usd = round(float(totals.get("cost_saved_usd") or 0.0), 6)
    baseline_cost_usd = round(actual_cost_usd + cost_saved_usd, 6)

    actual_cost_thb = round(actual_cost_usd * rate, 4)
    cost_saved_thb = round(cost_saved_usd * rate, 4)
    baseline_cost_thb = round(baseline_cost_usd * rate, 4)
    cost_savings_pct = round((cost_saved_usd / baseline_cost_usd) * 100.0, 2) if baseline_cost_usd > 0 else 0.0

    actual_prompt_tokens = int(totals.get("prompt_tokens") or 0)
    completion_tokens = int(totals.get("completion_tokens") or 0)
    tokens_saved = int(totals.get("tokens_saved") or 0)
    baseline_prompt_tokens = actual_prompt_tokens + tokens_saved
    token_savings_pct = round((tokens_saved / baseline_prompt_tokens) * 100.0, 2) if baseline_prompt_tokens > 0 else 0.0

    cache_hits = int(totals.get("cache_hits") or 0)
    requests = int(totals.get("requests") or 0)
    cache_hit_rate_pct = round((cache_hits / requests) * 100.0, 2) if requests > 0 else 0.0

    opt_pol = dict(pipeline.store.get_policy("optimizer_policy") or {})
    iq_pol = merge_input_quality_policy(pipeline.store.get_policy("input_quality_policy"))
    iq_stats = _extract_input_quality_telemetry(pipeline)

    optimizer_stages = [
        {**meta, "enabled": bool(opt_pol.get(meta["key"], True))}
        for meta in _OPTIMIZER_STAGE_META
    ]
    input_quality_flags = [
        {**meta, "enabled": bool(iq_pol.get(meta["key"], False))}
        for meta in _INPUT_QUALITY_META
    ]

    return {
        "exchange_rate": {
            "thb_per_usd": rate,
            "default_thb_per_usd": float(settings.thb_per_usd),
            "is_custom": is_custom,
        },
        "chargeback": {
            "requests": requests,
            "actual_prompt_tokens": actual_prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": int(totals.get("total_tokens") or 0),
            "tokens_saved": tokens_saved,
            "baseline_prompt_tokens": baseline_prompt_tokens,
            "token_savings_pct": token_savings_pct,
            "actual_cost_usd": actual_cost_usd,
            "cost_saved_usd": cost_saved_usd,
            "baseline_cost_usd": baseline_cost_usd,
            "actual_cost_thb": actual_cost_thb,
            "cost_saved_thb": cost_saved_thb,
            "baseline_cost_thb": baseline_cost_thb,
            "cost_savings_pct": cost_savings_pct,
            "cache_hits": cache_hits,
            "cache_hit_rate_pct": cache_hit_rate_pct,
        },
        "by_model": by_model,
        "optimizer_stages": optimizer_stages,
        "input_quality": {
            "telemetry": iq_stats,
            "flags": input_quality_flags,
        },
        "optimizer_policy": opt_pol,
        "input_quality_policy": iq_pol,
    }


def update_personal_optimizer_settings(
    pipeline: Any,
    settings: PersonalSettings,
    *,
    optimizer_updates: Optional[Dict[str, bool]] = None,
    input_quality_updates: Optional[Dict[str, bool]] = None,
    thb_per_usd: Optional[float] = None,
    reset_exchange_rate: bool = False,
) -> Dict[str, Any]:
    """Safely update optimizer, input quality toggles, and/or THB/USD exchange rate."""
    if optimizer_updates:
        opt_pol = dict(pipeline.store.get_policy("optimizer_policy") or {})
        for key, val in optimizer_updates.items():
            if key not in ALLOWED_OPTIMIZER_TOGGLES:
                raise ValueError(f"Unsupported optimizer setting: {key}")
            opt_pol[key] = bool(val)
        pipeline.store.set_policy("optimizer_policy", opt_pol)

    if input_quality_updates:
        iq_pol = merge_input_quality_policy(pipeline.store.get_policy("input_quality_policy"))
        for key, val in input_quality_updates.items():
            if key not in ALLOWED_INPUT_QUALITY_TOGGLES:
                raise ValueError(f"Unsupported input quality setting: {key}")
            iq_pol[key] = bool(val)
        pipeline.store.set_policy("input_quality_policy", iq_pol)

    if reset_exchange_rate:
        pipeline.store.set_policy("personal_finops_policy", {"thb_per_usd": float(settings.thb_per_usd)})
    elif thb_per_usd is not None:
        validated = _validate_rate(thb_per_usd)
        pipeline.store.set_policy("personal_finops_policy", {"thb_per_usd": validated})

    return build_personal_finops_summary(pipeline, settings)


def preview_lossless_optimization(
    *,
    text: str,
    pipeline: Any,
    settings: PersonalSettings,
    model: str = "apac.amazon.nova-lite-v1:0",
) -> Dict[str, Any]:
    """Zero-cost dry-run showing PII-safe Bilingual Input Quality + Lossless Optimizer savings."""
    raw = (text or "").strip()
    if not raw:
        raise ValueError("Preview text cannot be empty")

    # Screen & mask PII FIRST so redaction masks are preserved and never echoed raw
    pii_policy = pipeline.store.get_policy("pii_policy")
    custom_pii = pipeline.store.list_custom_pii_rules(enabled_only=True)
    pii_res = scan_and_protect_pii(raw, pii_policy, custom_pii)
    before_safe = pii_res.transformed_text

    iq_pol = merge_input_quality_policy(pipeline.store.get_policy("input_quality_policy"))
    opt_pol = dict(pipeline.store.get_policy("optimizer_policy") or {})

    iq_out = clean_text(before_safe, iq_pol)
    work = str(iq_out.get("cleaned_text") or before_safe)
    ops: List[str] = list(iq_out.get("operations") or [])

    if opt_pol.get("minify_json", True):
        minified, changed = minify_embedded_json(work)
        if changed:
            work = minified
            ops.append("minify_json")
    if opt_pol.get("compact_whitespace", True):
        compacted, changed = compact_whitespace(work)
        if changed:
            work = compacted
            ops.append("compact_whitespace")

    tokens_before = estimate_tokens(before_safe)
    tokens_after = estimate_tokens(work)
    tokens_saved = max(0, tokens_before - tokens_after)
    token_savings_pct = round((tokens_saved / tokens_before) * 100.0, 2) if tokens_before > 0 else 0.0

    rate, _ = get_active_thb_per_usd(pipeline, settings)
    cost_before_usd, _ = pipeline.pricing.calculate_cost(model, tokens_before, 0)
    cost_after_usd, _ = pipeline.pricing.calculate_cost(model, tokens_after, 0)
    cost_saved_usd = max(0.0, cost_before_usd - cost_after_usd)
    cost_savings_pct = round((cost_saved_usd / cost_before_usd) * 100.0, 2) if cost_before_usd > 0 else 0.0

    return {
        "model": model,
        "thb_per_usd": rate,
        "pii_masked_count": sum(int(f.count) for f in pii_res.findings),
        "before_text": before_safe,
        "after_text": work,
        "operations_applied": ops,
        "input_quality_score": float(iq_out.get("input_quality_score", 1.0)),
        "chars_before": len(before_safe),
        "chars_after": len(work),
        "tokens_before": tokens_before,
        "tokens_after": tokens_after,
        "tokens_saved": tokens_saved,
        "token_savings_pct": token_savings_pct,
        "cost_before_usd": round(cost_before_usd, 6),
        "cost_after_usd": round(cost_after_usd, 6),
        "cost_saved_usd": round(cost_saved_usd, 6),
        "cost_before_thb": round(cost_before_usd * rate, 4),
        "cost_after_thb": round(cost_after_usd * rate, 4),
        "cost_saved_thb": round(cost_saved_usd * rate, 4),
        "cost_savings_pct": cost_savings_pct,
    }
