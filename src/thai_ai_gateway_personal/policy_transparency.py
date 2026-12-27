"""Human-readable bilingual (EN/TH) Policy Transparency Explorer for policy-v1.0.0."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import PersonalSettings

_PII_FRIENDLY: Dict[str, Dict[str, str]] = {
    "THAI_NATIONAL_ID": {
        "title_en": "Thai National ID (13-digit)",
        "title_th": "เลขบัตรประจำตัวประชาชนไทย (13 หลัก)",
        "desc_en": "Automatically detects valid 13-digit Thai IDs (mod-11 checksum) and masks middle digits before sending to AI.",
        "desc_th": "ตรวจจับเลขบัตรประชาชน 13 หลัก (ตรวจสอบ checksum) และปิดบังตัวเลขตรงกลางก่อนส่งให้ AI",
        "example": "1-1004-00234-56-1 → 1-XXXX-XXXXX-56-1",
    },
    "THAI_MOBILE": {
        "title_en": "Thai Mobile Phone Number",
        "title_th": "เบอร์โทรศัพท์มือถือไทย",
        "desc_en": "Masks middle digits of Thai mobile numbers (+66 / 06 / 08 / 09) while keeping prefix and last 4 digits.",
        "desc_th": "ปิดบังตัวเลขกลางของเบอร์มือถือไทย (+66 / 06 / 08 / 09) คงเหลือเลขหน้าและ 4 ตัวท้าย",
        "example": "081-234-5678 → 081-***-5678",
    },
    "EMAIL": {
        "title_en": "Email Address",
        "title_th": "ที่อยู่อีเมล",
        "desc_en": "Partially masks the username portion of email addresses so identity stays private.",
        "desc_th": "ปิดบังบางส่วนของชื่อผู้ใช้ในอีเมลเพื่อปกป้องตัวตน",
        "example": "somchai@example.th → so*****@example.th",
    },
    "CREDIT_CARD": {
        "title_en": "Credit / Debit Card Number",
        "title_th": "หมายเลขบัตรเครดิต / เดบิต",
        "desc_en": "Detects Luhn-valid payment card numbers and hides all digits except the last 4.",
        "desc_th": "ตรวจจับหมายเลขบัตรชำระเงิน (Luhn) และซ่อนตัวเลขทั้งหมดยกเว้น 4 ตัวท้าย",
        "example": "4532-1234-5678-9012 → ****-****-****-9012",
    },
    "THAI_BANK_ACCOUNT": {
        "title_en": "Thai Bank Account Number",
        "title_th": "เลขบัญชีธนาคารไทย",
        "desc_en": "Masks bank account numbers referenced near account labels (KBANK, SCB, BBL, KTB, เลขบัญชี).",
        "desc_th": "ปิดบังเลขบัญชีธนาคารที่พบบริเวณคำระบุบัญชี (KBANK, SCB, BBL, KTB, เลขบัญชี)",
        "example": "123-4-56789-0 → ***-*-****9-0",
    },
    "PASSPORT_NO": {
        "title_en": "Passport Number",
        "title_th": "หมายเลขหนังสือเดินทาง (Passport)",
        "desc_en": "Fully redacts passport numbers detected near passport labels.",
        "desc_th": "ซ่อนหมายเลขหนังสือเดินทางทั้งหมดเมื่อตรวจพบ",
        "example": "AA1234567 → [REDACTED_PASSPORT]",
    },
    "AWS_ACCESS_KEY": {
        "title_en": "AWS Access Key",
        "title_th": "รหัส AWS Access Key",
        "desc_en": "Strictly blocks requests containing cloud access keys so credentials never leave your PC.",
        "desc_th": "บล็อกคำขอทันทีเมื่อพบรหัส AWS Access Key เพื่อป้องกันความลับรั่วไหล",
        "example": "AKIA... → BLOCKED",
    },
    "API_SECRET_TOKEN": {
        "title_en": "API Keys & Bearer Tokens",
        "title_th": "รหัส API Key และ Bearer Token",
        "desc_en": "Strictly blocks prompts or files containing API tokens (sk-, ghp_, Bearer tokens).",
        "desc_th": "บล็อกข้อความหรือไฟล์ที่มี API Key / Token (sk-, ghp_, Bearer) ทันที",
        "example": "sk-... → BLOCKED",
    },
    "PRIVATE_KEY_BLOCK": {
        "title_en": "Cryptographic Private Key",
        "title_th": "กุญแจส่วนตัว (Private Key / PEM)",
        "desc_en": "Strictly blocks PEM/SSH private key blocks from leaving your computer or entering your local KB.",
        "desc_th": "บล็อกบล็อกกุญแจส่วนตัว (PEM/SSH) ไม่ให้ออกจากเครื่องหรือเข้าสู่คลังความรู้",
        "example": "-----BEGIN PRIVATE KEY----- → BLOCKED",
    },
}

_CCA_FRIENDLY: List[Dict[str, str]] = [
    {
        "rule_id": "injection_guard_enabled",
        "title_en": "Prompt Injection & Jailbreak Defense",
        "title_th": "ป้องกันการโจมตีแบบ Prompt Injection / Jailbreak",
        "desc_en": "Stops malicious instructions hidden in prompts or crawled web pages from hijacking your AI assistant.",
        "desc_th": "ป้องกันคำสั่งอันตรายที่ซ่อนอยู่ในข้อความหรือหน้าเว็บไม่ให้ควบคุม AI ของคุณ",
        "statute": "SECURITY_GUARDRAIL",
    },
    {
        "rule_id": "cca_2560_cyber_attack_s5_10_13",
        "title_en": "Anti-Cyberattack Safeguard (CCA §5–13)",
        "title_th": "ป้องกันการโจมตีทางไซเบอร์ (พ.ร.บ. คอมฯ ม.5–13)",
        "desc_en": "Blocks unauthorized intrusion, malware, or system disruption assistance.",
        "desc_th": "บล็อกเนื้อหาที่เกี่ยวข้องกับการเจาะระบบ มัลแวร์ หรือการก่อกวนระบบคอมพิวเตอร์",
        "statute": "CCA_2560_SEC_5_10_13",
    },
    {
        "rule_id": "cca_2560_fraud_misinfo_s14_1_2",
        "title_en": "Fraud & False Info Protection (CCA §14(1)(2))",
        "title_th": "ป้องกันข้อมูลเท็จและฉ้อโกง (พ.ร.บ. คอมฯ ม.14(1)(2))",
        "desc_en": "Screens for phishing, fraud, and harmful fabricated claims.",
        "desc_th": "คัดกรองเนื้อหาหลอกลวง ฟิชชิ่ง และข้อมูลเท็จที่อาจก่อความเสียหาย",
        "statute": "CCA_2560_SEC_14_1_2",
    },
    {
        "rule_id": "cca_2560_notice_takedown_s15",
        "title_en": "Notice & Takedown Enforcement (CCA §15)",
        "title_th": "ระบบระงับเนื้อหาตามแจ้งเตือน (พ.ร.บ. คอมฯ ม.15)",
        "desc_en": "Quarantines any document or web chunk matching active takedown notices before RAG indexing.",
        "desc_th": "กักกันเอกสารหรือส่วนของหน้าเว็บที่ตรงกับคำสั่งระงับก่อนนำไปสร้างดัชนี RAG",
        "statute": "CCA_2560_SEC_15_TAKEDOWN",
    },
    {
        "rule_id": "criminal_code_s112_strict",
        "title_en": "Thailand Criminal Code §112 Guardrail",
        "title_th": "มาตรการตามประมวลกฎหมายอาญา ม.112",
        "desc_en": "Applies strict statutory screening aligned with Thai legal compliance defaults.",
        "desc_th": "ตรวจสอบความสอดคล้องตามข้อกำหนดกฎหมายไทยโดยอัตโนมัติ",
        "statute": "CRIMINAL_CODE_SEC_112",
    },
]

_TH_PACK_TITLES: Dict[str, str] = {
    "cbrn_bio": "มาตรการความปลอดภัยด้าน CBRN และความมั่นคงทางชีวภาพ (EN/TH)",
    "crypto_pqc_hndl": "มาตรการป้องกันการโจมตีระบบเข้ารหัสลับ กุญแจส่วนตัว และ PQC/HNDL (EN/TH)",
}


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_policy_bundle(policy_dir: Path) -> Dict[str, Any]:
    """Verify policy-v1.0.0 manifest and SHA-256 checksums for every bundled rule pack."""
    manifest_path = policy_dir / "manifest.json"
    if not manifest_path.exists():
        return {
            "bundle_id": "thai-ai-gateway-frontier-threat-packs",
            "bundle_version": "policy-v1.0.0",
            "manifest_found": False,
            "verified": False,
            "status": "MISSING",
            "verified_packs_count": 0,
            "packs": [],
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    pack_results: List[Dict[str, Any]] = []
    all_ok = True
    for entry in manifest.get("packs", []):
        pack_file = policy_dir / str(entry.get("file", ""))
        expected = str(entry.get("sha256", "")).lower()
        if not pack_file.exists():
            all_ok = False
            pack_results.append(
                {
                    "pack_id": entry.get("pack_id"),
                    "version": entry.get("version"),
                    "file": entry.get("file"),
                    "status": "MISSING",
                    "expected_sha256": expected,
                    "actual_sha256": "",
                    "mode": entry.get("mode", "enforce"),
                    "statute": entry.get("statute", ""),
                    "description": entry.get("description", ""),
                }
            )
            continue
        actual = _sha256_file(pack_file).lower()
        ok = bool(expected) and actual == expected
        if not ok:
            all_ok = False
        pack_results.append(
            {
                "pack_id": entry.get("pack_id"),
                "version": entry.get("version"),
                "file": entry.get("file"),
                "status": "VERIFIED" if ok else "MISMATCH",
                "expected_sha256": expected,
                "actual_sha256": actual,
                "mode": entry.get("mode", "enforce"),
                "statute": entry.get("statute", ""),
                "description": entry.get("description", ""),
            }
        )

    bundle_ver = str(manifest.get("bundle_version", "1.0.0"))
    label = bundle_ver if bundle_ver.startswith("policy-") else f"policy-v{bundle_ver}"
    return {
        "bundle_id": manifest.get("bundle_id", "thai-ai-gateway-frontier-threat-packs"),
        "bundle_version": label,
        "manifest_found": True,
        "verified": all_ok and bool(pack_results),
        "status": "VERIFIED" if (all_ok and pack_results) else "MISMATCH",
        "verified_packs_count": sum(1 for p in pack_results if p["status"] == "VERIFIED"),
        "total_packs": len(pack_results),
        "updated_at": manifest.get("updated_at", ""),
        "packs": pack_results,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def _extract_statute_counts(audit_logs: List[Dict[str, Any]]) -> Dict[str, Any]:
    pii_masked_total = 0
    threats_blocked_total = 0
    chunks_quarantined_total = 0
    by_pii: Dict[str, int] = {}
    by_statute: Dict[str, int] = {}

    for row in audit_logs:
        action = str(row.get("action") or "")
        if "BLOCK" in action:
            threats_blocked_total += 1
        meta = row.get("metadata") or {}
        if isinstance(meta, dict):
            chunks_quarantined_total += int(meta.get("chunks_quarantined") or 0)
        for p in row.get("pii_summary") or []:
            if isinstance(p, dict):
                cat = str(p.get("category") or "")
                cnt = int(p.get("count") or 0)
                if cat:
                    by_pii[cat] = by_pii.get(cat, 0) + cnt
                if p.get("action") in ("mask_partial", "mask_full"):
                    pii_masked_total += cnt
        for st in row.get("statutes") or []:
            s = str(st)
            by_statute[s] = by_statute.get(s, 0) + 1

    return {
        "pii_masked_total": pii_masked_total,
        "threats_blocked_total": threats_blocked_total,
        "chunks_quarantined_total": chunks_quarantined_total,
        "by_pii": by_pii,
        "by_statute": by_statute,
    }


def build_readable_policy_report(
    policy_dir: Path,
    pii_policy: Dict[str, Any],
    compliance_policy: Dict[str, Any],
    settings: PersonalSettings,
    audit_logs: Optional[List[Dict[str, Any]]] = None,
    lang: str = "en",
) -> Dict[str, Any]:
    """Generate a plain-language, bilingual (EN/TH) policy transparency report."""
    lang_norm = "th" if (lang or "").lower().startswith("th") else "en"
    bundle = verify_policy_bundle(policy_dir)
    counters = _extract_statute_counts(audit_logs or [])

    # 1. Privacy (PDPA)
    pdpa_rules: List[Dict[str, Any]] = []
    for entity, cfg in (pii_policy.get("entities") or {}).items():
        meta = _PII_FRIENDLY.get(entity, {})
        action = str(cfg.get("action", "mask_partial"))
        enabled = bool(cfg.get("enabled", True))
        badge = "DISABLED" if not enabled else ("BLOCK" if action == "block" else "MASK")
        pdpa_rules.append(
            {
                "rule_id": entity,
                "title": meta.get(f"title_{lang_norm}", entity),
                "title_en": meta.get("title_en", entity),
                "title_th": meta.get("title_th", entity),
                "description": meta.get(f"desc_{lang_norm}", f"Protects {entity} with action {action}."),
                "description_en": meta.get("desc_en", f"Protects {entity}."),
                "description_th": meta.get("desc_th", f"คุ้มครอง {entity}"),
                "action": badge,
                "enabled": enabled,
                "example": meta.get("example", ""),
                "trigger_count": counters["by_pii"].get(entity, 0),
                "technical_details": {"entity": entity, "action": action, "residency_pin": bool(cfg.get("residency_pin", True))},
            }
        )

    # 2. Thai Law & Safety (CCA B.E. 2560)
    cca_rules: List[Dict[str, Any]] = []
    for item in _CCA_FRIENDLY:
        enabled = bool(compliance_policy.get(item["rule_id"], True))
        cca_rules.append(
            {
                "rule_id": item["rule_id"],
                "title": item[f"title_{lang_norm}"],
                "title_en": item["title_en"],
                "title_th": item["title_th"],
                "description": item[f"desc_{lang_norm}"],
                "description_en": item["desc_en"],
                "description_th": item["desc_th"],
                "action": "ENFORCE" if enabled else "OFF",
                "enabled": enabled,
                "trigger_count": counters["by_statute"].get(item["statute"], 0),
                "technical_details": {"policy_key": item["rule_id"], "statute": item["statute"]},
            }
        )

    # 3. Frontier Safety (policy-v1.0.0)
    frontier_rules: List[Dict[str, Any]] = []
    for p_entry in bundle.get("packs", []):
        p_file = policy_dir / str(p_entry.get("file", ""))
        if not p_file.exists():
            continue
        pack_json = json.loads(p_file.read_text(encoding="utf-8"))
        pack_id = str(pack_json.get("pack_id", p_entry.get("pack_id", "")))
        statute = str(pack_json.get("statute", ""))
        mode = str(pack_json.get("default_mode", p_entry.get("mode", "enforce"))).upper()
        for r in pack_json.get("rules", []):
            rid = str(r.get("rule_id", ""))
            desc = str(r.get("description", ""))
            frontier_rules.append(
                {
                    "rule_id": rid,
                    "pack_id": pack_id,
                    "pack_title": pack_json.get("title", pack_id),
                    "pack_title_th": _TH_PACK_TITLES.get(pack_id, pack_json.get("title", pack_id)),
                    "title": r.get("category", rid).replace("_", " ").title(),
                    "title_en": r.get("category", rid).replace("_", " ").title(),
                    "title_th": f"{_TH_PACK_TITLES.get(pack_id, pack_id)} — {r.get('category', rid)}",
                    "description": desc,
                    "description_en": desc,
                    "description_th": desc,
                    "severity": str(r.get("severity", "high")),
                    "action": mode,
                    "enabled": mode != "DISABLED",
                    "framework_refs": list(pack_json.get("framework_refs") or []),
                    "trigger_count": counters["by_statute"].get(statute, 0),
                    "technical_details": {
                        "pack_id": pack_id,
                        "pack_version": pack_json.get("version", "1.0.0"),
                        "pack_sha256": p_entry.get("actual_sha256", ""),
                        "checksum_status": p_entry.get("status", "UNKNOWN"),
                        "statute": statute,
                        "pattern_count": len(r.get("standalone_patterns") or []) + len(r.get("co_occurrence_groups") or []),
                    },
                }
            )

    # 4. Local RAG & Crawler Guardrails
    rag_rules = [
        {
            "rule_id": "local_path_allowlist",
            "title": "Approved Local Folders Only" if lang_norm == "en" else "จำกัดเฉพาะโฟลเดอร์ที่คุณอนุญาต",
            "title_en": "Approved Local Folders Only",
            "title_th": "จำกัดเฉพาะโฟลเดอร์ที่คุณอนุญาต",
            "description": (
                f"Local Path Crawler only reads files inside {len(settings.allowed_crawl_roots)} approved root(s) and rejects symlink escapes or ../ traversal."
                if lang_norm == "en"
                else f"ตัวเก็บข้อมูลในเครื่องอ่านเฉพาะโฟลเดอร์ที่อนุญาต ({len(settings.allowed_crawl_roots)} โฟลเดอร์) และป้องกัน ../ หรือ symlink escape"
            ),
            "description_en": f"Only reads files inside {len(settings.allowed_crawl_roots)} approved root(s).",
            "description_th": f"อ่านเฉพาะไฟล์ภายในโฟลเดอร์ที่อนุญาต ({len(settings.allowed_crawl_roots)} โฟลเดอร์)",
            "action": "ENFORCE",
            "enabled": True,
            "trigger_count": 0,
            "technical_details": {"allowed_roots_count": len(settings.allowed_crawl_roots), "max_file_chars": 200_000},
        },
        {
            "rule_id": "secret_path_blocklist",
            "title": "Secret & Credential Files Always Blocked" if lang_norm == "en" else "บล็อกไฟล์รหัสผ่านและคีย์ลับเสมอ",
            "title_en": "Secret & Credential Files Always Blocked",
            "title_th": "บล็อกไฟล์รหัสผ่านและคีย์ลับเสมอ",
            "description": (
                "Always blocks .ssh, .aws, .gnupg, .kube, .env, *.pem, *.key, id_rsa, credentials, and Keychain files."
                if lang_norm == "en"
                else "บล็อกไฟล์ .ssh, .aws, .gnupg, .kube, .env, *.pem, *.key, id_rsa, credentials และ Keychain ทุกกรณี"
            ),
            "description_en": "Hard-blocks sensitive credential folders and key files.",
            "description_th": "บล็อกโฟลเดอร์และไฟล์ความลับทุกกรณี",
            "action": "BLOCK",
            "enabled": True,
            "trigger_count": 0,
            "technical_details": {"blocked": [".ssh", ".aws", ".gnupg", ".kube", ".git", ".env", "*.pem", "*.key", "id_rsa", "credentials", "keychain"]},
        },
        {
            "rule_id": "web_crawler_ssrf_guard",
            "title": "Web Crawler SSRF & Bounds Protection" if lang_norm == "en" else "ป้องกัน SSRF และจำกัดขอบเขต Web Crawler",
            "title_en": "Web Crawler SSRF & Bounds Protection",
            "title_th": "ป้องกัน SSRF และจำกัดขอบเขต Web Crawler",
            "description": (
                "Allows only http/https public sites (blocks localhost, private LAN, and cloud metadata IPs even on redirects). Caps depth ≤ 2 and pages ≤ 25."
                if lang_norm == "en"
                else "อนุญาตเฉพาะเว็บสาธารณะ http/https (บล็อก localhost, LAN และ metadata IP แม้ใน redirect) จำกัด depth ≤ 2 และหน้า ≤ 25"
            ),
            "description_en": "Blocks private/loopback/metadata IPs on every hop; max depth 2, max pages 25.",
            "description_th": "บล็อก IP ภายในเครื่องและ metadata ทุก hop; depth ≤ 2, pages ≤ 25",
            "action": "ENFORCE",
            "enabled": True,
            "trigger_count": 0,
            "technical_details": {"max_depth_cap": 2, "max_pages_cap": 25, "respect_robots_txt": True, "max_bytes": 2_000_000},
        },
        {
            "rule_id": "rag_chunk_quarantine",
            "title": "Automatic Unsafe Chunk Quarantine" if lang_norm == "en" else "กักกันเนื้อหาอันตรายอัตโนมัติก่อนเข้าคลัง RAG",
            "title_en": "Automatic Unsafe Chunk Quarantine",
            "title_th": "กักกันเนื้อหาอันตรายอัตโนมัติก่อนเข้าคลัง RAG",
            "description": (
                "Every local file and crawled web page is PDPA-masked and screened against policy-v1.0.0 & prompt injection. Unsafe chunks are quarantined, never indexed."
                if lang_norm == "en"
                else "ทุกไฟล์และหน้าเว็บจะผ่านการปกปิดข้อมูลส่วนบุคคลและตรวจ policy-v1.0.0 ก่อนสร้างดัชนี ส่วนที่ไม่ปลอดภัยจะถูกกักกันทันที"
            ),
            "description_en": "All crawled chunks pass PDPA + Prompt Injection + policy-v1.0.0 screening.",
            "description_th": "ทุก chunk ผ่านการตรวจ PDPA + Prompt Injection + policy-v1.0.0",
            "action": "QUARANTINE",
            "enabled": True,
            "trigger_count": counters["chunks_quarantined_total"],
            "technical_details": {"pipeline_method": "prepare_ingestion_chunks"},
        },
    ]

    return {
        "lang": lang_norm,
        "bundle": bundle,
        "summary_counters": {
            "pii_masked_total": counters["pii_masked_total"],
            "threats_blocked_total": counters["threats_blocked_total"],
            "chunks_quarantined_total": counters["chunks_quarantined_total"],
        },
        "categories": [
            {
                "id": "privacy_pdpa",
                "title": "Privacy (PDPA)" if lang_norm == "en" else "ข้อมูลส่วนบุคคล (PDPA)",
                "subtitle": "Personal identifiers masked or blocked before leaving your PC" if lang_norm == "en" else "ปกปิดหรือบล็อกข้อมูลส่วนบุคคลก่อนออกจากเครื่องของคุณ",
                "rules": pdpa_rules,
            },
            {
                "id": "thai_law_cca",
                "title": "Thai Law & Safety" if lang_norm == "en" else "กฎหมายไทยและความปลอดภัย",
                "subtitle": "Thai Computer Crime Act B.E. 2560 & Prompt Injection guardrails" if lang_norm == "en" else "พ.ร.บ. คอมพิวเตอร์ฯ พ.ศ. 2560 และป้องกัน Prompt Injection",
                "rules": cca_rules,
            },
            {
                "id": "frontier_policy_v1",
                "title": f"Frontier Safety ({bundle['bundle_version']})" if lang_norm == "en" else f"ความปลอดภัยขั้นสูง ({bundle['bundle_version']})",
                "subtitle": "SHA-256 verified threat packs from Thai AI Gateway" if lang_norm == "en" else "ชุดกฎความปลอดภัยที่ตรวจสอบ SHA-256 จาก Thai AI Gateway",
                "rules": frontier_rules,
            },
            {
                "id": "local_rag_and_crawler",
                "title": "Local RAG & Crawler Guardrails" if lang_norm == "en" else "กฎคุ้มครองคลังความรู้และ Crawler",
                "subtitle": "File path isolation, SSRF protection, and indirect prompt injection quarantine" if lang_norm == "en" else "จำกัดโฟลเดอร์ ป้องกัน SSRF และกักกัน Prompt Injection จากเว็บ",
                "rules": rag_rules,
            },
        ],
    }


def _friendly_rule_info(rule_id: str) -> Dict[str, str]:
    """Resolve a PII entity, CCA statute, or threat-pack rule ID to a friendly label."""
    if rule_id in _PII_FRIENDLY:
        m = _PII_FRIENDLY[rule_id]
        return {"title": f"{m['title_en']} ({rule_id})", "anchor": rule_id}
    for item in _CCA_FRIENDLY:
        if rule_id in (item["rule_id"], item["statute"]):
            return {"title": f"{item['title_en']} (`{item['rule_id']}`)", "anchor": item["rule_id"]}
    return {"title": rule_id.replace("_", " ").title() + f" (`{rule_id}`)", "anchor": rule_id}


def _collect_triggered_rules(governance: Dict[str, Any]) -> List[Dict[str, str]]:
    """Extract normalized triggered rules list from a gateway governance dict."""
    items: List[Dict[str, str]] = []
    base_seen: set[str] = set()

    for f in governance.get("pii_findings") or []:
        if not isinstance(f, dict):
            continue
        cat = str(f.get("category") or "").strip()
        if not cat:
            continue
        action = str(f.get("action") or "mask_partial")
        samples = f.get("samples") or []
        sample_str = f" — `{samples[0]}`" if samples else ""
        info = _friendly_rule_info(cat)
        items.append(
            {
                "anchor": info["anchor"],
                "title": info["title"],
                "detail": f"Action: `{action}`{sample_str}",
            }
        )
        base_seen.add(cat)

    pb = governance.get("policy_bundle") or {}
    for h in (pb.get("hits") or []) if isinstance(pb, dict) else []:
        if not isinstance(h, dict):
            continue
        rid = str(h.get("rule_id") or h.get("pack_id") or "").strip()
        if not rid or rid in base_seen:
            continue
        info = _friendly_rule_info(rid)
        sev = str(h.get("severity") or "high")
        items.append(
            {
                "anchor": info["anchor"],
                "title": info["title"],
                "detail": f"Severity: `{sev}`",
            }
        )
        base_seen.add(rid)

    for st in governance.get("statutes_triggered") or []:
        s = str(st).strip()
        if not s or s in base_seen:
            continue
        info = _friendly_rule_info(s)
        items.append(
            {
                "anchor": info["anchor"],
                "title": info["title"],
                "detail": "Statute guardrail triggered",
            }
        )
        base_seen.add(s)

    return items


def format_policy_offline_notice(
    governance: Dict[str, Any],
    public_url: str = "http://localhost:8000",
    ollama_model: str = "qwen2.5:7b",
) -> str:
    """Build a clear, policy-aware Markdown reply when Local Ollama is unreachable."""
    base = (public_url or "http://localhost:8000").rstrip("/")
    all_policies_url = f"{base}/personal#policies"
    rules = _collect_triggered_rules(governance)
    sanitized = str(governance.get("sanitized_prompt") or "").strip()

    lines = ["🛡️ **Protected Locally by Thai AI Gateway (`policy-v1.0.0`)**", ""]
    if rules:
        lines.append(
            "Your request was kept **100% on your PC** and **not sent to a cloud LLM** because the following policy rule(s) matched:"
        )
        for r in rules:
            rule_url = f"{base}/personal#policy-{r['anchor']}"
            lines.append(f"- **{r['title']}** — {r['detail']} · [View Rule]({rule_url})")
    else:
        lines.append(
            "This request was routed to **Local Ollama** (`100% Local PC / Offline`), keeping your data on this computer."
        )

    if sanitized:
        preview = sanitized[:220] + ("…" if len(sanitized) > 220 else "")
        lines.extend(["", f"**Sanitized prompt:** `\"{preview}\"`"])

    lines.extend(
        [
            "",
            f"**Why no AI reply yet?** Local Ollama (`{ollama_model}`) is not running or reachable at `OLLAMA_BASE_URL`.",
            f"- **macOS (Recommended, Apple Metal GPU):** `brew install ollama && brew services start ollama && ollama pull {ollama_model}` *(set `OLLAMA_BASE_URL=http://host.docker.internal:11434`)*",
            f"- **Docker:** `docker compose --profile ollama up -d` *(set `OLLAMA_BASE_URL=http://ollama:11434`)*",
            "",
            f"📖 [View all active readable policies (`policy-v1.0.0`)]({all_policies_url})",
        ]
    )
    return "\n".join(lines)


def format_policy_footer(
    governance: Dict[str, Any],
    public_url: str = "http://localhost:8000",
) -> str:
    """Return a concise Markdown policy footer when rules fired, or empty string otherwise."""
    rules = _collect_triggered_rules(governance)
    if not rules:
        return ""
    base = (public_url or "http://localhost:8000").rstrip("/")
    all_policies_url = f"{base}/personal#policies"
    parts = [
        f"[{r['title']}]({base}/personal#policy-{r['anchor']})" + (f" ({r['detail']})" if r.get("detail") else "")
        for r in rules
    ]
    return f"> 🛡️ **Policy applied (`policy-v1.0.0`):** " + " · ".join(parts) + f" · [All policies]({all_policies_url})"
