"""7-day rolling standardized tamper-evident regulatory audit log store.

Alignment:
  - PDPA Thailand B.E. 2562 (zero raw PII stored; SHA-256 input digest + masked excerpt only)
  - ISO/IEC 27001:2022 Annex A.8.15 (Logging) & A.8.16 (Monitoring)
  - NIST SP 800-92 (Log Management)
  - OCSF v1.1+ Detection Finding (class_uid: 2004)

Integrity:
  - Append-only SHA-256 hash chain (`prev_hash -> entry_hash`) over canonical JSON payloads.
  - Rolling retention window (default 7 days, configurable 1..7 days).
  - Rotation watermark (`pruned_until_seq`, `pruned_anchor_hash`) lets external auditors
    distinguish legitimate 7-day pruning from unauthorized tampering.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = "tgwp-audit-v1.0"
OCSF_CLASS_UID = 2004
STANDARD_ALIGNMENT = [
    "PDPA_TH_2562",
    "ISO_27001_A8_15",
    "NIST_SP_800_92",
    "OCSF_2004",
]
_ICT_TZ = timezone(timedelta(hours=7))
_MAX_EXCERPT_CHARS = 240
_VALID_ACTIONS = frozenset({"MASK", "BLOCK", "QUARANTINE"})
_VALID_SEVERITIES = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(val: Any) -> Any:
    """Neutralize CSV formula injection (CWE-1236) for spreadsheet exports."""
    if not isinstance(val, str) or not val:
        return val
    stripped = val.lstrip(" \n\x0b\x0c")
    if val[0] in _CSV_FORMULA_PREFIXES or (stripped and stripped[0] in _CSV_FORMULA_PREFIXES):
        return "'" + val
    return val


def _truncate_excerpt(text: str, limit: int = _MAX_EXCERPT_CHARS) -> str:
    cleaned = " ".join((text or "").split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 3] + "..."


def classify_quarantine_reason(reason: str) -> tuple[str, str, str]:
    """Map an ingestion quarantine reason to (rule_id, category, statute) accurately."""
    r = (reason or "INGESTION_POLICY").strip()
    up = r.upper()
    if "SEC_15" in up or "TAKEDOWN" in up:
        return r, "THAI_CCA_2560", "CCA_2560_SEC_15_TAKEDOWN"
    if any(k in up for k in ("JAILBREAK", "PROMPT_INJECTION", "OVERRIDE_SYSTEM", "DATA_EXFILTRATION", "INJECTION")):
        return r, "PROMPT_INJECTION", "SECURITY_GUARDRAIL"
    if "CCA_2560" in up:
        return r, "THAI_CCA_2560", r
    if "CRIMINAL_CODE" in up or "S112" in up or "SEC_112" in up:
        return r, "THAI_CRIMINAL_CODE", "CRIMINAL_CODE_SEC_112"
    if any(k in up for k in ("CBRN", "CRYPTO", "PQC", "HNDL")):
        return r, "FRONTIER_SAFETY", "POLICY_V1_0_0"
    if any(k in up for k in ("PII", "THAI_NATIONAL_ID", "THAI_MOBILE", "BANK_ACCOUNT", "AWS_ACCESS_KEY", "SECRET")):
        return r, "PDPA_PII", "PDPA_2562"
    return r, "INGESTION_SAFETY", "SECURITY_GUARDRAIL"


class RegulatoryAuditStore:
    """SQLite-backed 7-day rolling tamper-evident audit store for rule-hit events."""

    def __init__(self, db_path: str | Path, retention_days: int = 7) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            days = int(retention_days)
        except (TypeError, ValueError):
            days = 7
        self.retention_days = max(1, min(days, 7))
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS regulatory_audit_events (
                    sequence_no INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    timestamp_utc TEXT NOT NULL,
                    timestamp_ict TEXT NOT NULL,
                    action TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    rule_ids_json TEXT NOT NULL DEFAULT '[]',
                    statutes_json TEXT NOT NULL DEFAULT '[]',
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_reg_audit_ts ON regulatory_audit_events(timestamp_utc);
                CREATE INDEX IF NOT EXISTS idx_reg_audit_action ON regulatory_audit_events(action);

                CREATE TABLE IF NOT EXISTS audit_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def _get_meta(self, key: str, default: str = "") -> str:
        row = self._conn.execute("SELECT value FROM audit_metadata WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else default

    def _set_meta(self, key: str, value: str) -> None:
        self._conn.execute(
            """
            INSERT INTO audit_metadata (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (key, value),
        )

    def _prune_expired_locked(self, now_dt: Optional[datetime] = None) -> int:
        ref = now_dt or _utc_now()
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
        cutoff = (ref.astimezone(timezone.utc) - timedelta(days=self.retention_days)).isoformat()
        expired_last = self._conn.execute(
            """
            SELECT sequence_no, entry_hash
            FROM regulatory_audit_events
            WHERE timestamp_utc < ?
            ORDER BY sequence_no DESC
            LIMIT 1
            """,
            (cutoff,),
        ).fetchone()
        if not expired_last:
            return 0
        self._set_meta("pruned_until_seq", str(expired_last["sequence_no"]))
        self._set_meta("pruned_anchor_hash", str(expired_last["entry_hash"]))
        cur = self._conn.execute("DELETE FROM regulatory_audit_events WHERE timestamp_utc < ?", (cutoff,))
        self._conn.commit()
        return int(cur.rowcount or 0)

    def prune_expired(self, now_dt: Optional[datetime] = None) -> int:
        with self._lock:
            return self._prune_expired_locked(now_dt)

    def record_event(
        self,
        *,
        action: str,
        endpoint: str,
        matched_rules: List[Dict[str, Any]],
        policy_context: Dict[str, Any],
        input_sha256: str,
        masked_excerpt: str = "",
        severity: str = "MEDIUM",
        http_status: int = 200,
        model: str = "",
        provider: str = "",
        actor_user_id: str = "personal-owner",
        actor_ou_id: str = "ou-personal",
        actor_role: str = "member",
        auth_method: str = "bearer_key",
        pii_redacted_count: int = 0,
        chunks_quarantined: int = 0,
        quarantine_items: Optional[List[Dict[str, Any]]] = None,
        timestamp_dt: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        eff_action = (action or "MASK").upper()
        if eff_action not in _VALID_ACTIONS:
            eff_action = "MASK"
        eff_severity = (severity or "MEDIUM").upper()
        if eff_severity not in _VALID_SEVERITIES:
            eff_severity = "MEDIUM"

        now_utc = (timestamp_dt or _utc_now()).astimezone(timezone.utc)
        ts_utc = now_utc.isoformat()
        ts_ict = now_utc.astimezone(_ICT_TZ).isoformat()
        event_id = f"aud-{uuid.uuid4().hex[:12]}"

        normalized_rules: List[Dict[str, Any]] = []
        rule_ids: List[str] = []
        statutes: List[str] = []
        for r in matched_rules or []:
            if not isinstance(r, dict):
                continue
            rid = str(r.get("rule_id") or "").strip()
            statute = str(r.get("statute") or "").strip()
            normalized_rules.append(
                {
                    "rule_id": rid or "UNKNOWN_RULE",
                    "category": str(r.get("category") or "POLICY"),
                    "statute": statute,
                    "action": str(r.get("action") or eff_action).upper(),
                    "count": max(1, int(r.get("count") or 1)),
                }
            )
            if rid and rid not in rule_ids:
                rule_ids.append(rid)
            if statute and statute not in statutes:
                statutes.append(statute)

        with self._lock:
            # Auto-prune records older than retention_days before appending
            self._prune_expired_locked()
            last_row = self._conn.execute(
                "SELECT sequence_no, entry_hash FROM regulatory_audit_events ORDER BY sequence_no DESC LIMIT 1"
            ).fetchone()
            if last_row:
                prev_hash = str(last_row["entry_hash"])
                next_seq = int(last_row["sequence_no"]) + 1
            else:
                anchor = self._get_meta("pruned_anchor_hash", "")
                prev_hash = anchor if anchor else "GENESIS"
                pruned_seq = int(self._get_meta("pruned_until_seq", "0") or 0)
                next_seq = pruned_seq + 1

            payload_body: Dict[str, Any] = {
                "schema_version": SCHEMA_VERSION,
                "ocsf_class_uid": OCSF_CLASS_UID,
                "standard_alignment": list(STANDARD_ALIGNMENT),
                "event_id": event_id,
                "sequence_no": next_seq,
                "timestamp_utc": ts_utc,
                "timestamp_ict": ts_ict,
                "actor": {
                    "user_id": actor_user_id,
                    "ou_id": actor_ou_id,
                    "role": actor_role,
                    "auth_method": auth_method,
                },
                "source": {
                    "endpoint": endpoint,
                    "model": model or "",
                    "provider": provider or "",
                },
                "decision": {
                    "action": eff_action,
                    "severity": eff_severity,
                    "http_status": int(http_status),
                },
                "policy_context": {
                    "bundle_id": str(policy_context.get("bundle_id") or "thai-ai-gateway-frontier-threat-packs"),
                    "bundle_version": str(policy_context.get("bundle_version") or "policy-v1.0.0"),
                    "manifest_sha256": str(policy_context.get("manifest_sha256") or ""),
                    "bundle_verified": bool(policy_context.get("bundle_verified", False)),
                },
                "matched_rules": normalized_rules,
                "evidence": {
                    "input_sha256": str(input_sha256 or ""),
                    "masked_excerpt": _truncate_excerpt(masked_excerpt),
                    "pii_redacted_count": max(0, int(pii_redacted_count)),
                    "chunks_quarantined": max(0, int(chunks_quarantined)),
                },
            }
            if quarantine_items:
                sanitized_q: List[Dict[str, Any]] = []
                for qi in list(quarantine_items)[:5]:
                    if not isinstance(qi, dict):
                        continue
                    sanitized_q.append(
                        {
                            "file": str(qi.get("file") or "")[:160],
                            "chunk_index": int(qi.get("chunk_index", 0) or 0),
                            "section_path": str(qi.get("section_path") or "")[:80],
                            "reasons": [str(x)[:80] for x in (qi.get("reasons") or [])[:5]],
                            "masked_excerpt": _truncate_excerpt(str(qi.get("masked_excerpt") or ""), limit=180),
                        }
                    )
                if sanitized_q:
                    payload_body["evidence"]["quarantine_items"] = sanitized_q
            canonical_payload = _canonical_json(payload_body)
            entry_hash = _sha256_hex(f"{canonical_payload}|{prev_hash}")

            self._conn.execute(
                """
                INSERT INTO regulatory_audit_events (
                    sequence_no, event_id, timestamp_utc, timestamp_ict, action, severity,
                    endpoint, rule_ids_json, statutes_json, payload_json, prev_hash, entry_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    next_seq,
                    event_id,
                    ts_utc,
                    ts_ict,
                    eff_action,
                    eff_severity,
                    endpoint,
                    json.dumps(rule_ids, ensure_ascii=False),
                    json.dumps(statutes, ensure_ascii=False),
                    canonical_payload,
                    prev_hash,
                    entry_hash,
                ),
            )
            self._conn.commit()

        full_event = dict(payload_body)
        full_event["integrity"] = {
            "algorithm": "SHA-256",
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }
        return full_event

    def _row_to_event(self, row: sqlite3.Row) -> Dict[str, Any]:
        payload = json.loads(row["payload_json"])
        payload["integrity"] = {
            "algorithm": "SHA-256",
            "prev_hash": str(row["prev_hash"]),
            "entry_hash": str(row["entry_hash"]),
        }
        return payload

    def query_events(
        self,
        *,
        days: int = 7,
        action: Optional[str] = None,
        rule_id: Optional[str] = None,
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        eff_days = max(1, min(int(days), self.retention_days))
        eff_limit = max(1, min(int(limit), 1000))
        cutoff = (_utc_now() - timedelta(days=eff_days)).isoformat()
        act_filter = (action or "").strip().upper()
        rule_filter = (rule_id or "").strip().lower()

        with self._lock:
            self._prune_expired_locked()
            sql = "SELECT * FROM regulatory_audit_events WHERE timestamp_utc >= ?"
            params: List[Any] = [cutoff]
            if act_filter in _VALID_ACTIONS:
                sql += " AND action = ?"
                params.append(act_filter)
            sql += " ORDER BY sequence_no DESC LIMIT ?"
            params.append(eff_limit * 2 if rule_filter else eff_limit)
            rows = self._conn.execute(sql, params).fetchall()

        events: List[Dict[str, Any]] = []
        for r in rows:
            if rule_filter:
                r_ids = [str(x).lower() for x in json.loads(r["rule_ids_json"] or "[]")]
                sts = [str(x).lower() for x in json.loads(r["statutes_json"] or "[]")]
                if not any(rule_filter in x for x in (r_ids + sts)):
                    continue
            events.append(self._row_to_event(r))
            if len(events) >= eff_limit:
                break
        return events

    def summary_counts(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        by_action: Dict[str, int] = {"MASK": 0, "BLOCK": 0, "QUARANTINE": 0}
        by_statute: Dict[str, int] = {}
        for ev in events:
            act = str((ev.get("decision") or {}).get("action") or "")
            by_action[act] = by_action.get(act, 0) + 1
            seen_statutes: set[str] = set()
            for mr in ev.get("matched_rules") or []:
                st = str(mr.get("statute") or "").strip()
                if st and st not in seen_statutes:
                    seen_statutes.add(st)
                    by_statute[st] = by_statute.get(st, 0) + 1
        return {
            "total_events": len(events),
            "by_action": by_action,
            "by_statute": by_statute,
        }

    def verify_chain(self) -> Dict[str, Any]:
        checked_at = _utc_now().isoformat()
        with self._lock:
            self._prune_expired_locked()
            rows = self._conn.execute(
                "SELECT * FROM regulatory_audit_events ORDER BY sequence_no ASC"
            ).fetchall()
            anchor = self._get_meta("pruned_anchor_hash", "")
            pruned_seq = self._get_meta("pruned_until_seq", "")

        if not rows:
            return {
                "status": "EMPTY",
                "total_events": 0,
                "retention_days": self.retention_days,
                "window_start_utc": None,
                "window_end_utc": None,
                "head_hash": None,
                "tail_hash": None,
                "pruned_anchor_hash": anchor or None,
                "pruned_until_seq": int(pruned_seq) if pruned_seq else None,
                "checked_at_utc": checked_at,
            }

        expected_prev = anchor if anchor else "GENESIS"
        tampered_seq: Optional[int] = None
        tamper_reason: Optional[str] = None
        for row in rows:
            seq = int(row["sequence_no"])
            stored_prev = str(row["prev_hash"])
            stored_hash = str(row["entry_hash"])
            payload_json = str(row["payload_json"])
            if stored_prev != expected_prev:
                tampered_seq = seq
                tamper_reason = "prev_hash_mismatch"
                break
            recomputed = _sha256_hex(f"{payload_json}|{stored_prev}")
            if recomputed != stored_hash:
                tampered_seq = seq
                tamper_reason = "entry_hash_mismatch"
                break
            expected_prev = stored_hash

        return {
            "status": "TAMPERED" if tampered_seq is not None else "VERIFIED",
            "total_events": len(rows),
            "retention_days": self.retention_days,
            "window_start_utc": str(rows[0]["timestamp_utc"]),
            "window_end_utc": str(rows[-1]["timestamp_utc"]),
            "head_hash": str(rows[0]["entry_hash"]),
            "tail_hash": str(rows[-1]["entry_hash"]),
            "pruned_anchor_hash": anchor or None,
            "pruned_until_seq": int(pruned_seq) if pruned_seq else None,
            "tampered_sequence_no": tampered_seq,
            "tamper_reason": tamper_reason,
            "checked_at_utc": checked_at,
        }

    @staticmethod
    def export_jsonl(events: List[Dict[str, Any]]) -> str:
        if not events:
            return ""
        return "\n".join(json.dumps(ev, ensure_ascii=False) for ev in events) + "\n"

    @staticmethod
    def export_csv(events: List[Dict[str, Any]]) -> str:
        buf = io.StringIO()
        buf.write("\ufeff")  # UTF-8 BOM for Excel / Apple Numbers Thai support
        writer = csv.writer(buf)
        writer.writerow(
            [
                "sequence_no",
                "event_id",
                "timestamp_ict",
                "timestamp_utc",
                "action",
                "severity",
                "http_status",
                "endpoint",
                "model",
                "provider",
                "rule_ids",
                "statutes",
                "pii_redacted_count",
                "chunks_quarantined",
                "policy_bundle_version",
                "bundle_verified",
                "input_sha256",
                "masked_excerpt",
                "prev_hash",
                "entry_hash",
            ]
        )
        for ev in events:
            src = ev.get("source") or {}
            dec = ev.get("decision") or {}
            pol = ev.get("policy_context") or {}
            evi = ev.get("evidence") or {}
            integ = ev.get("integrity") or {}
            rules = ev.get("matched_rules") or []
            r_ids = ";".join(str(r.get("rule_id") or "") for r in rules if r.get("rule_id"))
            stats = ";".join(dict.fromkeys(str(r.get("statute") or "") for r in rules if r.get("statute")))
            writer.writerow(
                [
                    _csv_safe(ev.get("sequence_no", "")),
                    _csv_safe(ev.get("event_id", "")),
                    _csv_safe(ev.get("timestamp_ict", "")),
                    _csv_safe(ev.get("timestamp_utc", "")),
                    _csv_safe(dec.get("action", "")),
                    _csv_safe(dec.get("severity", "")),
                    _csv_safe(dec.get("http_status", "")),
                    _csv_safe(src.get("endpoint", "")),
                    _csv_safe(src.get("model", "")),
                    _csv_safe(src.get("provider", "")),
                    _csv_safe(r_ids),
                    _csv_safe(stats),
                    _csv_safe(evi.get("pii_redacted_count", 0)),
                    _csv_safe(evi.get("chunks_quarantined", 0)),
                    _csv_safe(pol.get("bundle_version", "")),
                    _csv_safe(pol.get("bundle_verified", False)),
                    _csv_safe(evi.get("input_sha256", "")),
                    _csv_safe(evi.get("masked_excerpt", "")),
                    _csv_safe(integ.get("prev_hash", "")),
                    _csv_safe(integ.get("entry_hash", "")),
                ]
            )
        return buf.getvalue()

    def build_auditor_bundle(
        self,
        events: List[Dict[str, Any]],
        policy_verification: Dict[str, Any],
    ) -> Dict[str, Any]:
        now = _utc_now()
        counts = self.summary_counts(events)
        bundle_body: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "bundle_type": "external_auditor_attestation",
            "generated_at_utc": now.isoformat(),
            "generated_at_ict": now.astimezone(_ICT_TZ).isoformat(),
            "retention_days": self.retention_days,
            "standards": list(STANDARD_ALIGNMENT),
            "policy_bundle_verification": policy_verification,
            "chain_verification": self.verify_chain(),
            "total_events": counts["total_events"],
            "summary_by_action": counts["by_action"],
            "summary_by_statute": counts["by_statute"],
            "events": events,
            "external_auditor_signoff": {
                "auditor_name": "",
                "organization": "",
                "license_or_cert_id": "",
                "compliance_verdict": "PENDING_REVIEW",
                "stamp_date_ict": "",
                "signature_reference": "",
                "notes": "Verify chain_verification.status == VERIFIED and policy_bundle_verification.verified == true before stamping.",
            },
        }
        bundle_sha256 = _sha256_hex(_canonical_json(bundle_body))
        bundle_body["bundle_sha256"] = bundle_sha256
        return bundle_body
