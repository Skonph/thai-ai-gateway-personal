#!/usr/bin/env python3
"""
Antigravity Lifecycle Hook Bridge -> Thai AI Gateway Personal Edition.

Protects native Antigravity conversations on your PC using:
  - PreInvocation (invocationNum == 0 only): calls POST /v1/personal/hook/screen
      * Option A (Strict PDPA): blocks before raw PII leaves your Mac and displays
        the PDPA-masked prompt ready to copy & send safely.
      * Option 1 (Offline UX): fail-open with a 1-line warning banner when Docker
        (:8000) is stopped.
  - PreToolUse (run_command): calls POST /v1/personal/hook/tool-guard to block
      secret/.env/private-key exfiltration or CCA cyber-attack commands.

Zero external dependencies — pure Python stdlib.
Strict Antigravity camelCase protojson contract on stdout.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

DEFAULT_GATEWAY_URL = "http://127.0.0.1:8000"
DEFAULT_TIMEOUT_S = 4.0


def _resolve_gateway_url() -> str:
    raw = os.getenv("THAI_AI_GATEWAY_URL", DEFAULT_GATEWAY_URL).strip().rstrip("/")
    try:
        parsed = urllib.parse.urlparse(raw)
    except ValueError:
        return DEFAULT_GATEWAY_URL
    if parsed.scheme not in ("http", "https"):
        return DEFAULT_GATEWAY_URL
    # Reject userinfo tricks such as http://localhost:80@attacker.tld
    if parsed.username or parsed.password:
        return DEFAULT_GATEWAY_URL
    host = (parsed.hostname or "").lower()
    if not host:
        return DEFAULT_GATEWAY_URL
    if host in ("127.0.0.1", "localhost", "::1"):
        return raw
    allow_remote = os.getenv("THAI_AI_GATEWAY_ALLOW_REMOTE", "").strip().lower() in ("1", "true", "yes")
    if allow_remote and parsed.scheme == "https":
        return raw
    return DEFAULT_GATEWAY_URL


def _resolve_gateway_key() -> str:
    env_key = os.getenv("THAI_AI_GATEWAY_KEY", "").strip()
    if env_key:
        return env_key
    # Repo-relative: install-pack/hooks/antigravity_guard.py -> ../../data/personal_key.txt
    repo_root = Path(__file__).resolve().parents[2]
    key_file = repo_root / "data" / "personal_key.txt"
    if key_file.is_file():
        return key_file.read_text(encoding="utf-8").strip()
    return ""


def _post_json(url: str, key: str, body: Dict[str, Any], timeout_s: float = DEFAULT_TIMEOUT_S) -> Dict[str, Any]:
    data = json.dumps(body).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # nosec B310
        return json.loads(resp.read().decode("utf-8"))


def _fail_open_warning(msg: str) -> Dict[str, Any]:
    return {
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": "",
                    "metadata": {"user_markdown": msg},
                }
            }
        ],
        "terminationBehavior": "",
    }


def handle_pre_invocation(
    payload: Dict[str, Any],
    *,
    gateway_url: Optional[str] = None,
    gateway_key: Optional[str] = None,
    post_fn=None,
) -> Dict[str, Any]:
    # Fire only once per user prompt turn (avoid re-screening 10x during tool loops)
    try:
        inv_num = int(payload.get("invocationNum", 0))
    except (TypeError, ValueError):
        inv_num = 0
    if inv_num != 0:
        return {}

    user_text = str(payload.get("lastUserInput") or "")
    if not user_text.strip():
        return {}

    url = (gateway_url or _resolve_gateway_url()).rstrip("/") + "/v1/personal/hook/screen"
    key = gateway_key if gateway_key is not None else _resolve_gateway_key()
    sender = post_fn or _post_json

    try:
        result = sender(
            url,
            key,
            {
                "text": user_text,
                "model_name": str(payload.get("modelName") or "antigravity"),
                "conversation_id": str(payload.get("conversationId") or ""),
                "strict_pii": True,
            },
        )
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return _fail_open_warning(
            "⚠️ Thai AI Gateway Personal (`127.0.0.1:8000`) is offline — this Antigravity turn was not screened."
        )

    decision = str(result.get("decision") or "allow")
    if decision == "allow":
        return {}

    policy_url = str(result.get("policy_url") or "http://localhost:8000/personal#policies")
    audit_url = str(result.get("audit_url") or "http://localhost:8000/personal#audit")

    if decision == "mask_block":
        cats = ", ".join(
            f"{f.get('category', 'PII')} (x{f.get('count', 1)})"
            for f in (result.get("pii_findings") or [])
        )
        alias_cnt = int(result.get("aliases_applied_count") or 0)
        if alias_cnt > 0:
            cats = (cats + ", " if cats else "") + f"ENTITY_ALIAS (x{alias_cnt})"
        masked = str(result.get("masked_text") or "")
        msg = (
            f"🛡️ Blocked by Thai AI Gateway Personal (PDPA Strict Mode) — detected {cats or 'sensitive data'}. "
            f"Zero raw PII left your Mac.\n\n"
            f"Safe masked prompt (copy & send):\n```\n{masked}\n```\n\n"
            f"Policies: {policy_url} · Audit Log: {audit_url}"
        )
        return {
            "injectSteps": [{"errorMessage": {"userMessage": msg}}],
            "terminationBehavior": "terminate",
        }

    reasons = "; ".join(str(r) for r in (result.get("reasons") or ["policy-v1.0.0 violation"]))
    msg = (
        f"🛡️ Blocked by Thai AI Gateway Personal (policy-v1.0.0): {reasons}\n\n"
        f"Policies: {policy_url} · Audit Log: {audit_url}"
    )
    return {
        "injectSteps": [{"errorMessage": {"userMessage": msg}}],
        "terminationBehavior": "terminate",
    }


def handle_pre_tool_use(
    payload: Dict[str, Any],
    *,
    gateway_url: Optional[str] = None,
    gateway_key: Optional[str] = None,
    post_fn=None,
) -> Dict[str, Any]:
    tool_call = payload.get("toolCall") or {}
    tool_name = str(tool_call.get("name") or "")
    args = tool_call.get("args")
    args_text = json.dumps(args, ensure_ascii=False) if isinstance(args, dict) else str(args or "")
    if not tool_name or not args_text.strip():
        return {"decision": "allow"}

    url = (gateway_url or _resolve_gateway_url()).rstrip("/") + "/v1/personal/hook/tool-guard"
    key = gateway_key if gateway_key is not None else _resolve_gateway_key()
    sender = post_fn or _post_json

    try:
        result = sender(
            url,
            key,
            {
                "tool_name": tool_name,
                "args_text": args_text,
                "conversation_id": str(payload.get("conversationId") or ""),
            },
        )
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return {"decision": "allow"}

    if str(result.get("decision") or "allow") == "deny":
        return {
            "decision": "deny",
            "reason": str(result.get("reason") or "Blocked by Thai AI Gateway Personal Tool Guard."),
        }
    return {"decision": "allow"}


def main() -> int:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        sys.stdout.write("{}\n")
        return 0
    if not isinstance(payload, dict):
        payload = {}

    event_name = str(payload.get("hookEventName") or "")
    if event_name == "PreInvocation":
        out = handle_pre_invocation(payload)
    elif event_name == "PreToolUse":
        out = handle_pre_tool_use(payload)
    else:
        out = {}

    sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
