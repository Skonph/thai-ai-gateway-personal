#!/usr/bin/env python3
"""End-to-end self-check for Thai AI Gateway Personal Edition."""

from __future__ import annotations

import json
import os
import sys
import urllib.parse
import urllib.request
from pathlib import Path


def _load_api_key() -> str:
    env_key = os.getenv("PERSONAL_API_KEY", "").strip()
    if env_key:
        return env_key
    key_file = Path(__file__).resolve().parents[1] / "data" / "personal_key.txt"
    if key_file.exists():
        return key_file.read_text(encoding="utf-8").strip()
    return ""


BASE = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://127.0.0.1:8000"
API_KEY = _load_api_key()


def _validate_base(url: str) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported scheme: {parsed.scheme}")


def _headers(json_body: bool = False) -> dict[str, str]:
    h: dict[str, str] = {}
    if API_KEY:
        h["Authorization"] = f"Bearer {API_KEY}"
    if json_body:
        h["Content-Type"] = "application/json"
    return h


def _get(path: str, auth: bool = True) -> dict:
    url = f"{BASE}{path}"
    _validate_base(url)
    req = urllib.request.Request(url, headers=_headers() if auth else {}, method="GET")
    with urllib.request.urlopen(req, timeout=5) as resp:  # nosec B310
        return json.loads(resp.read().decode("utf-8"))


def _post(path: str, payload: dict) -> dict:
    url = f"{BASE}{path}"
    _validate_base(url)
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=_headers(json_body=True), method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    print(f"Checking Thai AI Gateway Personal Edition at {BASE} ...")
    health = _get("/health", auth=False)
    assert health.get("status") == "ok", f"Health failed: {health}"
    print("  [OK] /health")

    if not API_KEY:
        print("  [WARN] No PERSONAL_API_KEY or data/personal_key.txt found; set PERSONAL_API_KEY to verify auth endpoints.")
        return 1

    status = _get("/v1/personal/status")
    pb = status.get("policy_bundle", {})
    assert pb.get("verified") is True, f"policy-v1.0.0 checksum failed: {pb}"
    print(f"  [OK] {pb.get('bundle_version')} SHA-256 VERIFIED ({pb.get('verified_packs_count')} packs)")

    models = _get("/v1/models")
    ids = {m["id"] for m in models.get("data", [])}
    assert {"personal-auto", "personal-rag", "local-ollama", "tencent-tokenhub"}.issubset(ids), ids
    print(f"  [OK] /v1/models ({len(ids)} models)")

    comp = _post(
        "/v1/personal/companion/prepare",
        {"prompt": "My phone is 081-234-5678 and email is somchai@example.th", "use_local_rag": False},
    )
    assert comp.get("pii_masked_count", 0) >= 2 and "081-234-5678" not in comp.get("safe_prompt", ""), comp
    print(f"  [OK] PDPA PII masking verified ({comp['pii_masked_count']} item(s) masked)")

    print("All Personal Edition checks PASSED!")
    print(f"  Control Center: {BASE}/personal")
    print(f"  Open WebUI:     {status.get('openwebui_url', 'http://localhost:3000')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
