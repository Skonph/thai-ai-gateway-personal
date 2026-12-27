#!/usr/bin/env python3
"""End-to-end self-check for Thai AI Gateway Personal Edition."""

from __future__ import annotations

import json
import sys
import urllib.request


BASE = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://127.0.0.1:8000"


def _get(path: str) -> dict:
    with urllib.request.urlopen(f"{BASE}{path}", timeout=5) as resp:  # nosec B310
        return json.loads(resp.read().decode("utf-8"))


def _post(path: str, payload: dict) -> dict:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE}{path}", data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    print(f"Checking Thai AI Gateway Personal Edition at {BASE} ...")
    health = _get("/health")
    assert health.get("status") == "ok", f"Health failed: {health}"
    print("  [OK] /health")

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
