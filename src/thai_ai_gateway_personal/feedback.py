"""Zero-PII Developer Feedback Builder (Bug Report, Policy Proposal, Feature Request)."""

from __future__ import annotations

import platform
import re
import sys
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from thai_ai_gateway.security.pii_engine import scan_and_protect_pii

from . import __core_gateway_version__, __version__
from .config import PersonalSettings

CATEGORY_META: Dict[str, Dict[str, str]] = {
    "bug_report": {"label": "bug", "prefix": "[Bug]"},
    "policy_proposal": {"label": "policy-proposal", "prefix": "[Policy]"},
    "feature_request": {"label": "enhancement", "prefix": "[Feature]"},
}

_ABS_PATH_RE = re.compile(r"(?:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)")
_GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _scrub_user_text(text: str, pipeline: Any) -> tuple[str, int]:
    pii_policy = pipeline.store.get_policy("pii_policy")
    custom_pii = pipeline.store.list_custom_pii_rules(enabled_only=True)
    res = scan_and_protect_pii(text, pii_policy, custom_pii)
    cleaned = _ABS_PATH_RE.sub("<USER_HOME>", res.transformed_text)
    count = sum(int(f.count) for f in res.findings)
    if cleaned != res.transformed_text:
        count += 1
    return cleaned, count


def prepare_feedback_submission(
    *,
    category: str,
    title: str,
    description: str,
    settings: PersonalSettings,
    policy_verification: Dict[str, Any],
    pipeline: Any,
    rule_id: Optional[str] = None,
    include_diagnostics: bool = True,
) -> Dict[str, Any]:
    """Scrub PII, strip secrets/local paths, and generate a pre-filled GitHub Issue URL & offline draft."""
    cat = (category or "bug_report").strip().lower()
    if cat not in CATEGORY_META:
        raise ValueError(f"Invalid category '{category}'. Must be one of {tuple(CATEGORY_META.keys())}")

    meta = CATEGORY_META[cat]
    raw_title = (title or "").strip()
    raw_desc = (description or "").strip()
    if not raw_title or not raw_desc:
        raise ValueError("Both title and description are required.")

    clean_title, t_cnt = _scrub_user_text(raw_title, pipeline)
    clean_desc, d_cnt = _scrub_user_text(raw_desc, pipeline)
    clean_rule_id = re.sub(r"[^A-Za-z0-9_.:-]", "", (rule_id or "").strip())[:128]
    pii_scrubbed_count = t_cnt + d_cnt

    # Strictly zero secrets, zero prompts, zero absolute paths!
    diagnostics: Dict[str, Any] = {}
    if include_diagnostics:
        diagnostics = {
            "personal_version": __version__,
            "core_gateway_version": __core_gateway_version__,
            "policy_bundle_version": str(policy_verification.get("bundle_version", "policy-v1.0.0")),
            "policy_checksum_valid": bool(policy_verification.get("verified", False)),
            "llm_mode": settings.llm_mode,
            "os_platform": platform.system(),
            "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        }

    lines = [
        f"### Category\n{cat}",
        "",
        f"### Summary\n{clean_desc}",
    ]
    if clean_rule_id:
        lines.extend(["", f"### Related Policy Rule ID\n`{clean_rule_id}`"])
    if diagnostics:
        lines.extend(
            [
                "",
                "### Sanitized Diagnostics (Zero PII / Zero Keys)",
                "```json",
                "{"
                + ", ".join(
                    f'"{k}": {repr(v).lower() if isinstance(v, bool) else repr(v).replace(chr(39), chr(34))}'
                    for k, v in diagnostics.items()
                )
                + "}",
                "```",
            ]
        )
    markdown_body = "\n".join(lines).strip()
    issue_title = f"{meta['prefix']} {clean_title}"[:180]

    params = urllib.parse.urlencode(
        {
            "labels": meta["label"],
            "title": issue_title,
            "body": markdown_body,
        }
    )
    repo = settings.feedback_github_repo.strip().strip("/")
    if not _GITHUB_REPO_RE.match(repo):
        raise ValueError(f"Invalid FEEDBACK_GITHUB_REPO format '{repo}'. Expected 'owner/repo'.")
    github_url = f"https://github.com/{repo}/issues/new?{params}"

    # Save offline draft under ./data/feedback_drafts/
    settings.feedback_drafts_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    draft_name = f"{ts}_{cat}_{uuid.uuid4().hex[:6]}.md"
    draft_path = settings.feedback_drafts_dir / draft_name
    draft_path.write_text(f"# {issue_title}\n\n{markdown_body}\n", encoding="utf-8")

    return {
        "category": cat,
        "label": meta["label"],
        "issue_title": issue_title,
        "markdown_body": markdown_body,
        "github_issue_url": github_url,
        "pii_scrubbed": pii_scrubbed_count > 0,
        "pii_scrubbed_count": pii_scrubbed_count,
        "diagnostics": diagnostics,
        "saved_draft_filename": draft_name,
    }
