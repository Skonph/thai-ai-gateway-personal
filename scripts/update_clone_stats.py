#!/usr/bin/env python3
"""
Cumulative Unique Cloners Tracker for GitHub Traffic API.

Fetches rolling 14-day clone counts from:
  GET https://api.github.com/repos/{owner}/{repo}/traffic/clones?per=day

Merges daily buckets idempotently by ISO date (`YYYY-MM-DD`) so historical days
older than GitHub's 14-day retention window are preserved permanently, and emits:
  - clones-history.json (permanent cumulative record)
  - clones-badge.json   (Shields.io Endpoint Schema v1 JSON)

Pure Python stdlib — zero external dependencies.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

DEFAULT_LABEL = "Personal Edition Cloners"
DEFAULT_COLOR = "059669"


def merge_clone_history(
    existing: Optional[Dict[str, Any]],
    api_payload: Dict[str, Any],
    *,
    repo: str = "",
    updated_at_utc: Optional[str] = None,
) -> Dict[str, Any]:
    """Idempotently merge a GitHub `/traffic/clones` payload into cumulative history."""
    base_daily: Dict[str, Dict[str, int]] = {}
    if isinstance(existing, dict) and isinstance(existing.get("daily"), dict):
        for day, rec in existing["daily"].items():
            if not isinstance(rec, dict):
                continue
            day_key = str(day)[:10]
            base_daily[day_key] = {
                "count": max(0, int(rec.get("count", 0))),
                "uniques": max(0, int(rec.get("uniques", 0))),
            }

    for entry in api_payload.get("clones", []) or []:
        if not isinstance(entry, dict) or not entry.get("timestamp"):
            continue
        day_key = str(entry["timestamp"])[:10]
        new_count = max(0, int(entry.get("count", 0)))
        new_uniques = max(0, int(entry.get("uniques", 0)))
        prev = base_daily.get(day_key, {"count": 0, "uniques": 0})
        base_daily[day_key] = {
            "count": max(prev["count"], new_count),
            "uniques": max(prev["uniques"], new_uniques),
        }

    sorted_daily = {day: base_daily[day] for day in sorted(base_daily.keys())}
    cum_clones = sum(v["count"] for v in sorted_daily.values())
    cum_uniques = sum(v["uniques"] for v in sorted_daily.values())
    ts = updated_at_utc or datetime.now(timezone.utc).isoformat()

    return {
        "repo": repo or (existing.get("repo", "") if isinstance(existing, dict) else ""),
        "metric": "cumulative_daily_unique_cloners",
        "updated_at_utc": ts,
        "days_tracked": len(sorted_daily),
        "cumulative_total_clones": cum_clones,
        "cumulative_unique_cloners": cum_uniques,
        "daily": sorted_daily,
    }


def build_shields_badge(
    history: Dict[str, Any],
    *,
    label: str = DEFAULT_LABEL,
    color: str = DEFAULT_COLOR,
    cache_seconds: int = 3600,
) -> Dict[str, Any]:
    """Build a Shields.io Endpoint Schema v1 payload from merged history."""
    uniques = max(0, int(history.get("cumulative_unique_cloners", 0)))
    return {
        "schemaVersion": 1,
        "label": label,
        "message": f"{uniques:,} unique",
        "color": color,
        "cacheSeconds": cache_seconds,
    }


def fetch_clones_from_github(repo: str, token: str, timeout_s: float = 15.0) -> Dict[str, Any]:
    """Query GitHub Traffic API clones endpoint using a read-only fine-grained PAT."""
    clean_repo = repo.strip().strip("/")
    if "/" not in clean_repo or ".." in clean_repo:
        raise ValueError(f"Invalid repository slug: {repo!r}")
    url = f"https://api.github.com/repos/{clean_repo}/traffic/clones?per=day"
    if not url.startswith("https://api.github.com/repos/"):
        raise ValueError("Refusing unexpected API URL scheme/host")

    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "thai-ai-gateway-personal-clone-tracker",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # nosec B310
        return json.loads(resp.read().decode("utf-8"))


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Update cumulative GitHub clone stats & Shields.io badge JSON.")
    parser.add_argument("--repo", required=True, help="GitHub repository slug (owner/repo)")
    parser.add_argument("--history-file", required=True, help="Path to clones-history.json")
    parser.add_argument("--badge-file", required=True, help="Path to clones-badge.json")
    parser.add_argument("--label", default=DEFAULT_LABEL, help="Shields.io badge label")
    parser.add_argument("--color", default=DEFAULT_COLOR, help="Shields.io badge hex color (no #)")
    args = parser.parse_args(argv)

    token = os.getenv("TRAFFIC_PAT", "").strip()
    if not token:
        print("ERROR: TRAFFIC_PAT environment variable is not set.", file=sys.stderr)
        return 1

    hist_path = Path(args.history_file)
    badge_path = Path(args.badge_file)
    existing: Optional[Dict[str, Any]] = None
    if hist_path.is_file():
        existing = json.loads(hist_path.read_text(encoding="utf-8"))

    try:
        payload = fetch_clones_from_github(args.repo, token)
    except urllib.error.HTTPError as exc:
        print(f"ERROR: GitHub Traffic API returned HTTP {exc.code}: {exc.reason}", file=sys.stderr)
        return 1

    merged = merge_clone_history(existing, payload, repo=args.repo)
    badge = build_shields_badge(merged, label=args.label, color=args.color)

    hist_path.parent.mkdir(parents=True, exist_ok=True)
    badge_path.parent.mkdir(parents=True, exist_ok=True)
    hist_path.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
    badge_path.write_text(json.dumps(badge, indent=2) + "\n", encoding="utf-8")

    print(
        f"Updated clone stats for {args.repo}: "
        f"{merged['cumulative_unique_cloners']:,} unique cloners, "
        f"{merged['cumulative_total_clones']:,} total clones across {merged['days_tracked']} day(s)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
