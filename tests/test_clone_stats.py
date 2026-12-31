"""Unit tests for cumulative unique cloners tracker & Shields.io badge builder."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from update_clone_stats import build_shields_badge, merge_clone_history


class TestCloneStatsTracker(unittest.TestCase):
    def test_bootstrap_from_empty_history(self):
        payload = {
            "count": 12,
            "uniques": 7,
            "clones": [
                {"timestamp": "2026-12-28T00:00:00Z", "count": 4, "uniques": 2},
                {"timestamp": "2026-12-29T00:00:00Z", "count": 5, "uniques": 3},
                {"timestamp": "2026-12-30T00:00:00Z", "count": 3, "uniques": 2},
            ],
        }
        hist = merge_clone_history(None, payload, repo="Skonph/thai-ai-gateway-personal")
        self.assertEqual(hist["days_tracked"], 3)
        self.assertEqual(hist["cumulative_total_clones"], 12)
        self.assertEqual(hist["cumulative_unique_cloners"], 7)
        self.assertEqual(list(hist["daily"].keys()), ["2026-12-28", "2026-12-29", "2026-12-30"])

    def test_idempotent_same_day_merge_keeps_max(self):
        existing = {
            "repo": "Skonph/thai-ai-gateway-personal",
            "daily": {
                "2026-12-30": {"count": 10, "uniques": 6},
            },
        }
        # Re-run with stale lower numbers on 12-30 AND mid-day growth on 12-31
        payload = {
            "clones": [
                {"timestamp": "2026-12-30T00:00:00Z", "count": 4, "uniques": 2},
                {"timestamp": "2026-12-31T00:00:00Z", "count": 8, "uniques": 5},
            ],
        }
        hist = merge_clone_history(existing, payload)
        self.assertEqual(hist["daily"]["2026-12-30"], {"count": 10, "uniques": 6})
        self.assertEqual(hist["daily"]["2026-12-31"], {"count": 8, "uniques": 5})
        self.assertEqual(hist["cumulative_total_clones"], 18)
        self.assertEqual(hist["cumulative_unique_cloners"], 11)

    def test_retains_days_older_than_14_day_window(self):
        existing = {
            "repo": "Skonph/thai-ai-gateway-personal",
            "daily": {
                f"2026-11-{day:02d}": {"count": 2, "uniques": 1}
                for day in range(1, 20)
            },
        }
        payload = {
            "clones": [
                {"timestamp": "2026-12-30T00:00:00Z", "count": 5, "uniques": 3},
            ],
        }
        hist = merge_clone_history(existing, payload)
        self.assertEqual(hist["days_tracked"], 20)
        self.assertEqual(hist["cumulative_total_clones"], 43)
        self.assertEqual(hist["cumulative_unique_cloners"], 22)

    def test_shields_badge_endpoint_v1_schema(self):
        badge = build_shields_badge({"cumulative_unique_cloners": 1234})
        self.assertEqual(
            badge,
            {
                "schemaVersion": 1,
                "label": "Personal Edition Cloners",
                "message": "1,234 unique",
                "color": "059669",
                "cacheSeconds": 3600,
            },
        )


if __name__ == "__main__":
    unittest.main()
