"""
Executable Architectural Invariants & Property-Based Fuzz Tests
(Zero-dependency deterministic fuzzing + optional Hypothesis strategies in CI).
"""

from __future__ import annotations

import random
import re
import string
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
for p in (str(REPO_ROOT), str(SRC_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from thai_ai_gateway_personal.audit_log import _csv_safe

try:
    from hypothesis import given, settings, strategies as st

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False


_FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")


class TestPersonalContractInvariants(unittest.TestCase):
    def test_agents_md_stays_lean(self):
        agents_path = REPO_ROOT / "AGENTS.md"
        self.assertTrue(agents_path.is_file(), "AGENTS.md must exist at repo root")
        line_count = len(agents_path.read_text(encoding="utf-8").splitlines())
        self.assertLessEqual(line_count, 120, f"AGENTS.md bloated ({line_count} lines > 120)")

    def test_docker_compose_binds_loopback_only(self):
        compose_text = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        # Extract quoted or unquoted host:container port mappings under `ports:` blocks
        port_lines = re.findall(r'^\s*-\s*["\']?([0-9a-zA-Z.:_-]+:\d+)["\']?\s*$', compose_text, flags=re.MULTILINE)
        self.assertGreaterEqual(len(port_lines), 3, f"Expected >=3 port mappings, found {port_lines}")
        for mapping in port_lines:
            self.assertTrue(
                mapping.startswith("127.0.0.1:"),
                f"Non-loopback port binding detected in docker-compose.yml: {mapping}",
            )

    def test_csv_safe_formula_injection_fuzz(self):
        rng = random.Random(20261230)
        for _ in range(200):
            ws = "".join(rng.choices(" \n\x0b\x0c", k=rng.randint(0, 4)))
            trigger = rng.choice(_FORMULA_STARTS)
            tail = "".join(rng.choices(string.ascii_letters + string.digits + "(),\"'", k=rng.randint(0, 20)))
            payload = f"{ws}{trigger}{tail}"
            out = _csv_safe(payload)
            self.assertTrue(out.startswith("'"), f"_csv_safe failed to neutralize {payload!r} -> {out!r}")

            safe_payload = "safe_" + tail
            self.assertEqual(_csv_safe(safe_payload), safe_payload)


@unittest.skipUnless(HAS_HYPOTHESIS, "hypothesis dev extra not installed")
class TestPersonalHypothesisFuzz(unittest.TestCase):
    if HAS_HYPOTHESIS:

        @settings(max_examples=120, deadline=None)
        @given(
            ws=st.text(alphabet=" \n\x0b\x0c", min_size=0, max_size=5),
            trigger=st.sampled_from(_FORMULA_STARTS),
            tail=st.text(max_size=30),
        )
        def test_hyp_csv_safe_always_prefixes_formula(self, ws: str, trigger: str, tail: str):
            payload = f"{ws}{trigger}{tail}"
            out = _csv_safe(payload)
            self.assertTrue(out.startswith("'"))


if __name__ == "__main__":
    unittest.main()
