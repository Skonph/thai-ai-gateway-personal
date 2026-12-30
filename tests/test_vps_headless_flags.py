"""Unit tests for headless VPS & strict stateless egress flags in PersonalHybridInvoker."""

from __future__ import annotations

import unittest
from typing import Any, Dict, List

from thai_ai_gateway_personal.config import PersonalSettings
from thai_ai_gateway_personal.providers import PersonalHybridInvoker


class _CapturePost:
    def __init__(self, reply: str = "ok") -> None:
        self.calls: List[Dict[str, Any]] = []
        self.reply = reply

    def __call__(
        self,
        endpoint_url: str,
        payload: Dict[str, Any],
        headers: Dict[str, str],
        timeout: float,
    ) -> Dict[str, Any]:
        self.calls.append({"url": endpoint_url, "payload": payload, "headers": headers})
        return {
            "model": payload.get("model", "deepseek-v4.1-flash-1214"),
            "choices": [{"message": {"content": self.reply}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        }


class TestVpsHeadlessFlags(unittest.TestCase):
    def test_default_macbook_pins_tier1_to_ollama(self) -> None:
        cfg = PersonalSettings(
            llm_mode="tencent_tokenhub",
            tencent_tokenhub_api_key="sk-test-dummy",
            tencent_tokenhub_model_id="deepseek-v4.1-flash-1214",
        )
        cap = _CapturePost("from-ollama")
        inv = PersonalHybridInvoker(cfg, http_post_fn=cap)
        res = inv(
            messages=[{"role": "user", "content": "hi"}],
            system_prompt="sys",
            model="tokenhub/deepseek-v4.1-flash-1214",
            tier="tier1",
        )
        self.assertEqual(res.provider, "Local Ollama")
        self.assertIn("11434", cap.calls[0]["url"])
        self.assertNotIn("store", cap.calls[0]["payload"])

    def test_vps_mode_routes_tier1_to_tokenhub_with_store_false(self) -> None:
        cfg = PersonalSettings(
            llm_mode="tencent_tokenhub",
            tencent_tokenhub_api_key="sk-test-dummy",
            tencent_tokenhub_model_id="deepseek-v4.1-flash-1214",
            allow_tier1_redacted_cloud=True,
            disable_simulation_fallback=True,
            strict_stateless_egress=True,
        )
        cap = _CapturePost("from-tokenhub")
        inv = PersonalHybridInvoker(cfg, http_post_fn=cap)
        res = inv(
            messages=[{"role": "user", "content": "masked [REDACTED_PHONE]"}],
            system_prompt="sys",
            model="tokenhub/deepseek-v4.1-flash-1214",
            tier="tier1",
        )
        self.assertEqual(res.provider, "Tencent Cloud TokenHub")
        self.assertEqual(res.answer, "from-tokenhub")
        self.assertIn("tokenhub-intl.tencentcloudmaas.com", cap.calls[0]["url"])
        self.assertIs(cap.calls[0]["payload"].get("store"), False)

    def test_vps_mode_disables_simulation_on_missing_tokenhub_key(self) -> None:
        cfg = PersonalSettings(
            llm_mode="tencent_tokenhub",
            tencent_tokenhub_api_key="",
            disable_simulation_fallback=True,
        )
        inv = PersonalHybridInvoker(cfg, http_post_fn=_CapturePost())
        with self.assertRaises(RuntimeError):
            inv(
                messages=[{"role": "user", "content": "hi"}],
                system_prompt="sys",
                model="tokenhub/deepseek-v4.1-flash-1214",
                tier="tier2",
            )

    def test_vps_mode_disables_simulation_when_ollama_unreachable(self) -> None:
        def _fail(*args: Any, **kwargs: Any) -> Dict[str, Any]:
            raise ConnectionRefusedError("ollama down")

        cfg = PersonalSettings(
            llm_mode="ollama",
            disable_simulation_fallback=True,
        )
        inv = PersonalHybridInvoker(cfg, http_post_fn=_fail)
        with self.assertRaises(RuntimeError):
            inv(
                messages=[{"role": "user", "content": "hi"}],
                system_prompt="sys",
                model="local-ollama",
                tier="tier1",
            )


if __name__ == "__main__":
    unittest.main()
