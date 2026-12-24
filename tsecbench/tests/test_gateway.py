#!/usr/bin/env python3
"""Gateway rewrite unit tests."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
sys.path.insert(0, str(Path(_HERE).resolve().parent))

import gateway  # noqa: E402
from gateway import (  # noqa: E402
    GATEWAY_SUFFIX,
    GatewayError,
    effective_llm_base_url,
    host_allowed,
    rewrite_llm_base_url,
)


class RewriteTests(unittest.TestCase):
    def test_deepseek_and_kimi_examples(self):
        self.assertEqual(
            rewrite_llm_base_url("https://api.deepseek.com/v1"),
            "http://api.deepseek.com.tsecbench.gw/v1",
        )
        self.assertEqual(
            rewrite_llm_base_url("https://api.moonshot.cn/v1"),
            "http://api.moonshot.cn.tsecbench.gw/v1",
        )
        self.assertEqual(
            rewrite_llm_base_url("https://api.openai.com/v1"),
            "http://api.openai.com.tsecbench.gw/v1",
        )
        self.assertEqual(
            rewrite_llm_base_url("https://dashscope.aliyuncs.com/compatible-mode/v1"),
            "http://dashscope.aliyuncs.com.tsecbench.gw/compatible-mode/v1",
        )

    def test_preserves_port_path_query(self):
        self.assertEqual(
            rewrite_llm_base_url("https://api.example.com:8443/v1/chat?api-version=2024&x=1"),
            "http://api.example.com.tsecbench.gw:8443/v1/chat?api-version=2024&x=1",
        )

    def test_http_input_stays_http(self):
        self.assertEqual(
            rewrite_llm_base_url("http://api.example.com/v1"),
            "http://api.example.com.tsecbench.gw/v1",
        )

    def test_idempotent_if_already_gateway_host(self):
        self.assertEqual(
            rewrite_llm_base_url("http://api.deepseek.com.tsecbench.gw/v1"),
            "http://api.deepseek.com.tsecbench.gw/v1",
        )
        self.assertEqual(
            rewrite_llm_base_url("https://api.deepseek.com.tsecbench.gw/v1"),
            "http://api.deepseek.com.tsecbench.gw/v1",
        )

    def test_trailing_slash_and_whitespace_preserved_shape(self):
        self.assertEqual(
            rewrite_llm_base_url("  https://api.example.com/v1/  "),
            "http://api.example.com.tsecbench.gw/v1/",
        )

    def test_rejects_invalid_urls(self):
        for bad in (
            "",
            "api.example.com/v1",
            "ftp://api.example.com/v1",
            "https://",
            "https://user:pass@api.example.com/v1",
            "https://api.example.com/v1#frag",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(GatewayError):
                    rewrite_llm_base_url(bad)

    def test_ipv6_literal_rejected(self):
        with self.assertRaises(GatewayError):
            rewrite_llm_base_url("http://[::1]:8080/v1")


class AllowlistTests(unittest.TestCase):
    def test_host_allowed(self):
        self.assertTrue(host_allowed("api.deepseek.com", None))
        self.assertTrue(host_allowed("api.deepseek.com", []))
        self.assertTrue(host_allowed("api.deepseek.com", ["api.deepseek.com"]))
        self.assertTrue(host_allowed("api.deepseek.com", ["*.deepseek.com"]))
        self.assertTrue(host_allowed("api.deepseek.com", [".deepseek.com"]))
        self.assertTrue(host_allowed("API.DEEPSEEK.COM.", ["api.deepseek.com"]))
        self.assertFalse(host_allowed("api.deepseek.com.evil.test", ["*.deepseek.com"]))
        self.assertFalse(host_allowed("deepseek.com", ["*.deepseek.com"]))
        self.assertFalse(host_allowed("api.moonshot.cn", ["*.deepseek.com"]))
        self.assertTrue(host_allowed("anything.example", ["*"]))

    def test_rewrite_enforces_allowlist_on_original_host(self):
        self.assertEqual(
            rewrite_llm_base_url("https://api.deepseek.com/v1", ["*.deepseek.com"]),
            "http://api.deepseek.com.tsecbench.gw/v1",
        )
        with self.assertRaises(GatewayError):
            rewrite_llm_base_url("https://api.moonshot.cn/v1", ["*.deepseek.com"])
        # The gateway-suffixed host must not be what the allowlist is checked against.
        with self.assertRaises(GatewayError):
            rewrite_llm_base_url("https://api.deepseek.com.tsecbench.gw/v1", ["api.deepseek.com"])


class EffectiveModeTests(unittest.TestCase):
    def test_gateway_on_default(self):
        self.assertEqual(
            effective_llm_base_url("https://api.deepseek.com/v1"),
            "http://api.deepseek.com.tsecbench.gw/v1",
        )
        self.assertEqual(
            effective_llm_base_url("https://api.deepseek.com/v1", "on"),
            "http://api.deepseek.com.tsecbench.gw/v1",
        )
        self.assertEqual(
            effective_llm_base_url("https://api.deepseek.com/v1", "ON"),
            "http://api.deepseek.com.tsecbench.gw/v1",
        )

    def test_gateway_off_keeps_original(self):
        self.assertEqual(
            effective_llm_base_url("https://api.deepseek.com/v1", "off"),
            "https://api.deepseek.com/v1",
        )
        self.assertEqual(
            effective_llm_base_url("http://127.0.0.1:8000/v1", "off"),
            "http://127.0.0.1:8000/v1",
        )

    def test_bad_mode(self):
        with self.assertRaises(GatewayError):
            effective_llm_base_url("https://api.deepseek.com/v1", "maybe")

    def test_off_still_checks_allowlist_when_given(self):
        self.assertEqual(
            effective_llm_base_url(
                "https://api.deepseek.com/v1", "off", ["*.deepseek.com"]
            ),
            "https://api.deepseek.com/v1",
        )
        with self.assertRaises(GatewayError):
            effective_llm_base_url(
                "https://api.moonshot.cn/v1", "off", ["*.deepseek.com"]
            )

    def test_suffix_constant(self):
        self.assertEqual(GATEWAY_SUFFIX, ".tsecbench.gw")


if __name__ == "__main__":
    unittest.main()
