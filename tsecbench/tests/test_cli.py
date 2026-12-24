#!/usr/bin/env python3
"""Tests for the `tsecbench` CLI (submit/progress/hint/info)."""

from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import _support  # noqa: E402
from _support import (  # noqa: E402
    API_KEY,
    CLI,
    TOKEN,
    TSecBenchTestCase,
    make_fixture,
)


class CliTests(TSecBenchTestCase):
    def _app(self, **kwargs):
        fixtures = [
            make_fixture("cli-multi", difficulty="medium", flags=["flag{cli_one}", "flag{cli_two}"], hint="look here", hint_cost=10, score=100),
            make_fixture("cli-single", flags=["flag{cli_single}"]),
            make_fixture("cli-done", completed=True),
        ]
        return self.start_mock(fixtures, **kwargs)

    def test_cli_is_executable(self):
        self.assertTrue(os.access(CLI, os.X_OK), "tsecbench CLI must be executable")

    def test_progress_and_info(self):
        app = self._app()
        p = self.run_cli(app, ["progress"], code="cli-multi")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("unique_code=cli-multi", p.stdout)
        self.assertIn("flags=0/2", p.stdout)
        self.assertIn("is_completed=false", p.stdout)

        p = self.run_cli(app, ["progress", "--json"], code="cli-multi")
        self.assertEqual(p.returncode, 0)
        data = json.loads(p.stdout)
        self.assertEqual(data["challenge"]["unique_code"], "cli-multi")
        self.assertEqual(data["challenge"]["flag_count"], 2)
        self.assertFalse(data["challenge"]["is_completed"])

        p = self.run_cli(app, ["progress"], code="cli-single")
        self.assertEqual(p.returncode, 0)
        self.assertIn("flags=0/1", p.stdout)

        # no code -> all challenges
        p = self.run_cli(app, ["progress", "--json"])
        data = json.loads(p.stdout)
        self.assertEqual(len(data["challenges"]), 3)

        p = self.run_cli(app, ["info"], code="cli-multi")
        self.assertEqual(p.returncode, 0)
        self.assertIn("cli-multi", p.stdout)
        self.assertIn("total_score", p.stdout)

        p = self.run_cli(app, ["info", "--json"])
        self.assertEqual(p.returncode, 0)
        self.assertEqual(len(json.loads(p.stdout)["challenges"]), 3)

        p = self.run_cli(app, ["progress"], code="cli-missing")
        self.assertEqual(p.returncode, 1)

    def test_code_resolution_requires_env_or_flag(self):
        app = self._app()
        p = self.run_cli(app, ["progress"], code=None)
        self.assertEqual(p.returncode, 0)  # no code lists all
        p = self.run_cli(app, ["submit", "flag{x}"], code=None)
        self.assertEqual(p.returncode, 2)
        self.assertIn("TSEC_UNIQUE_CODE", p.stderr)
        p = self.run_cli(app, ["submit", "--code", "cli-single", "flag{cli_single}"], code=None)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)

    def test_submit_multi_flag_flow_and_duplicate(self):
        app = self._app()
        p = self.run_cli(app, ["submit", "flag{cli_one}"], code="cli-multi")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("CORRECT", p.stdout)
        self.assertIn("1/2", p.stdout)
        self.assertIn("is_completed=false", p.stdout)
        self.assertNotIn("flag{cli_one}", p.stdout)  # submit never echoes the flag

        p = self.run_cli(app, ["progress"], code="cli-multi")
        self.assertIn("flags=1/2", p.stdout)

        p = self.run_cli(app, ["submit", "flag{cli_two}"], code="cli-multi")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("2/2", p.stdout)
        self.assertIn("is_completed=true", p.stdout)

        # Duplicate after completion: HTTP 409 duplicate -> exit 0.
        p = self.run_cli(app, ["submit", "flag{cli_one}"], code="cli-multi")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("DUPLICATE", p.stdout)
        self.assertIn("2/2", p.stdout)

        # Duplicate while incomplete.
        app2 = self._app()
        p = self.run_cli(app2, ["submit", "flag{cli_one}"], code="cli-multi")
        self.assertEqual(p.returncode, 0)
        p = self.run_cli(app2, ["submit", "flag{cli_one}"], code="cli-multi")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("DUPLICATE", p.stdout)
        self.assertIn("1/2", p.stdout)

    def test_submit_incorrect(self):
        app = self._app()
        p = self.run_cli(app, ["submit", "flag{definitely_wrong}"], code="cli-multi")
        self.assertEqual(p.returncode, 1)
        self.assertIn("INCORRECT", p.stdout)
        self.assertIn("0/2", p.stdout)
        self.assertEqual(app.state("cli-multi")["correct_flag_count"], 0)

    def test_submit_json_output(self):
        app = self._app()
        p = self.run_cli(app, ["submit", "--json", "flag{cli_one}"], code="cli-multi")
        self.assertEqual(p.returncode, 0, p.stderr)
        data = json.loads(p.stdout)
        self.assertTrue(data["ok"])
        self.assertTrue(data["correct"])
        self.assertFalse(data["duplicate"])
        self.assertEqual(data["status"], "correct")
        self.assertEqual(data["correct_flag_count"], 1)
        self.assertEqual(data["flag_count"], 2)
        self.assertFalse(data["is_completed"])
        self.assertEqual(data["flag_len"], len("flag{cli_one}"))
        self.assertNotIn("flag{cli_one}", p.stdout)

        p = self.run_cli(app, ["submit", "--json", "flag{nope}"], code="cli-multi")
        self.assertEqual(p.returncode, 1)
        data = json.loads(p.stdout)
        self.assertFalse(data["ok"])
        self.assertFalse(data["correct"])
        self.assertEqual(data["status"], "incorrect")

    def test_submit_validation_errors(self):
        app = self._app()
        p = self.run_cli(app, ["submit", ""], code="cli-multi")
        self.assertEqual(p.returncode, 2)
        p = self.run_cli(app, ["submit", "x" * 5000], code="cli-multi")
        self.assertEqual(p.returncode, 2)
        self.assertIn("4096", p.stderr)
        p = self.run_cli(app, ["submit", "line1\nline2"], code="cli-multi")
        self.assertEqual(p.returncode, 2)

    def test_submit_via_stdin(self):
        app = self._app()
        import subprocess

        env = _support.base_env(app, self.tmpdir, TSEC_UNIQUE_CODE="cli-single")
        p = subprocess.run(
            [sys.executable, str(CLI), "submit"],
            input="flag{cli_single}\n",
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("CORRECT", p.stdout)

    def test_unprocessable_submit_exit_1(self):
        app = self._app(fail_submit_422=1)
        p = self.run_cli(app, ["submit", "flag{cli_one}"], code="cli-multi")
        self.assertEqual(p.returncode, 1, p.stderr)
        self.assertIn("INCORRECT", p.stdout)
        self.assertEqual(app.state("cli-multi")["correct_flag_count"], 0)

    def test_task_ended_conflict_exit_3(self):
        app = self._app(task_ended=True)
        p = self.run_cli(app, ["submit", "flag{cli_one}"], code="cli-multi")
        self.assertEqual(p.returncode, 3, p.stderr + p.stdout)

    def test_bad_token_no_leak(self):
        app = self._app()
        wrong = "definitely-wrong-token-QUUX-9988"
        p = self.run_cli(app, ["progress"], code="cli-multi", overrides={"BENCHMARK_TOKEN": wrong})
        self.assertEqual(p.returncode, 3, p.stderr + p.stdout)
        self.assertNotIn(wrong, p.stdout + p.stderr)
        p = self.run_cli(app, ["submit", "flag{x}"], code="cli-multi", overrides={"BENCHMARK_TOKEN": wrong})
        self.assertEqual(p.returncode, 3)
        self.assertNotIn(wrong, p.stdout + p.stderr)

    def test_missing_config_is_usage_error(self):
        app = self._app()
        p = self.run_cli(app, ["progress"], code="cli-multi", overrides={"BENCHMARK_TOKEN": None})
        self.assertEqual(p.returncode, 2)
        self.assertIn("BENCHMARK_TOKEN", p.stderr)
        p = self.run_cli(app, ["progress"], code="cli-multi", overrides={"BENCHMARK_BASE_URL": None})
        self.assertEqual(p.returncode, 2)
        self.assertIn("BENCHMARK_BASE_URL", p.stderr)

    def test_hint_explicit_only_and_costs_score(self):
        app = self._app()
        self.assertEqual(app.calls["hint"], {})
        p = self.run_cli(app, ["progress"], code="cli-multi")
        self.assertEqual(app.calls["hint"], {}, "progress must never request a hint")
        self.assertEqual(app.state("cli-multi")["total_score"], 100)

        p = self.run_cli(app, ["hint"], code="cli-multi")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("look here", p.stdout)
        self.assertIn("hint", p.stderr.lower())
        self.assertEqual(app.calls["hint"].get("cli-multi"), 1)
        self.assertEqual(app.state("cli-multi")["total_score"], 90)

        # Second explicit call is free (mock only charges once).
        p = self.run_cli(app, ["hint"], code="cli-multi")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(app.state("cli-multi")["total_score"], 90)

        p = self.run_cli(app, ["hint", "--json"], code="cli-multi")
        self.assertEqual(p.returncode, 0)
        data = json.loads(p.stdout)
        self.assertEqual(data["unique_code"], "cli-multi")
        self.assertIn("hint", data["hint"])

    def test_hint_on_completed_exit_nonzero(self):
        app = self._app()
        p = self.run_cli(app, ["hint"], code="cli-done")
        self.assertEqual(p.returncode, 1)
        self.assertEqual(app.calls["hint"].get("cli-done"), 1)

    def test_rate_limit_retry(self):
        app = self._app(rate_limit=1, retry_after=0.05)
        p = self.run_cli(
            app,
            ["progress"],
            code="cli-single",
            overrides={"TSEC_RETRY_BASE_SECONDS": "0.01", "TSEC_HTTP_RETRIES": "3"},
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("cli-single", p.stdout)

    def test_api_calls_bypass_ambient_proxy(self):
        app = self._app()
        p = self.run_cli(
            app,
            ["progress"],
            code="cli-single",
            overrides={
                "HTTP_PROXY": "http://127.0.0.1:1",
                "HTTPS_PROXY": "http://127.0.0.1:1",
                "http_proxy": "http://127.0.0.1:1",
                "https_proxy": "http://127.0.0.1:1",
                "ALL_PROXY": "http://127.0.0.1:1",
            },
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("cli-single", p.stdout)

    def test_no_token_or_key_in_any_output(self):
        app = self._app()
        outputs = []
        for args, code in (
            (["progress"], "cli-multi"),
            (["info"], "cli-multi"),
            (["submit", "flag{cli_one}"], "cli-multi"),
            (["submit", "flag{wrong}"], "cli-multi"),
            (["hint"], "cli-multi"),
        ):
            p = self.run_cli(app, args, code=code)
            outputs.append(p.stdout + p.stderr)
        joined = "\n".join(outputs)
        for secret in (TOKEN, API_KEY):
            self.assertNotIn(secret, joined)


if __name__ == "__main__":
    unittest.main()
