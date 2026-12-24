#!/usr/bin/env python3
"""Optional real-PwnTerm headless smoke (skipped unless PWNTERM_TEST_BIN is set).

Run locally with a binary built from this repo::

    go build -o /tmp/pwnterm ./cmd/pwnterm
    PWNTERM_TEST_BIN=/tmp/pwnterm python3 -m unittest \
        discover -s tsecbench/tests -p 'test_real_pwnterm_smoke.py' -v

It runs the real PwnTerm binary through ``runner.py`` against the mock
TSecBench server + mock lab target + a scripted fake OpenAI-compatible model
server.  The "model" calls the real ``tsecbench`` CLI through PwnTerm's Bash
tool.  No network beyond loopback and no real LLM key are used.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from _support import (  # noqa: E402
    API_KEY,
    RUNNER,
    TOKEN,
    base_env,
    make_fixture,
    read_text_files,
)

try:
    from fake_openai import FakeOpenAI  # noqa: E402
except Exception:  # pragma: no cover
    FakeOpenAI = None  # type: ignore

REAL_BIN = os.environ.get("PWNTERM_TEST_BIN", "").strip()


@unittest.skipUnless(
    REAL_BIN and os.path.isfile(REAL_BIN) and os.access(REAL_BIN, os.X_OK),
    "set PWNTERM_TEST_BIN=/path/to/pwnterm to run the real-PwnTerm smoke",
)
class RealPwnTermSmoke(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="tsecbench-real-")
        self.addCleanup(shutil.rmtree, self.tmpdir, True)

    def test_real_pwnterm_headless_submits_flag_via_cli(self):
        flag = "flag{real_pwnterm_smoke}"
        app = self._start(app_fixture(flag))
        llm = FakeOpenAI(
            "tsecbench submit '%s' && tsecbench progress" % flag,
            auth_token=API_KEY,
        ).start()
        self.addCleanup(llm.stop)
        env = base_env(
            app,
            self.tmpdir,
            PWNTERM_BIN=REAL_BIN,
            GATEWAY_MODE="off",
            LLM_BASE_URL=llm.base_url,
            LLM_MODEL="fake-model",
            TSEC_MAX_TURNS="6",
            TSEC_CHALLENGE_TIMEOUT_SECONDS="90",
            TSEC_TOTAL_TIME_LIMIT_SECONDS="150",
            TSEC_RESERVE_SECONDS="10",
            TSEC_MAX_CONCURRENCY="1",
        )
        proc = subprocess.run(
            [sys.executable, str(RUNNER)],
            env=env,
            capture_output=True,
            text=True,
            timeout=150,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + "\n" + proc.stdout[-2500:])
        summary = json.loads((Path(self.tmpdir) / "run" / "summary.json").read_text())
        self.assertEqual(summary["exit_reason"], "completed")
        row = summary["challenges"][0]
        self.assertEqual(row["outcome"], "completed")
        self.assertTrue(row["task_id"].startswith("tsk_"))
        self.assertEqual(row["correct_flag_count"], 1)
        self.assertTrue(row["close"]["ok"])
        self.assertEqual(app.active_count(), 0)
        self.assertEqual(app.calls["hint"], {})
        self.assertEqual(app.calls["submit"].get("real-1"), 1)

        # Real PwnTerm reached the fake model twice: tool call + final answer.
        self.assertEqual(llm.request_count, 2)
        self.assertTrue(
            all(r["authorization"] == "Bearer " + API_KEY for r in llm.requests),
            "real PwnTerm did not send the LLM API key",
        )
        self.assertTrue(any(r["tools"] for r in llm.requests), "no tools advertised")
        # The tsecbench control plane must bypass PwnTerm's target-egress proxy,
        # otherwise BENCHMARK_TOKEN would end up in PwnTerm's traffic DB.
        for root in (Path(self.tmpdir) / "run", Path(self.tmpdir) / "home"):
            text = read_text_files(root)
            self.assertNotIn(TOKEN, text, "benchmark token leaked under %s" % root)
            self.assertNotIn(API_KEY, text, "LLM key leaked under %s" % root)
        self.assertNotIn(TOKEN, proc.stdout + proc.stderr)
        self.assertNotIn(API_KEY, proc.stdout + proc.stderr)
        self.assertGreater(
            len((Path(row["workdir"]) / "pwnterm.pass1.log").read_text()),
            1000,
        )

    def _start(self, fixtures):
        import mock_server

        app = mock_server.MockTSecBench(
            fixtures, token=TOKEN, ready_delay=0.03
        )
        app.start()
        self.addCleanup(app.stop)
        return app


def app_fixture(flag):
    return [make_fixture("real-1", flags=[flag], description="Real-PwnTerm smoke target.")]


if __name__ == "__main__":
    unittest.main()
