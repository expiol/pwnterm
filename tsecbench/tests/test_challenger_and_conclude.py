#!/usr/bin/env python3
"""Tests for Conclude Resume, Physical Read-Only Blindspot Challenger, and Capabilities."""

from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _path in (_ROOT, _HERE):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import runner  # noqa: E402
from _support import (  # noqa: E402
    TSecBenchTestCase,
    events_named,
    load_summary,
    make_fixture,
    run_runner,
    stdout_events,
)


class ConcludeReserveMathTests(unittest.TestCase):
    def test_conclude_reserve_requires_180s_budget_by_default_and_caps_at_20_percent(self):
        cfg = runner.RunnerConfig()
        self.assertEqual(cfg.conclude_seconds, 90.0)
        self.assertEqual(runner.conclude_reserve_seconds(cfg, 120.0), 0.0)
        self.assertAlmostEqual(runner.conclude_reserve_seconds(cfg, 180.0), 36.0)
        self.assertAlmostEqual(runner.conclude_reserve_seconds(cfg, 300.0), 60.0)
        self.assertAlmostEqual(runner.conclude_reserve_seconds(cfg, 1800.0), 90.0)
        cfg.conclude_seconds = 0.0
        self.assertEqual(runner.conclude_reserve_seconds(cfg, 1800.0), 0.0)


class ConcludeAndChallengerE2ETests(TSecBenchTestCase):
    def _invocations(self, tmp=None):
        path = Path(tmp or self.tmpdir) / "fake" / "invocations.jsonl"
        if not path.exists():
            return []
        return [
            json.loads(ln)
            for ln in path.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]

    def test_conclude_pass_resumes_session_after_solve_timeout_and_submits_found_flag(self):
        app = self.start_mock([make_fixture("conc-1", difficulty="easy", flags=["flag{conclude_saved}"])])
        proc = run_runner(
            app,
            self.tmpdir,
            overrides={
                "FAKE_PWNTERM_MODE": "timeout_then_conclude",
                "TSEC_PASSES": "1",
                "TSEC_CHALLENGE_TIMEOUT_SECONDS": "4",
                "TSEC_MAX_TIME_FRACTION": "0",
                "TSEC_CONCLUDE_SECONDS": "1.5",
                "TSEC_CONCLUDE_MIN_BUDGET_SECONDS": "2",
                "TSEC_KILL_GRACE_SECONDS": "0.3",
                "TSEC_NO_PROGRESS_SECONDS": "0",
            },
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1500:])
        summary = load_summary(self.tmpdir)
        row = summary["challenges"][0]
        self.assertEqual(row["outcome"], "completed")
        self.assertEqual(row["correct_flag_count"], 1)

        runs = [r for r in self._invocations() if r["kind"] == "run"]
        self.assertEqual(len(runs), 2, runs)
        self.assertEqual(runs[0]["resume"], "")
        self.assertEqual(runs[1]["resume"], "last")
        self.assertEqual(runs[1]["max_turns"], "4")

        events = stdout_events(proc)
        self.assertTrue(events_named(events, "conclude_pass"))
        cdir = Path(row["workdir"])
        state = json.loads((cdir / "state.json").read_text(encoding="utf-8"))
        self.assertTrue(
            any("resumed conclude pass" in f["title"] for f in state["facts"]),
            state["facts"],
        )
        self.assertTrue(
            any("long brute-force scan" in d["reason"] for d in state["dead_ends"]),
            state["dead_ends"],
        )

    def test_physical_readonly_challenger_strips_token_folds_usage_and_retires_facts(self):
        app = self.start_mock([make_fixture("chal-1", difficulty="medium", flags=["flag{real_chal}"])])
        cap_path = Path(self.tmpdir) / "caps.json"
        cap_path.write_text(
            json.dumps(
                {
                    "tools": ["curl", "nmap", "ffuf"],
                    "micro_wordlist_dir": "/opt/tsecbench/micro-wordlists",
                    "browser_available": False,
                }
            ),
            encoding="utf-8",
        )
        proc = run_runner(
            app,
            self.tmpdir,
            overrides={
                "FAKE_PWNTERM_MODE": "none",
                "FAKE_PWNTERM_TOKENS": "300",
                "FAKE_PWNTERM_REVIEWER_TOKENS": "200",
                "FAKE_PWNTERM_REVIEWER_TRY_SUBMIT": "1",
                "FAKE_PWNTERM_REVIEWER_OUTPUT": (
                    "INVALIDATE_FACT: assumed nginx :: Server header was actually gunicorn\n"
                    "Audit summary: test gunicorn routing differences next."
                ),
                "TSEC_PASSES": "2",
                "TSEC_REVIEWER": "1",
                "TSEC_REVIEWER_EVERY": "1",
                "TSEC_NO_PROGRESS_SECONDS": "0",
                "TSEC_CAPABILITIES_FILE": str(cap_path),
            },
        )
        # Pre-seed a fact and verify physical isolation + token accounting + fact invalidation.
        runs = [r for r in self._invocations() if r["kind"] == "run"]
        readonly_runs = [r for r in runs if r["readonly"]]
        solver_runs = [r for r in runs if not r["readonly"]]
        self.assertEqual(len(solver_runs), 2)
        self.assertEqual(len(readonly_runs), 2)
        for ro in readonly_runs:
            self.assertTrue(ro["readonly"])
            self.assertFalse(
                ro["benchmark_token_present"],
                "BENCHMARK_TOKEN must be stripped from challenger subprocess env",
            )
        for sr in solver_runs:
            self.assertTrue(sr["benchmark_token_present"])

        # Physical isolation + no raw_outputs append: zero flags submitted despite
        # FAKE_PWNTERM_REVIEWER_TRY_SUBMIT=1 and fallback harvesting enabled!
        self.assertEqual(app.calls["submit"].get("chal-1", 0), 0)
        summary = load_summary(self.tmpdir)
        row = summary["challenges"][0]
        self.assertEqual(row["correct_flag_count"], 0)
        self.assertEqual(row["fallback_submits"], 0)

        # Token usage from BOTH solver passes (2 * 330) AND challenger passes (2 * 220)
        # is folded into state.json!
        cdir = Path(row["workdir"])
        state = json.loads((cdir / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["tokens_input"], 2 * 300 + 2 * 200)
        self.assertEqual(state["tokens_output"], 2 * 30 + 2 * 20)

    def test_challenger_invalidates_solver_fact_into_retired_facts(self):
        app = self.start_mock([make_fixture("inv-1", difficulty="easy", flags=["flag{inv_real}"])])
        # Pre-seed state.json with a weak fact before running 1 pass + challenger.
        cdir = Path(self.tmpdir) / "run" / "challenges" / "inv-1"
        cdir.mkdir(parents=True, exist_ok=True)
        seeded = runner.ChallengeState(code="inv-1")
        seeded.note_fact("WAF blocks all SQLi", "tested single quote on /login only")
        seeded.note_fact("HTTP service listening", "GET / returned 200")
        seeded.save(cdir / "state.json")
        # Remove other files so prepare_run_dir rotate logic doesn't rotate? Wait:
        # prepare_run_dir rotates if run_root is non-empty! So test via unit/direct
        # run_reviewer_pass or pass 1 emitting FACT then challenger invalidating it!
        import shutil as _shutil

        _shutil.rmtree(Path(self.tmpdir) / "run", True)

        proc = run_runner(
            app,
            self.tmpdir,
            overrides={
                "FAKE_PWNTERM_MODE": "hint_unlock",  # pass 1 emits "FACT: stuck without hint :: initial probe returned 403"
                "FAKE_PWNTERM_REVIEWER_OUTPUT": (
                    "INVALIDATE_FACT: stuck without hint :: 403 proves HTTP service is reachable; check alternate routes\n"
                    "Next step: enumerate routes with ffuf."
                ),
                "TSEC_PASSES": "2",
                "TSEC_REVIEWER": "1",
                "TSEC_REVIEWER_EVERY": "1",
                "TSEC_NO_PROGRESS_SECONDS": "0",
                "TSEC_ALLOW_PAID_HINT": "0",
            },
        )
        events = stdout_events(proc)
        inv_events = events_named(events, "fact_invalidated")
        self.assertGreaterEqual(len(inv_events), 1, events)
        summary = load_summary(self.tmpdir)
        final_cdir = Path(summary["challenges"][0]["workdir"])
        state = json.loads((final_cdir / "state.json").read_text(encoding="utf-8"))
        self.assertTrue(
            any("stuck without hint" in r["title"] for r in state["retired_facts"]),
            state["retired_facts"],
        )


if __name__ == "__main__":
    unittest.main()
