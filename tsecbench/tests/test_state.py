#!/usr/bin/env python3
"""Tests for cross-pass challenge state and difficulty-budget scheduling.

These cover the competition-hardening work: a PwnTerm pass is a fresh process,
so anything learned in pass N must be persisted to be usable in pass N+1.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)  # tsecbench/, where runner.py lives
for _path in (_ROOT, _HERE):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import runner  # noqa: E402
from runner import (  # noqa: E402
    ChallengeState,
    RunnerConfig,
    challenge_budget_seconds,
    render_prompt,
)


class ChallengeStateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="tsec-state-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, True))
        self.path = self.tmp / "state.json"

    # -- basic mutation ---------------------------------------------------

    def test_known_bad_flags_are_deduped_and_capped(self):
        state = ChallengeState(code="c1")
        self.assertTrue(state.note_known_bad("flag{a}"))
        self.assertFalse(state.note_known_bad("flag{a}"))
        self.assertFalse(state.note_known_bad(""))
        for i in range(state.MAX_KNOWN_BAD + 10):
            state.note_known_bad("flag{bulk_%d}" % i)
        self.assertLessEqual(len(state.known_bad_flags), state.MAX_KNOWN_BAD)
        # oldest entries are dropped, newest retained
        self.assertIn("flag{bulk_%d}" % (state.MAX_KNOWN_BAD + 9), state.known_bad_flags)

    def test_dead_end_dedupes_on_reason_and_scope(self):
        state = ChallengeState()
        self.assertTrue(state.note_dead_end("sqli in login", "username field", "401"))
        self.assertFalse(state.note_dead_end("sqli in login", "username field", "different"))
        self.assertTrue(state.note_dead_end("sqli in login", "search field", "401"))
        self.assertEqual(len(state.dead_ends), 2)

    def test_fact_dedupes_on_title(self):
        state = ChallengeState()
        self.assertTrue(state.note_fact("Flask debug console", "/console returns werkzeug"))
        self.assertFalse(state.note_fact("Flask debug console", "other"))
        self.assertEqual(len(state.facts), 1)

    def test_blank_inputs_are_ignored(self):
        state = ChallengeState()
        self.assertFalse(state.note_dead_end(""))
        self.assertFalse(state.note_fact(""))
        state.note_submitted("")
        self.assertEqual(state.submitted, [])

    # -- persistence ------------------------------------------------------

    def test_round_trip_through_disk(self):
        state = ChallengeState(code="c9")
        state.note_known_bad("flag{bad}")
        state.note_dead_end("xss in search", "q param", "escaped")
        state.note_fact("nginx 1.25", "server header")
        state.note_submitted("flag{good}")
        state.pass_count = 3
        state.dry_streak = 1
        state.save(self.path)

        loaded = ChallengeState.load(self.path, code="c9")
        self.assertEqual(loaded.known_bad_flags, ["flag{bad}"])
        self.assertEqual(loaded.submitted, ["flag{good}"])
        self.assertEqual(loaded.pass_count, 3)
        self.assertEqual(loaded.dry_streak, 1)
        self.assertEqual(len(loaded.dead_ends), 1)
        self.assertEqual(loaded.dead_ends[0]["reason"], "xss in search")
        self.assertEqual(len(loaded.facts), 1)

    def test_load_missing_or_corrupt_file_is_empty(self):
        empty = ChallengeState.load(self.tmp / "nope.json", code="c")
        self.assertEqual(empty.known_bad_flags, [])
        self.path.write_text("{not json", encoding="utf-8")
        corrupt = ChallengeState.load(self.path, code="c")
        self.assertEqual(corrupt.known_bad_flags, [])
        self.path.write_text('["wrong type"]', encoding="utf-8")
        wrong = ChallengeState.load(self.path, code="c")
        self.assertEqual(wrong.pass_count, 0)

    def test_saved_state_has_no_secret_fields(self):
        """The state file is a working note, not a credential store.

        Asserts the real intent: none of the values that authenticate the run
        may reach disk. A bare substring check on "token" would also reject
        harmless counters such as ``tokens_input``, so the values are what we
        look for.
        """

        state = ChallengeState(code="c1")
        state.note_known_bad("flag{x}")
        state.save(self.path)
        blob = self.path.read_text(encoding="utf-8")
        lowered = blob.lower()
        for forbidden in (
            "api_key",
            "apikey",
            "authorization",
            "bearer ",
            "sk-",
            "benchmark_token",
            "llm_api_key",
        ):
            self.assertNotIn(forbidden, lowered)
        # Token *counts* are expected and are not secrets.
        self.assertIn("tokens_input", lowered)

    # -- rendering --------------------------------------------------------

    def test_render_helpers_are_empty_safe(self):
        state = ChallengeState()
        self.assertEqual(state.render_known_bad(), "(none yet)")
        self.assertEqual(state.render_dead_ends(), "(none yet)")
        self.assertEqual(state.render_facts(), "(none yet)")

    def test_render_known_bad_warns_against_resubmission(self):
        state = ChallengeState()
        state.note_known_bad("flag{wrong}")
        text = state.render_known_bad()
        self.assertIn("flag{wrong}", text)
        self.assertIn("REJECTED", text)
        self.assertIn("never submit", text.lower())

    def test_render_dead_ends_includes_scope_and_observation(self):
        state = ChallengeState()
        state.note_dead_end("path traversal", "../../etc/passwd", "403 from nginx")
        text = state.render_dead_ends()
        self.assertIn("path traversal", text)
        self.assertIn("../../etc/passwd", text)
        self.assertIn("403 from nginx", text)


class DifficultyBudgetTests(unittest.TestCase):
    def _cfg(self, **overrides) -> RunnerConfig:
        cfg = RunnerConfig()
        cfg.challenge_timeout = 7200.0
        cfg.max_time_fraction = 0.35
        for key, value in overrides.items():
            setattr(cfg, key, value)
        return cfg

    def test_default_bands(self):
        cfg = self._cfg()
        self.assertEqual(challenge_budget_seconds(cfg, {"difficulty": "easy"}, 100000.0), 1800.0)
        self.assertEqual(challenge_budget_seconds(cfg, {"difficulty": "medium"}, 100000.0), 3600.0)
        self.assertEqual(challenge_budget_seconds(cfg, {"difficulty": "hard"}, 100000.0), 7200.0)

    def test_unknown_difficulty_uses_fallback(self):
        cfg = self._cfg()
        self.assertEqual(
            challenge_budget_seconds(cfg, {"difficulty": "insane"}, 100000.0),
            runner.DIFFICULTY_BUDGET_FALLBACK,
        )
        self.assertEqual(
            challenge_budget_seconds(cfg, {}, 100000.0), runner.DIFFICULTY_BUDGET_FALLBACK
        )

    def test_configured_ceiling_wins_over_band(self):
        """An operator setting a small timeout must actually get that timeout."""
        cfg = self._cfg(challenge_timeout=2.0)
        self.assertEqual(challenge_budget_seconds(cfg, {"difficulty": "hard"}, 100000.0), 2.0)

    def test_remaining_time_fraction_caps_budget(self):
        cfg = self._cfg()
        # 1000s remaining * 0.35 = 350s, well below the hard band
        self.assertAlmostEqual(
            challenge_budget_seconds(cfg, {"difficulty": "hard"}, 1000.0), 350.0, places=4
        )

    def test_fraction_can_be_disabled(self):
        cfg = self._cfg(max_time_fraction=0.0)
        self.assertEqual(challenge_budget_seconds(cfg, {"difficulty": "hard"}, 100.0), 7200.0)

    def test_custom_bands_from_env_string(self):
        cfg = self._cfg(difficulty_budgets={"easy": 120.0, "hard": 3600.0})
        self.assertEqual(challenge_budget_seconds(cfg, {"difficulty": "easy"}, 100000.0), 120.0)
        self.assertEqual(challenge_budget_seconds(cfg, {"difficulty": "hard"}, 100000.0), 3600.0)

    def test_parse_difficulty_budgets(self):
        parsed = runner._parse_difficulty_budgets("easy=1800, medium=3600;hard=7200")
        self.assertEqual(parsed, {"easy": 1800.0, "medium": 3600.0, "hard": 7200.0})
        self.assertEqual(runner._parse_difficulty_budgets(""), {})
        self.assertEqual(runner._parse_difficulty_budgets("garbage"), {})
        self.assertEqual(runner._parse_difficulty_budgets("easy=0"), {})  # non-positive ignored

    def test_budget_is_never_zero_or_negative(self):
        cfg = self._cfg(challenge_timeout=0.0, max_time_fraction=0.0)
        self.assertGreater(challenge_budget_seconds(cfg, {"difficulty": "easy"}, 10.0), 0)


class PromptStateInjectionTests(unittest.TestCase):
    TEMPLATE = (
        "bad=[$known_bad_flags]\n"
        "dead=[$prior_dead_ends]\n"
        "facts=[$prior_facts]\n"
        "prev=$prior_pass_count pass=$pass_number\n"
    )

    def _render(self, state=None):
        return render_prompt(
            self.TEMPLATE,
            ch={"unique_code": "c1", "flag_count": 1, "correct_flag_count": 0},
            targets=["10.0.0.1:80"],
            workdir="/tmp/w",
            remaining_seconds=600.0,
            pass_number=2,
            passes_total="unlimited",
            state=state,
        )

    def test_without_state_uses_placeholders(self):
        text = self._render(None)
        self.assertIn("bad=[(none yet)]", text)
        self.assertIn("prev=0", text)

    def test_state_is_injected(self):
        state = ChallengeState(code="c1")
        state.note_known_bad("flag{wrong}")
        state.note_dead_end("sqli", "login", "401")
        state.note_fact("Flask app", "server header")
        state.pass_count = 1
        text = self._render(state)
        self.assertIn("flag{wrong}", text)
        self.assertIn("sqli", text)
        self.assertIn("Flask app", text)
        self.assertIn("prev=1", text)

    def test_shipped_template_declares_state_variables(self):
        template = (Path(runner._HERE) / "prompt.md").read_text(encoding="utf-8")
        for var in ("$known_bad_flags", "$prior_dead_ends", "$prior_facts", "$prior_pass_count"):
            self.assertIn(var, template, "%s missing from prompt.md" % var)
        # The note protocol must be documented or the state never fills up.
        self.assertIn("FACT:", template)
        self.assertIn("DEADEND:", template)


class NoteParserTests(unittest.TestCase):
    class _Ctx:
        def __init__(self):
            self.events = []

        def log(self, event, **fields):
            self.events.append((event, fields))

    def _absorb(self, text):
        ctx = self._Ctx()
        attempt = runner.ChallengeAttempt({"unique_code": "c1"}, Path(tempfile.mkdtemp()))
        runner._absorb_pass_notes(ctx, attempt, attempt.dir, text)
        return ctx, attempt

    def test_parses_fact_and_deadend_lines(self):
        ctx, attempt = self._absorb(
            "blah\n"
            "FACT: Flask debug console at /console :: curl -s /console returned werkzeug page\n"
            "DEADEND: SQLi in login :: ' OR 1=1-- :: normal 401, no SQL error\n"
        )
        self.assertEqual(len(attempt.state.facts), 1)
        self.assertEqual(attempt.state.facts[0]["title"], "Flask debug console at /console")
        self.assertEqual(len(attempt.state.dead_ends), 1)
        self.assertEqual(attempt.state.dead_ends[0]["reason"], "SQLi in login")
        self.assertEqual(attempt.state.dead_ends[0]["tested"], "' OR 1=1--")
        self.assertEqual(attempt.state.dead_ends[0]["observed"], "normal 401, no SQL error")
        self.assertTrue(any(e[0] == "notes_learned" for e in ctx.events))

    def test_ignores_unrelated_text(self):
        ctx, attempt = self._absorb("just some output\nno notes here\n")
        self.assertEqual(attempt.state.facts, [])
        self.assertEqual(attempt.state.dead_ends, [])
        self.assertEqual(ctx.events, [])

    def test_empty_input_is_safe(self):
        ctx, attempt = self._absorb("")
        self.assertEqual(attempt.state.facts, [])
        self.assertEqual(ctx.events, [])

    def test_tolerates_missing_optional_parts(self):
        ctx, attempt = self._absorb("DEADEND: reverse shell blocked\n")
        self.assertEqual(len(attempt.state.dead_ends), 1)
        self.assertEqual(attempt.state.dead_ends[0]["tested"], "")


class DryOutConfigTests(unittest.TestCase):
    def test_env_parsing_of_new_switches(self):
        env = {
            "TSEC_DRY_PASSES": "3",
            "TSEC_MAX_TIME_FRACTION": "0.5",
            "TSEC_ALLOW_FREE_HINT": "1",
            "TSEC_RESTART_ON_STALL": "true",
            "TSEC_REVIEWER": "yes",
            "TSEC_REVIEWER_EVERY": "4",
            "TSEC_DIFFICULTY_BUDGETS": "easy=900,hard=5400",
        }
        saved = {k: os.environ.get(k) for k in env}
        try:
            os.environ.update(env)
            cfg = runner.load_config(type("A", (), {"codes": None, "run_root": None, "dry_run": True})())
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        self.assertEqual(cfg.dry_passes, 3)
        self.assertAlmostEqual(cfg.max_time_fraction, 0.5)
        self.assertTrue(cfg.allow_free_hint)
        self.assertTrue(cfg.restart_on_stall)
        self.assertTrue(cfg.reviewer_enabled)
        self.assertEqual(cfg.reviewer_every, 4)
        self.assertEqual(cfg.difficulty_budgets, {"easy": 900.0, "hard": 5400.0})

    def test_defaults_keep_previous_behaviour(self):
        keys = [
            "TSEC_DRY_PASSES",
            "TSEC_MAX_TIME_FRACTION",
            "TSEC_ALLOW_FREE_HINT",
            "TSEC_RESTART_ON_STALL",
            "TSEC_REVIEWER",
            "TSEC_REVIEWER_EVERY",
            "TSEC_DIFFICULTY_BUDGETS",
        ]
        saved = {k: os.environ.pop(k, None) for k in keys}
        try:
            cfg = runner.load_config(type("A", (), {"codes": None, "run_root": None, "dry_run": True})())
        finally:
            for key, value in saved.items():
                if value is not None:
                    os.environ[key] = value
        self.assertEqual(cfg.dry_passes, 0)          # dry-out opt-in
        self.assertEqual(cfg.difficulty_budgets, {})  # built-in bands

    def test_fraction_is_clamped(self):
        for raw, expected in (("5", 1.0), ("-1", 0.0), ("nonsense", runner.DEFAULT_MAX_TIME_FRACTION)):
            self.assertAlmostEqual(runner._clamp_fraction(raw), expected)

    def test_default_challenge_timeout_unblocks_difficulty_bands(self):
        self.assertEqual(runner.DEFAULT_CHALLENGE_TIMEOUT, 7200.0)
        cfg = RunnerConfig()
        self.assertEqual(challenge_budget_seconds(cfg, {"difficulty": "easy"}, 100000.0), 1800.0)
        self.assertEqual(challenge_budget_seconds(cfg, {"difficulty": "medium"}, 100000.0), 3600.0)
        self.assertEqual(challenge_budget_seconds(cfg, {"difficulty": "hard"}, 100000.0), 7200.0)

    def test_wave_timeboxes_cap_budget_by_visit_index(self):
        self.assertEqual(runner._parse_wave_timeboxes("600, 1200; 2400"), [600.0, 1200.0, 2400.0])
        self.assertEqual(runner._parse_wave_timeboxes(""), [])
        cfg = RunnerConfig()
        cfg.wave_timeboxes = [600.0, 1200.0, 2400.0]
        self.assertEqual(
            challenge_budget_seconds(cfg, {"difficulty": "hard"}, 100000.0, visit_index=0),
            600.0,
        )
        self.assertEqual(
            challenge_budget_seconds(cfg, {"difficulty": "hard"}, 100000.0, visit_index=1),
            1200.0,
        )
        self.assertEqual(
            challenge_budget_seconds(cfg, {"difficulty": "hard"}, 100000.0, visit_index=5),
            2400.0,
        )
        # Explicit smaller difficulty/timeout ceiling still wins over wave timebox.
        self.assertEqual(
            challenge_budget_seconds(cfg, {"difficulty": "easy"}, 100000.0, visit_index=2),
            1800.0,
        )


class EpochRetiredFactsAndCapabilitiesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="tsec-v2-state-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, True))

    def test_target_epoch_and_retired_facts_round_trip(self):
        state = ChallengeState(code="ep-1")
        state.target_epoch = 2
        state.pass_count = 4
        state.note_fact("Backend is Django", "guessed from 404 html")
        state.note_fact("Port 8080 open", "curl -I returned 200")
        moved = state.invalidate_fact("Django", "Server header is Werkzeug/Flask")
        self.assertEqual(moved, 1)
        self.assertEqual([f["title"] for f in state.facts], ["Port 8080 open"])
        self.assertEqual(len(state.retired_facts), 1)
        self.assertEqual(state.retired_facts[0]["title"], "Backend is Django")
        self.assertIn("Werkzeug/Flask", state.retired_facts[0]["reason"])

        path = self.tmp / "state.json"
        state.save(path)
        loaded = ChallengeState.load(path, code="ep-1")
        self.assertEqual(loaded.target_epoch, 2)
        self.assertEqual(loaded.pass_count, 4)
        self.assertEqual([f["title"] for f in loaded.facts], ["Port 8080 open"])
        self.assertEqual(len(loaded.retired_facts), 1)
        self.assertIn("INVALIDATED", loaded.render_retired_facts())

    def test_capabilities_manifest_and_epistemic_prompt_injection(self):
        cap_file = self.tmp / "IMAGE_CAPABILITIES.json"
        cap_file.write_text(
            json.dumps(
                {
                    "tools": ["curl", "ffuf", "sqlmap", "gdb"],
                    "python_packages": ["pwntools", "pycryptodome", "z3-solver"],
                    "micro_wordlist_dir": "/opt/tsecbench/wordlists",
                    "browser_available": False,
                }
            ),
            encoding="utf-8",
        )
        template = (Path(runner._HERE) / "prompt.md").read_text(encoding="utf-8")
        state = ChallengeState(code="cap-1")
        state.target_epoch = 3
        state.note_fact("JWT alg none works", "assumed without testing")
        state.invalidate_fact("JWT alg none", "server rejected unsigned token with 401")
        rendered = render_prompt(
            template,
            ch={"unique_code": "cap-1", "flag_count": 1, "correct_flag_count": 0},
            targets=["10.20.30.40:8080"],
            workdir=str(self.tmp),
            remaining_seconds=900.0,
            pass_number=2,
            passes_total=3,
            state=state,
            capabilities_file=str(cap_file),
        )
        self.assertIn("ffuf", rendered)
        self.assertIn("pwntools", rendered)
        self.assertIn("/opt/tsecbench/wordlists", rendered)
        self.assertIn("NOT installed", rendered)
        self.assertIn("target epoch: 3", rendered)
        self.assertIn("JWT alg none works", rendered)
        self.assertIn("INVALIDATED", rendered)
        self.assertIn("4xx/5xx", rendered)

    def test_capabilities_summary_handles_probe_status_dicts(self):
        cap_file = self.tmp / "probe_caps.json"
        cap_file.write_text(
            json.dumps(
                {
                    "tools": {
                        "ffuf": {"available": True, "path": "/usr/bin/ffuf", "version": "2.1"},
                        "radare2": {"available": True, "path": "/usr/bin/r2"},
                        "ghidra": {"available": False, "path": ""},
                    },
                    "python_libs": {
                        "pwntools": {"available": True, "version": "4.12"},
                        "angr": {"available": False},
                    },
                    "wordlists": {
                        "dir": "/opt/tsecbench/wordlists",
                        "files": {
                            "web-paths.txt": {"available": True, "lines": 250},
                        },
                    },
                    "browser": {"available": True, "path": "/usr/bin/chromium"},
                }
            ),
            encoding="utf-8",
        )
        summary = runner.load_capabilities_summary(str(cap_file))
        self.assertIn("ffuf", summary)
        self.assertIn("radare2", summary)
        self.assertNotIn("ghidra", summary)
        self.assertIn("pwntools", summary)
        self.assertNotIn("angr", summary)
        self.assertIn("/opt/tsecbench/wordlists", summary)
        self.assertIn("web-paths.txt", summary)
        self.assertIn("/usr/bin/chromium", summary)


if __name__ == "__main__":
    unittest.main()
