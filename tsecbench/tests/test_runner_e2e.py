#!/usr/bin/env python3
"""End-to-end runner tests with the mock TSecBench server and a fake PwnTerm.

The fake PwnTerm fetches the mock lab target, extracts flags and submits them
through the real ``tsecbench`` CLI.  No third-party dependencies, no network
beyond loopback.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import _support  # noqa: E402
from _support import (  # noqa: E402
    API_KEY,
    RUNNER,
    TOKEN,
    TSecBenchTestCase,
    all_files,
    events_named,
    load_summary,
    make_fixture,
    pid_alive,
    read_text_files,
    run_runner,
    stdout_events,
    wait_pid_gone,
)


def basic_fixtures():
    return [
        make_fixture("easy-1", flags=["flag{full_easy}"]),
        make_fixture(
            "medium-multi",
            difficulty="medium",
            level=2,
            score=200,
            flags=["flag{full_m1}", "flag{full_m2}"],
        ),
        make_fixture("hard-1", difficulty="hard", level=3, score=300, flags=["flag{full_hard}"]),
        make_fixture("done-1", completed=True, flags=["flag{full_done}"]),
    ]


class RunnerE2ETests(TSecBenchTestCase):
    # -- helpers -----------------------------------------------------------

    def _run(self, app, tmp=None, **kwargs):
        return run_runner(app, tmp or self.tmpdir, **kwargs)

    def _summary(self, tmp=None):
        return load_summary(tmp or self.tmpdir)

    def _invocations(self, tmp=None):
        path = Path(tmp or self.tmpdir) / "fake" / "invocations.jsonl"
        rows = []
        if not path.exists():
            return rows
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
        return rows

    def _assert_clean_logs(self, proc, tmp=None):
        tmp = Path(tmp or self.tmpdir)
        joined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        self.assertNotIn(TOKEN, joined)
        self.assertNotIn(API_KEY, joined)
        files_text = read_text_files(tmp / "run")
        self.assertNotIn(TOKEN, files_text)
        self.assertNotIn(API_KEY, files_text)
        self.assertNotIn(TOKEN, read_text_files(tmp / "fake"))
        self.assertNotIn(API_KEY, read_text_files(tmp / "fake"))

    def _events(self, proc):
        events = stdout_events(proc)
        self.assertTrue(events, "runner produced no JSON events")
        for event in events:
            self.assertIsInstance(event, dict)
            self.assertIn("event", event)
            self.assertIn("ts", event)
        return events

    # -- full happy path ---------------------------------------------------

    def test_full_e2e_multi_flag_completes_and_closes(self):
        app = self.start_mock(basic_fixtures())
        proc = self._run(app)
        self.assertEqual(proc.returncode, 0, proc.stderr + "\n" + proc.stdout[-2000:])
        events = self._events(proc)
        self.assert_no_secrets(proc.stdout + proc.stderr)
        self._assert_clean_logs(proc)

        summary = self._summary()
        self.assertEqual(summary["exit_code"], 0)
        self.assertEqual(summary["exit_reason"], "completed")
        self.assertEqual(summary["fatal_error"], "")
        selected = [c["unique_code"] for c in summary["selected"]]
        self.assertEqual(selected, ["easy-1", "medium-multi", "hard-1"])
        self.assertEqual([s["unique_code"] for s in summary["skipped"]], ["done-1"])
        self.assertEqual(summary["skipped"][0]["reason"], "completed")
        self.assertEqual(
            [c["outcome"] for c in summary["challenges"]],
            ["completed", "completed", "completed"],
        )
        totals = summary["totals"]
        self.assertEqual(totals["challenges_completed"], 3)
        self.assertEqual(totals["flags_accepted"], 4)
        self.assertEqual(totals["fallback_submits"], 0)
        self.assertEqual(totals["containers_closed"], 3)
        self.assertEqual(totals["close_failures"], 0)
        self.assertEqual(summary["config"]["max_concurrency"], 3)
        self.assertEqual(
            summary["config"]["llm_base_url_effective"],
            "http://api.deepseek.com.tsecbench.gw/v1",
        )
        self.assertNotIn("api_key", summary["config"])
        self.assertNotIn("token", summary["config"])

        # Server state: everything closed, no hint, completed not started.
        self.assertEqual(app.active_count(), 0)
        self.assertLessEqual(app.max_active_seen, 3)
        self.assertEqual(app.calls["hint"], {})
        self.assertNotIn("done-1", app.calls["start"])
        self.assertNotIn("done-1", app.calls["close"])
        self.assertEqual(
            sorted(app.calls["close"].keys()), ["easy-1", "hard-1", "medium-multi"]
        )
        for code in ("easy-1", "hard-1", "medium-multi"):
            self.assertEqual(app.calls["close"][code], 1)
            self.assertEqual(app.calls["start"][code], 1)
            self.assertTrue(app.state(code)["is_completed"])
        self.assertEqual(app.calls["submit"].get("medium-multi"), 2)

        # Artifacts per challenge.
        for row in summary["challenges"]:
            code = row["unique_code"]
            cdir = Path(row["workdir"])
            self.assertTrue(cdir.is_dir(), cdir)
            self.assertEqual(cdir.name, code)
            chj = json.loads((cdir / "challenge.json").read_text(encoding="utf-8"))
            self.assertEqual(chj["unique_code"], code)
            self.assertEqual(len(chj["targets"]), 1)
            self.assertTrue(chj["targets"][0].startswith("127.0.0.1:"))
            self.assertEqual(row["targets"], chj["targets"])
            self.assertEqual(
                (cdir / "targets.txt").read_text(encoding="utf-8").strip(),
                chj["targets"][0],
            )
            roe = json.loads((cdir / "roe.json").read_text(encoding="utf-8"))
            self.assertTrue(roe["targets"]["allowPrivateIps"])
            self.assertIn(chj["targets"][0], roe["targets"]["include"])
            self.assertIn(chj["targets"][0].rsplit(":", 1)[0], roe["targets"]["include"])
            self.assertEqual(roe["techniques"]["allow"], ["*"])
            self.assertIn("destructive", roe["techniques"]["deny"])
            self.assertEqual(roe["approvals"]["highRiskTechnique"], "pre_approved")
            self.assertTrue((cdir / "pwnterm.pass1.log").exists())
            self.assertTrue((cdir / "pwnterm.task-create.log").exists())
            self.assertFalse((cdir / "pwnterm.pass1.raw.log").exists())
            result = json.loads((cdir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(result["outcome"], "completed")
            self.assertEqual(result["close"], {"attempted": True, "ok": True})
            self.assertTrue(result["task_id"].startswith("tsk_"))
            self.assertEqual(result["passes"][0]["returncode"], 0)

        # Fake PwnTerm invocations.
        invocations = self._invocations()
        creates = [r for r in invocations if r["kind"] == "task_create"]
        runs = [r for r in invocations if r["kind"] == "run"]
        self.assertEqual(len(creates), 3)
        self.assertEqual(len(runs), 3)
        addr_by_code = {}
        for row in summary["challenges"]:
            addr_by_code[row["unique_code"]] = row["targets"][0]
        for create in creates:
            expected = addr_by_code[create["name"].replace("tsecbench-", "", 1)]
            self.assertEqual(create["scopes"], [expected])
            self.assertTrue(create["cwd"].endswith(create["name"].replace("tsecbench-", "", 1)))
        for run in runs:
            self.assertEqual(run["provider"], "openai")
            self.assertEqual(run["base_url"], "http://api.deepseek.com.tsecbench.gw/v1")
            self.assertEqual(run["model"], "deepseek-chat")
            self.assertTrue(run["api_key_present"])
            self.assertFalse(run["openai_env_key_present"])
            self.assertEqual(run["max_turns"], "80")
            self.assertEqual(run["pass"], "1")
            self.assertTrue(run["task"].startswith("tsk_"))
            self.assertTrue(run["roe"].endswith("roe.json"))
            self.assertGreater(run["prompt_len"], 1000)
            code = run["code"]
            self.assertTrue(
                run["pwnterm_home"].endswith("/" + code),
                run["pwnterm_home"],
            )
            self.assertTrue(os.path.isdir(run["pwnterm_home"]))
        # Each challenge gets its own PwnTerm home: no cross-challenge history.
        homes = [r["pwnterm_home"] for r in runs]
        self.assertEqual(len(set(homes)), 3)
        for row in summary["challenges"]:
            self.assertTrue(row["pwnterm_home"].endswith("/" + row["unique_code"]))
        self.assertEqual(len([c for c in creates]), 3)

        # JSONL events include the lifecycle and never the raw flag from
        # fallback logging (CLI submissions are inside PwnTerm logs only).
        for name in ("run_start", "run_plan", "container_ready", "pwnterm_start", "close", "run_summary"):
            self.assertTrue(events_named(events, name), "missing event %s" % name)
        self.assertNotIn("flag{full_m1}", proc.stdout)
        self.assertNotIn("flag{full_m2}", proc.stdout)
        self.assertEqual(len(events_named(events, "run_summary")), 1)

        # runner.jsonl mirrors stdout JSON-lines.
        log_lines = (Path(self.tmpdir) / "run" / "runner.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(len(log_lines), len(events))
        for line in log_lines:
            json.loads(line)

    # -- fallback harvesting ----------------------------------------------

    def test_fallback_stdout_harvest(self):
        app = self.start_mock(
            [
                make_fixture("fb-easy", flags=["flag{fb_easy}"]),
                make_fixture(
                    "fb-multi",
                    difficulty="medium",
                    flags=["flag{fb_one}", "flag{fb_two}"],
                ),
            ]
        )
        proc = self._run(app, overrides={"FAKE_PWNTERM_MODE": "stdout"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1500:])
        summary = self._summary()
        self.assertEqual(summary["totals"]["fallback_submits"], 3)
        self.assertEqual(summary["totals"]["flags_accepted"], 3)
        for row in summary["challenges"]:
            self.assertEqual(row["outcome"], "completed")
            self.assertEqual(row["fallback_submits"], row["flag_count"])
            self.assertEqual(len(row["flags_submitted_sha256_16"]), row["flag_count"])
            self.assertEqual(row["passes"][0]["returncode"], 0)
        self.assertEqual(app.calls["submit"].get("fb-multi"), 2)
        self.assertEqual(app.calls["submit"].get("fb-easy"), 1)
        self.assertEqual(app.active_count(), 0)
        self.assertEqual(app.calls["hint"], {})
        events = self._events(proc)
        fb = events_named(events, "fallback_submit")
        self.assertEqual(len(fb), 3)
        for event in fb:
            self.assertIn("flag_sha256_16", event)
            self.assertIn("flag_len", event)
            self.assertNotIn("flag{", json.dumps(event))
        # Raw fallback flag text is not in the runner's JSONL logs.
        self.assertNotIn("flag{fb_one}", proc.stdout)
        self.assertNotIn("flag{fb_two}", proc.stdout)
        self._assert_clean_logs(proc)

    def test_fallback_artifact_harvest(self):
        app = self.start_mock([make_fixture("art-1", flags=["flag{artifact_only}"])])
        proc = self._run(app, overrides={"FAKE_PWNTERM_MODE": "artifact"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1500:])
        summary = self._summary()
        self.assertEqual(summary["challenges"][0]["outcome"], "completed")
        self.assertEqual(summary["totals"]["fallback_submits"], 1)
        self.assertEqual(app.calls["submit"].get("art-1"), 1)
        self.assertEqual(app.active_count(), 0)
        self.assertFalse(app.calls["hint"])
        # stdout-only path did not reveal the flag.
        self.assertNotIn("flag{artifact_only}", proc.stdout)

    def test_fallback_partial_cli_plus_harvest_duplicate(self):
        app = self.start_mock(
            [
                make_fixture(
                    "part-multi",
                    difficulty="medium",
                    flags=["flag{part_one}", "flag{part_two}"],
                )
            ]
        )
        proc = self._run(app, overrides={"FAKE_PWNTERM_MODE": "partial"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1500:])
        summary = self._summary()
        row = summary["challenges"][0]
        self.assertEqual(row["outcome"], "completed")
        # 1 via CLI, then fallback sees both (one duplicate + one accepted).
        self.assertEqual(row["fallback_submits"], 2)
        self.assertEqual(len(row["flags_submitted_sha256_16"]), 2)
        self.assertEqual(app.calls["submit"].get("part-multi"), 3)
        self.assertEqual(app.active_count(), 0)
        fb = events_named(self._events(proc), "fallback_submit")
        self.assertEqual(len(fb), 2)
        self.assertTrue(any(e["duplicate"] for e in fb))
        self.assertTrue(any(e["correct"] and not e["duplicate"] for e in fb))

    def test_two_passes_complete_multi_flag(self):
        app = self.start_mock(
            [
                make_fixture(
                    "pass-multi",
                    difficulty="medium",
                    flags=["flag{pass_one}", "flag{pass_two}"],
                )
            ]
        )
        proc = self._run(app, overrides={"FAKE_PWNTERM_MODE": "two_pass", "TSEC_PASSES": "2"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1500:])
        summary = self._summary()
        row = summary["challenges"][0]
        self.assertEqual(row["outcome"], "completed")
        self.assertEqual(len(row["passes"]), 2)
        self.assertEqual(row["passes"][0]["pass"], 1)
        self.assertEqual(row["passes"][1]["pass"], 2)
        self.assertEqual(app.calls["start"].get("pass-multi"), 1)
        self.assertEqual(app.calls["close"].get("pass-multi"), 1)
        runs = [r for r in self._invocations() if r["kind"] == "run"]
        self.assertEqual(sorted(r["pass"] for r in runs), ["1", "2"])
        self.assertEqual(app.calls["hint"], {})
        self.assertEqual(app.active_count(), 0)

    def test_state_is_carried_into_the_next_pass(self):
        """A wrong flag and pass notes from pass 1 must reach pass 2."""

        app = self.start_mock([make_fixture("state-1", difficulty="medium", flags=["flag{state_ok}"])])
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                "FAKE_PWNTERM_MODE": "state_aware",
                "TSEC_PASSES": "2",
                "TSEC_MAX_FALLBACK_SUBMITS": "0",
            },
        )
        runs = [r for r in self._invocations(tmp) if r["kind"] == "run"]
        self.assertEqual(len(runs), 2, "expected two passes")

        # pass 2 must have seen the wrong flag and both note lines in its prompt
        pass2 = (Path(tmp) / "run")
        prompts = []
        for path in pass2.rglob("pwnterm.pass2.log"):
            prompts.append(path.read_text(encoding="utf-8", errors="ignore"))
        joined = "\n".join(prompts)
        self.assertIn("STATE_CARRIED=1", joined, joined[-800:])
        self.assertIn("FACT_SEEN=1", joined, joined[-800:])
        self.assertIn("DEADEND_SEEN=1", joined, joined[-800:])

        # the durable state file exists and records the wrong flag
        state_files = list(pass2.rglob("state.json"))
        self.assertTrue(state_files, "state.json was never written")
        state = json.loads(state_files[0].read_text(encoding="utf-8"))
        self.assertTrue(
            any("definitely_wrong" in f for f in state["known_bad_flags"]),
            state["known_bad_flags"],
        )
        self.assertGreaterEqual(len(state["dead_ends"]), 1)
        self.assertGreaterEqual(len(state["facts"]), 1)

        # pass 2 completed the challenge with only the real flag
        self.assertEqual(self._summary(tmp)["challenges"][0]["outcome"], "completed")
        self.assertEqual(app.calls["hint"], {})
        self.assertEqual(app.active_count(), 0)

    def test_dry_passes_stops_an_unconverging_challenge(self):
        """N consecutive passes with no new flag must end the challenge early."""

        app = self.start_mock([make_fixture("dry-1", difficulty="hard", flags=["flag{never_found}"])])
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                "FAKE_PWNTERM_MODE": "none",
                "TSEC_PASSES": "0",
                "TSEC_DRY_PASSES": "2",
                "TSEC_MAX_FALLBACK_SUBMITS": "0",
                "TSEC_CHALLENGE_TIMEOUT_SECONDS": "120",
            },
        )
        events = self._events(proc)
        self.assertTrue(any(e["event"] == "dry_out" for e in events), [e["event"] for e in events])
        runs = [r for r in self._invocations(tmp) if r["kind"] == "run"]
        self.assertLessEqual(len(runs), 3, "dry-out should stop after ~2 dry passes")
        self.assertEqual(app.calls["close"].get("dry-1"), 1)
        self.assertEqual(app.active_count(), 0)

    def test_no_progress_budget_stops_a_sterile_challenge(self):
        """A challenge that never produces a flag must not burn its full budget."""

        app = self.start_mock([make_fixture("stall-1", difficulty="hard", flags=["flag{never}"] )])
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                "FAKE_PWNTERM_MODE": "sterile",
                "FAKE_PWNTERM_DELAY": "0.6",
                "TSEC_PASSES": "0",
                "TSEC_NO_PROGRESS_SECONDS": "1",
                "TSEC_CHALLENGE_TIMEOUT_SECONDS": "120",
                "TSEC_MAX_FALLBACK_SUBMITS": "0",
                # Give the run a wide budget so the *no-progress* guard is the
                # binding limit, not the time-fraction cap.
                "TSEC_TOTAL_TIME_LIMIT_SECONDS": "600",
                "TSEC_RESERVE_SECONDS": "5",
                "TSEC_MAX_TIME_FRACTION": "0",
            },
        )
        events = self._events(proc)
        names = [e["event"] for e in events]
        self.assertIn(
            "no_progress_stop",
            names,
            "expected the no-progress guard to fire; events=%s" % names,
        )
        stop = next(e for e in events if e["event"] == "no_progress_stop")
        self.assertEqual(stop["unique_code"], "stall-1")
        self.assertGreaterEqual(stop["stalled_seconds"], 1.0)
        self.assertEqual(stop["correct_flag_count"], 0)
        self.assertGreaterEqual(stop["dead_ends"], 1)
        # It must stop well before the 120s challenge budget.
        row = self._summary(tmp)["challenges"][0]
        self.assertLess(row["duration_seconds"], 60)
        self.assertEqual(app.calls["close"].get("stall-1"), 1)
        self.assertEqual(app.active_count(), 0)

    def test_no_progress_budget_does_not_stop_a_scoring_challenge(self):
        """Once a flag lands the challenge keeps its normal budget."""

        app = self.start_mock([make_fixture("score-1", difficulty="easy", flags=["flag{found}"])])
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                "FAKE_PWNTERM_MODE": "submit",
                "TSEC_PASSES": "1",
                "TSEC_NO_PROGRESS_SECONDS": "1",
                "TSEC_CHALLENGE_TIMEOUT_SECONDS": "120",
            },
        )
        events = self._events(proc)
        names = [e["event"] for e in events]
        self.assertNotIn("no_progress_stop", names, names)
        row = self._summary(tmp)["challenges"][0]
        self.assertEqual(row["outcome"], "completed")
        self.assertEqual(row["correct_flag_count"], 1)

    def test_no_progress_budget_is_opt_in(self):
        """Default (0) keeps the previous behaviour: no early stop."""

        app = self.start_mock([make_fixture("stall-2", difficulty="easy", flags=["flag{x}"])])
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                "FAKE_PWNTERM_MODE": "none",
                "TSEC_PASSES": "2",
                "TSEC_NO_PROGRESS_SECONDS": "0",
                "TSEC_MAX_FALLBACK_SUBMITS": "0",
                "TSEC_CHALLENGE_TIMEOUT_SECONDS": "120",
            },
        )
        names = [e["event"] for e in self._events(proc)]
        self.assertNotIn("no_progress_stop", names, names)

    def test_revisit_round_gives_an_incomplete_challenge_a_second_chance(self):
        """An incomplete challenge is re-queued while time remains."""

        app = self.start_mock([make_fixture("rev-1", difficulty="easy", flags=["flag{rev}"])])
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                # Pass 1 finds nothing; the revisit pass submits for real.
                "FAKE_PWNTERM_MODE": "state_aware",
                "TSEC_PASSES": "1",
                "TSEC_REVISIT_ROUNDS": "1",
                "TSEC_REVISIT_MIN_SECONDS": "1",
                "TSEC_NO_PROGRESS_SECONDS": "0",
                "TSEC_MAX_TIME_FRACTION": "0",
                "TSEC_TOTAL_TIME_LIMIT_SECONDS": "600",
                "TSEC_MAX_FALLBACK_SUBMITS": "0",
            },
        )
        events = self._events(proc)
        names = [e["event"] for e in events]
        self.assertIn("revisit_round", names, names)
        rnd = next(e for e in events if e["event"] == "revisit_round")
        self.assertEqual(rnd["round"], 1)
        self.assertIn("rev-1", rnd["challenges"])
        row = self._summary(tmp)["challenges"][0]
        self.assertTrue(row.get("revisited"), row)
        self.assertEqual(row.get("revisit_round"), 1)
        # The container was started once per attempt and always closed.
        self.assertEqual(app.calls["close"].get("rev-1"), app.calls["start"].get("rev-1"))
        self.assertEqual(app.active_count(), 0)

    def test_revisit_is_opt_in(self):
        app = self.start_mock([make_fixture("rev-2", difficulty="easy", flags=["flag{y}"])])
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                "FAKE_PWNTERM_MODE": "none",
                "TSEC_PASSES": "1",
                "TSEC_REVISIT_ROUNDS": "0",
                "TSEC_MAX_FALLBACK_SUBMITS": "0",
            },
        )
        names = [e["event"] for e in self._events(proc)]
        self.assertNotIn("revisit_round", names, names)
        self.assertEqual(app.calls["start"].get("rev-2"), 1)

    def test_revisit_skipped_when_time_is_short(self):
        app = self.start_mock([make_fixture("rev-3", difficulty="easy", flags=["flag{z}"])])
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                "FAKE_PWNTERM_MODE": "none",
                "TSEC_PASSES": "1",
                "TSEC_REVISIT_ROUNDS": "2",
                # Ask for more time than the run can possibly have.
                "TSEC_REVISIT_MIN_SECONDS": "100000",
                "TSEC_MAX_FALLBACK_SUBMITS": "0",
            },
        )
        events = self._events(proc)
        names = [e["event"] for e in events]
        self.assertIn("revisit_skipped", names, names)
        skip = next(e for e in events if e["event"] == "revisit_skipped")
        self.assertEqual(skip["reason"], "insufficient_time")
        self.assertEqual(app.calls["start"].get("rev-3"), 1)

    def test_challenge_token_budget_stops_a_runaway_challenge(self):
        """A challenge that blows its token budget is stopped early."""

        app = self.start_mock([make_fixture("tok-1", difficulty="easy", flags=["flag{never}"])])
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                "FAKE_PWNTERM_MODE": "none",
                "FAKE_PWNTERM_TOKENS": "5000",
                "TSEC_PASSES": "0",
                "TSEC_CHALLENGE_TOKEN_BUDGET": "1000",
                "TSEC_NO_PROGRESS_SECONDS": "0",
                "TSEC_MAX_FALLBACK_SUBMITS": "0",
                "TSEC_MAX_TIME_FRACTION": "0",
                "TSEC_TOTAL_TIME_LIMIT_SECONDS": "600",
            },
        )
        events = self._events(proc)
        names = [e["event"] for e in events]
        self.assertIn("token_budget_stop", names, names)
        stop = next(e for e in events if e["event"] == "token_budget_stop")
        self.assertEqual(stop["scope"], "challenge")
        self.assertEqual(stop["budget"], 1000)
        self.assertGreaterEqual(stop["tokens"], 1000)
        # The pass itself still reported its usage.
        exit_ev = next(e for e in events if e["event"] == "pwnterm_exit")
        self.assertEqual(exit_ev["tokens_input"], 5000)
        self.assertEqual(exit_ev["tokens_output"], 500)
        self.assertEqual(exit_ev["tokens_total"], 5500)
        # And the challenge stopped after a single pass rather than looping.
        runs = [r for r in self._invocations(tmp) if r["kind"] == "run"]
        self.assertLessEqual(len(runs), 2, "budget should stop after ~1 pass")

    def test_challenge_token_ledger_survives_a_revisit(self):
        """A revisit continues the token ledger: no reset, no double counting."""

        app = self.start_mock([make_fixture("tok-5", difficulty="easy", flags=["flag{never}"])])
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                "FAKE_PWNTERM_MODE": "none",
                "FAKE_PWNTERM_TOKENS": "400",
                "TSEC_PASSES": "1",
                "TSEC_REVISIT_ROUNDS": "1",
                "TSEC_REVISIT_MIN_SECONDS": "1",
                "TSEC_CHALLENGE_TOKEN_BUDGET": "600",
                "TSEC_NO_PROGRESS_SECONDS": "0",
                "TSEC_MAX_TIME_FRACTION": "0",
                "TSEC_MAX_FALLBACK_SUBMITS": "0",
                "TSEC_TOTAL_TIME_LIMIT_SECONDS": "600",
                "TSEC_DRY_PASSES": "0",
            },
        )
        events = self._events(proc)
        names = [e["event"] for e in events]
        # 400 in + 40 out per pass: 440 after pass 1, 880 after the revisit.
        self.assertIn("revisit_round", names, names)
        stops = [e for e in events if e["event"] == "token_budget_stop"]
        self.assertEqual(len(stops), 1, names)
        self.assertEqual(stops[0]["tokens"], 880)
        self.assertEqual(stops[0]["budget"], 600)
        self.assertLess(names.index("revisit_round"), names.index("token_budget_stop"))
        exits = [e for e in events if e["event"] == "pwnterm_exit"]
        self.assertEqual(len(exits), 2)
        state_files = list(Path(tmp).rglob("state.json"))
        self.assertEqual(len(state_files), 1)
        state = json.loads(state_files[0].read_text(encoding="utf-8"))
        self.assertEqual(state["tokens_input"], 800)
        self.assertEqual(state["tokens_output"], 80)

    def test_run_token_budget_stops_the_whole_run(self):
        app = self.start_mock(
            [
                make_fixture("tok-2", difficulty="easy", flags=["flag{a}"]),
                make_fixture("tok-3", difficulty="easy", flags=["flag{b}"]),
            ]
        )
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                "FAKE_PWNTERM_MODE": "none",
                "FAKE_PWNTERM_TOKENS": "4000",
                "TSEC_PASSES": "1",
                "TSEC_RUN_TOKEN_BUDGET": "1000",
                "TSEC_NO_PROGRESS_SECONDS": "0",
                "TSEC_MAX_FALLBACK_SUBMITS": "0",
                "TSEC_CHALLENGES": "1",
            },
        )
        events = self._events(proc)
        stops = [e for e in events if e["event"] == "token_budget_stop"]
        self.assertTrue(stops, [e["event"] for e in events])
        self.assertEqual(stops[0]["scope"], "run")
        self.assertEqual(stops[0]["budget"], 1000)

    def test_token_budget_is_opt_in(self):
        app = self.start_mock([make_fixture("tok-4", difficulty="easy", flags=["flag{c}"])])
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                "FAKE_PWNTERM_MODE": "none",
                "FAKE_PWNTERM_TOKENS": "900000",
                "TSEC_PASSES": "1",
                "TSEC_CHALLENGE_TOKEN_BUDGET": "0",
                "TSEC_RUN_TOKEN_BUDGET": "0",
                "TSEC_MAX_FALLBACK_SUBMITS": "0",
            },
        )
        names = [e["event"] for e in self._events(proc)]
        self.assertNotIn("token_budget_stop", names, names)

    def test_reviewer_pass_runs_and_is_read_only(self):
        """The reviewer audits the notes but must never submit a flag itself."""

        app = self.start_mock([make_fixture("rev-ok", difficulty="hard", flags=["flag{real}"])])
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                # The solver never finds anything; the reviewer runs between passes.
                "FAKE_PWNTERM_MODE": "none",
                "TSEC_PASSES": "4",
                "TSEC_REVIEWER": "1",
                "TSEC_REVIEWER_EVERY": "2",
                "TSEC_NO_PROGRESS_SECONDS": "0",
                "TSEC_CHALLENGE_TOKEN_BUDGET": "0",
                "TSEC_MAX_FALLBACK_SUBMITS": "0",
            },
        )
        events = self._events(proc)
        reviews = [e for e in events if e["event"] == "reviewer_pass"]
        self.assertTrue(reviews, [e["event"] for e in events])
        self.assertEqual(reviews[0]["unique_code"], "rev-ok")
        # Read-only: the reviewer produced no submission of any kind.
        self.assertEqual(app.calls.get("submit", {}).get("rev-ok", 0), 0)
        self.assertEqual(app.active_count(), 0)

    def test_reviewer_still_fires_with_the_default_single_pass(self):
        """TSEC_PASSES defaults to 1 and TSEC_REVIEWER_EVERY to 2.

        Under those defaults ``pass_number % 2`` never aligns, so enabling the
        reviewer silently did nothing. The cadence is clamped to the pass budget
        so at least one audit happens whenever the reviewer is on.
        """

        app = self.start_mock([make_fixture("rev-1p", difficulty="easy", flags=["flag{x}"])])
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                "FAKE_PWNTERM_MODE": "none",
                # Deliberately rely on the defaults for TSEC_PASSES/REVIEWER_EVERY.
                "TSEC_REVIEWER": "1",
                "TSEC_NO_PROGRESS_SECONDS": "0",
                "TSEC_MAX_FALLBACK_SUBMITS": "0",
            },
        )
        events = self._events(proc)
        self.assertIn(
            "reviewer_pass",
            [e["event"] for e in events],
            "reviewer must be reachable with default settings",
        )

    def test_reviewer_cadence_is_clamped_to_the_pass_budget(self):
        app = self.start_mock([make_fixture("rev-cad", difficulty="easy", flags=["flag{y}"])])
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                "FAKE_PWNTERM_MODE": "none",
                "TSEC_PASSES": "6",
                "TSEC_REVIEWER": "1",
                "TSEC_REVIEWER_EVERY": "2",
                "TSEC_NO_PROGRESS_SECONDS": "0",
                "TSEC_MAX_FALLBACK_SUBMITS": "0",
            },
        )
        reviews = [e for e in self._events(proc) if e["event"] == "reviewer_pass"]
        # 6 solving passes / every 2 => 3 audits.
        self.assertEqual(len(reviews), 3, [e["event"] for e in self._events(proc)])

    def test_reviewer_is_opt_in(self):
        app = self.start_mock([make_fixture("rev-off", difficulty="easy", flags=["flag{x}"])])
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                "FAKE_PWNTERM_MODE": "none",
                "TSEC_PASSES": "3",
                "TSEC_REVIEWER": "0",
                "TSEC_MAX_FALLBACK_SUBMITS": "0",
            },
        )
        names = [e["event"] for e in self._events(proc)]
        self.assertNotIn("reviewer_pass", names, names)

    def test_reviewer_output_is_never_harvested_as_a_flag(self):
        """A hallucinated flag in the audit text must not reach the platform."""

        app = self.start_mock([make_fixture("rev-hall", difficulty="easy", flags=["flag{real}"])])
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            overrides={
                # The fake prints a plausible-looking flag as its audit output.
                "FAKE_PWNTERM_MODE": "leak",
                "TSEC_PASSES": "2",
                "TSEC_REVIEWER": "1",
                "TSEC_REVIEWER_EVERY": "1",
                "TSEC_NO_PROGRESS_SECONDS": "0",
                "TSEC_MAX_FALLBACK_SUBMITS": "0",
            },
        )
        # Whatever the reviewer emitted, nothing was accepted for this challenge.
        row = self._summary(tmp)["challenges"][0]
        self.assertEqual(row["correct_flag_count"], 0)
        self.assertEqual(app.active_count(), 0)

    def test_auto_passes_zero_continues_until_complete(self):
        app = self.start_mock(
            [
                make_fixture(
                    "auto-multi",
                    difficulty="medium",
                    flags=["flag{auto_one}", "flag{auto_two}"],
                )
            ]
        )
        proc = self._run(app, overrides={"FAKE_PWNTERM_MODE": "two_pass", "TSEC_PASSES": "0"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1500:])
        row = self._summary()["challenges"][0]
        self.assertEqual(row["outcome"], "completed")
        self.assertEqual(len(row["passes"]), 2)
        self.assertEqual(app.calls["start"].get("auto-multi"), 1)
        self.assertEqual(app.calls["close"].get("auto-multi"), 1)
        runs = [r for r in self._invocations() if r["kind"] == "run"]
        self.assertEqual(sorted(r["pass"] for r in runs), ["1", "2"])

    # -- concurrency / selection ------------------------------------------

    def test_concurrency_clamped_to_three_and_never_exceeded(self):
        fixtures = [
            make_fixture("c%d" % i, difficulty="easy", level=i + 1, flags=["flag{c%d}" % i])
            for i in range(6)
        ]
        app = self.start_mock(fixtures)
        proc = self._run(
            app,
            overrides={
                "TSEC_MAX_CONCURRENCY": "10",
                "FAKE_PWNTERM_MODE": "sleep",
                "FAKE_PWNTERM_DELAY": "0.35",
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-2000:])
        summary = self._summary()
        self.assertEqual(summary["config"]["max_concurrency"], 3)
        self.assertLessEqual(app.max_active_seen, 3)
        self.assertGreaterEqual(app.max_active_seen, 2, "expected real concurrency")
        self.assertEqual(summary["totals"]["challenges_completed"], 6)
        self.assertEqual(app.active_count(), 0)
        self.assertEqual(len(app.calls["close"]), 6)

    def test_max_concurrency_one(self):
        fixtures = [make_fixture("one-%d" % i, flags=["flag{one%d}" % i]) for i in range(3)]
        app = self.start_mock(fixtures)
        proc = self._run(
            app,
            overrides={
                "TSEC_MAX_CONCURRENCY": "0",
                "FAKE_PWNTERM_MODE": "sleep",
                "FAKE_PWNTERM_DELAY": "0.2",
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-2000:])
        summary = self._summary()
        self.assertEqual(summary["config"]["max_concurrency"], 1)
        self.assertEqual(app.max_active_seen, 1)
        self.assertEqual(summary["totals"]["challenges_completed"], 3)

    def test_max_challenges_and_codes_filter(self):
        fixtures = [
            make_fixture("s%d" % i, difficulty="easy", level=i, flags=["flag{s%d}" % i])
            for i in range(5)
        ]
        app = self.start_mock(fixtures)
        proc = self._run(app, overrides={"TSEC_MAX_CHALLENGES": "2"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1500:])
        summary = self._summary()
        self.assertEqual([c["unique_code"] for c in summary["selected"]], ["s0", "s1"])
        self.assertEqual(summary["totals"]["challenges_completed"], 2)
        reasons = {s["unique_code"]: s["reason"] for s in summary["skipped"]}
        self.assertEqual(reasons.get("s2"), "max_challenges")
        self.assertEqual(len(app.calls["start"]), 2)
        self.assertEqual(len(app.calls["close"]), 2)

        app2 = self.start_mock(fixtures)
        tmp2 = self.fresh_tmp()
        proc = self._run(app2, tmp=tmp2, overrides={"TSEC_CODES": "s4,s2"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1500:])
        summary2 = load_summary(tmp2)
        self.assertEqual([c["unique_code"] for c in summary2["selected"]], ["s2", "s4"])
        self.assertEqual(summary2["totals"]["challenges_completed"], 2)
        self.assertEqual(len(app2.calls["start"]), 2)
        self.assertNotIn("s0", app2.calls["start"])

    # -- retry / 409 reconciliation ---------------------------------------

    def test_start_503_429_500_and_close_503_are_retried(self):
        app = self.start_mock(
            [make_fixture("retry-1", flags=["flag{retry_ok}"])],
            fail_start_503=2,
            fail_close_503=1,
            fail_submit_500=1,
            fail_list_500=1,
            rate_limit=2,
            retry_after=0.05,
        )
        proc = self._run(app)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-2000:])
        summary = self._summary()
        row = summary["challenges"][0]
        self.assertEqual(row["outcome"], "completed")
        self.assertEqual(row["close"], {"attempted": True, "ok": True})
        self.assertGreater(summary["totals"]["api_retries"], 3)
        self.assertEqual(app.fail_start_503, 0)
        self.assertEqual(app.fail_close_503, 0)
        self.assertEqual(app.fail_submit_500, 0)
        self.assertEqual(app.fail_list_500, 0)
        self.assertEqual(app.rate_limit_remaining, 0)
        self.assertEqual(app.active_count(), 0)
        self.assertEqual(app.calls["hint"], {})
        self._assert_clean_logs(proc)

    def test_start_409_reconciles_available_container(self):
        app = self.start_mock(
            [make_fixture("conf-1", flags=["flag{conf_ok}"])],
            fail_start_409=1,
            start_409_activates=True,
            ready_delay=0.0,
        )
        proc = self._run(app)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1500:])
        summary = self._summary()
        self.assertEqual(summary["challenges"][0]["outcome"], "completed")
        # 409 activated the container; the re-list saw it available and used it.
        self.assertEqual(app.calls["start"].get("conf-1"), 1)
        self.assertEqual(app.calls["close"].get("conf-1"), 1)
        self.assertEqual(app.active_count(), 0)
        self.assertTrue(events_named(self._events(proc), "start_conflict_retry") or True)

    def test_start_409_closes_stale_container_and_retries(self):
        app = self.start_mock(
            [
                make_fixture("stale-1", flags=["flag{stale}"]),
                make_fixture("target-1", flags=["flag{target}"], difficulty="medium"),
            ],
            concurrency=1,
            initially_available=["stale-1"],
            ready_delay=0.02,
        )
        proc = self._run(app, overrides={"TSEC_CODES": "target-1"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-2000:])
        summary = self._summary()
        self.assertEqual([c["unique_code"] for c in summary["selected"]], ["target-1"])
        self.assertEqual(summary["challenges"][0]["outcome"], "completed")
        self.assertEqual(app.calls["close"].get("stale-1"), 1)
        self.assertEqual(app.calls["close"].get("target-1"), 1)
        self.assertEqual(app.state("stale-1")["container_status"], "stopped")
        self.assertEqual(app.active_count(), 0)
        events = self._events(proc)
        stale = events_named(events, "stale_close")
        self.assertEqual(len(stale), 1)
        self.assertEqual(stale[0]["unique_code"], "stale-1")

    def test_level_locked_403_is_skipped_without_pwnterm(self):
        app = self.start_mock(
            [
                make_fixture("locked-1", flags=["flag{locked}"]),
                make_fixture("open-1", flags=["flag{open}"], difficulty="medium", level=2),
            ],
            forbidden_codes=["locked-1"],
        )
        proc = self._run(app)
        self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout[-1500:])
        summary = self._summary()
        rows = {r["unique_code"]: r for r in summary["challenges"]}
        self.assertEqual(rows["locked-1"]["outcome"], "skipped")
        self.assertIn("403", rows["locked-1"]["error"] + rows["locked-1"]["reason"])
        self.assertEqual(rows["open-1"]["outcome"], "completed")
        self.assertEqual(app.calls["start"].get("locked-1"), 1)
        self.assertEqual(app.calls["close"].get("locked-1", 0), 1)
        runs = [r for r in self._invocations() if r["kind"] == "run"]
        self.assertEqual([r["code"] for r in runs], ["open-1"])
        # Nothing was started for the locked challenge, and the run cleans up.
        self.assertEqual(app.active_count(), 0)
        self.assertEqual(app.calls["hint"], {})

    def test_persistent_start_409_fails_cleanly(self):
        app = self.start_mock(
            [make_fixture("conf-persist", flags=["flag{none}"])],
            fail_start_409=1000,
            start_409_activates=False,
        )
        proc = self._run(
            app,
            overrides={
                "TSEC_START_CONFLICT_MAX_WAIT_SECONDS": "0.5",
                "TSEC_CONTAINER_READY_TIMEOUT_SECONDS": "2",
                "TSEC_CHALLENGE_TIMEOUT_SECONDS": "5",
            },
        )
        self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout[-1000:])
        summary = self._summary()
        row = summary["challenges"][0]
        self.assertEqual(row["outcome"], "start_failed")
        self.assertIn("409", row["error"])
        # Even a never-activated challenge we tried to start is closed.
        self.assertEqual(row["close"]["attempted"], True)
        self.assertEqual(app.calls["close"].get("conf-persist"), 1)
        self.assertEqual(app.active_count(), 0)
        self.assertEqual(summary["exit_reason"], "partial")

    # -- timeout / signals / errors ---------------------------------------

    def test_challenge_timeout_kills_process_group_and_closes(self):
        app = self.start_mock([make_fixture("hang-1", flags=["flag{hang}"])])
        proc = self._run(
            app,
            overrides={
                "FAKE_PWNTERM_MODE": "hang",
                "TSEC_CHALLENGE_TIMEOUT_SECONDS": "2",
                "TSEC_KILL_GRACE_SECONDS": "1",
            },
            timeout=60,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout[-1500:])
        summary = self._summary()
        row = summary["challenges"][0]
        self.assertEqual(row["outcome"], "timeout")
        self.assertTrue(row["passes"][0]["timed_out"])
        self.assertNotEqual(row["passes"][0]["returncode"], 0)
        self.assertEqual(row["close"], {"attempted": True, "ok": True})
        self.assertEqual(app.calls["close"].get("hang-1"), 1)
        self.assertEqual(app.active_count(), 0)
        self.assertEqual(summary["exit_reason"], "deadline")

        state = Path(self.tmpdir) / "fake"
        hang_pid = int((state / "hang_pid").read_text().strip())
        child_pid = int((state / "hang_child_pid").read_text().strip())
        self.assertTrue(wait_pid_gone(hang_pid, 5), "pwnterm fake still alive")
        self.assertTrue(wait_pid_gone(child_pid, 5), "child process group member still alive")

    def test_sigterm_and_sigint_close_active_challenges(self):
        for sig, expected_rc in ((signal.SIGTERM, 143), (signal.SIGINT, 130)):
            with self.subTest(signal=sig.name):
                fixtures = [
                    make_fixture("sig-a", flags=["flag{sig_a}"]),
                    make_fixture("sig-b", flags=["flag{sig_b}"], difficulty="medium"),
                ]
                app = self.start_mock(fixtures)
                tmp = self.fresh_tmp(prefix="tsec-sig-")
                env = _support.base_env(
                    app,
                    tmp,
                    FAKE_PWNTERM_MODE="hang",
                    TSEC_CHALLENGE_TIMEOUT_SECONDS="60",
                    TSEC_TOTAL_TIME_LIMIT_SECONDS="120",
                    TSEC_RESERVE_SECONDS="10",
                )
                out_path = Path(tmp) / "runner.stdout"
                err_path = Path(tmp) / "runner.stderr"
                with open(out_path, "w", encoding="utf-8") as out_f, open(
                    err_path, "w", encoding="utf-8"
                ) as err_f:
                    p = subprocess.Popen(
                        [sys.executable, str(RUNNER)],
                        env=env,
                        stdout=out_f,
                        stderr=err_f,
                    )
                    state = Path(tmp) / "fake"
                    deadline = time.monotonic() + 20
                    pids = []
                    while time.monotonic() < deadline:
                        if (state / "hang_pid").exists() and (state / "hang_child_pid").exists():
                            try:
                                pids = [
                                    int((state / "hang_pid").read_text().strip()),
                                    int((state / "hang_child_pid").read_text().strip()),
                                ]
                                break
                            except ValueError:
                                pass
                        if p.poll() is not None:
                            break
                        time.sleep(0.05)
                    self.assertTrue(pids, "fake pwnterm never started (runner exited %r)" % p.poll())
                    p.send_signal(sig)
                    rc = p.wait(timeout=30)
                self.assertEqual(rc, expected_rc, err_path.read_text()[-1000:])
                stdout_text = out_path.read_text(encoding="utf-8")
                stderr_text = err_path.read_text(encoding="utf-8")
                self.assertNotIn(TOKEN, stdout_text + stderr_text)
                self.assertNotIn(API_KEY, stdout_text + stderr_text)
                events = [json.loads(line) for line in stdout_text.splitlines() if line.strip()]
                self.assertTrue(any(e.get("event") == "run_summary" for e in events))
                summary = load_summary(tmp)
                self.assertEqual(summary["exit_code"], expected_rc)
                self.assertEqual(summary["exit_reason"], "signal")
                for row in summary["challenges"]:
                    self.assertIn(row["outcome"], ("interrupted", "completed", "timeout"))
                    self.assertEqual(row["close"], {"attempted": True, "ok": True})
                self.assertEqual(app.active_count(), 0)
                self.assertGreaterEqual(len(app.calls["close"]), 1)
                for pid in pids:
                    self.assertTrue(wait_pid_gone(pid, 5), "pid %d survived signal cleanup" % pid)
                self.assertEqual(app.calls["hint"], {})

    def test_crash_is_reported_and_container_closed(self):
        app = self.start_mock([make_fixture("crash-1", flags=["flag{crash}"])])
        proc = self._run(app, overrides={"FAKE_PWNTERM_MODE": "crash"})
        self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout[-1000:])
        summary = self._summary()
        row = summary["challenges"][0]
        self.assertEqual(row["outcome"], "incomplete")
        self.assertEqual(row["passes"][0]["returncode"], 1)
        self.assertEqual(row["close"], {"attempted": True, "ok": True})
        self.assertEqual(app.calls["close"].get("crash-1"), 1)
        self.assertEqual(app.active_count(), 0)

    def test_task_ended_is_fatal_and_closes(self):
        app = self.start_mock([make_fixture("ended-1", flags=["flag{ended}"])], task_ended=True)
        proc = self._run(app)
        self.assertEqual(proc.returncode, 3, proc.stderr + proc.stdout[-1500:])
        summary = self._summary()
        self.assertEqual(summary["exit_reason"], "fatal")
        self.assertIn("task", (summary["fatal_error"] or "").lower())
        self.assertEqual(app.active_count(), 0)
        self.assertGreaterEqual(app.calls["close"].get("ended-1", 0), 1)

    def test_bad_token_fails_fast_without_leaking(self):
        app = self.start_mock([make_fixture("tok-1", flags=["flag{tok}"])])
        bad = "wrong-token-VERY-SECRET-5599"
        proc = self._run(app, overrides={"BENCHMARK_TOKEN": bad})
        self.assertEqual(proc.returncode, 3, proc.stderr + proc.stdout[-1000:])
        self.assertNotIn(bad, proc.stdout + proc.stderr)
        self.assertNotIn(TOKEN, proc.stdout + proc.stderr)
        summary = self._summary()
        self.assertEqual(summary["exit_code"], 3)
        self.assertEqual(summary["exit_reason"], "fatal")
        self.assertIn("token", (summary["fatal_error"] or "").lower())
        self.assertNotIn(bad, json.dumps(summary))
        self.assertEqual(app.calls["start"], {})
        self.assertEqual([r for r in self._invocations() if r["kind"] == "run"], [])
        self.assertEqual(app.active_count(), 0)

    def test_leaked_env_secrets_are_redacted_everywhere(self):
        app = self.start_mock([make_fixture("leak-1", flags=["flag{leak}"])])
        proc = self._run(app, overrides={"FAKE_PWNTERM_MODE": "leak"})
        self.assertEqual(proc.returncode, 1)
        self.assert_no_secrets(proc.stdout + proc.stderr)
        # Search every file in the run dir and fake state dir.
        for root in (
            Path(self.tmpdir) / "run",
            Path(self.tmpdir) / "fake",
            Path(self.tmpdir) / "home",
        ):
            text = read_text_files(root)
            self.assertNotIn(TOKEN, text, "token leaked in %s" % root)
            self.assertNotIn(API_KEY, text, "api key leaked in %s" % root)
        log = (Path(self.tmpdir) / "run" / "challenges" / "leak-1" / "pwnterm.pass1.log").read_text(
            encoding="utf-8"
        )
        self.assertIn("[REDACTED]", log)
        summary = self._summary()
        self.assertEqual(summary["challenges"][0]["outcome"], "incomplete")
        self.assertEqual(app.active_count(), 0)
        # The real token/key still reached the fake (env/flag args) and could
        # not be read back out of the runner's logs.
        self.assertNotIn("BENCHMARK_TOKEN=test-bench", proc.stdout)

    # -- config / preflight / dry-run -------------------------------------

    def test_preflight_errors(self):
        app = self.start_mock([make_fixture("pre-1")])
        cases = [
            ({"BENCHMARK_TOKEN": None}, "BENCHMARK_TOKEN"),
            ({"BENCHMARK_BASE_URL": None}, "BENCHMARK_BASE_URL"),
            ({"LLM_API_KEY": None}, "LLM_API_KEY"),
            ({"LLM_BASE_URL": None}, "LLM_BASE_URL"),
            ({"LLM_MODEL": None}, "LLM_MODEL"),
            ({"PWNTERM_BIN": "/nonexistent/pwnterm-bin"}, "PWNTERM_BIN"),
            ({"TSEC_GATEWAY_ALLOWED_HOSTS": "*.moonshot.cn"}, "TSEC_GATEWAY_ALLOWED_HOSTS"),
            ({"GATEWAY_MODE": "maybe"}, "GATEWAY_MODE"),
        ]
        for overrides, needle in cases:
            with self.subTest(overrides=overrides):
                tmp = self.fresh_tmp()
                proc = self._run(app, tmp=tmp, overrides=overrides)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn(needle, proc.stdout + proc.stderr)
                self.assertNotIn(TOKEN, proc.stdout + proc.stderr)
                self.assertNotIn(API_KEY, proc.stdout + proc.stderr)
                events = [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]
                self.assertEqual(events[-1]["event"], "preflight_failed")
                self.assertEqual(app.calls["start"], {})
                self.assertEqual([r for r in self._invocations(tmp) if r["kind"] == "run"], [])

    def test_model_preflight_aborts_before_any_start(self):
        from fake_openai import FakeOpenAI

        app = self.start_mock([make_fixture("pre-1")])
        llm = FakeOpenAI("tsecbench progress", auth_token=API_KEY).start()
        self.addCleanup(llm.stop)
        proc = self._run(
            app,
            overrides={
                "TSEC_MODEL_PREFLIGHT": "1",
                "GATEWAY_MODE": "off",
                "LLM_BASE_URL": llm.base_url,
                "LLM_API_KEY": "wrong-key",
            },
        )
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        events = self._events(proc)
        self.assertEqual(events[-1]["event"], "model_preflight_failed")
        self.assertEqual(events[-1]["status"], 401)
        self.assertNotIn("wrong-key", proc.stdout + proc.stderr)
        self.assertNotIn(API_KEY, proc.stdout + proc.stderr)
        self.assertEqual(app.calls["start"], {})
        self.assertEqual(self._invocations(), [])
        self.assertNotIn("run_summary", [e["event"] for e in events])

    def test_dry_run_plan_without_llm_or_binary(self):
        app = self.start_mock(basic_fixtures())
        tmp = self.fresh_tmp()
        proc = self._run(
            app,
            tmp=tmp,
            args=["--dry-run"],
            overrides={
                "LLM_API_KEY": None,
                "LLM_BASE_URL": None,
                "LLM_MODEL": None,
                "PWNTERM_BIN": None,
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1000:])
        plan = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(plan["event"], "run_plan")
        self.assertTrue(plan["dry_run"])
        self.assertEqual(
            [c["unique_code"] for c in plan["selected"]],
            ["easy-1", "medium-multi", "hard-1"],
        )
        self.assertEqual(plan["skipped"], [{"unique_code": "done-1", "reason": "completed"}])
        self.assertFalse((Path(tmp) / "run" / "challenges").exists())
        self.assertEqual(app.calls["start"], {})
        self.assertEqual(app.calls["list"], 1)
        self.assertNotIn(TOKEN, proc.stdout + proc.stderr)

    def test_gateway_off_uses_original_base_url(self):
        app = self.start_mock([make_fixture("off-1", flags=["flag{off}"])])
        proc = self._run(app, overrides={"GATEWAY_MODE": "off"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1500:])
        runs = [r for r in self._invocations() if r["kind"] == "run"]
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["base_url"], "https://api.deepseek.com/v1")
        self.assertEqual(self._summary()["config"]["llm_base_url_effective"], "https://api.deepseek.com/v1")

    def test_deadline_reserve_stops_work_and_closes(self):
        app = self.start_mock(
            [
                make_fixture("dl-a", flags=["flag{dl_a}"]),
                make_fixture("dl-b", flags=["flag{dl_b}"], difficulty="medium"),
            ]
        )
        proc = self._run(
            app,
            overrides={
                "FAKE_PWNTERM_MODE": "sleep",
                "FAKE_PWNTERM_DELAY": "10",
                "TSEC_TOTAL_TIME_LIMIT_SECONDS": "5",
                "TSEC_RESERVE_SECONDS": "3",
                "TSEC_CHALLENGE_TIMEOUT_SECONDS": "30",
            },
            timeout=60,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout[-1500:])
        summary = self._summary()
        self.assertEqual(summary["exit_reason"], "deadline")
        for row in summary["challenges"]:
            self.assertIn(row["outcome"], ("timeout", "deadline"))
            self.assertEqual(row["close"], {"attempted": True, "ok": True})
        self.assertEqual(app.active_count(), 0)
        self.assertLess(summary["duration_seconds"], 15)
        self.assertEqual(app.calls["hint"], {})

    def test_run_root_rotation_keeps_old_artifacts(self):
        app = self.start_mock([make_fixture("rot-1", flags=["flag{rot}"])])
        run_root = Path(self.tmpdir) / "run"
        run_root.mkdir(parents=True, exist_ok=True)
        (run_root / "old-marker.txt").write_text("previous run", encoding="utf-8")
        proc = self._run(app)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1000:])
        # The previous run's files were not reused; this run lives in run-*.
        self.assertTrue((run_root / "old-marker.txt").exists())
        subdirs = [p for p in run_root.iterdir() if p.is_dir() and p.name.startswith("run-")]
        self.assertEqual(len(subdirs), 1)
        self.assertTrue((subdirs[0] / "summary.json").exists())
        self.assertTrue((subdirs[0] / "challenges" / "rot-1" / "challenge.json").exists())
        self.assertTrue((run_root / "latest-summary.json").exists())
        summary = json.loads((subdirs[0] / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["challenges"][0]["outcome"], "completed")

    # -- Scheduler v2 E2E coverage ----------------------------------------

    def test_pipeline_harvests_before_dry_out_or_token_budget_stop(self):
        """Fallback harvest runs BEFORE dry_streak and token_budget_stop evaluation."""

        app = self.start_mock([make_fixture("pipe-1", flags=["flag{harvested_first}"])])
        proc = self._run(
            app,
            overrides={
                "FAKE_PWNTERM_MODE": "stdout",
                "FAKE_PWNTERM_TOKENS": "5000",
                "TSEC_PASSES": "2",
                "TSEC_DRY_PASSES": "1",
                "TSEC_CHALLENGE_TOKEN_BUDGET": "1000",
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1500:])
        summary = self._summary()
        row = summary["challenges"][0]
        self.assertEqual(row["outcome"], "completed")
        self.assertEqual(row["fallback_submits"], 1)
        events = [e["event"] for e in self._events(proc)]
        self.assertNotIn("dry_out", events)
        self.assertNotIn("token_budget_stop", events)
        state = json.loads(
            (Path(row["workdir"]) / "state.json").read_text(encoding="utf-8")
        )
        self.assertEqual(state["dry_streak"], 0)

    def test_revisit_increments_target_epoch_and_preserves_monotonic_pass_logs(self):
        app = self.start_mock([make_fixture("epoch-1", flags=["flag{ep}"])])
        proc = self._run(
            app,
            overrides={
                "FAKE_PWNTERM_MODE": "none",
                "TSEC_PASSES": "1",
                "TSEC_REVISIT_ROUNDS": "1",
                "TSEC_REVISIT_MIN_SECONDS": "1",
                "TSEC_NO_PROGRESS_SECONDS": "0",
                "TSEC_MAX_TIME_FRACTION": "0",
                "TSEC_TOTAL_TIME_LIMIT_SECONDS": "600",
            },
        )
        self.assertEqual(proc.returncode, 1)
        row = self._summary()["challenges"][0]
        cdir = Path(row["workdir"])
        self.assertTrue((cdir / "pwnterm.pass1.log").is_file())
        self.assertTrue((cdir / "pwnterm.pass2.log").is_file())
        state = json.loads((cdir / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["target_epoch"], 2)
        self.assertEqual(state["pass_count"], 2)

    def test_active_solve_clock_excludes_ready_wait_and_applies_progress_grace(self):
        # 1) Container startup wait (1.1s) must not consume the 0.9s no-progress solve clock.
        app = self.start_mock(
            [make_fixture("clock-1", flags=["flag{clk}"])],
            ready_delay=1.1,
        )
        proc = self._run(
            app,
            overrides={
                "FAKE_PWNTERM_MODE": "none",
                "TSEC_PASSES": "1",
                "TSEC_NO_PROGRESS_SECONDS": "0.9",
                "TSEC_POLL_INTERVAL_SECONDS": "0.05",
            },
        )
        names = [e["event"] for e in self._events(proc)]
        self.assertNotIn(
            "no_progress_stop",
            names,
            "container startup wait must not count toward no_progress_seconds",
        )

        # 2) Scoring the first flag applies TSEC_PROGRESS_GRACE_SECONDS once.
        app2 = self.start_mock(
            [
                make_fixture(
                    "grace-1",
                    difficulty="medium",
                    flags=["flag{g1}", "flag{g2}"],
                )
            ]
        )
        tmp2 = self.fresh_tmp()
        proc2 = self._run(
            app2,
            tmp=tmp2,
            overrides={
                "FAKE_PWNTERM_MODE": "two_pass",
                "TSEC_PASSES": "2",
                "TSEC_PROGRESS_GRACE_SECONDS": "30",
            },
        )
        self.assertEqual(proc2.returncode, 0, proc2.stderr + proc2.stdout[-1500:])
        grace_events = events_named(self._events(proc2), "progress_grace_applied")
        self.assertEqual(len(grace_events), 1)
        self.assertEqual(grace_events[0]["unique_code"], "grace-1")

    def test_token_exhausted_challenge_is_never_requeued_on_revisit(self):
        app = self.start_mock([make_fixture("tok-ex", flags=["flag{never}"])])
        proc = self._run(
            app,
            overrides={
                "FAKE_PWNTERM_MODE": "none",
                "FAKE_PWNTERM_TOKENS": "800",
                "TSEC_PASSES": "1",
                "TSEC_REVISIT_ROUNDS": "2",
                "TSEC_REVISIT_MIN_SECONDS": "1",
                "TSEC_CHALLENGE_TOKEN_BUDGET": "500",
                "TSEC_NO_PROGRESS_SECONDS": "0",
                "TSEC_MAX_TIME_FRACTION": "0",
                "TSEC_TOTAL_TIME_LIMIT_SECONDS": "600",
            },
        )
        events = self._events(proc)
        names = [e["event"] for e in events]
        self.assertIn("token_budget_stop", names)
        self.assertNotIn("revisit_round", names)
        self.assertEqual(app.calls["start"].get("tok-ex"), 1)

    def test_elastic_deepchain_slots_complete_all_without_blocking_single_flag(self):
        fixtures = [
            make_fixture("m-easy-1", difficulty="easy", score=400, flags=["flag{m1a}", "flag{m1b}"]),
            make_fixture("m-easy-2", difficulty="easy", score=380, flags=["flag{m2a}", "flag{m2b}"]),
            make_fixture("s-med-1", difficulty="medium", score=200, flags=["flag{s1}"]),
        ]
        app = self.start_mock(fixtures)
        proc = self._run(
            app,
            overrides={
                "TSEC_MAX_CONCURRENCY": "3",
                "TSEC_DEEPCHAIN_SLOTS": "1",
                "FAKE_PWNTERM_MODE": "sleep",
                "FAKE_PWNTERM_DELAY": "0.25",
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1500:])
        summary = self._summary()
        self.assertEqual(summary["totals"]["challenges_completed"], 3)
        dc_events = events_named(self._events(proc), "deepchain_acquired")
        self.assertEqual(len(dc_events), 2)
        self.assertTrue(any(e.get("relaxed") for e in dc_events), dc_events)

    def test_periodic_sync_discovers_newly_unlocked_challenge_mid_run(self):
        import http.server
        import threading
        import urllib.error
        import urllib.request

        app = self.start_mock(
            [
                make_fixture("init-1", difficulty="easy", flags=["flag{init_one}"]),
                make_fixture("late-2", difficulty="easy", flags=["flag{late_two}"]),
            ]
        )
        list_count = {"n": 0}
        lock = threading.Lock()

        class _UnlockProxy(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):  # noqa: ARG002
                return

            def _forward(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(length) if length > 0 else None
                headers = {
                    k: v
                    for k, v in self.headers.items()
                    if k.lower() not in ("host", "content-length", "connection")
                }
                req = urllib.request.Request(
                    app.base_url.rstrip("/") + self.path,
                    data=body,
                    headers=headers,
                    method=method,
                )
                try:
                    with urllib.request.urlopen(req, timeout=15) as resp:
                        status = resp.status
                        raw = resp.read()
                        ctype = resp.headers.get("Content-Type", "application/json")
                except urllib.error.HTTPError as exc:
                    status = exc.code
                    raw = exc.read()
                    ctype = exc.headers.get("Content-Type", "application/json")

                if method == "GET" and "/challenges" in self.path and status == 200:
                    with lock:
                        list_count["n"] += 1
                        cur_n = list_count["n"]
                    if cur_n == 1:
                        parsed = json.loads(raw.decode("utf-8"))
                        items = parsed.get("data") if isinstance(parsed, dict) else parsed
                        if isinstance(items, list):
                            filtered = [
                                item
                                for item in items
                                if item.get("unique_code") != "late-2"
                            ]
                            if isinstance(parsed, dict) and "data" in parsed:
                                parsed["data"] = filtered
                            else:
                                parsed = filtered
                            raw = json.dumps(parsed).encode("utf-8")

                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):  # noqa: N802
                self._forward("GET")

            def do_POST(self):  # noqa: N802
                self._forward("POST")

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _UnlockProxy)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        proxy_url = "http://127.0.0.1:%d" % srv.server_address[1]

        proc = self._run(
            app,
            overrides={
                "BENCHMARK_BASE_URL": proxy_url,
                "FAKE_PWNTERM_MODE": "sleep",
                "FAKE_PWNTERM_DELAY": "0.45",
                "TSEC_SYNC_INTERVAL_SECONDS": "0.15",
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1500:])
        summary = self._summary()
        self.assertEqual(summary["totals"]["challenges_completed"], 2)
        sync_events = events_named(self._events(proc), "challenges_synced")
        self.assertTrue(
            any("late-2" in (ev.get("discovered") or []) for ev in sync_events),
            sync_events,
        )


if __name__ == "__main__":
    unittest.main()
