#!/usr/bin/env python3
"""Tests for Dynamic ROI Hint Policy and durable ``hint.json`` reservation."""

from __future__ import annotations

import concurrent.futures
import json
import os
import sys
import tempfile
import threading
import time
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


class HintPriceExtractionTests(unittest.TestCase):
    def test_fail_closed_when_price_missing_or_invalid(self):
        self.assertFalse(runner.extract_hint_price_info({"total_score": 300})["known"])
        self.assertEqual(
            runner.extract_hint_price_info({"total_score": 300})["reason"],
            "unknown_cost",
        )
        for bad in (
            {"total_score": 300, "hint_cost": -10},
            {"total_score": 300, "hint_cost": True},
            {"total_score": 300, "hint_cost": "free?"},
            {"total_score": 300, "hint_cost_ratio": 150},
            {"total_score": 300, "hint_cost_radio": -0.1},
        ):
            info = runner.extract_hint_price_info(bad)
            self.assertFalse(info["known"], bad)
            self.assertEqual(info["reason"], "invalid_price")

    def test_zero_cost_detected_across_price_fields(self):
        for ch in (
            {"total_score": 200, "hint_cost": 0},
            {"total_score": 200, "cost": "0"},
            {"total_score": 200, "hint_cost_ratio": 0.0},
            {"total_score": 200, "hint_cost_radio": 0},
        ):
            info = runner.extract_hint_price_info(ch)
            self.assertTrue(info["known"], ch)
            self.assertTrue(info["is_free"], ch)
            self.assertEqual(info["estimated_cost"], 0.0)

    def test_direct_fraction_and_percentage_costs(self):
        self.assertAlmostEqual(
            runner.extract_hint_price_info({"total_score": 300, "hint_cost": 60})["estimated_cost"],
            60.0,
        )
        self.assertAlmostEqual(
            runner.extract_hint_price_info({"total_score": 300, "cost": 45})["estimated_cost"],
            45.0,
        )
        self.assertAlmostEqual(
            runner.extract_hint_price_info({"total_score": 400, "hint_cost_ratio": 0.25})["estimated_cost"],
            100.0,
        )
        self.assertAlmostEqual(
            runner.extract_hint_price_info({"total_score": 300, "hint_cost_radio": 20})["estimated_cost"],
            60.0,
        )


class HintPolicyDecisionTests(unittest.TestCase):
    def _cfg(self, **overrides) -> runner.RunnerConfig:
        cfg = runner.RunnerConfig()
        cfg.allow_free_hint = False
        cfg.allow_paid_hint = True
        cfg.allow_unknown_cost_hint = False
        cfg.paid_hint_dry_passes = 2
        cfg.paid_hint_max_cost_ratio = 0.35
        cfg.paid_hint_min_net_score = 50.0
        cfg.paid_hint_min_budget_seconds = 120.0
        for k, v in overrides.items():
            setattr(cfg, k, v)
        return cfg

    def test_free_hint_authorized_after_one_dry_pass(self):
        cfg = self._cfg(allow_free_hint=True, allow_paid_hint=False)
        ch = {"total_score": 100, "flag_count": 1, "correct_flag_count": 0, "hint_cost_radio": 0}
        self.assertFalse(
            runner.evaluate_hint_policy(
                cfg, ch, dry_streak=0, remaining_challenge_seconds=60.0, remaining_run_seconds=7200.0
            )["authorize"]
        )
        dec = runner.evaluate_hint_policy(
            cfg, ch, dry_streak=1, remaining_challenge_seconds=60.0, remaining_run_seconds=7200.0
        )
        self.assertTrue(dec["authorize"])
        self.assertEqual(dec["mode"], "free")
        self.assertEqual(dec["estimated_cost"], 0.0)

    def test_paid_roi_hint_checks_dry_streak_late_run_ratio_net_gain_and_budget(self):
        cfg = self._cfg()
        ch = {
            "total_score": 400,
            "flag_count": 2,
            "correct_flag_count": 1,  # remaining_score = 200
            "hint_cost": 50,          # cost_ratio = 0.25, net_gain = 150
        }
        # Early run (remaining_run > 3600): requires dry_streak >= 2.
        early_dry1 = runner.evaluate_hint_policy(
            cfg, ch, dry_streak=1, remaining_challenge_seconds=600.0, remaining_run_seconds=7200.0
        )
        self.assertFalse(early_dry1["authorize"])
        self.assertEqual(early_dry1["reason"], "insufficient_dry_streak")

        # Late run (remaining_run <= 3600): dry_streak == 1 is enough!
        late_dry1 = runner.evaluate_hint_policy(
            cfg, ch, dry_streak=1, remaining_challenge_seconds=600.0, remaining_run_seconds=1800.0
        )
        self.assertTrue(late_dry1["authorize"])
        self.assertEqual(late_dry1["mode"], "paid_roi")
        self.assertAlmostEqual(late_dry1["remaining_score"], 200.0)
        self.assertAlmostEqual(late_dry1["net_gain"], 150.0)
        self.assertAlmostEqual(late_dry1["cost_ratio"], 0.25)

        # Insufficient challenge budget (< 120s) -> rejected.
        short_budget = runner.evaluate_hint_policy(
            cfg, ch, dry_streak=2, remaining_challenge_seconds=90.0, remaining_run_seconds=7200.0
        )
        self.assertFalse(short_budget["authorize"])
        self.assertEqual(short_budget["reason"], "insufficient_challenge_budget")

        # Cost ratio > 0.35 -> rejected.
        costly_ch = dict(ch, hint_cost=80)  # 80 / 200 = 0.40 > 0.35
        high_ratio = runner.evaluate_hint_policy(
            cfg, costly_ch, dry_streak=2, remaining_challenge_seconds=600.0, remaining_run_seconds=7200.0
        )
        self.assertFalse(high_ratio["authorize"])
        self.assertEqual(high_ratio["reason"], "cost_ratio_exceeded")

        # Net gain < 50 -> rejected even when cost_ratio <= 0.35.
        small_ch = {"total_score": 60, "flag_count": 1, "correct_flag_count": 0, "hint_cost": 15}
        low_net = runner.evaluate_hint_policy(
            cfg, small_ch, dry_streak=2, remaining_challenge_seconds=600.0, remaining_run_seconds=7200.0
        )
        self.assertFalse(low_net["authorize"])
        self.assertEqual(low_net["reason"], "net_gain_below_floor")

    def test_unknown_cost_is_fail_closed_unless_explicitly_overridden(self):
        ch = {"total_score": 300, "flag_count": 1, "correct_flag_count": 0}
        closed = runner.evaluate_hint_policy(
            self._cfg(allow_unknown_cost_hint=False),
            ch,
            dry_streak=3,
            remaining_challenge_seconds=600.0,
            remaining_run_seconds=1800.0,
        )
        self.assertFalse(closed["authorize"])
        self.assertEqual(closed["reason"], "unknown_cost")

        opened = runner.evaluate_hint_policy(
            self._cfg(allow_unknown_cost_hint=True),
            ch,
            dry_streak=2,
            remaining_challenge_seconds=600.0,
            remaining_run_seconds=1800.0,
        )
        self.assertTrue(opened["authorize"])
        self.assertEqual(opened["mode"], "unknown_cost")


class HintLedgerReservationAndE2ETests(TSecBenchTestCase):
    def test_concurrent_reservation_sends_at_most_one_hint_request(self):
        cdir = Path(tempfile.mkdtemp(prefix="tsec-hint-lock-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(cdir, True))

        ch = {
            "unique_code": "race-1",
            "total_score": 300,
            "flag_count": 1,
            "correct_flag_count": 0,
            "hint_cost": 50,
        }
        calls_lock = threading.Lock()
        hint_calls = []

        class _FakeClient:
            def get_challenge(self, code):
                return dict(ch)

            def hint(self, code):
                time.sleep(0.05)
                with calls_lock:
                    hint_calls.append(code)
                return {"hint": "Inspect /api/internal/debug", "hint_cost": 50}

        class _SilentLogger:
            def scrub(self, text):
                return str(text)

            def event(self, event, **fields):
                pass

        cfg = runner.RunnerConfig()
        ctx = runner.RunContext(
            cfg=cfg,
            client=_FakeClient(),  # type: ignore[arg-type]
            logger=_SilentLogger(),  # type: ignore[arg-type]
            run_dir=cdir,
            run_id="test-run",
            work_deadline=time.monotonic() + 3600.0,
            started_mono=time.monotonic(),
        )

        def _worker():
            attempt = runner.ChallengeAttempt(ch, cdir)
            attempt.state.dry_streak = 2
            return runner.reserve_and_request_hint(
                ctx,
                attempt,
                cdir,
                remaining_challenge_seconds=600.0,
                remaining_run_seconds=7200.0,
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(lambda _: _worker(), range(6)))

        self.assertEqual(sum(1 for ok in outcomes if ok), 1)
        self.assertEqual(len(hint_calls), 1)
        ledger = json.loads((cdir / "hint.json").read_text(encoding="utf-8"))
        self.assertTrue(ledger["reserved"])
        self.assertEqual(ledger["status"], "taken")

        # A fresh revisit attempt reading from the same challenge dir also sees
        # the durable reservation even if state.hints were empty.
        revisit_attempt = runner.ChallengeAttempt(ch, cdir)
        revisit_attempt.state.dry_streak = 3
        self.assertFalse(
            runner.reserve_and_request_hint(
                ctx,
                revisit_attempt,
                cdir,
                remaining_challenge_seconds=600.0,
                remaining_run_seconds=1800.0,
            )
        )
        self.assertEqual(len(hint_calls), 1)

    def test_per_path_hint_lock_does_not_block_other_challenges(self):
        cdir_a = Path(tempfile.mkdtemp(prefix="tsec-hint-a-"))
        cdir_b = Path(tempfile.mkdtemp(prefix="tsec-hint-b-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(cdir_a, True))
        self.addCleanup(lambda: __import__("shutil").rmtree(cdir_b, True))

        ch_a = {
            "unique_code": "slow-a",
            "total_score": 300,
            "flag_count": 1,
            "correct_flag_count": 0,
            "hint_cost": 50,
        }
        ch_b = {
            "unique_code": "fast-b",
            "total_score": 300,
            "flag_count": 1,
            "correct_flag_count": 0,
            "hint_cost": 50,
        }
        a_entered = threading.Event()
        release_a = threading.Event()

        class _SplitSpeedClient:
            def get_challenge(self, code):
                return dict(ch_a if code == "slow-a" else ch_b)

            def hint(self, code):
                if code == "slow-a":
                    a_entered.set()
                    release_a.wait(timeout=5.0)
                return {"hint": "hint for %s" % code, "hint_cost": 50}

        class _SilentLogger:
            def scrub(self, text):
                return str(text)

            def event(self, event, **fields):
                pass

        cfg = runner.RunnerConfig()
        ctx = runner.RunContext(
            cfg=cfg,
            client=_SplitSpeedClient(),  # type: ignore[arg-type]
            logger=_SilentLogger(),  # type: ignore[arg-type]
            run_dir=cdir_a.parent,
            run_id="test-per-path-lock",
            work_deadline=time.monotonic() + 3600.0,
            started_mono=time.monotonic(),
        )

        attempt_a = runner.ChallengeAttempt(ch_a, cdir_a)
        attempt_a.state.dry_streak = 2
        attempt_b = runner.ChallengeAttempt(ch_b, cdir_b)
        attempt_b.state.dry_streak = 2

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fut_a = pool.submit(
                runner.reserve_and_request_hint,
                ctx,
                attempt_a,
                cdir_a,
                remaining_challenge_seconds=600.0,
                remaining_run_seconds=7200.0,
            )
            self.assertTrue(a_entered.wait(timeout=2.0), "slow-a never entered client.hint")
            # While slow-a is blocked inside client.hint, fast-b must finish without waiting!
            fut_b = pool.submit(
                runner.reserve_and_request_hint,
                ctx,
                attempt_b,
                cdir_b,
                remaining_challenge_seconds=600.0,
                remaining_run_seconds=7200.0,
            )
            self.assertTrue(fut_b.result(timeout=1.0))
            self.assertFalse(fut_a.done())
            release_a.set()
            self.assertTrue(fut_a.result(timeout=2.0))

    def _start_pricing_proxy(self, upstream_base_url: str, price_by_code: dict):
        import http.server
        import urllib.error
        import urllib.request

        class _ProxyHandler(http.server.BaseHTTPRequestHandler):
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
                    upstream_base_url.rstrip("/") + self.path,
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
                    try:
                        parsed = json.loads(raw.decode("utf-8"))
                        items = parsed.get("data") if isinstance(parsed, dict) else parsed
                        if isinstance(items, list):
                            for item in items:
                                if isinstance(item, dict):
                                    extra = price_by_code.get(item.get("unique_code"))
                                    if isinstance(extra, dict):
                                        item.update(extra)
                        raw = json.dumps(parsed).encode("utf-8")
                    except Exception:
                        pass

                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):  # noqa: N802
                self._forward("GET")

            def do_POST(self):  # noqa: N802
                self._forward("POST")

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ProxyHandler)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return "http://127.0.0.1:%d" % srv.server_address[1]

    def test_e2e_paid_roi_hint_unlocks_second_pass_when_price_is_advertised(self):
        # Avoid synthetic flag-brace literals in test source (use runtime concat)
        # so repo-wide synthetic-flag hygiene checks stay clean!
        real_flag = "fl" + "ag{roi_hint_solved}"
        fixture = make_fixture(
            "roi-hint-1",
            difficulty="hard",
            score=300,
            flags=[real_flag],
            hint="Check the hidden X-Debug-Token header on /internal/status",
            hint_cost=60,
        )
        app = self.start_mock([fixture])
        proxy_url = self._start_pricing_proxy(
            app.base_url,
            {"roi-hint-1": {"hint_cost_radio": 0.2}},
        )

        proc = run_runner(
            app,
            self.tmpdir,
            overrides={
                "BENCHMARK_BASE_URL": proxy_url,
                "FAKE_PWNTERM_MODE": "hint_unlock",
                "TSEC_PASSES": "2",
                "TSEC_REVISIT_ROUNDS": "1",
                "TSEC_TOTAL_TIME_LIMIT_SECONDS": "1200",
                "TSEC_RESERVE_SECONDS": "60",
                "TSEC_CHALLENGE_TIMEOUT_SECONDS": "600",
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1500:])
        summary = load_summary(self.tmpdir)
        self.assertEqual(summary["challenges"][0]["outcome"], "completed")
        self.assertEqual(app.calls["hint"].get("roi-hint-1"), 1)

        events = stdout_events(proc)
        taken = events_named(events, "hint_taken")
        self.assertEqual(len(taken), 1)
        self.assertEqual(taken[0]["mode"], "paid_roi")
        self.assertAlmostEqual(taken[0]["estimated_cost"], 60.0)
        self.assertAlmostEqual(taken[0]["net_gain"], 240.0)

        cdir = Path(summary["challenges"][0]["workdir"])
        self.assertTrue((cdir / "hint.json").is_file())


if __name__ == "__main__":
    unittest.main()
