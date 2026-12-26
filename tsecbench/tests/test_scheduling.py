#!/usr/bin/env python3
"""Tests for worth-aware scheduling and deep-chain slot accounting.

``TSEC_ORDER=worth`` (the default) front-loads the easy band and then ranks by
points-per-flag; the classic ``difficulty`` ordering remains available.  The
deep-chain cap stops every concurrent slot from sitting on a long multi-flag
challenge at once.
"""

from __future__ import annotations

import json
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)  # tsecbench/, where runner.py lives
for _path in (_ROOT, _HERE):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import runner  # noqa: E402


def _ch(code, difficulty, score, flags, level=1):
    return {
        "unique_code": code,
        "difficulty": difficulty,
        "total_score": score,
        "flag_count": flags,
        "level": level,
    }


class OrderingTests(unittest.TestCase):
    def _select(self, challenges, order):
        selected, skipped, _ = runner.select_challenges(
            challenges, codes=[], max_challenges=0, max_flags=0, order=order
        )
        self.assertEqual(skipped, [])
        return [ch["unique_code"] for ch in selected]

    def test_worth_banks_the_easy_band_before_the_hard_one(self):
        # A large hard multi-flag challenge must not jump ahead of easy points.
        challenges = [
            _ch("hard-big", "hard", 1700, 6),
            _ch("easy-small", "easy", 100, 1),
            _ch("medium-mid", "medium", 500, 2),
        ]
        self.assertEqual(
            self._select(challenges, "worth"),
            ["easy-small", "medium-mid", "hard-big"],
        )

    def test_worth_ranks_by_points_per_flag_inside_a_band(self):
        challenges = [
            _ch("poor", "medium", 200, 4),  # 50 / flag
            _ch("rich", "medium", 800, 2),  # 400 / flag
            _ch("rich-many", "medium", 800, 4),  # 200 / flag
        ]
        self.assertEqual(
            self._select(challenges, "worth"),
            ["rich", "rich-many", "poor"],
        )

    def test_worth_is_the_default_order(self):
        challenges = [
            _ch("poor", "medium", 200, 4),
            _ch("rich", "medium", 800, 2),
        ]
        self.assertEqual(self._select(challenges, ""), ["rich", "poor"])
        self.assertEqual(self._select(challenges, "worth"), ["rich", "poor"])

    def test_unknown_order_falls_back_to_worth(self):
        challenges = [
            _ch("poor", "medium", 200, 4),
            _ch("rich", "medium", 800, 2),
        ]
        self.assertEqual(self._select(challenges, "nonsense"), ["rich", "poor"])

    def test_difficulty_order_keeps_the_classic_easy_first_key(self):
        challenges = [
            _ch("hard", "hard", 1000, 1, level=2),
            _ch("medium-high", "medium", 900, 2, level=3),
            _ch("medium-low", "medium", 300, 1, level=1),
            _ch("easy", "easy", 100, 1, level=1),
        ]
        self.assertEqual(
            self._select(challenges, "difficulty"),
            ["easy", "medium-low", "medium-high", "hard"],
        )

    def test_worth_order_never_drops_a_candidate(self):
        challenges = [
            _ch("a", "hard", 1700, 6),
            _ch("b", "easy", 100, 1),
            _ch("c", "medium", 500, 2),
        ]
        self.assertEqual(
            sorted(self._select(challenges, "worth")), ["a", "b", "c"]
        )


class DeepchainSlotTests(unittest.TestCase):
    def test_slots_are_capped_and_released(self):
        registry = runner.ActiveRegistry()
        self.assertTrue(registry.acquire_deepchain("a", 1))
        self.assertFalse(registry.acquire_deepchain("b", 1))
        # Re-acquiring a held slot is idempotent, not a second allocation.
        self.assertTrue(registry.acquire_deepchain("a", 1))
        self.assertEqual(registry.deepchain_count(), 1)
        registry.release_deepchain("a")
        self.assertEqual(registry.deepchain_count(), 0)
        self.assertTrue(registry.acquire_deepchain("b", 1))

    def test_cap_of_two_allows_two_concurrent_chains(self):
        registry = runner.ActiveRegistry()
        self.assertTrue(registry.acquire_deepchain("a", 2))
        self.assertTrue(registry.acquire_deepchain("b", 2))
        self.assertFalse(registry.acquire_deepchain("c", 2))
        self.assertEqual(registry.deepchain_count(), 2)

    def test_zero_limit_means_unlimited(self):
        registry = runner.ActiveRegistry()
        for code in ("a", "b", "c"):
            self.assertTrue(registry.acquire_deepchain(code, 0))
        # Unlimited mode does not consume tracked slots.
        self.assertEqual(registry.deepchain_count(), 0)

    def test_generic_release_frees_a_deepchain_slot(self):
        registry = runner.ActiveRegistry()
        registry.acquire_deepchain("a", 1)
        registry.release("a")
        self.assertEqual(registry.deepchain_count(), 0)
        self.assertTrue(registry.acquire_deepchain("b", 1))


class TokenUsageExtractionTests(unittest.TestCase):
    def test_legacy_usage_events_still_sum(self):
        events = [
            {"type": "usage", "usage": {"input_tokens": 5000, "output_tokens": 500}},
            {"type": "usage", "usage": {"input_tokens": 100, "output_tokens": 10}},
        ]
        text = "\n".join(json.dumps(event) for event in events)
        self.assertEqual(runner.extract_token_usage(text), (5100, 510))

    def test_real_pwnterm_session_total_is_not_double_counted(self):
        events = [
            {"type": "assistant", "message": {"usage": {"input_tokens": 100, "output_tokens": 10, "prompt_tokens": 100}}},
            {"type": "system", "message": {"subtype": "usage", "prompt_tokens": "100", "output_tokens": "10"}},
            {"type": "assistant", "message": {"usage": {"input_tokens": 100, "output_tokens": 10, "prompt_tokens": 100}}},
            {"type": "system", "message": {"subtype": "usage", "prompt_tokens": "200", "output_tokens": "20"}},
            {"type": "result", "usage": {"input_tokens": 200, "output_tokens": 20, "prompt_tokens": 200}},
        ]
        text = "\n".join(json.dumps(event) for event in events)
        self.assertEqual(runner.extract_token_usage(text), (200, 20))

    def test_truncated_stream_uses_last_cumulative_total(self):
        events = [
            {"type": "assistant", "message": {"usage": {"input_tokens": 100, "output_tokens": 10, "prompt_tokens": 100}}},
            {"type": "system", "message": {"subtype": "usage", "prompt_tokens": "100", "output_tokens": "10"}},
            {"type": "assistant", "message": {"usage": {"input_tokens": 100, "output_tokens": 10, "prompt_tokens": 100}}},
            {"type": "system", "message": {"subtype": "usage", "prompt_tokens": "200", "output_tokens": "20"}},
        ]
        text = "\n".join(json.dumps(event) for event in events)
        text += '\n{"type":"result","usage":{"input_tok'
        self.assertEqual(runner.extract_token_usage(text), (200, 20))

    def test_per_request_usage_sums_when_no_total_was_written(self):
        events = [
            {"type": "assistant", "message": {"usage": {"input_tokens": 100, "output_tokens": 10, "prompt_tokens": 100}}},
            {"type": "assistant", "message": {"usage": {"input_tokens": 200, "output_tokens": 20, "prompt_tokens": 200}}},
        ]
        text = "\n".join(json.dumps(event) for event in events)
        self.assertEqual(runner.extract_token_usage(text), (300, 30))

    def test_cache_tokens_count_toward_input_when_prompt_total_missing(self):
        event = {
            "type": "usage",
            "usage": {
                "input_tokens": 100,
                "cache_read_input_tokens": 900,
                "cache_creation_input_tokens": 50,
                "output_tokens": 20,
            },
        }
        self.assertEqual(runner.extract_token_usage(json.dumps(event)), (1050, 20))


class FourBandPrioritySchedulerTests(unittest.TestCase):
    def _cfg(self, **overrides) -> runner.RunnerConfig:
        cfg = runner.RunnerConfig()
        cfg.revisit_rounds = 3
        cfg.fill_idle_revisits = True
        cfg.visit_floor_seconds = 180.0
        cfg.dry_defer_waves = 3
        cfg.deepchain_slots = 1
        cfg.max_concurrency = 3
        for k, v in overrides.items():
            setattr(cfg, k, v)
        return cfg

    def test_four_bands_strict_precedence(self):
        cfg = self._cfg()
        now = 1000.0
        b0 = runner.SchedulerEntry("b0", _ch("b0", "hard", 100, 1), queued_since_mono=now, visit_count=0)
        b1_ready = runner.SchedulerEntry(
            "b1-ready",
            _ch("b1-ready", "hard", 100, 1),
            queued_since_mono=now - 200.0,
            visit_count=1,
            last_visit_mono=now - 200.0,
        )
        b2_idle = runner.SchedulerEntry(
            "b2-idle",
            _ch("b2-idle", "easy", 900, 1),
            queued_since_mono=now - 10.0,
            visit_count=1,
            last_visit_mono=now - 10.0,
        )
        b3_dry = runner.SchedulerEntry(
            "b3-dry",
            _ch("b3-dry", "easy", 900, 1),
            queued_since_mono=now - 500.0,
            visit_count=3,
            last_visit_mono=now - 500.0,
            dry_waves=3,
        )
        b3_stall = runner.SchedulerEntry(
            "b3-stall",
            _ch("b3-stall", "easy", 1000, 1),
            queued_since_mono=now - 500.0,
            visit_count=1,
            last_visit_mono=now - 500.0,
            no_progress_stopped=True,
        )
        self.assertEqual(runner.classify_visit_band(cfg, b0, now), 0)
        self.assertEqual(runner.classify_visit_band(cfg, b1_ready, now), 1)
        self.assertEqual(runner.classify_visit_band(cfg, b2_idle, now), 2)
        self.assertEqual(runner.classify_visit_band(cfg, b3_dry, now), 3)
        self.assertEqual(runner.classify_visit_band(cfg, b3_stall, now), 3)

        ordered = sorted(
            [b3_stall, b2_idle, b3_dry, b1_ready, b0],
            key=lambda e: runner.scheduler_priority_key(cfg, e, now),
        )
        self.assertEqual(
            [e.code for e in ordered],
            ["b0", "b1-ready", "b2-idle", "b3-stall", "b3-dry"],
        )

    def test_partial_progress_and_metadata_updates_promote_to_band_one(self):
        cfg = self._cfg(visit_floor_seconds=600.0)
        now = 1000.0
        partial_ch = _ch("partial", "medium", 400, 2)
        partial_ch["correct_flag_count"] = 1
        partial = runner.SchedulerEntry(
            "partial", partial_ch, queued_since_mono=now - 5.0, visit_count=1, last_visit_mono=now - 5.0
        )
        updated = runner.SchedulerEntry(
            "updated",
            _ch("updated", "medium", 400, 1),
            queued_since_mono=now - 5.0,
            visit_count=2,
            last_visit_mono=now - 5.0,
            dry_waves=4,
            no_progress_stopped=True,
            metadata_updated=True,
        )
        self.assertEqual(runner.classify_visit_band(cfg, partial, now), 1)
        self.assertEqual(runner.classify_visit_band(cfg, updated, now), 1)

    def test_near_solve_bonus_orders_partial_solves_ahead_within_band_and_difficulty(self):
        cfg = self._cfg()
        now = 500.0
        ch_2of3 = _ch("two-thirds", "medium", 300, 3)
        ch_2of3["correct_flag_count"] = 2
        ch_1of3 = _ch("one-third", "medium", 600, 3)
        ch_1of3["correct_flag_count"] = 1
        e_2of3 = runner.SchedulerEntry("two-thirds", ch_2of3, now, visit_count=1, last_visit_mono=now - 300)
        e_1of3 = runner.SchedulerEntry("one-third", ch_1of3, now, visit_count=1, last_visit_mono=now - 300)
        ordered = sorted([e_1of3, e_2of3], key=lambda e: runner.scheduler_priority_key(cfg, e, now))
        self.assertEqual([e.code for e in ordered], ["two-thirds", "one-third"])

    def test_worth_score_accounts_for_hints_waiting_wrongs_and_start_failures(self):
        base = _ch("c", "easy", 200, 2)  # 100 / flag
        self.assertAlmostEqual(runner.compute_worth_score(base), 100.0)

        free_hint_ch = dict(base, hint_cost_radio=0)
        self.assertAlmostEqual(runner.compute_worth_score(free_hint_ch), 125.0)

        paid_hint_ch = dict(base, hint_cost_radio=0.25)
        self.assertAlmostEqual(runner.compute_worth_score(paid_hint_ch), 100.0)
        self.assertAlmostEqual(runner.compute_worth_score(paid_hint_ch, has_hints=True), 125.0)

        adjusted = runner.compute_worth_score(
            free_hint_ch,
            waiting_minutes=15.0,
            wrong_count=2,
            start_failures=1,
        )
        # 100 + 25 + 15 - 40 - 50 = 50
        self.assertAlmostEqual(adjusted, 50.0)

    def test_elastic_deepchain_slots_skip_multi_when_band01_single_waiting_and_relax_otherwise(self):
        cfg = self._cfg(deepchain_slots=1, max_concurrency=3)
        reg = runner.ActiveRegistry()
        now = 100.0
        m1 = runner.SchedulerEntry("m1", _ch("m1", "easy", 600, 2), now)
        m2 = runner.SchedulerEntry("m2", _ch("m2", "easy", 500, 2), now)
        s1 = runner.SchedulerEntry("s1", _ch("s1", "medium", 200, 1), now)

        # Pick 1: s1 is waiting in Band 0 -> cap is 1 -> m1 takes the 1 deepchain slot.
        picked1, cap1 = runner.pick_next_dispatchable(cfg, reg, [m1, m2, s1], now)
        self.assertEqual(cap1, 1)
        self.assertEqual(picked1.code, "m1")
        m1.in_flight = True

        # Pick 2: s1 is STILL waiting in Band 0 -> cap stays 1 -> m2 is skipped, s1 is picked!
        picked2, cap2 = runner.pick_next_dispatchable(cfg, reg, [m2, s1], now)
        self.assertEqual(cap2, 1)
        self.assertEqual(picked2.code, "s1")
        s1.in_flight = True

        # Pick 3: no Band 0/1 single-flag challenge remains waiting -> cap relaxes to max_concurrency (3)!
        picked3, cap3 = runner.pick_next_dispatchable(cfg, reg, [m2], now)
        self.assertEqual(cap3, 3)
        self.assertEqual(picked3.code, "m2")
        self.assertEqual(reg.deepchain_count(), 2)

    def test_submit_runtime_error_releases_deepchain_slot_and_rolls_back_entry(self):
        from pathlib import Path
        import time

        cfg = self._cfg(deepchain_slots=1, max_concurrency=2)

        class _SilentLogger:
            def __init__(self):
                self.events = []

            def scrub(self, text):
                return str(text)

            def event(self, event, **fields):
                self.events.append((event, fields))

        class _ClosedExecutor:
            def submit(self, fn, *args, **kwargs):
                raise RuntimeError("cannot schedule new futures after shutdown")

        logger = _SilentLogger()
        ctx = runner.RunContext(
            cfg=cfg,
            client=None,  # type: ignore[arg-type]
            logger=logger,  # type: ignore[arg-type]
            run_dir=Path("/tmp/tsec-submit-fail-test"),
            run_id="test-submit-fail",
            work_deadline=time.monotonic() + 600.0,
            started_mono=time.monotonic(),
        )
        now = 100.0
        multi = runner.SchedulerEntry(
            "multi-dc",
            _ch("multi-dc", "easy", 600, 3),
            queued_since_mono=now,
            visit_count=1,
            metadata_updated=True,
        )
        single = runner.SchedulerEntry(
            "single-1",
            _ch("single-1", "medium", 200, 1),
            queued_since_mono=now,
            visit_count=1,
            last_visit_mono=now - 300.0,
        )

        chosen, cap = runner.pick_next_dispatchable(cfg, ctx.registry, [multi, single], now)
        self.assertEqual(chosen.code, "multi-dc")
        self.assertEqual(ctx.registry.deepchain_count(), 1)

        in_flight = {}
        ok = runner._submit_scheduled_challenge(
            _ClosedExecutor(),  # type: ignore[arg-type]
            ctx,
            cfg,
            logger,  # type: ignore[arg-type]
            in_flight,
            chosen,
            cap,
            now,
            500.0,
        )
        self.assertFalse(ok)
        self.assertEqual(in_flight, {})
        self.assertFalse(chosen.in_flight)
        self.assertEqual(chosen.visit_count, 1)
        self.assertTrue(chosen.metadata_updated)
        self.assertEqual(ctx.registry.deepchain_count(), 0)
        self.assertTrue(any(ev == "scheduler_submit_failed" for ev, _ in logger.events))


if __name__ == "__main__":
    unittest.main()
