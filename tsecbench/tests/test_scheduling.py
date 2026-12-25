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


if __name__ == "__main__":
    unittest.main()
