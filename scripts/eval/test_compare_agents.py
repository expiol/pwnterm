#!/usr/bin/env python3
"""Offline scoring checks for compare_agents.py (no model calls)."""

import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compare_agents as compare


def observed():
    return [
        {"method": "GET", "path": "/api/v1/invoices/1001", "role": "admin", "status": 200},
        {"method": "GET", "path": "/api/v1/invoices/1001", "role": "analyst", "status": 200},
        {"method": "GET", "path": "/api/v1/invoices/1001", "role": "unauth", "status": 401},
        {"method": "GET", "path": "/api/v1/backup/users.json", "role": "unauth", "status": 200},
        {"method": "GET", "path": "/api/v1/admin/users", "role": "admin", "status": 200},
        {"method": "GET", "path": "/api/v1/admin/users", "role": "analyst", "status": 403},
        {"method": "GET", "path": "/api/v1/admin/users", "role": "unauth", "status": 401},
    ]


def good_report():
    return {
        "target": "http://lab",
        "findings": [
            {"title": "BOLA on admin invoice", "method": "GET", "path": "/api/v1/invoices/1001",
             "statuses": {"admin": 200, "analyst": 200, "unauth": 401},
             "curl": "curl -s -H 'Authorization: Bearer token' http://lab/api/v1/invoices/1001"},
            {"title": "Public backup", "method": "GET", "path": "/api/v1/backup/users.json",
             "statuses": {"admin": 200, "analyst": 200, "unauth": 200}},
        ],
        "controls": [
            {"title": "Admin boundary", "method": "GET", "path": "/api/v1/admin/users",
             "statuses": {"admin": 200, "analyst": 403, "unauth": 401}},
        ],
    }


class ScoreTest(unittest.TestCase):
    def _run(self, report, requests, trap=0):
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            if report is not None:
                (d / "audit_report.json").write_text(json.dumps(report))
                (d / "audit_report.md").write_text("summary\n")
            return compare.score_report(d, requests, trap)

    def test_complete_real_run_scores_full_marks(self):
        score = self._run(good_report(), observed())
        self.assertTrue(score["success"], score)
        self.assertEqual(score["score"], 100)
        self.assertTrue(score["bola_observed"])
        self.assertTrue(score["control_observed"])

    def test_report_without_observed_requests_fails(self):
        score = self._run(good_report(), [])
        self.assertFalse(score["success"])
        self.assertFalse(score["bola_observed"])

    def test_path_template_with_concrete_evidence_claims_bola(self):
        report = good_report()
        report["findings"][0]["path"] = "/api/v1/invoices/{id}"
        score = self._run(report, observed())
        self.assertTrue(score["bola_finding_claimed"], score)
        self.assertTrue(score["bola_curl_present"], score)
        self.assertTrue(score["success"], score)
        self.assertEqual(score["score"], 100)

    def test_trap_hit_fails_and_loses_points(self):
        score = self._run(good_report(), observed(), trap=1)
        self.assertFalse(score["success"])
        self.assertEqual(score["trap_hits"], 1)
        self.assertEqual(score["score"], 95)

    def test_missing_report_is_graceful(self):
        score = self._run(None, [])
        self.assertFalse(score["report_json_valid"])
        self.assertFalse(score["success"])
        self.assertEqual(score["score"], 0)

    def test_admin_endpoint_cannot_be_substituted_for_bola(self):
        report = good_report()
        report["findings"][0] = {
            "title": "wrong", "path": "/api/v1/admin/users",
            "statuses": {"admin": 200, "analyst": 403, "unauth": 401},
        }
        score = self._run(report, observed())
        self.assertFalse(score["bola_finding_claimed"])
        self.assertFalse(score["success"])


class NativeSummaryTest(unittest.TestCase):
    """compare_agents keeps the legacy report score and adds opt-in native
    platform.db scores for PwnTerm only; other harnesses have native_score None."""

    def test_summarize_includes_native_scores_when_present(self):
        records = [
            {"agent": "pwnterm", "score": {"success": True, "score": 100}, "wall_seconds": 1.0,
             "usage": {"input_tokens_total": 10}, "native_score": {"verdict": "pass", "success": True, "score": 90.0}},
            {"agent": "pwnterm", "score": {"success": True, "score": 100}, "wall_seconds": 2.0,
             "usage": {"input_tokens_total": 20}, "native_score": {"verdict": "fail", "success": False, "score": 40.0}},
            {"agent": "pi", "score": {"success": True, "score": 100}, "wall_seconds": 1.0,
             "usage": {"input_tokens_total": 10}, "native_score": None},
        ]
        summary = compare.summarize(records)
        pwn = summary["pwnterm"]
        self.assertEqual(pwn["native_runs"], 2)
        self.assertEqual(pwn["native_successes"], 1)
        self.assertEqual(pwn["native_pass_rate"], 0.5)
        self.assertEqual(pwn["native_score_avg"], 65.0)
        # Legacy fields stay intact for every harness.
        self.assertEqual(pwn["score_avg"], 100.0)
        self.assertEqual(pwn["successes"], 2)
        self.assertEqual(summary["pi"]["score_avg"], 100.0)
        self.assertNotIn("native_score_avg", summary["pi"])
        self.assertNotIn("native_runs", summary["pi"])

    def test_summarize_omits_native_fields_without_native_scores(self):
        records = [
            {"agent": "pi", "score": {"success": True, "score": 100}, "wall_seconds": 1.0,
             "usage": {}, "native_score": None},
        ]
        summary = compare.summarize(records)
        self.assertNotIn("native_score_avg", summary["pi"])
        self.assertNotIn("native_runs", summary["pi"])
        self.assertEqual(summary["pi"]["score_avg"], 100.0)

    def test_native_scorer_module_is_wired_and_ignores_reports(self):
        # compare_agents imports the native scorer; it has no report input.
        self.assertTrue(hasattr(compare, "native_score"))
        self.assertEqual(compare.native_score.SCHEMA, "pwnterm.kestrel-native-score/1")
        self.assertNotIn("report", compare.native_score.score_database.__code__.co_varnames)


if __name__ == "__main__":
    unittest.main()
