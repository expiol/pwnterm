#!/usr/bin/env python3
"""Flag-harvesting tests (bounded, deduplicated, no challenge-specific data)."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
sys.path.insert(0, str(Path(_HERE).resolve().parent))

import harvest  # noqa: E402
from harvest import (  # noqa: E402
    MAX_FLAG_LENGTH,
    extract_candidates,
    harvest_from_files,
    harvest_from_text,
)


class TextHarvestTests(unittest.TestCase):
    def test_common_prefixes(self):
        text = (
            "first flag{alpha_1} then FLAG{upper} and ctf{lower} "
            "TSEC{bench} tsecbench{x} picoCTF{pico}"
        )
        got = harvest_from_text(text)
        self.assertEqual(
            got,
            [
                "flag{alpha_1}",
                "FLAG{upper}",
                "ctf{lower}",
                "TSEC{bench}",
                "tsecbench{x}",
                "picoCTF{pico}",
            ],
        )

    def test_generic_uppercase_prefix(self):
        got = harvest_from_text("answer: HTB{mock_box} and ACME{thing}")
        self.assertIn("HTB{mock_box}", got)
        self.assertIn("ACME{thing}", got)

    def test_dedupe_and_order(self):
        text = "flag{one} x flag{one} flag{two} flag{one}"
        self.assertEqual(harvest_from_text(text), ["flag{one}", "flag{two}"])

    def test_ignores_empty_nested_and_control_chars(self):
        text = "flag{} flag{a{b}} flag{bad\nnewline} flag{ok} flag{  }"
        got = harvest_from_text(text)
        self.assertEqual(got, ["flag{ok}"])

    def test_whitespace_inside_flag_rejected(self):
        self.assertEqual(harvest_from_text("flag{has space} flag{ok}"), ["flag{ok}"])

    def test_very_long_candidates_rejected(self):
        long_body = "a" * 5000
        text = "flag{" + long_body + "}"
        self.assertEqual(harvest_from_text(text), [])
        # A candidate exactly at the 4096 limit is accepted.
        body = "b" * (MAX_FLAG_LENGTH - len("flag{}"))
        exact = "flag{" + body + "}"
        self.assertEqual(len(exact), MAX_FLAG_LENGTH)
        self.assertEqual(harvest_from_text(exact), [exact])
        too_long = "flag{" + body + "b}"
        self.assertEqual(harvest_from_text(too_long), [])

    def test_json_and_markdown_context(self):
        text = '{"note": "the value is flag{json_ctx}", "x": 1}\n- `flag{md_ctx}`\n'
        got = harvest_from_text(text)
        self.assertEqual(got, ["flag{json_ctx}", "flag{md_ctx}"])

    def test_prefix_underscore_form(self):
        got = harvest_from_text("token flag_ab12cd34ef and pwn_12345678")
        self.assertIn("flag_ab12cd34ef", got)
        self.assertIn("pwn_12345678", got)

    def test_limit(self):
        text = " ".join("flag{n%d}" % i for i in range(50))
        got = harvest_from_text(text, limit=5)
        self.assertEqual(len(got), 5)

    def test_bytes_and_empty(self):
        self.assertEqual(harvest_from_text(""), [])
        self.assertEqual(harvest_from_text(None), [])
        self.assertEqual(harvest_from_text(b"flag{bytes_ok}"), ["flag{bytes_ok}"])

    def test_extract_candidates_alias(self):
        self.assertEqual(extract_candidates("x flag{alias} y"), ["flag{alias}"])


class FileHarvestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tsec-harvest-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, True))

    def write(self, rel, data):
        path = Path(self.tmp) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(data, encoding="utf-8")
        return path

    def test_scans_text_artifacts_nested(self):
        self.write("notes.txt", "found flag{root_note}")
        self.write("sub/deeper/report.md", "proof: CTF{nested_flag}")
        got = harvest_from_files(self.tmp)
        self.assertIn("flag{root_note}", got)
        self.assertIn("CTF{nested_flag}", got)

    def test_skips_binary_and_archive_and_logs(self):
        self.write("binary.bin", b"\x00\x01flag{inside_binary}\x00")
        self.write("pic.png", b"\x89PNG\r\n\x1a\nflag{in_png}")
        self.write("archive.zip", b"PK\x03\x04flag{in_zip}")
        self.write("pwnterm.pass1.log", "flag{in_pwnterm_log}")
        self.write("pwnterm.task-create.log", "flag{in_task_log}")
        self.write("keep.txt", "flag{visible}")
        got = harvest_from_files(self.tmp)
        self.assertEqual(got, ["flag{visible}"])

    def test_skip_dirs(self):
        self.write(".git/config", "flag{git}")
        self.write("node_modules/x.txt", "flag{node}")
        self.write("__pycache__/x.txt", "flag{pycache}")
        self.write("ok.txt", "flag{ok}")
        self.assertEqual(harvest_from_files(self.tmp), ["flag{ok}"])

    def test_oversized_file_skipped(self):
        big = "x" * (3 * 1024 * 1024) + " flag{too_big}"
        self.write("big.txt", big)
        self.write("small.txt", "flag{small}")
        got = harvest_from_files(self.tmp, max_file_bytes=1024 * 1024)
        self.assertEqual(got, ["flag{small}"])

    def test_limit_and_total_bytes(self):
        for i in range(10):
            self.write("f%02d.txt" % i, "flag{n%d}" % i)
        got = harvest_from_files(self.tmp, limit=3)
        self.assertEqual(len(got), 3)
        got2 = harvest_from_files(self.tmp, max_total_bytes=12)
        self.assertLessEqual(len(got2), 2)

    def test_missing_or_empty_root(self):
        self.assertEqual(harvest_from_files(os.path.join(self.tmp, "nope")), [])
        self.assertEqual(harvest_from_files(""), [])

    def test_skip_names(self):
        self.write("a.txt", "flag{a}")
        self.write("b.txt", "flag{b}")
        got = harvest_from_files(self.tmp, skip_names={"a.txt"})
        self.assertEqual(got, ["flag{b}"])


if __name__ == "__main__":
    unittest.main()
