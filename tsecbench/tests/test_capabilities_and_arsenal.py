#!/usr/bin/env python3
"""Unit tests for container capability probing, wordlists, and Dockerfile arsenal."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import unittest

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import capabilities  # noqa: E402

WORDLIST_DIR = _ROOT / "wordlists" / "ctf-micro"
DOCKERFILE = _ROOT / "Dockerfile"
CAPABILITIES_PY = _ROOT / "capabilities.py"
FORBIDDEN_TOKEN = ("fl" + "ag{")


def _write_executable(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


class CapabilitiesProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="tsec-cap-test-"))
        self.addCleanup(shutil.rmtree, self.tmpdir, True)
        self.bin_dir = self.tmpdir / "bin"
        self.bin_dir.mkdir(parents=True, exist_ok=True)

    def _populate_core_tools(self, *, include_chromium: bool = False) -> None:
        for _category, specs in capabilities.TOOL_CATEGORIES:
            for spec in specs:
                if not spec.core and not (include_chromium and spec.name == "chromium"):
                    continue
                binary = self.bin_dir / spec.candidates[0]
                _write_executable(
                    binary,
                    f"#!/bin/sh\necho '{spec.name} fake-version 1.2.3'\nexit 0\n",
                )

    @staticmethod
    def _fake_all_python_libs(name: str):
        mod = types.SimpleNamespace(__version__=f"fake-{name}-1.0")
        return mod

    def test_deterministic_json_and_browser_toggle(self) -> None:
        self._populate_core_tools(include_chromium=False)
        env = {"PATH": str(self.bin_dir)}
        report_a = capabilities.probe_capabilities(
            wordlist_dir=WORDLIST_DIR,
            search_path=str(self.bin_dir),
            env=env,
            importer=self._fake_all_python_libs,
        )
        report_b = capabilities.probe_capabilities(
            wordlist_dir=WORDLIST_DIR,
            search_path=str(self.bin_dir),
            env=env,
            importer=self._fake_all_python_libs,
        )
        self.assertEqual(report_a["schema_version"], 1)
        self.assertFalse(report_a["browser_available"])
        self.assertEqual(
            capabilities.serialize_capabilities(report_a),
            capabilities.serialize_capabilities(report_b),
        )
        self.assertEqual(capabilities.verify_core_capabilities(report_a), [])

        # Confirm categories and probed tool versions.
        self.assertEqual(
            set(report_a["tools"].keys()),
            {"network_web", "binary_reverse", "forensics_archive", "browser"},
        )
        self.assertTrue(report_a["tools"]["network_web"]["curl"]["available"])
        self.assertEqual(
            report_a["tools"]["network_web"]["curl"]["version"],
            "curl fake-version 1.2.3",
        )
        # nc intentionally skips --version invocation.
        self.assertTrue(report_a["tools"]["network_web"]["nc"]["available"])
        self.assertIsNone(report_a["tools"]["network_web"]["nc"]["version"])
        # Optional tools absent in lean build are cleanly marked unavailable.
        self.assertFalse(report_a["tools"]["binary_reverse"]["r2"]["available"])
        self.assertFalse(report_a["tools"]["binary_reverse"]["upx"]["available"])
        self.assertFalse(report_a["tools"]["browser"]["chromium"]["available"])

        # Enable chromium and verify browser_available flips True.
        self._populate_core_tools(include_chromium=True)
        report_chrome = capabilities.probe_capabilities(
            wordlist_dir=WORDLIST_DIR,
            search_path=str(self.bin_dir),
            env=env,
            importer=self._fake_all_python_libs,
        )
        self.assertTrue(report_chrome["browser_available"])
        self.assertTrue(report_chrome["tools"]["browser"]["chromium"]["available"])

    def test_r2_alias_and_chrome_env_override(self) -> None:
        # Installing only `radare2` satisfies both `r2` and `radare2` entries.
        _write_executable(
            self.bin_dir / "radare2",
            "#!/bin/sh\necho 'radare2 5.9.0'\nexit 0\n",
        )
        custom_chrome = self.tmpdir / "custom-chromium"
        _write_executable(
            custom_chrome,
            "#!/bin/sh\necho 'Chromium 131.0'\nexit 0\n",
        )
        report = capabilities.probe_capabilities(
            wordlist_dir=WORDLIST_DIR,
            search_path=str(self.bin_dir),
            env={"PATH": str(self.bin_dir), "PWNTERM_CHROME_PATH": str(custom_chrome)},
            importer=self._fake_all_python_libs,
        )
        self.assertTrue(report["tools"]["binary_reverse"]["r2"]["available"])
        self.assertTrue(report["tools"]["binary_reverse"]["radare2"]["available"])
        self.assertTrue(report["browser_available"])
        self.assertEqual(
            report["tools"]["browser"]["chromium"]["path"],
            str(custom_chrome),
        )

    def test_version_timeout_does_not_mark_tool_unavailable(self) -> None:
        _write_executable(
            self.bin_dir / "curl",
            "#!/bin/sh\n/bin/sleep 2\necho 'late'\n",
        )
        tools = capabilities.probe_tools(
            search_path=str(self.bin_dir),
            env={"PATH": str(self.bin_dir)},
            check_versions=True,
            version_timeout=0.1,
        )
        self.assertTrue(tools["network_web"]["curl"]["available"])
        self.assertIsNone(tools["network_web"]["curl"]["version"])

    def test_verify_core_detects_missing_tool_lib_and_wordlist(self) -> None:
        self._populate_core_tools(include_chromium=False)
        (self.bin_dir / "gdb-multiarch").unlink()

        def partial_importer(name: str):
            if name == "gmpy2":
                raise ImportError("No module named 'gmpy2'")
            return types.SimpleNamespace(__version__="1.0")

        empty_wl_dir = self.tmpdir / "empty-wl"
        empty_wl_dir.mkdir()
        (empty_wl_dir / "users.txt").write_text("admin\n", encoding="utf-8")
        (empty_wl_dir / "passwords.txt").write_text("password\n", encoding="utf-8")
        # web-paths.txt omitted

        report = capabilities.probe_capabilities(
            wordlist_dir=empty_wl_dir,
            search_path=str(self.bin_dir),
            env={"PATH": str(self.bin_dir)},
            importer=partial_importer,
        )
        missing = capabilities.verify_core_capabilities(report)
        self.assertIn("tool:binary_reverse/gdb-multiarch", missing)
        self.assertIn("python_lib:gmpy2", missing)
        self.assertIn("wordlist:web-paths.txt", missing)

    def test_cli_atomic_write_and_verify_core_exit_codes(self) -> None:
        out_path = self.tmpdir / "nested" / "IMAGE_CAPABILITIES.json"
        # Run CLI without --verify-core against real wordlists and empty PATH.
        env = dict(os.environ)
        env["PATH"] = str(self.bin_dir)
        proc = subprocess.run(
            [
                sys.executable,
                str(CAPABILITIES_PY),
                "--wordlist-dir",
                str(WORDLIST_DIR),
                "--write",
                str(out_path),
                "--no-version-check",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertTrue(out_path.is_file())
        # Ensure no leftover temporary files remain next to the target JSON.
        siblings = [p.name for p in out_path.parent.iterdir()]
        self.assertEqual(siblings, ["IMAGE_CAPABILITIES.json"])
        written = json.loads(out_path.read_text(encoding="utf-8"))
        printed = json.loads(proc.stdout)
        self.assertEqual(written, printed)
        self.assertEqual(written["schema_version"], 1)

        # Running with --verify-core and empty PATH must fail non-zero.
        proc_fail = subprocess.run(
            [
                sys.executable,
                str(CAPABILITIES_PY),
                "--wordlist-dir",
                str(WORDLIST_DIR),
                "--verify-core",
                "--no-version-check",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertNotEqual(proc_fail.returncode, 0)
        self.assertIn("missing required core capabilities", proc_fail.stderr)


class MicroWordlistsAndDockerfileTests(unittest.TestCase):
    def _read_wordlist_lines(self, filename: str) -> list[str]:
        path = WORDLIST_DIR / filename
        self.assertTrue(path.is_file(), f"missing wordlist: {path}")
        raw = path.read_text(encoding="utf-8")
        self.assertTrue(raw.endswith("\n"), f"{filename} should end with newline")
        lines = raw.splitlines()
        for idx, line in enumerate(lines, start=1):
            self.assertTrue(line, f"{filename}:{idx} must not be blank")
            self.assertEqual(line, line.strip(), f"{filename}:{idx} has outer whitespace")
            self.assertFalse(line.startswith("#"), f"{filename}:{idx} must not be a comment")
        self.assertEqual(len(lines), len(set(lines)), f"{filename} contains duplicate entries")
        return lines

    def test_web_paths_wordlist_contents_and_bounds(self) -> None:
        lines = self._read_wordlist_lines("web-paths.txt")
        self.assertGreaterEqual(len(lines), 250)
        self.assertLessEqual(len(lines), 380)
        for entry in lines:
            self.assertTrue(entry.startswith("/"), f"web path must start with '/': {entry}")
        required = {
            "/openapi.json",
            "/swagger.json",
            "/v2/api-docs",
            "/v3/api-docs",
            "/graphql",
            "/graphiql",
            "/actuator",
            "/actuator/health",
            "/actuator/env",
            "/actuator/mappings",
            "/actuator/heapdump",
            "/metrics",
            "/debug/pprof",
            "/console",
            "/status",
            "/server-status",
            "/info",
            "/nacos/",
            "/druid/index.html",
            "/.env",
            "/.git/HEAD",
            "/.git/config",
            "/robots.txt",
            "/sitemap.xml",
            "/package.json",
            "/composer.json",
            "/backup.zip",
            "/config.json",
            "/api/v1/health",
            "/api/v1/users",
            "/api/v1/admin",
            "/internal/status",
            "/flag",
            "/flag.txt",
        }
        self.assertTrue(required.issubset(set(lines)), f"missing paths: {required - set(lines)}")

    def test_users_wordlist_contents_and_bounds(self) -> None:
        lines = self._read_wordlist_lines("users.txt")
        self.assertGreaterEqual(len(lines), 40)
        self.assertLessEqual(len(lines), 60)
        required = {
            "admin",
            "administrator",
            "root",
            "guest",
            "test",
            "demo",
            "operator",
            "service",
            "postgres",
            "mysql",
            "redis",
            "minioadmin",
            "nacos",
            "support",
            "auditor",
            "developer",
            "api",
            "user",
        }
        self.assertTrue(required.issubset(set(lines)), f"missing users: {required - set(lines)}")

    def test_passwords_wordlist_contents_and_bounds(self) -> None:
        lines = self._read_wordlist_lines("passwords.txt")
        self.assertGreaterEqual(len(lines), 150)
        self.assertLessEqual(len(lines), 250)
        required = {
            "password",
            "123456",
            "admin",
            "admin123",
            "guest",
            "changeme",
            "secret",
            "secretkey",
            "jwt_secret",
            "development",
            "testing",
            "minioadmin",
            "nacos",
            "postgres",
            "root",
        }
        self.assertTrue(
            required.issubset(set(lines)), f"missing passwords: {required - set(lines)}"
        )

    def test_no_synthetic_flag_literals_anywhere(self) -> None:
        targets = [CAPABILITIES_PY, DOCKERFILE]
        for root, _dirs, files in os.walk(_ROOT / "wordlists"):
            for fname in files:
                targets.append(Path(root) / fname)
        for path in targets:
            content = path.read_text(encoding="utf-8").lower()
            self.assertNotIn(
                FORBIDDEN_TOKEN,
                content,
                f"synthetic flag literal found in {path}",
            )

    def test_dockerfile_arsenal_and_capabilities_invariants(self) -> None:
        text = DOCKERFILE.read_text(encoding="utf-8")
        for pkg in (
            "gdb-multiarch",
            "qemu-user-static",
            "ltrace",
            "nasm",
            "tshark",
            "binwalk",
            "foremost",
            "libimage-exiftool-perl",
            "steghide",
            "sqlite3",
            "7zip",
            "bubblewrap",
            "nodejs",
            "php-cli",
            "redis-tools",
            "postgresql-client",
            "ldap-utils",
            "smbclient",
            "poppler-utils",
            "tesseract-ocr",
            "zbar-tools",
            "libgmp-dev",
            "libmpfr-dev",
            "libmpc-dev",
        ):
            self.assertIn(pkg, text, f"Dockerfile missing Debian package {pkg}")
        self.assertIn("ARG TSEC_WITH_CHROMIUM=1", text)
        self.assertIn("impacket", text)
        self.assertIn("capstone", text)
        self.assertIn("unicorn", text)
        self.assertIn("ROPgadget", text)
        self.assertIn("ropper", text)
        self.assertIn("gmpy2", text)
        self.assertIn("import gmpy2", text)
        self.assertIn("tsecbench/capabilities.py", text)
        self.assertIn("tsecbench/wordlists/ctf-micro/", text)
        self.assertIn("/usr/share/wordlists/ctf-micro", text)
        self.assertIn("/opt/tsecbench/IMAGE_CAPABILITIES.json", text)
        self.assertIn("--verify-core", text)
        # Ensure tests and mock fixtures are still never copied into the runtime image.
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.upper().startswith("COPY "):
                self.assertNotIn("tests", stripped)
                self.assertNotIn("mock_fixtures", stripped)


if __name__ == "__main__":
    unittest.main()
