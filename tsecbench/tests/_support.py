"""Shared helpers for the TSecBench adapter unittest suite (stdlib only)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = ROOT.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import mock_server  # noqa: E402

FAKE_PWNTERM = ROOT / "tests" / "fake_pwnterm.py"
RUNNER = ROOT / "runner.py"
CLI = ROOT / "tsecbench"
MOCK_SERVER = ROOT / "mock_server.py"

TOKEN = "test-bench-token-SECRET-7f3a9c"
API_KEY = "sk-test-LLM-SECRET-2b8e4d"
LLM_BASE_URL = "https://api.deepseek.com/v1"
LLM_MODEL = "deepseek-chat"

_PURGE_KEYS = {
    "GATEWAY_MODE",
    "LLM_API_KEY",
    "LLM_BASE_URL",
    "LLM_MODEL",
    "BENCHMARK_BASE_URL",
    "BENCHMARK_TOKEN",
    "PWNTERM_BIN",
    "PWNTERM_HOME",
    "TOTAL_TIME_LIMIT",
    "OPENAI_API_KEY",
    "FAKE_PWNTERM_MODE",
    "FAKE_PWNTERM_STATE",
    "FAKE_PWNTERM_DELAY",
    "FAKE_PWNTERM_LAB_FLAGS_FILE",
    "PWNTERM_NO_UPDATE_CHECK",
    "PWNTERM_UPDATE_CHECK",
    "TSEC_UNIQUE_CODE",
}


def make_fixture(
    code: str,
    *,
    difficulty: str = "easy",
    level: int = 1,
    score: int = 100,
    flags=None,
    description: str = "Mock TSecBench challenge for tests.",
    completed: bool = False,
    accepted_flags=None,
    hint: str = "mock hint: the lab page lists the flags",
    hint_cost: int = 5,
) -> dict:
    fx = {
        "unique_code": code,
        "description": description,
        "difficulty": difficulty,
        "level": level,
        "total_score": score,
        "flags": list(flags if flags is not None else ["flag{%s}" % code.replace("-", "_")]),
        "hint": hint,
        "hint_cost": hint_cost,
    }
    if completed:
        fx["completed"] = True
    if accepted_flags:
        fx["accepted_flags"] = list(accepted_flags)
    return fx


def base_env(app, tmpdir, **overrides) -> dict:
    """Build a clean runner environment rooted at ``tmpdir``."""

    tmp = Path(tmpdir)
    env = dict(os.environ)
    for key in list(env):
        if key.startswith("TSEC_") or key in _PURGE_KEYS:
            env.pop(key, None)
    env.update(
        {
            "BENCHMARK_BASE_URL": app.base_url,
            "BENCHMARK_TOKEN": TOKEN,
            "LLM_API_KEY": API_KEY,
            "LLM_BASE_URL": LLM_BASE_URL,
            "LLM_MODEL": LLM_MODEL,
            "GATEWAY_MODE": "on",
            "PWNTERM_BIN": str(FAKE_PWNTERM),
            "PWNTERM_HOME": str(tmp / "home"),
            "TSEC_RUN_ROOT": str(tmp / "run"),
            "TSEC_CHALLENGE_TIMEOUT_SECONDS": "30",
            "TSEC_TOTAL_TIME_LIMIT_SECONDS": "150",
            "TSEC_RESERVE_SECONDS": "5",
            "TSEC_POLL_INTERVAL_SECONDS": "0.05",
            "TSEC_CONTAINER_READY_TIMEOUT_SECONDS": "8",
            "TSEC_START_CONFLICT_MAX_WAIT_SECONDS": "8",
            "TSEC_MAX_CONCURRENCY": "3",
            "TSEC_MAX_QPS": "60",
            "TSEC_HTTP_RETRIES": "4",
            "TSEC_RETRY_BASE_SECONDS": "0.02",
            "TSEC_RETRY_MAX_SECONDS": "0.1",
            "TSEC_KILL_GRACE_SECONDS": "1",
            "FAKE_PWNTERM_STATE": str(tmp / "fake"),
        }
    )
    for key, value in overrides.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = str(value)
    return env


def run_runner(app, tmpdir, *, overrides=None, args=None, timeout=120):
    env = base_env(app, tmpdir, **(overrides or {}))
    return subprocess.run(
        [sys.executable, str(RUNNER)] + list(args or []),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def cli_env(app, tmpdir, code, **overrides) -> dict:
    env = base_env(app, tmpdir, TSEC_UNIQUE_CODE=code, **overrides)
    return env


def run_cli(app, tmpdir, args, *, code=None, overrides=None, timeout=60, use_python=True):
    env = base_env(app, tmpdir, **(overrides or {}))
    if code is not None:
        env["TSEC_UNIQUE_CODE"] = code
    else:
        env.pop("TSEC_UNIQUE_CODE", None)
    cmd = [sys.executable, str(CLI)] if use_python else [str(CLI)]
    return subprocess.run(
        cmd + list(args),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def read_jsonl(text: str) -> list:
    events = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        events.append(json.loads(line))
    return events


def stdout_events(proc) -> list:
    return read_jsonl(proc.stdout or "")


def events_named(events, name: str) -> list:
    return [e for e in events if e.get("event") == name]


def summary_path(tmpdir) -> Path:
    return Path(tmpdir) / "run" / "summary.json"


def load_summary(tmpdir) -> dict:
    with open(summary_path(tmpdir), "r", encoding="utf-8") as fh:
        return json.load(fh)


def run_dir(tmpdir) -> Path:
    return Path(tmpdir) / "run"


def all_files(root) -> list:
    out = []
    for dirpath, _dirnames, filenames in os.walk(str(root)):
        for name in filenames:
            out.append(Path(dirpath) / name)
    return out


def read_text_files(root) -> str:
    chunks = []
    for path in all_files(root):
        try:
            chunks.append(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            pass
    return "\n".join(chunks)


def wait_pid_gone(pid: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        time.sleep(0.05)
    return False


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


class TSecBenchTestCase(unittest.TestCase):
    """Base class: per-test temp dir, mock server lifecycle, helpers."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="tsecbench-test-")
        self.addCleanup(shutil.rmtree, self.tmpdir, True)
        self._mocks = []

    def start_mock(self, fixtures=None, **kwargs):
        if fixtures is None:
            fixtures = [make_fixture("mock-easy")]
        options = {"token": TOKEN, "ready_delay": 0.03}
        options.update(kwargs)
        app = mock_server.MockTSecBench(fixtures, **options)
        app.start()
        self.addCleanup(app.stop)
        self._mocks.append(app)
        return app

    def fresh_tmp(self, prefix="tsec-run-"):
        """A separate temp dir for tests that run the runner more than once."""

        path = tempfile.mkdtemp(prefix=prefix, dir=self.tmpdir)
        return path

    def run_runner(self, app, **kwargs):
        return run_runner(app, self.tmpdir, **kwargs)

    def run_cli(self, app, args, **kwargs):
        return run_cli(app, self.tmpdir, args, **kwargs)

    def summary(self) -> dict:
        return load_summary(self.tmpdir)

    def assert_no_secrets(self, text: str, extra=()):
        for secret in (TOKEN, API_KEY) + tuple(extra):
            self.assertNotIn(secret, text, "secret leaked into output")
