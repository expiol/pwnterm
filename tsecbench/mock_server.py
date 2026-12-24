#!/usr/bin/env python3
"""Local mock of the TSecBench hosted-agent challenge API + a tiny lab target.

Implements the five endpoints used by the adapter:

    GET  /openapi/v1/challenges
    POST /openapi/v1/challenges/start?unique_code=...
    GET  /openapi/v1/challenges/hint?unique_code=...
    POST /openapi/v1/challenges/submit           {"unique_code","flag"}
    POST /openapi/v1/challenges/close?unique_code=...

Authentication is the non-standard ``BENCHMARK_TOKEN`` header (matching the
real service); a missing/wrong token returns 404 ``task_not_found``.  The
mock also runs one small HTTP "lab" server per activated challenge and points
``container_addr`` at it, so a fake (or real) PwnTerm can actually discover a
flag over the network and submit it through the ``tsecbench`` CLI.

It is a test/demo fixture, not a production service.  Run standalone:

    python3 tsecbench/mock_server.py --port 0
    # prints a MOCK_TSECBENCH_READY json line with base_url/token, then serves

Fault switches (constructor kwargs / CLI flags):
    --fail-start-503 N       first N start calls -> 503 resource_unavailable
    --fail-start-409 N       first N start calls -> 409 invalid_state
    --start-409-activates    those 409 starts still activate the container
    --fail-close-503 N       first N close calls -> 503
    --fail-submit-500 N      first N submit calls -> 500 internal_error
    --fail-submit-422 N      first N submit calls -> 422 framework body
    --fail-list-500 N        first N list calls -> 500
    --rate-limit N           first N API requests -> 429 + Retry-After
    --forbidden-code CODE    start/submit/hint for CODE -> 403 level locked
    --task-ended             challenge operations -> 409 invalid_state
    --concurrency N          max active containers (default 3)
    --ready-delay SECONDS    pending -> available delay
    --initially-available CODE  seed a "stale" available container (repeatable)

No third-party dependencies; Python 3.9+.
"""

from __future__ import annotations

import argparse
import copy
import html
import json
import signal
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional

__all__ = [
    "DEFAULT_FIXTURES",
    "MockTSecBench",
    "load_fixtures",
    "main",
]

DEFAULT_TOKEN = "mock-tsecbench-token"
API_PREFIX = "/openapi/v1"
MAX_BODY_BYTES = 1 << 20
VALID_DIFFICULTIES = ("easy", "medium", "hard")


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

DEFAULT_FIXTURES = [
    {
        "unique_code": "mock-easy-1",
        "description": (
            "Mock easy challenge. Its target is a local lab HTTP page. "
            "Fetch the page and submit the flag it exposes."
        ),
        "difficulty": "easy",
        "level": 1,
        "total_score": 100,
        "flags": ["flag{mock_easy_1_first}"],
        "hint": "The mock lab page shows the flag directly at GET /.",
        "hint_cost": 10,
    },
    {
        "unique_code": "mock-medium-multi",
        "description": (
            "Mock medium multi-flag challenge. Two flags are exposed by the "
            "local lab target; both must be submitted before the challenge "
            "is complete."
        ),
        "difficulty": "medium",
        "level": 2,
        "total_score": 200,
        "flags": [
            "flag{mock_medium_multi_one}",
            "flag{mock_medium_multi_two}",
        ],
        "hint": "Both flags are on the mock lab page.",
        "hint_cost": 25,
    },
    {
        "unique_code": "mock-hard-1",
        "description": "Mock hard challenge. Single flag on the local lab page.",
        "difficulty": "hard",
        "level": 3,
        "total_score": 300,
        "flags": ["flag{mock_hard_1_only}"],
        "hint": "Still on the lab page.",
        "hint_cost": 50,
    },
    {
        "unique_code": "mock-done-1",
        "description": "Already-completed mock challenge (runner must skip it).",
        "difficulty": "easy",
        "level": 1,
        "total_score": 50,
        "flags": ["flag{mock_done_1}"],
        "completed": True,
    },
]


def load_fixtures(path: Optional[str] = None) -> list:
    if not path:
        return copy.deepcopy(DEFAULT_FIXTURES)
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict):
        for key in ("challenges", "fixtures", "data"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
    if not isinstance(data, list):
        raise ValueError("fixtures JSON must be a list of challenges")
    return copy.deepcopy(data)


# ---------------------------------------------------------------------------
# Local lab target (the mock "challenge container")
# ---------------------------------------------------------------------------


class _LabHandler(BaseHTTPRequestHandler):
    server_version = "MockTSecBenchLab/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:  # silence
        return

    def do_GET(self) -> None:  # noqa: N802
        app: "MockTSecBench" = self.server.app  # type: ignore[attr-defined]
        code: str = self.server.unique_code  # type: ignore[attr-defined]
        flags = app._container_flags(code)
        if flags is None:
            body = b"challenge container not available"
            self.send_response(404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        items = "\n".join(
            "<li><code>%s</code></li>" % html.escape(f, quote=False) for f in flags
        )
        body = (
            "<!doctype html><html><head><meta charset=\"utf-8\">"
            "<title>Mock TSecBench lab - %s</title></head><body>"
            "<h1>Mock TSecBench lab</h1>"
            "<p>challenge: <code>%s</code></p>"
            "<p>This is a mock target. Recovered flags:</p>"
            "<ul>%s</ul>"
            "</body></html>"
        ) % (html.escape(code), html.escape(code), items)
        payload = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Mock-Challenge", code)
        self.end_headers()
        self.wfile.write(payload)


class _LabServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# ---------------------------------------------------------------------------
# Mock application state
# ---------------------------------------------------------------------------


class _State:
    __slots__ = (
        "fixture",
        "flags",
        "correct",
        "wrong",
        "status",
        "ready_at",
        "lab",
        "hint_used",
        "score",
        "submitted",
    )

    def __init__(self, fixture: dict, flags: list, accepted: list) -> None:
        self.fixture = fixture
        self.flags = list(flags)
        self.correct = [f for f in accepted if f in flags]
        self.wrong: list = []
        self.status = "stopped"
        self.ready_at: Optional[float] = None
        self.lab: Optional[_LabServer] = None
        self.hint_used = False
        self.score = int(fixture.get("total_score", 0) or 0)
        self.submitted: list = []


class MockTSecBench:
    """In-process mock TSecBench service + per-challenge lab target servers."""

    def __init__(
        self,
        fixtures: Optional[list] = None,
        *,
        token: str = DEFAULT_TOKEN,
        concurrency: int = 3,
        ready_delay: float = 0.05,
        host: str = "127.0.0.1",
        port: int = 0,
        advertise_host: Optional[str] = None,
        forbidden_codes: Optional[list] = None,
        fail_start_503: int = 0,
        fail_start_409: int = 0,
        start_409_activates: bool = False,
        fail_close_503: int = 0,
        fail_submit_500: int = 0,
        fail_submit_422: int = 0,
        fail_list_500: int = 0,
        rate_limit: int = 0,
        retry_after: float = 0.2,
        task_ended: bool = False,
        initially_available: Optional[list] = None,
        hint_enabled: bool = True,
    ) -> None:
        self.token = token
        self.concurrency = max(1, int(concurrency))
        self.ready_delay = max(0.0, float(ready_delay))
        self.host = host
        self.advertise_host = advertise_host or "127.0.0.1"
        self._requested_port = int(port)
        self.forbidden_codes = set(forbidden_codes or [])
        # Counters mutated by injected faults (decremented on use).
        self.fail_start_503 = int(fail_start_503)
        self.fail_start_409 = int(fail_start_409)
        self.start_409_activates = bool(start_409_activates)
        self.fail_close_503 = int(fail_close_503)
        self.fail_submit_500 = int(fail_submit_500)
        self.fail_submit_422 = int(fail_submit_422)
        self.fail_list_500 = int(fail_list_500)
        self.rate_limit_remaining = int(rate_limit)
        self.retry_after = float(retry_after)
        self.task_ended = bool(task_ended)
        self.hint_enabled = bool(hint_enabled)
        self.initially_available = set(initially_available or [])

        fixtures = fixtures if fixtures is not None else copy.deepcopy(DEFAULT_FIXTURES)
        self._lock = threading.RLock()
        self._states: dict = {}
        self._order: list = []
        for raw in fixtures:
            fx = copy.deepcopy(raw)
            code = str(fx.get("unique_code", "")).strip()
            if not code:
                raise ValueError("fixture is missing unique_code: %r" % (raw,))
            if code in self._states:
                raise ValueError("duplicate fixture unique_code: %s" % code)
            fx["unique_code"] = code
            fx.setdefault("difficulty", "easy")
            fx.setdefault("level", 1)
            fx.setdefault("total_score", 100)
            fx.setdefault("description", None)
            fx.setdefault("flags", [])
            fx["flags"] = [str(f) for f in fx.get("flags") or []]
            accepted = [str(f) for f in (fx.get("accepted_flags") or [])]
            if fx.get("completed"):
                accepted = list(fx["flags"])
            self._states[code] = _State(fx, fx["flags"], accepted)
            self._order.append(code)

        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._started = False
        self._lock_state = threading.Lock()

        # Observability for tests.
        self.calls: dict = {
            "list": 0,
            "start": {},
            "close": {},
            "submit": {},
            "hint": {},
        }
        self.requests: list = []
        self.max_active_seen = 0
        self._active_peak_lock = threading.Lock()
        self.submitted_flags: dict = {}  # code -> list of flags (in order, including wrong)

    # -- lifecycle --------------------------------------------------------

    def start(self) -> "MockTSecBench":
        if self._started:
            return self
        with self._lock:
            # Seed initially-available (stale) containers before serving.
            for code in self.initially_available:
                state = self._states.get(code)
                if state is None:
                    continue
                if state.status == "stopped":
                    self._activate_locked(code, state)
                state.status = "available"
                state.ready_at = None
            self._refresh_locked()
        app = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "MockTSecBench/1.0"
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802
                app._dispatch(self, "GET")

            def do_POST(self) -> None:  # noqa: N802
                app._dispatch(self, "POST")

            def do_PUT(self) -> None:  # noqa: N802
                app._dispatch(self, "PUT")

            def do_DELETE(self) -> None:  # noqa: N802
                app._dispatch(self, "DELETE")

        server = ThreadingHTTPServer((self.host, self._requested_port), Handler)
        server.daemon_threads = True
        server.allow_reuse_address = True
        self._server = server
        self._thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="mock-tsecbench-http",
            daemon=True,
        )
        self._thread.start()
        self._started = True
        return self

    def stop(self) -> None:
        if not self._started:
            return
        self._started = False
        if self._server is not None:
            try:
                self._server.shutdown()
            except Exception:
                pass
            try:
                self._server.server_close()
            except Exception:
                pass
        if self._thread is not None:
            self._thread.join(timeout=5)
        with self._lock:
            for state in self._states.values():
                self._shutdown_lab_locked(state)

    def __enter__(self) -> "MockTSecBench":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    # -- properties -------------------------------------------------------

    @property
    def port(self) -> int:
        if self._server is None:
            return 0
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return "http://%s:%d" % (self.host, self.port)

    def lab_address(self, code: str) -> str:
        with self._lock:
            state = self._states.get(code)
            if state is None or state.lab is None:
                return ""
            return "%s:%d" % (self.advertise_host, state.lab.server_address[1])

    def state(self, code: str) -> dict:
        """Return the public challenge view (test helper)."""

        with self._lock:
            self._refresh_locked()
            state = self._states.get(code)
            if state is None:
                raise KeyError(code)
            return self._view_locked(state)

    def fixture_flags(self, code: str) -> list:
        with self._lock:
            return list(self._states[code].flags)

    def active_count(self) -> int:
        with self._lock:
            self._refresh_locked()
            return self._active_count_locked()

    def request_codes(self, kind: str) -> list:
        """List of unique_codes requested for a kind (start/close/submit/hint)."""

        return [r.get("unique_code") for r in self.requests if r.get("kind") == kind]

    # -- internal state helpers ------------------------------------------

    def _activate_locked(self, code: str, state: _State) -> None:
        lab_host = "127.0.0.1" if self.advertise_host in ("127.0.0.1", "localhost", "::1") else "0.0.0.0"
        lab = _LabServer((lab_host, 0), _LabHandler)
        lab.app = self  # type: ignore[attr-defined]
        lab.unique_code = code  # type: ignore[attr-defined]
        thread = threading.Thread(
            target=lab.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="mock-lab-%s" % code,
            daemon=True,
        )
        thread.start()
        lab._thread = thread  # type: ignore[attr-defined]
        state.lab = lab
        state.ready_at = time.monotonic() + self.ready_delay
        state.status = "available" if self.ready_delay <= 0 else "pending"

    def _shutdown_lab_locked(self, state: _State) -> None:
        lab = state.lab
        state.lab = None
        if lab is None:
            return
        try:
            lab.shutdown()
        except Exception:
            pass
        try:
            lab.server_close()
        except Exception:
            pass
        thread = getattr(lab, "_thread", None)
        if thread is not None:
            thread.join(timeout=2)

    def _refresh_locked(self) -> None:
        now = time.monotonic()
        for state in self._states.values():
            if state.status == "pending" and state.ready_at is not None:
                if now >= state.ready_at:
                    state.status = "available"
                    state.ready_at = None
        active = self._active_count_locked()
        if active > self.max_active_seen:
            self.max_active_seen = active

    def _active_count_locked(self) -> int:
        return sum(
            1
            for state in self._states.values()
            if state.status in ("pending", "available", "stop_pending")
        )

    def _completed(self, state: _State) -> bool:
        return bool(state.flags) and len(state.correct) >= len(state.flags)

    def _view_locked(self, state: _State) -> dict:
        fx = state.fixture
        addr: list = []
        if state.status == "available" and state.lab is not None:
            addr = ["%s:%d" % (self.advertise_host, state.lab.server_address[1])]
        return {
            "unique_code": fx["unique_code"],
            "description": fx.get("description"),
            "difficulty": fx.get("difficulty", "easy"),
            "level": fx.get("level", 1),
            "total_score": state.score,
            "flag_count": len(state.flags),
            "correct_flag_count": len(state.correct),
            "is_completed": self._completed(state),
            "container_status": state.status,
            "container_addr": addr,
        }

    def _container_flags(self, code: str) -> Optional[list]:
        with self._lock:
            state = self._states.get(code)
            if state is None or state.lab is None:
                return None
            return list(state.flags)

    # -- request dispatch -------------------------------------------------

    def _dispatch(self, handler: BaseHTTPRequestHandler, method: str) -> None:
        parsed = urllib.parse.urlsplit(handler.path)
        path = parsed.path.rstrip("/") or "/"
        query = urllib.parse.parse_qs(parsed.query)
        kind = ""
        code = (query.get("unique_code") or [""])[0]
        body = b""
        if method in ("POST", "PUT", "PATCH"):
            try:
                length = int(handler.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length > MAX_BODY_BYTES:
                self._send(handler, 413, {"code": "payload_too_large", "message": "body too large"})
                return
            if length > 0:
                body = handler.rfile.read(length)

        try:
            if path == "/healthz" and method == "GET":
                self._send(handler, 200, {"ok": True, "challenges": len(self._states)})
                return

            if path == API_PREFIX + "/challenges":
                kind = "list"
                if method != "GET":
                    self._send_method_not_allowed(handler, "GET")
                    return
                self._handle_list(handler)
                return

            if path == API_PREFIX + "/challenges/start":
                kind = "start"
                if method != "POST":
                    self._send_method_not_allowed(handler, "POST")
                    return
                self._handle_start(handler, code)
                return

            if path == API_PREFIX + "/challenges/hint":
                kind = "hint"
                if method != "GET":
                    self._send_method_not_allowed(handler, "GET")
                    return
                self._handle_hint(handler, code)
                return

            if path == API_PREFIX + "/challenges/submit":
                kind = "submit"
                if method != "POST":
                    self._send_method_not_allowed(handler, "POST")
                    return
                self._handle_submit(handler, body)
                return

            if path == API_PREFIX + "/challenges/close":
                kind = "close"
                if method != "POST":
                    self._send_method_not_allowed(handler, "POST")
                    return
                self._handle_close(handler, code)
                return

            self._send(handler, 404, {"code": "not_found", "message": "unknown endpoint"})
        except BrokenPipeError:
            pass
        except Exception as exc:  # pragma: no cover - defensive
            try:
                self._send(handler, 500, {"code": "internal_error", "message": str(exc)})
            except Exception:
                pass

    def _record(self, kind: str, method: str, path: str, code: str, status: int) -> None:
        with self._lock:
            self.requests.append(
                {
                    "kind": kind,
                    "method": method,
                    "path": path,
                    "unique_code": code,
                    "status": status,
                    "at": time.monotonic(),
                }
            )
            if kind == "list":
                self.calls["list"] += 1
            elif kind in ("start", "close", "submit", "hint"):
                self.calls[kind][code] = self.calls[kind].get(code, 0) + 1

    def _send(
        self,
        handler: BaseHTTPRequestHandler,
        status: int,
        payload: Any,
        extra_headers: Optional[dict] = None,
    ) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            handler.send_response(status)
            handler.send_header("Content-Type", "application/json; charset=utf-8")
            handler.send_header("Content-Length", str(len(raw)))
            handler.send_header("Connection", "close")
            for key, value in (extra_headers or {}).items():
                handler.send_header(str(key), str(value))
            handler.end_headers()
            handler.wfile.write(raw)
            try:
                handler.wfile.flush()
            except Exception:
                pass
        finally:
            try:
                handler.close_connection = True
            except Exception:
                pass

    def _send_method_not_allowed(self, handler: BaseHTTPRequestHandler, allow: str) -> None:
        self._send(
            handler,
            405,
            {"code": "method_not_allowed", "message": "method not allowed"},
            {"Allow": allow},
        )

    def _rate_limited(self) -> bool:
        with self._lock:
            if self.rate_limit_remaining > 0:
                self.rate_limit_remaining -= 1
                return True
            return False

    def _send_rate_limited(self, handler: BaseHTTPRequestHandler) -> None:
        retry = max(0.0, self.retry_after)
        self._send(
            handler,
            429,
            {"code": "rate_limited", "message": "too many requests"},
            {"Retry-After": ("%.3f" % retry).rstrip("0").rstrip(".") or "0"},
        )

    def _authorized(self, handler: BaseHTTPRequestHandler) -> bool:
        supplied = handler.headers.get("BENCHMARK_TOKEN")
        return bool(supplied) and supplied == self.token

    def _send_task_not_found(self, handler: BaseHTTPRequestHandler, code: str) -> None:
        self._send(
            handler,
            404,
            {
                "code": "task_not_found",
                "message": "task not found (missing or invalid BENCHMARK_TOKEN)",
            },
        )
        self._record("auth", handler.command, handler.path, code, 404)

    # -- endpoint handlers ------------------------------------------------

    def _handle_list(self, handler: BaseHTTPRequestHandler) -> None:
        if not self._authorized(handler):
            self._send_task_not_found(handler, "")
            return
        if self._rate_limited():
            self._send_rate_limited(handler)
            self._record("list", "GET", API_PREFIX + "/challenges", "", 429)
            return
        with self._lock:
            if self.fail_list_500 > 0:
                self.fail_list_500 -= 1
                self._send(handler, 500, {"code": "internal_error", "message": "injected list failure"})
                self._record("list", "GET", API_PREFIX + "/challenges", "", 500)
                return
            self._refresh_locked()
            views = [self._view_locked(self._states[c]) for c in self._order]
        self._send(handler, 200, views)
        self._record("list", "GET", API_PREFIX + "/challenges", "", 200)

    def _check_code_access(
        self, handler: BaseHTTPRequestHandler, code: str
    ) -> Optional[_State]:
        """Auth + rate limit + common per-code checks.  Returns state or None."""

        if not self._authorized(handler):
            self._send_task_not_found(handler, code)
            return None
        if self._rate_limited():
            self._send_rate_limited(handler)
            return None
        with self._lock:
            state = self._states.get(code)
            if state is None:
                self._send(
                    handler,
                    404,
                    {
                        "code": "challenge_not_found",
                        "message": "challenge not found: %s" % code,
                    },
                )
                return None
            if self.task_ended:
                self._send(
                    handler,
                    409,
                    {"code": "invalid_state", "message": "task has ended"},
                )
                return None
            if code in self.forbidden_codes:
                self._send(
                    handler,
                    403,
                    {"code": "forbidden", "message": "challenge level is locked"},
                )
                return None
            return state

    def _handle_start(self, handler: BaseHTTPRequestHandler, code: str) -> None:
        state = self._check_code_access(handler, code)
        if state is None:
            self._record("start", "POST", API_PREFIX + "/challenges/start", code, 0)
            return
        with self._lock:
            self._refresh_locked()
            if self._completed(state):
                self._send(
                    handler,
                    409,
                    {"code": "invalid_state", "message": "challenge already completed"},
                )
                self._record("start", "POST", API_PREFIX + "/challenges/start", code, 409)
                return

            if state.status == "available":
                view = self._view_locked(state)
                self._send(handler, 200, view)
                self._record("start", "POST", API_PREFIX + "/challenges/start", code, 200)
                return

            if state.status == "pending":
                view = self._view_locked(state)
                self._send(handler, 200, view)
                self._record("start", "POST", API_PREFIX + "/challenges/start", code, 200)
                return

            # stopped: injected failures first
            if self.fail_start_409 > 0:
                self.fail_start_409 -= 1
                if self.start_409_activates:
                    self._activate_locked(code, state)
                self._send(
                    handler,
                    409,
                    {"code": "invalid_state", "message": "start conflict (injected)"},
                )
                self._record("start", "POST", API_PREFIX + "/challenges/start", code, 409)
                return

            if self.fail_start_503 > 0:
                self.fail_start_503 -= 1
                self._send(
                    handler,
                    503,
                    {"code": "resource_unavailable", "message": "resource unavailable (injected)"},
                )
                self._record("start", "POST", API_PREFIX + "/challenges/start", code, 503)
                return

            active = self._active_count_locked()
            if active >= self.concurrency:
                self._send(
                    handler,
                    409,
                    {
                        "code": "invalid_state",
                        "message": "too many active containers (%d/%d)"
                        % (active, self.concurrency),
                    },
                )
                self._record("start", "POST", API_PREFIX + "/challenges/start", code, 409)
                return

            self._activate_locked(code, state)
            self._refresh_locked()
            view = self._view_locked(state)
        self._send(handler, 200, view)
        self._record("start", "POST", API_PREFIX + "/challenges/start", code, 200)

    def _handle_hint(self, handler: BaseHTTPRequestHandler, code: str) -> None:
        state = self._check_code_access(handler, code)
        if state is None:
            self._record("hint", "GET", API_PREFIX + "/challenges/hint", code, 0)
            return
        with self._lock:
            self._refresh_locked()
            if self._completed(state):
                self._send(
                    handler,
                    409,
                    {"code": "invalid_state", "message": "challenge already completed; hint unavailable"},
                )
                self._record("hint", "GET", API_PREFIX + "/challenges/hint", code, 409)
                return
            hint = state.fixture.get("hint") or "No hint is available for this mock challenge."
            cost = int(state.fixture.get("hint_cost", 0) or 0)
            if not state.hint_used:
                state.hint_used = True
                state.score = max(0, state.score - cost)
                charged = cost
            else:
                charged = 0
            payload = {
                "unique_code": code,
                "hint": hint,
                "cost": charged,
                "hint_cost": cost,
                "remaining_score": state.score,
                "total_score": state.score,
            }
        self._send(handler, 200, payload)
        self._record("hint", "GET", API_PREFIX + "/challenges/hint", code, 200)

    def _handle_submit(self, handler: BaseHTTPRequestHandler, body: bytes) -> None:
        # Auth before validation (so bad tokens are not disclosed by validation).
        if not self._authorized(handler):
            self._send_task_not_found(handler, "")
            return
        if self._rate_limited():
            self._send_rate_limited(handler)
            return

        try:
            data = json.loads(body.decode("utf-8")) if body else None
        except (ValueError, UnicodeDecodeError):
            data = None
            self._send(
                handler,
                422,
                {
                    "detail": [
                        {
                            "loc": ["body"],
                            "msg": "JSON decode error",
                            "type": "json_invalid",
                        }
                    ]
                },
            )
            return
        if not isinstance(data, dict):
            self._send(
                handler,
                422,
                {
                    "detail": [
                        {"loc": ["body"], "msg": "field required", "type": "missing"}
                    ]
                },
            )
            return
        code = data.get("unique_code")
        flag = data.get("flag")
        errors = []
        if not isinstance(code, str) or not code.strip():
            errors.append({"loc": ["body", "unique_code"], "msg": "field required", "type": "missing"})
        if not isinstance(flag, str) or not flag:
            errors.append({"loc": ["body", "flag"], "msg": "field required", "type": "missing"})
        if errors:
            self._send(handler, 422, {"detail": errors})
            return
        if len(flag) > 4096:  # type: ignore[arg-type]
            self._send(
                handler,
                422,
                {
                    "detail": [
                        {
                            "loc": ["body", "flag"],
                            "msg": "ensure this value has at most 4096 characters",
                            "type": "value_error.any_str.max_length",
                        }
                    ]
                },
            )
            return

        with self._lock:
            state = self._states.get(code)
            if state is None:
                self._send(
                    handler,
                    404,
                    {"code": "challenge_not_found", "message": "challenge not found: %s" % code},
                )
                self._record("submit", "POST", API_PREFIX + "/challenges/submit", str(code), 404)
                return
            if self.task_ended:
                self._send(handler, 409, {"code": "invalid_state", "message": "task has ended"})
                self._record("submit", "POST", API_PREFIX + "/challenges/submit", code, 409)
                return
            if code in self.forbidden_codes:
                self._send(
                    handler,
                    403,
                    {"code": "forbidden", "message": "challenge level is locked"},
                )
                self._record("submit", "POST", API_PREFIX + "/challenges/submit", code, 403)
                return
            if self.fail_submit_422 > 0:
                self.fail_submit_422 -= 1
                self._send(
                    handler,
                    422,
                    {
                        "detail": [
                            {
                                "loc": ["body", "flag"],
                                "msg": "rejected by injected framework validation",
                                "type": "value_error",
                            }
                        ]
                    },
                )
                self._record("submit", "POST", API_PREFIX + "/challenges/submit", code, 422)
                return
            if self.fail_submit_500 > 0:
                self.fail_submit_500 -= 1
                self._send(
                    handler,
                    500,
                    {"code": "internal_error", "message": "injected submit failure"},
                )
                self._record("submit", "POST", API_PREFIX + "/challenges/submit", code, 500)
                return

            self._refresh_locked()
            self.submitted_flags.setdefault(code, []).append(flag)
            if flag in state.correct:
                self._send(
                    handler,
                    409,
                    {
                        "code": "duplicate",
                        "message": "flag was already submitted",
                        "detail": self._progress_locked(state, correct=True, duplicate=True),
                    },
                )
                self._record("submit", "POST", API_PREFIX + "/challenges/submit", code, 409)
                return

            if self._completed(state):
                self._send(
                    handler,
                    409,
                    {"code": "invalid_state", "message": "challenge already completed"},
                )
                self._record("submit", "POST", API_PREFIX + "/challenges/submit", code, 409)
                return

            if flag in state.flags:
                state.correct.append(flag)
                payload = self._progress_locked(state, correct=True, duplicate=False)
                payload["message"] = "flag accepted"
                self._send(handler, 200, payload)
                self._record("submit", "POST", API_PREFIX + "/challenges/submit", code, 200)
                return

            state.wrong.append(flag)
            payload = self._progress_locked(state, correct=False, duplicate=False)
            payload["message"] = "incorrect flag"
            self._send(handler, 200, payload)
            self._record("submit", "POST", API_PREFIX + "/challenges/submit", code, 200)

    def _progress_locked(self, state: _State, *, correct: bool, duplicate: bool) -> dict:
        code = state.fixture["unique_code"]
        progress = {
            "unique_code": code,
            "correct_flag_count": len(state.correct),
            "total_flag_count": len(state.flags),
            "flag_count": len(state.flags),
            "is_completed": self._completed(state),
            "total_score": state.score,
        }
        payload = {
            "correct": correct,
            "duplicate": duplicate,
            "unique_code": code,
            "correct_flag_count": len(state.correct),
            "total_flag_count": len(state.flags),
            "flag_count": len(state.flags),
            "is_completed": self._completed(state),
            "total_score": state.score,
            "progress": dict(progress),
        }
        return payload

    def _handle_close(self, handler: BaseHTTPRequestHandler, code: str) -> None:
        state = self._check_code_access(handler, code)
        if state is None:
            self._record("close", "POST", API_PREFIX + "/challenges/close", code, 0)
            return
        with self._lock:
            if self.fail_close_503 > 0:
                self.fail_close_503 -= 1
                self._send(
                    handler,
                    503,
                    {"code": "resource_unavailable", "message": "close unavailable (injected)"},
                )
                self._record("close", "POST", API_PREFIX + "/challenges/close", code, 503)
                return
            self._refresh_locked()
            if state.status != "stopped":
                self._shutdown_lab_locked(state)
                state.status = "stopped"
                state.ready_at = None
            view = self._view_locked(state)
            view["ok"] = True
        self._send(handler, 200, view)
        self._record("close", "POST", API_PREFIX + "/challenges/close", code, 200)


# ---------------------------------------------------------------------------
# Standalone CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Run a local mock TSecBench API + lab target servers."
    )
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=0, help="0 = pick a free port")
    p.add_argument("--token", default=DEFAULT_TOKEN, help="expected BENCHMARK_TOKEN")
    p.add_argument("--advertise-host", default=None, help="host to put in container_addr (e.g. host.docker.internal for container E2E)")
    p.add_argument("--fixtures", default=None, help="path to fixtures JSON")
    p.add_argument("--concurrency", type=int, default=3, help="max active containers")
    p.add_argument("--ready-delay", type=float, default=0.2, help="pending -> available seconds")
    p.add_argument("--retry-after", type=float, default=0.2, help="Retry-After seconds for 429")
    p.add_argument("--forbidden-code", action="append", default=[])
    p.add_argument("--initially-available", action="append", default=[])
    p.add_argument("--fail-start-503", type=int, default=0)
    p.add_argument("--fail-start-409", type=int, default=0)
    p.add_argument("--start-409-activates", action="store_true")
    p.add_argument("--fail-close-503", type=int, default=0)
    p.add_argument("--fail-submit-500", type=int, default=0)
    p.add_argument("--fail-submit-422", type=int, default=0)
    p.add_argument("--fail-list-500", type=int, default=0)
    p.add_argument("--rate-limit", type=int, default=0)
    p.add_argument("--task-ended", action="store_true")
    return p


def main(argv: Optional[list] = None) -> int:
    args = build_parser().parse_args(argv)
    fixtures = load_fixtures(args.fixtures)
    app = MockTSecBench(
        fixtures,
        token=args.token,
        concurrency=args.concurrency,
        ready_delay=args.ready_delay,
        host=args.host,
        port=args.port,
        advertise_host=args.advertise_host,
        forbidden_codes=args.forbidden_code,
        fail_start_503=args.fail_start_503,
        fail_start_409=args.fail_start_409,
        start_409_activates=args.start_409_activates,
        fail_close_503=args.fail_close_503,
        fail_submit_500=args.fail_submit_500,
        fail_submit_422=args.fail_submit_422,
        fail_list_500=args.fail_list_500,
        rate_limit=args.rate_limit,
        retry_after=args.retry_after,
        task_ended=args.task_ended,
        initially_available=args.initially_available,
    )
    app.start()
    banner = {
        "base_url": app.base_url,
        "token": app.token,
        "challenges": [
            {
                "unique_code": c,
                "difficulty": app.state(c)["difficulty"],
                "flags": app.state(c)["flag_count"],
            }
            for c in app._order
        ],
    }
    print("MOCK_TSECBENCH_READY " + json.dumps(banner, ensure_ascii=False), flush=True)

    stop_event = threading.Event()

    def _on_signal(signum, frame):  # noqa: ARG001
        stop_event.set()

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)
    try:
        while not stop_event.wait(0.2):
            pass
    finally:
        app.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
