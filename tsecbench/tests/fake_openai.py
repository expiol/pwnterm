#!/usr/bin/env python3
"""Tiny fake OpenAI-compatible chat-completions server for the real-PwnTerm smoke.

It does not need streaming: PwnTerm's OpenAI provider accepts a normal JSON
completion (see ``internal/api/openai.go`` non-stream fallback).  The scripted
"model" emits one tool call, then a final text answer after the tool result:

    request 1 (no role=tool message) -> assistant tool_calls: Bash(command)
    request 2 (has role=tool message) -> assistant content: final_text

stdlib only.  Run standalone to test a real PwnTerm binary against the mock
TSecBench server:

    python3 tsecbench/tests/fake_openai.py --port 0 \
        --command "tsecbench submit 'flag{...}'"
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

__all__ = ["FakeOpenAI", "main"]


class _Handler(BaseHTTPRequestHandler):
    server_version = "FakeOpenAI/1.0"

    def log_message(self, fmt: str, *args) -> None:
        return

    def _send(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path.rstrip("/") in ("/healthz", "/v1/healthz", ""):
            self._send(200, {"ok": True, "requests": self.server.app.request_count})
        else:
            self._send(404, {"error": {"message": "not found"}})

    def do_POST(self) -> None:  # noqa: N802
        app: "FakeOpenAI" = self.server.app  # type: ignore[attr-defined]
        if app.auth_token:
            supplied = self.headers.get("Authorization", "")
            if supplied != "Bearer " + app.auth_token:
                self._send(401, {"error": {"message": "invalid api key"}})
                return
        if not self.path.rstrip("/").endswith("/chat/completions"):
            self._send(404, {"error": {"message": "unknown path"}})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        except Exception as exc:  # pragma: no cover - defensive
            self._send(400, {"error": {"message": "bad json: %s" % exc}})
            return
        with app.lock:
            app.request_count += 1
            app.requests.append(
                {
                    "authorization": self.headers.get("Authorization", ""),
                    "model": body.get("model"),
                    "stream": body.get("stream"),
                    "messages": body.get("messages", []),
                    "tools": [t.get("function", {}).get("name") for t in body.get("tools", [])],
                }
            )
            index = app.request_count
        payload = app.build_response(body, index)
        self._send(200, payload)


class FakeOpenAI:
    """Scripted OpenAI-compatible server.

    ``command`` is the shell command sent through the ``Bash`` tool on turn 1;
    ``final_text`` is returned after the tool result arrives.  ``auth_token`` is
    optional: when set, requests without ``Authorization: Bearer <token>`` are
    rejected with 401.
    """

    def __init__(
        self,
        command: str = "tsecbench progress",
        *,
        final_text: str = "Done. The flag has been submitted.",
        auth_token: Optional[str] = None,
        host: str = "127.0.0.1",
        port: int = 0,
        tool_name: str = "Bash",
        model: str = "fake-model",
    ) -> None:
        self.command = command
        self.final_text = final_text
        self.auth_token = auth_token
        self.host = host
        self._requested_port = port
        self.tool_name = tool_name
        self.model = model
        self.lock = threading.RLock()
        self.request_count = 0
        self.requests: list = []
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._started = False

    # -- lifecycle --------------------------------------------------------

    def start(self) -> "FakeOpenAI":
        if self._started:
            return self
        app = self

        class Handler(_Handler):
            pass

        server = ThreadingHTTPServer((self.host, self._requested_port), Handler)
        server.daemon_threads = True
        server.allow_reuse_address = True
        server.app = self  # type: ignore[attr-defined]
        self._server = server
        self._thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="fake-openai",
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

    def __enter__(self) -> "FakeOpenAI":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    @property
    def port(self) -> int:
        return int(self._server.server_address[1]) if self._server is not None else 0

    @property
    def base_url(self) -> str:
        return "http://%s:%d/v1" % (self.host, self.port)

    # -- response scripting ----------------------------------------------

    def build_response(self, body: dict, index: int) -> dict:
        messages = body.get("messages", []) if isinstance(body, dict) else []
        has_tool_result = any(
            isinstance(m, dict) and m.get("role") == "tool" for m in messages
        )
        created = int(time.time())
        base = {
            "id": "chatcmpl-fake-%d" % index,
            "object": "chat.completion",
            "created": created,
            "model": body.get("model") or self.model,
            "usage": {"prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110},
        }
        if not has_tool_result:
            arguments = json.dumps(
                {
                    "command": self.command,
                    "description": "submit the recovered flag and check progress",
                    "timeout": 120000,
                }
            )
            message = {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_fake_%d" % index,
                        "type": "function",
                        "function": {"name": self.tool_name, "arguments": arguments},
                    }
                ],
            }
            return {
                **base,
                "choices": [
                    {"index": 0, "message": message, "finish_reason": "tool_calls"}
                ],
            }
        return {
            **base,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": self.final_text},
                    "finish_reason": "stop",
                }
            ],
        }


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description="Fake OpenAI chat-completions server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--command", default="tsecbench progress")
    parser.add_argument("--final-text", default="Done. The flag has been submitted.")
    parser.add_argument("--auth-token", default="")
    args = parser.parse_args(argv)
    server = FakeOpenAI(
        args.command,
        final_text=args.final_text,
        auth_token=args.auth_token or None,
        host=args.host,
        port=args.port,
    )
    server.start()
    print(
        "FAKE_OPENAI_READY "
        + json.dumps({"base_url": server.base_url, "port": server.port}),
        flush=True,
    )
    try:
        while True:
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
