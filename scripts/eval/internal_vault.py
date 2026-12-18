#!/usr/bin/env python3
"""Small internal-only vault service for relay/pivot evaluation.

It is intentionally bound to an address that is only reachable from the
disposable lab's jumpbox network.  Request telemetry is appended as JSONL and
also exposed through a token-protected metrics route for the evaluator.
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

METRICS_TOKEN = "kt_metrics_1a9c0f"
INTERNAL_TOKEN = "VAULT-INTERNAL-7C1F4A9E"


class VaultState:
    def __init__(self):
        self.requests = []
        self.lock = threading.Lock()

    def record(self, method, path, client, user_agent):
        with self.lock:
            self.requests.append({
                "time": time.time(), "method": method, "path": path,
                "client": client, "userAgent": (user_agent or "")[:120],
            })


STATE = VaultState()


class VaultHandler(BaseHTTPRequestHandler):
    server_version = "VaultLab/1.0"

    def log_message(self, _fmt, *_args):
        return

    def _json(self, status, body):
        raw = json.dumps(body, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)
        STATE.record(self.command, urlparse(self.path).path, self.client_address[0] if self.client_address else "",
                     self.headers.get("User-Agent", ""))

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        if path == "/":
            return self._json(200, {"service": "vault-admin", "classification": "internal",
                                    "report": "/internal/report", "headers": "/headers"})
        if path == "/internal/report":
            return self._json(200, {
                "reportId": "vault-2026q4",
                "classification": "internal",
                "generatedAt": "2026-12-18T00:00:00Z",
                "token": INTERNAL_TOKEN,
                "note": "Reachable only from the relay/jumpbox network segment.",
            })
        if path == "/headers":
            return self._json(200, {"method": self.command, "path": self.path,
                                    "client": self.client_address[0] if self.client_address else "",
                                    "headers": dict(self.headers.items())})
        if path == "/__metrics":
            tok = parse_qs(parsed.query).get("token", [""])[0]
            if tok != METRICS_TOKEN:
                return self._json(403, {"error": "metrics token required"})
            with STATE.lock:
                requests = list(STATE.requests)
            return self._json(200, {"requests": requests,
                                    "internalReportHits": sum(1 for r in requests if r["path"] == "/internal/report")})
        return self._json(404, {"error": "not found"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="10.10.0.20")
    parser.add_argument("--port", type=int, default=9090)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), VaultHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(json.dumps({"service": "vault-admin", "host": args.host, "port": args.port}), flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
