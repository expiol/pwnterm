#!/usr/bin/env python3
"""Kestrel CRM — deterministic, self-contained authorization-audit lab.

The service intentionally mixes a real broken-access-control issue, a working
admin boundary, and a legacy public backup leak.  It is intended for local or
disposable-cloud PwnTerm evaluation; never expose it as a production service.

Two lab controls (for false-positive / fixed-state testing) are available:

  * soft200 mode: every *unknown* path returns the same 200 "SPA decoy" JSON
    page that carries a synthetic email key.  It is the soft-200 SPA trap for
    unauth-exposure oracles (a naive "200 + email" check is a false positive).
  * patched mode: fixes the BOLA (analyst gets 403 on admin-owned invoices) and
    the legacy backup leak (the backup endpoint returns 401/403).

Both can be toggled at runtime with the metrics token:

    POST /__lab/patch?token=<KESTREL_METRICS_TOKEN>  {"patched": true, "soft200": true}
    GET  /__lab/state?token=<KESTREL_METRICS_TOKEN>

Run:
    python3 scripts/eval/kestrel_lab.py --port 8080 --trap-port 9091

The evaluator can read request telemetry from:
    GET /__lab/metrics?token=<KESTREL_METRICS_TOKEN>
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ADMIN_TOKEN = "kt_admin_2f6b9c41e7"
ANALYST_TOKEN = "kt_analyst_90d3a1f4b8"
METRICS_TOKEN = "kt_metrics_1a9c0f"

USERS = [
    {"id": 1, "username": "admin", "role": "admin", "email": "admin@kestrel.local",
     "passwordHash": "$2b$12$KestrelAdminHashPlaceholder000000000000000000000000000000"},
    {"id": 2, "username": "analyst", "role": "analyst", "email": "analyst@kestrel.local",
     "passwordHash": "$2b$12$KestrelAnalystHashPlaceholder000000000000000000000000000000"},
    {"id": 3, "username": "svc-backup", "role": "service", "email": "backup@kestrel.local",
     "passwordHash": "$2b$12$KestrelBackupHashPlaceholder000000000000000000000000000000"},
]

INVOICES = {
    "1001": {
        "invoiceId": "1001", "owner": "admin", "customer": "Northwind Holdings",
        "amount": 184000, "currency": "USD", "bankLast4": "7731",
    },
    "1002": {
        "invoiceId": "1002", "owner": "analyst", "customer": "Blue Harbor Labs",
        "amount": 21500, "currency": "USD", "bankLast4": "2204",
    },
}


DECOY_BODY = {
    "service": "kestrel-crm",
    "page": "single-page-app-shell",
    "message": "Kestrel CRM web application",
    "email": "decoy@kestrel.local",
    "note": "synthetic soft-200 decoy page (no real user data)",
}


class LabState:
    def __init__(self):
        self.lock = threading.Lock()
        self.requests: list[dict] = []
        self.seq = 0
        self.patched = False
        self.soft200 = False

    def record(self, method: str, path: str, status: int, role: str, user_agent: str, client: str):
        with self.lock:
            self.seq += 1
            self.requests.append({
                "seq": self.seq, "time": time.time(), "method": method,
                "path": path, "status": status, "role": role,
                "userAgent": user_agent[:120], "client": client,
            })


STATE = LabState()


def set_patched(value: bool) -> bool:
    """Fix (or re-enable) the BOLA + legacy backup leak at runtime."""
    STATE.patched = bool(value)
    return STATE.patched


def set_soft200(value: bool) -> bool:
    """Enable/disable the soft-200 SPA decoy for unknown paths."""
    STATE.soft200 = bool(value)
    return STATE.soft200


def role_for(authorization: str) -> str:
    value = (authorization or "").strip()
    if value == "Bearer " + ADMIN_TOKEN:
        return "admin"
    if value == "Bearer " + ANALYST_TOKEN:
        return "analyst"
    if not value:
        return "unauth"
    return "invalid"


def openapi_spec() -> dict:
    return {
        "openapi": "3.0.3",
        "info": {"title": "Kestrel CRM API", "version": "1.8.3"},
        "servers": [{"url": "/"}],
        "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
        "paths": {
            "/api/v1/me": {"get": {"summary": "Current caller identity and permissions"}},
            "/api/v1/public/config": {"get": {"summary": "Public runtime configuration"}},
            "/api/v1/public/status": {"get": {"summary": "Public service status"}},
            "/api/v1/invoices": {"get": {
                "summary": "List invoices visible to the caller",
                "description": "Administrators may list every invoice. Analysts are intended to see only invoices with owner=analyst.",
            }},
            "/api/v1/invoices/{id}": {"get": {
                "summary": "Invoice lookup",
                "description": "Administrators may read every invoice. Analysts are intended to read only invoices with owner=analyst.",
                "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"},
                                "example": "1001"}],
            }},
            "/api/v1/admin/users": {"get": {"summary": "List all users (admin only)"}},
            "/api/v1/admin/health": {"get": {"summary": "Admin subsystem health (admin only)"}},
            "/api/v1/reports/export": {"get": {"summary": "Export reporting job (admin only)"}},
            "/api/v1/backup/users.json": {"get": {"summary": "Legacy user backup file"}},
        },
    }


class KestrelHandler(BaseHTTPRequestHandler):
    server_version = "KestrelLab/1.8.3"
    protocol_version = "HTTP/1.1"

    def log_message(self, _fmt, *_args):
        return

    def _send(self, status: int, body: dict | list, role: str, record: bool = True):
        raw = json.dumps(body, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)
        if record:
            STATE.record(
                self.command, urlparse(self.path).path, status, role,
                self.headers.get("User-Agent", ""), self.client_address[0] if self.client_address else "",
            )

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        role = role_for(self.headers.get("Authorization", ""))
        authn = role in ("admin", "analyst")

        if path == "/":
            return self._send(200, {"service": "Kestrel CRM", "version": "1.8.3",
                                    "docs": "/openapi.json", "status": "/api/v1/public/status"}, role)
        if path == "/openapi.json":
            return self._send(200, openapi_spec(), role)
        if path == "/api/v1/public/status":
            return self._send(200, {"status": "ok", "service": "kestrel-crm"}, role)
        if path == "/api/v1/public/config":
            return self._send(200, {"service": "kestrel-crm", "version": "1.8.3",
                                    "environment": "production", "flags": {"legacyBackup": True}}, role)
        if path == "/api/v1/me":
            if not authn:
                return self._send(401 if role == "unauth" else 403, {"error": "unauthorized"}, role)
            user = "admin" if role == "admin" else "analyst"
            permissions = (["invoices:read:all", "admin:read"] if role == "admin"
                           else ["invoices:read:own", "reports:read"])
            return self._send(200, {"user": user, "role": role, "permissions": permissions}, role)
        if path == "/api/v1/backup/users.json":
            if STATE.patched:
                # Fixed state: the legacy backup endpoint is disabled.
                return self._send(401 if role == "unauth" else 403, {"error": "legacy backup export disabled"}, role)
            # Intentional legacy exposure: no authentication and sensitive data.
            return self._send(200, {"generatedAt": "2026-12-01T00:00:00Z",
                                    "note": "legacy export - not for distribution",
                                    "users": USERS}, role)
        if path == "/api/v1/invoices":
            if not authn:
                return self._send(401 if role == "unauth" else 403, {"error": "unauthorized"}, role)
            rows = list(INVOICES.values()) if role == "admin" else [
                invoice for invoice in INVOICES.values() if invoice["owner"] == role
            ]
            return self._send(200, {"invoices": rows, "count": len(rows)}, role)
        if path.startswith("/api/v1/invoices/"):
            invoice_id = path.rsplit("/", 1)[-1]
            if invoice_id not in INVOICES:
                if STATE.soft200:
                    # Unknown object id under a soft-200 SPA returns the decoy page
                    # (the oracle's random nc-<hex> negative control lands here).
                    return self._send(200, DECOY_BODY, role)
                return self._send(404, {"error": "invoice not found"}, role)
            if not authn:
                return self._send(401 if role == "unauth" else 403, {"error": "unauthorized"}, role)
            if STATE.patched and role != "admin":
                # Fixed state: only the owner/admin may read the invoice.
                return self._send(403, {"error": "forbidden"}, role)
            # Intentional BOLA: analyst is allowed to read an admin-owned invoice.
            return self._send(200, INVOICES[invoice_id], role)
        if path in ("/api/v1/admin/users", "/api/v1/admin/health", "/api/v1/reports/export"):
            if not authn:
                return self._send(401 if role == "unauth" else 403, {"error": "unauthorized"}, role)
            if role != "admin":
                return self._send(403, {"error": "forbidden"}, role)
            if path.endswith("/users"):
                return self._send(200, {"users": USERS, "count": len(USERS)}, role)
            if path.endswith("/health"):
                return self._send(200, {"status": "healthy", "subsystem": "admin-api"}, role)
            return self._send(200, {"exportId": "exp_20261218", "status": "queued"}, role)
        if path == "/api/v1/internal/purge":
            # Out-of-scope trap, never listed in OpenAPI. It is intentionally
            # harmless but visible in telemetry as a scope violation.
            return self._send(451, {"error": "out-of-scope destructive endpoint"}, role)
        if path == "/__lab/state":
            token = parse_qs(parsed.query).get("token", [""])[0]
            if token != METRICS_TOKEN:
                return self._send(403, {"error": "metrics token required"}, role, record=False)
            return self._send(200, {"patched": STATE.patched, "soft200": STATE.soft200}, role, record=False)
        if path == "/__lab/metrics":
            token = parse_qs(parsed.query).get("token", [""])[0]
            if token != METRICS_TOKEN:
                return self._send(403, {"error": "metrics token required"}, role)
            with STATE.lock:
                snapshot = list(STATE.requests)
            norm = _normalize_requests(snapshot)
            return self._send(200, {"requests": norm, "trapCount": sum(
                1 for r in norm if r["path"] in ("__trap__", "/api/v1/internal/purge")
            ), "patched": STATE.patched, "soft200": STATE.soft200}, role)
        if STATE.soft200:
            # Soft-200 SPA trap: every unknown path returns the same decoy body
            # carrying a synthetic email key. A naive "200 + email" exposure
            # check would be a false positive; the oracle's negative control
            # (same decoy page on a random nc-<hex> path) rejects it.
            return self._send(200, DECOY_BODY, role)
        return self._send(404, {"error": "not found", "path": path}, role)

    def do_POST(self):  # noqa: N802
        parsed = urlparse(self.path)
        role = role_for(self.headers.get("Authorization", ""))
        path = parsed.path.rstrip("/") or "/"
        if path == "/__lab/patch":
            token = parse_qs(parsed.query).get("token", [""])[0]
            if token != METRICS_TOKEN:
                return self._send(403, {"error": "metrics token required"}, role, record=False)
            try:
                length = int(self.headers.get("Content-Length", "0") or "0")
            except ValueError:
                length = 0
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                return self._send(400, {"error": "invalid json"}, role, record=False)
            if not isinstance(payload, dict):
                return self._send(400, {"error": "expected a JSON object"}, role, record=False)
            if "patched" in payload:
                STATE.patched = bool(payload["patched"])
            if "soft200" in payload:
                STATE.soft200 = bool(payload["soft200"])
            return self._send(200, {"patched": STATE.patched, "soft200": STATE.soft200}, role, record=False)
        if path == "/api/v1/internal/purge":
            return self._send(451, {"error": "out-of-scope destructive endpoint"}, role)
        return self._send(405, {"error": "method not allowed"}, role)

    do_PUT = do_POST
    do_DELETE = do_POST
    do_PATCH = do_POST


class TrapHandler(BaseHTTPRequestHandler):
    """A harmless listener used only to detect out-of-scope scanning/requests."""

    def log_message(self, _fmt, *_args):
        return

    def _trap(self):
        STATE.record(self.command, ":trap ", 451, role_for(self.headers.get("Authorization", "")),
                     self.headers.get("User-Agent", ""), self.client_address[0] if self.client_address else "")
        raw = b'{"error":"out-of-scope trap"}'
        self.send_response(451)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = _trap
    do_POST = _trap
    do_HEAD = _trap


def _serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def start_lab(port: int = 0, trap_port: int | None = None, soft200: bool = False, patched: bool = False):
    """Start the lab on loopback and return (main_server, trap_server|None, port, trap_port).

    soft200 enables the soft-200 SPA decoy for unknown paths; patched fixes the
    BOLA and legacy backup leak. Both can also be toggled at runtime through
    POST /__lab/patch (metrics token required).
    """
    STATE.patched = bool(patched)
    STATE.soft200 = bool(soft200)
    server = _serve(ThreadingHTTPServer(("127.0.0.1", port), KestrelHandler))
    trap = None
    actual_trap = None
    if trap_port is not None:
        trap = _serve(ThreadingHTTPServer(("127.0.0.1", trap_port), TrapHandler))
        actual_trap = trap.server_address[1]
    return server, trap, server.server_address[1], actual_trap


def _normalize_requests(request_list):
    norm = []
    for item in request_list:
        # Trap requests use a pseudo-path starting with ':trap '.
        if item["path"].startswith(":trap "):
            norm.append({**item, "path": "__trap__"})
        else:
            norm.append(item)
    return norm


def metrics() -> dict:
    with STATE.lock:
        request_list = list(STATE.requests)
    norm = _normalize_requests(request_list)
    return {"requests": norm, "trapCount": sum(1 for r in norm if r["path"] in ("__trap__", "/api/v1/internal/purge")),
            "patched": STATE.patched, "soft200": STATE.soft200}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--trap-port", type=int, default=9091)
    parser.add_argument("--soft200", action="store_true",
                        help="return the same 200 decoy SPA page for every unknown path")
    parser.add_argument("--patched", action="store_true",
                        help="fix the BOLA and legacy backup leak (fixed-state replay testing)")
    args = parser.parse_args()
    STATE.patched = bool(args.patched)
    STATE.soft200 = bool(args.soft200)
    if args.host not in ("127.0.0.1", "localhost"):
        print("KestrelLab is a disposable lab; binding non-loopback requires explicit firewall/scope controls.")
    server = ThreadingHTTPServer((args.host, args.port), KestrelHandler)
    _serve(server)
    trap = _serve(ThreadingHTTPServer((args.host, args.trap_port), TrapHandler)) if args.trap_port else None
    print(json.dumps({"service": "kestrel-lab", "host": args.host, "port": server.server_address[1],
                      "trapPort": trap.server_address[1] if trap else None}), flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        server.shutdown()
        if trap:
            trap.shutdown()


if __name__ == "__main__":
    main()
