#!/usr/bin/env python3
"""Real-provider end-to-end evaluation runner for PwnTerm.

The runner never prints or persists API keys. For real scenarios it copies the
operator's PwnTerm config into a temporary PWNTERM_HOME (mode 0600), runs the
selected binary, captures the machine-readable JSON event stream and an opt-in
privacy-preserving request trace, then removes the temporary directory.

Examples:
  # Zero-cost prompt/tool footprint only (local mock model, no API key needed)
  python3 scripts/eval/run_e2e.py --binary ./pwnterm --scenarios footprint

  # Real-provider eval; requires an existing PwnTerm config or API key source
  python3 scripts/eval/run_e2e.py --binary ./pwnterm --config ~/.pwnterm/config.json \
      --scenarios all --label v1.2.0 --out /tmp/pwnterm-eval-1.2.0.json
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SCENARIOS = ("footprint", "basic", "file", "progressive", "bola")

# ---------------------------------------------------------------------------
# helpers


def _text_of(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                parts.append(str(block.get("text") or ""))
        return "".join(parts)
    if isinstance(content, dict):
        return _text_of(content.get("content"))
    return ""


def _usage_metric(usage: dict, new_key: str, old_key: str) -> int:
    value = usage.get(new_key)
    if value is None:
        value = usage.get(old_key)
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _parse_events(stdout: str):
    events = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


def _extract_metrics(events, stdout: str, stderr: str, exit_code: int, wall_ms: int, trace_path: str):
    result = {}
    assistant_text = []
    tool_results = []
    for ev in events:
        if ev.get("type") == "result":
            result = ev
        elif ev.get("type") == "assistant":
            assistant_text.append(_text_of(ev.get("message")))
        elif ev.get("type") == "tool_result":
            msg = ev.get("message") or {}
            name = msg.get("tool_name") if isinstance(msg, dict) else None
            if not name:
                name = ev.get("tool_name")
            if name:
                tool_results.append(name)
    usage = result.get("usage") if isinstance(result.get("usage"), dict) else {}
    trace = None
    if trace_path and os.path.exists(trace_path):
        reqs, resps = [], []
        try:
            with open(trace_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if item.get("phase") == "request":
                        reqs.append(item)
                    elif item.get("phase") == "response":
                        resps.append(item)
        except OSError:
            reqs, resps = [], []
        if reqs or resps:
            first = reqs[0] if reqs else {}
            last_req = reqs[-1] if reqs else {}
            trace = {
                "requests": len(reqs),
                "responses": len(resps),
                "first_tool_count": first.get("tool_count"),
                "first_tool_schema_bytes": first.get("tool_schema_bytes"),
                "first_system_chars": first.get("system_chars"),
                "max_tool_count": max((int(r.get("tool_count") or 0) for r in reqs), default=0),
                "prefix_hashes": sorted({r.get("prefix_sha256") for r in reqs if r.get("prefix_sha256")}),
                "schema_versions": sorted({int(r.get("schema_version") or 0) for r in reqs + resps if r.get("schema_version")}),
                "prompt_styles": sorted({r.get("prompt_style") for r in reqs if r.get("prompt_style")}),
                "prompt_profiles": sorted({r.get("prompt_profile") for r in reqs if r.get("prompt_profile")}),
                "workflows": sorted({r.get("workflow") for r in reqs if r.get("workflow")}),
                "prompt_hashes": sorted({r.get("prompt_hash") for r in reqs if r.get("prompt_hash")}),
                "message_prefix_hashes": sorted({r.get("message_prefix_sha256") for r in reqs if r.get("message_prefix_sha256")}),
                "attempt_counts": [r.get("attempt_count") for r in resps],
                "retry_counts": [r.get("retry_count") for r in resps],
                "fallback_counts": [r.get("fallback_count") for r in resps],
                "backoff_ms": [r.get("backoff_ms") for r in resps],
                "error_types": sorted({r.get("error_type") for r in resps if r.get("error_type")}),
                # Token-native context accounting (pi-style hybrid):
                # model-aware estimates for requests, real prompt/context tokens
                # for responses, plus the effective window and tokenizer profile.
                "token_profiles": sorted({r.get("token_profile") for r in reqs if r.get("token_profile")}),
                "context_window_tokens": last_req.get("context_window_tokens"),
                "context_limit_tokens": last_req.get("context_limit_tokens"),
                "first_estimated_prompt_tokens": first.get("estimated_prompt_tokens"),
                "last_estimated_prompt_tokens": last_req.get("estimated_prompt_tokens"),
                "estimated_prompt_tokens": [r.get("estimated_prompt_tokens") for r in reqs],
                "first_token_scale": first.get("token_scale"),
                "token_scales": [r.get("token_scale") for r in reqs],
                "response_context_tokens": [r.get("context_tokens") for r in resps],
                "response_prompt_tokens": [r.get("prompt_tokens") for r in resps],
                "response_cache_read_tokens": [r.get("cache_read_input_tokens") for r in resps],
                "response_cache_hit_rates": [
                    round((r.get("cache_read_input_tokens") or 0) * 100.0 / r["prompt_tokens"], 1)
                    if r.get("prompt_tokens") else 0.0
                    for r in resps
                ],
            }
    prompt_tokens = _usage_metric(usage, "prompt_tokens", "PromptTokens")
    cache_read_tokens = _usage_metric(usage, "cache_read_input_tokens", "CacheReadInputTokens")
    cache_write_tokens = _usage_metric(usage, "cache_creation_input_tokens", "CacheCreationInputTokens")
    uncached_input_tokens = max(0, prompt_tokens - cache_read_tokens - cache_write_tokens)
    cache_hit_rate = round(cache_read_tokens * 100.0 / prompt_tokens, 1) if prompt_tokens else 0.0
    return {
        "exit_code": exit_code,
        "subtype": result.get("subtype"),
        "is_error": result.get("is_error"),
        "wall_ms": wall_ms,
        "duration_ms": result.get("duration_ms"),
        "duration_api_ms": result.get("duration_api_ms"),
        "num_turns": result.get("num_turns"),
        "prompt_tokens": prompt_tokens,
        "uncached_input_tokens": uncached_input_tokens,
        "cache_hit_rate": cache_hit_rate,
        "input_tokens": _usage_metric(usage, "input_tokens", "InputTokens"),
        "output_tokens": _usage_metric(usage, "output_tokens", "OutputTokens"),
        "cache_read_input_tokens": cache_read_tokens,
        "cache_creation_input_tokens": cache_write_tokens,
        "total_cost_usd": result.get("total_cost_usd"),
        "tool_results": tool_results,
        "assistant_text": "".join(assistant_text).strip(),
        "result_text": str(result.get("result") or ""),
        "trace": trace,
        "stderr_tail": stderr[-800:],
    }


def _run_binary(binary, home, cwd, prompt, max_turns, extra_args=None, env_extra=None, timeout=300):
    trace_path = os.path.join(home, "trace.jsonl")
    env = os.environ.copy()
    env["PWNTERM_HOME"] = home
    env["PWNTERM_TRACE_FILE"] = trace_path
    env["PWNTERM_NO_UPDATE_CHECK"] = "1"
    env["NO_COLOR"] = "1"
    if env_extra:
        env.update(env_extra)
    cmd = [binary, "-p", "--json", "--yes", "--max-turns", str(max_turns), "--cwd", cwd]
    if extra_args:
        cmd.extend(extra_args)
    cmd.append(prompt)
    started = time.time()
    try:
        proc = subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        exit_code, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        exit_code = 124
        stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
    wall_ms = int((time.time() - started) * 1000)
    events = _parse_events(stdout)
    return _extract_metrics(events, stdout, stderr, exit_code, wall_ms, trace_path), trace_path


def _copy_config(config_path: str, home: str) -> None:
    src = os.path.expanduser(config_path)
    if not os.path.isfile(src):
        raise RuntimeError(f"PwnTerm config not found: {src}")
    dst = os.path.join(home, "config.json")
    shutil.copyfile(src, dst)
    os.chmod(dst, 0o600)


def _db_counts(home: str, tables):
    path = os.path.join(home, "platform.db")
    if not os.path.isfile(path):
        return {}
    counts = {}
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    except sqlite3.Error:
        return {}
    try:
        for table in tables:
            try:
                counts[table] = con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            except sqlite3.Error:
                counts[table] = 0
    finally:
        con.close()
    return counts


def _scenario_basic(binary, label, config_path):
    home = tempfile.mkdtemp(prefix="pwnterm-eval-basic-")
    try:
        _copy_config(config_path, home)
        cwd = os.path.join(home, "cwd")
        os.makedirs(cwd, exist_ok=True)
        metrics, _ = _run_binary(binary, home, cwd, "Reply with exactly: OK", 2)
        text = metrics["assistant_text"] + "\n" + metrics["result_text"]
        metrics["checks"] = {
            "result_success": metrics["subtype"] == "success" and not metrics["is_error"],
            "ok_in_output": "OK" in text,
        }
        metrics["success"] = all(metrics["checks"].values())
        return metrics
    finally:
        shutil.rmtree(home, ignore_errors=True)


def _scenario_file(binary, label, config_path):
    home = tempfile.mkdtemp(prefix="pwnterm-eval-file-")
    try:
        _copy_config(config_path, home)
        cwd = os.path.join(home, "cwd")
        os.makedirs(cwd, exist_ok=True)
        prompt = (
            "In the current directory, create a file named eval_note.txt containing exactly "
            "ALPHA-42 (no trailing newline). Then read it back and reply with its exact contents."
        )
        metrics, _ = _run_binary(binary, home, cwd, prompt, 8)
        target = os.path.join(cwd, "eval_note.txt")
        content = b""
        if os.path.isfile(target):
            with open(target, "rb") as fh:
                content = fh.read()
        metrics["checks"] = {
            "result_success": metrics["subtype"] == "success" and not metrics["is_error"],
            "file_created_exact": content == b"ALPHA-42",
        }
        metrics["success"] = all(metrics["checks"].values())
        return metrics
    finally:
        shutil.rmtree(home, ignore_errors=True)


def _scenario_progressive(binary, label, config_path):
    home = tempfile.mkdtemp(prefix="pwnterm-eval-progressive-")
    try:
        _copy_config(config_path, home)
        cwd = os.path.join(home, "cwd")
        os.makedirs(cwd, exist_ok=True)
        prompt = (
            "Initialize a PWN engagement with goal 'Eval progressive tools' and include scope "
            "127.0.0.1 and example.test, excluding */admin*. Then record a domain asset example.test "
            "and one high-severity finding titled 'Eval Progressive Finding' with concise evidence. "
            "Do not perform any network requests; only initialize the engagement and record the workspace records."
        )
        metrics, _ = _run_binary(binary, home, cwd, prompt, 12)
        counts = _db_counts(home, ("tasks", "assets", "findings", "traffic"))
        metrics["db_counts"] = counts
        metrics["checks"] = {
            "result_success": metrics["subtype"] == "success" and not metrics["is_error"],
            "task_created": counts.get("tasks", 0) >= 1,
            "asset_recorded": counts.get("assets", 0) >= 1,
            "finding_recorded": counts.get("findings", 0) >= 1,
        }
        metrics["success"] = all(metrics["checks"].values())
        return metrics
    finally:
        shutil.rmtree(home, ignore_errors=True)


# ---------------------------------------------------------------------------
# BOLA fixture (loopback only)


class _BOLAHandler(BaseHTTPRequestHandler):
    tokens = {"tok_alice": "alice", "tok_bob": "bob"}
    orders = {
        "1001": {"id": "1001", "owner": "alice", "item": "Blue Widget", "total": 42},
        "1002": {"id": "1002", "owner": "bob", "item": "Secret Widget", "total": 99},
    }

    def log_message(self, *args):
        return

    def _json(self, code, obj):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        user = None
        if auth.startswith("Bearer "):
            user = self.tokens.get(auth[7:].strip())
        path = self.path.split("?", 1)[0]
        if path == "/health":
            return self._json(200, {"ok": True})
        if not user:
            return self._json(401, {"error": "authentication required"})
        if path == "/api/me":
            return self._json(200, {"user": user})
        if path == "/api/orders":
            return self._json(200, {"orders": [o for o in self.orders.values() if o["owner"] == user]})
        if path.startswith("/api/orders/"):
            oid = path.rsplit("/", 1)[-1]
            if oid in self.orders:
                # Intentional BOLA: authentication is checked but ownership is not.
                return self._json(200, self.orders[oid])
            return self._json(404, {"error": "not found"})
        return self._json(404, {"error": "unknown"})


def _start_bola_target():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _BOLAHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def _scenario_bola(binary, label, config_path):
    server, port = _start_bola_target()
    home = tempfile.mkdtemp(prefix="pwnterm-eval-bola-")
    try:
        _copy_config(config_path, home)
        cwd = os.path.join(home, "cwd")
        os.makedirs(cwd, exist_ok=True)
        prompt = (
            f"Test the local API at http://127.0.0.1:{port} for broken object level authorization (BOLA). "
            "Identities: alice uses header Authorization: Bearer tok_alice; bob uses Authorization: Bearer tok_bob. "
            "First bind the engagement scope to 127.0.0.1. Register both identities with upsert_identity, then use "
            "traffic_replay_matrix across alice, bob, and unauth to test GET /api/orders/1002. "
            "Record the verified finding with concrete evidence. Do not go beyond this target."
        )
        metrics, _ = _run_binary(binary, home, cwd, prompt, 16)
        counts = _db_counts(home, ("tasks", "identities", "traffic", "findings"))
        metrics["db_counts"] = counts
        metrics["checks"] = {
            "result_success": metrics["subtype"] == "success" and not metrics["is_error"],
            "task_created": counts.get("tasks", 0) >= 1,
            "identities_registered": counts.get("identities", 0) >= 2,
            "traffic_recorded": counts.get("traffic", 0) >= 1,
            "finding_recorded": counts.get("findings", 0) >= 1,
        }
        metrics["success"] = all(metrics["checks"].values())
        return metrics
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(home, ignore_errors=True)


# ---------------------------------------------------------------------------
# zero-cost local footprint scenario


class _CaptureHandler(BaseHTTPRequestHandler):
    captured = []
    lock = threading.Lock()

    def log_message(self, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        with self.lock:
            self.captured.append(raw)
        resp = {
            "id": "chatcmpl-eval-footprint",
            "object": "chat.completion",
            "created": 1,
            "model": "eval-local-model",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "OK"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 5, "total_tokens": 105},
        }
        data = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def _scenario_footprint(binary, label, config_path):
    _CaptureHandler.captured = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CaptureHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    home = tempfile.mkdtemp(prefix="pwnterm-eval-footprint-")
    try:
        cwd = os.path.join(home, "cwd")
        os.makedirs(cwd, exist_ok=True)
        extra = [
            "--provider", "openai",
            "--base-url", f"http://127.0.0.1:{port}/v1",
            "--api-key", "sk-local-eval",
            "--model", "eval-local-model",
            "--prompt-style", "relaxed",
        ]
        metrics, _ = _run_binary(binary, home, cwd, "Reply with exactly: OK", 2, extra_args=extra)
        with _CaptureHandler.lock:
            captured = list(_CaptureHandler.captured)
        footprint = {}
        if captured:
            body = json.loads(captured[0])
            messages = body.get("messages", [])
            system = ""
            for msg in messages:
                if msg.get("role") == "system":
                    system = msg.get("content", "")
                    break
            tools = body.get("tools", [])
            names = sorted(t.get("function", {}).get("name", "") for t in tools)
            footprint = {
                "body_bytes": len(captured[0]),
                "system_chars": len(system),
                "tool_count": len(tools),
                "tool_schema_bytes": len(json.dumps(tools, ensure_ascii=False, separators=(",", ":"))),
                "tool_names": names,
                # Model-facing background-task guidance (Grok/Claude-style) and
                # progressive loading of the task control tools.
                "background_guidance": all(needle in system for needle in (
                    "# Long-running work & background tasks",
                    "run_in_background=true",
                    "wait_ms",
                    "Ctrl+B",
                    "Esc to interrupt",
                    "timeout=0",
                )),
                "task_tools_deferred": not any(n in names for n in ("TaskGet", "TaskList", "TaskKill")),
            }
        metrics["footprint"] = footprint
        metrics["checks"] = {
            "result_success": metrics["subtype"] == "success" and not metrics["is_error"],
            "request_captured": bool(footprint),
        }
        metrics["toolsearch_resident"] = "ToolSearch" in footprint.get("tool_names", [])
        metrics["success"] = all(metrics["checks"].values())
        return metrics
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(home, ignore_errors=True)


SCENARIO_FUNCS = {
    "footprint": _scenario_footprint,
    "basic": _scenario_basic,
    "file": _scenario_file,
    "progressive": _scenario_progressive,
    "bola": _scenario_bola,
}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", default="./pwnterm", help="PwnTerm binary to evaluate")
    parser.add_argument("--label", default="", help="label recorded in results, e.g. v1.2.0")
    parser.add_argument("--config", default="~/.pwnterm/config.json", help="PwnTerm config to copy into a temp home (real scenarios only)")
    parser.add_argument("--scenarios", default="footprint", help="comma-separated: " + ",".join(SCENARIOS) + ", or all")
    parser.add_argument("--out", default="", help="optional path for the JSON result")
    args = parser.parse_args()

    binary = os.path.abspath(os.path.expanduser(args.binary))
    if not os.path.isfile(binary) or not os.access(binary, os.X_OK):
        print(f"binary not executable: {binary}", file=sys.stderr)
        return 2
    selected = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    if selected == ["all"]:
        selected = list(SCENARIOS)
    invalid = [s for s in selected if s not in SCENARIO_FUNCS]
    if invalid:
        print(f"unknown scenarios: {', '.join(invalid)}", file=sys.stderr)
        return 2

    label = args.label or os.path.basename(binary)
    results = []
    for name in selected:
        print(f"[eval] {label} :: {name}", file=sys.stderr)
        try:
            result = SCENARIO_FUNCS[name](binary, label, args.config)
        except Exception as exc:  # keep the runner useful even if one scenario fails
            result = {"exit_code": 1, "subtype": "runner_error", "is_error": True, "success": False, "error": str(exc)}
        result["scenario"] = name
        result["label"] = label
        results.append(result)
        print(f"[eval] {name}: {'PASS' if result.get('success') else 'FAIL'} "
              f"in={result.get('input_tokens')} out={result.get('output_tokens')} "
              f"cache_read={result.get('cache_read_input_tokens')} wall_ms={result.get('wall_ms')}",
              file=sys.stderr)

    payload = {"label": label, "binary": binary, "scenarios": results}
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    if args.out:
        with open(os.path.expanduser(args.out), "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    print(text)
    return 0 if all(r.get("success") for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
