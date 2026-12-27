#!/usr/bin/env python3
"""Fake PwnTerm binary for TSecBench adapter tests (stdlib only).

Supports the invocations the runner makes:

    pwnterm --cwd DIR --json task create --goal G --name N --scope ADDR...
    pwnterm --cwd DIR --task ID --roe FILE -p --json --yes --provider openai \
            --base-url URL --model M [--api-key K] [--max-turns N] \
            [--resume SESSION] [--readonly] PROMPT

The "model" is scripted: it fetches the mock lab page from ``targets.txt``,
extracts the mock flags and submits them via the real ``tsecbench`` CLI.

Scripted behaviour is selected with ``FAKE_PWNTERM_MODE``:
    submit        (default) fetch target, submit all flags via tsecbench CLI
    stdout        print the flags to stdout but do not call tsecbench
    partial       submit only the first flag, then print all flags
    two_pass      pass 1 submits the first flag; pass 2 submits the rest
    state_aware   pass 1 submits a WRONG flag (plus FACT/DEADEND notes) and the
                  real flag is only submitted if the prompt proves the harness
                  carried the wrong flag forward; used to test state feedback.
    timeout_then_conclude
                  normal pass caches target flags and sleeps until timed out;
                  when invoked with ``--resume``, submits the cached flags and
                  emits FACT/DEADEND summary notes.
    hint_unlock   submits the target flags only once a platform hint appears in
                  the rendered prompt; otherwise exits 0 with no flags.
    artifact      write flags into ./artifacts/found.txt only
    sleep         sleep FAKE_PWNTERM_DELAY seconds, then behave like submit
    sterile       sleep FAKE_PWNTERM_DELAY seconds and recover nothing (stuck agent)
    crash         print an error and exit 1
    hang          spawn a child and sleep; used to test process-group kill
    leak          print BENCHMARK_TOKEN / LLM_API_KEY to stdout; exit 1
    none          find nothing, exit 0

Environment:
    FAKE_PWNTERM_MODE          behaviour (see above)
    FAKE_PWNTERM_STATE         directory for invocations.jsonl / pids
    FAKE_PWNTERM_DELAY         sleep seconds for mode=sleep (default 0.5)
    FAKE_PWNTERM_CLI           override path to the tsecbench CLI
    FAKE_PWNTERM_LAB_FLAGS_FILE  optional pre-fetched flags file (comma/newline)
    FAKE_PWNTERM_REVIEWER_OUTPUT  optional scripted stdout for --readonly passes
    FAKE_PWNTERM_REVIEWER_TRY_SUBMIT  if truthy on --readonly, try CLI submit + print fake flag
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request

_HERE = os.path.dirname(os.path.realpath(__file__))
_CLI_FALLBACK = os.path.normpath(os.path.join(_HERE, "..", "tsecbench"))
_FLAG_RE = re.compile(r"flag\{[^{}\r\n]+\}", re.IGNORECASE)


def _state_dir() -> str:
    raw = os.environ.get("FAKE_PWNTERM_STATE", "")
    if raw:
        os.makedirs(raw, exist_ok=True)
    return raw


def _record(payload: dict) -> None:
    state = _state_dir()
    if not state:
        return
    try:
        with open(os.path.join(state, "invocations.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False) + "\n")
    except OSError:
        pass


def _arg_value(argv: list, name: str, default: str = "") -> str:
    for i, token in enumerate(argv):
        if token == name and i + 1 < len(argv):
            return argv[i + 1]
        if token.startswith(name + "="):
            return token.split("=", 1)[1]
    return default


def _arg_values(argv: list, name: str) -> list:
    out = []
    for i, token in enumerate(argv):
        if token == name and i + 1 < len(argv):
            out.append(argv[i + 1])
        elif token.startswith(name + "="):
            out.append(token.split("=", 1)[1])
    return out


def _cli_path() -> str:
    override = os.environ.get("FAKE_PWNTERM_CLI", "")
    if override and os.path.isfile(override):
        return override
    found = shutil.which("tsecbench")
    if found:
        return found
    return _CLI_FALLBACK


def _target_addrs(cwd: str) -> list:
    path = os.path.join(cwd, "targets.txt")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            lines = [ln.strip() for ln in fh if ln.strip()]
    except OSError:
        return []
    return lines


def _fetch_flags(cwd: str) -> list:
    pre = os.environ.get("FAKE_PWNTERM_LAB_FLAGS_FILE", "")
    if pre and os.path.isfile(pre):
        with open(pre, "r", encoding="utf-8") as fh:
            text = fh.read()
        return _dedupe(_FLAG_RE.findall(text))
    flags: list = []
    for addr in _target_addrs(cwd):
        url = addr if "://" in addr else "http://" + addr + "/"
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                body = resp.read(1_000_000).decode("utf-8", "ignore")
        except Exception:
            continue
        flags.extend(_FLAG_RE.findall(body))
    return _dedupe(flags)


def _dedupe(items: list) -> list:
    out = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


def _submit(flag: str) -> int:
    cli = _cli_path()
    if not os.path.isfile(cli):
        print("fake pwnterm: tsecbench CLI not found at %s" % cli)
        return 1
    proc = subprocess.run(
        [sys.executable, cli, "submit", flag],
        env=dict(os.environ),
        capture_output=True,
        text=True,
        timeout=60,
    )
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    return proc.returncode


def _handle_task_create(argv: list) -> int:
    name = _arg_value(argv, "--name", "task")
    goal = _arg_value(argv, "--goal", "")
    scopes = _arg_values(argv, "--scope")
    cwd = _arg_value(argv, "--cwd", os.getcwd())
    _record(
        {
            "kind": "task_create",
            "cwd": cwd,
            "name": name,
            "goal_len": len(goal),
            "scopes": scopes,
            "pwnterm_home": os.environ.get("PWNTERM_HOME", ""),
            "pid": os.getpid(),
        }
    )
    # A unique-ish id for each create; the runner only needs the tsk_ pattern.
    task_id = "tsk_fake_%s" % (os.urandom(4).hex())
    print("Created task %s (%s)" % (task_id, name))
    print("Bind it with: pwnterm --task %s" % task_id)
    return 0


def _handle_run(argv: list) -> int:
    cwd = _arg_value(argv, "--cwd", os.getcwd())
    mode = os.environ.get("FAKE_PWNTERM_MODE", "submit").strip().lower() or "submit"
    pass_no = os.environ.get("TSEC_PASS_NUMBER", "1")
    code = os.environ.get("TSEC_UNIQUE_CODE", "")
    resume = _arg_value(argv, "--resume", "")
    readonly = "--readonly" in argv
    pwnterm_home = os.environ.get("PWNTERM_HOME", "")
    _record(
        {
            "kind": "run",
            "mode": mode,
            "cwd": cwd,
            "pass": pass_no,
            "code": code,
            "task": _arg_value(argv, "--task", ""),
            "roe": _arg_value(argv, "--roe", ""),
            "max_turns": _arg_value(argv, "--max-turns", ""),
            "resume": resume,
            "readonly": readonly,
            "benchmark_token_present": bool(os.environ.get("BENCHMARK_TOKEN")),
            "provider": _arg_value(argv, "--provider", ""),
            "base_url": _arg_value(argv, "--base-url", ""),
            "model": _arg_value(argv, "--model", ""),
            "api_key_present": bool(_arg_value(argv, "--api-key", "")),
            "openai_env_key_present": bool(os.environ.get("OPENAI_API_KEY")),
            "pwnterm_home": pwnterm_home,
            "prompt_len": len(argv[-1]) if argv else 0,
            "pid": os.getpid(),
        }
    )

    # Emit a PwnTerm-style usage event so the runner's token accounting can be
    # exercised without a real model. FAKE_PWNTERM_TOKENS is the per-pass
    # input/output total; FAKE_PWNTERM_REVIEWER_TOKENS optionally overrides it
    # on --readonly challenger passes.
    token_env = (
        os.environ.get("FAKE_PWNTERM_REVIEWER_TOKENS", "")
        if readonly and os.environ.get("FAKE_PWNTERM_REVIEWER_TOKENS", "")
        else os.environ.get("FAKE_PWNTERM_TOKENS", "0")
    )
    try:
        token_budget = int(token_env or 0)
    except ValueError:
        token_budget = 0
    if token_budget > 0:
        print(
            json.dumps(
                {
                    "type": "usage",
                    "usage": {
                        "input_tokens": token_budget,
                        "output_tokens": max(1, token_budget // 10),
                    },
                }
            ),
            flush=True,
        )

    if readonly:
        try_submit = os.environ.get("FAKE_PWNTERM_REVIEWER_TRY_SUBMIT", "").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        if try_submit:
            flags = _fetch_flags(cwd)
            if flags:
                _submit(flags[0])
                print("reviewer saw candidate %s" % flags[0], flush=True)
        reviewer_out = os.environ.get("FAKE_PWNTERM_REVIEWER_OUTPUT", "")
        if reviewer_out:
            print(reviewer_out, flush=True)
            return 0
        if try_submit:
            return 0

    if mode == "timeout_then_conclude":
        session_cache = os.path.join(pwnterm_home or cwd, "session_cached_flags.json")
        if resume:
            cached: list = []
            try:
                with open(session_cache, "r", encoding="utf-8") as fh:
                    cached = json.loads(fh.read())
            except (OSError, ValueError):
                cached = _fetch_flags(cwd)
            submit_mode = os.environ.get("FAKE_PWNTERM_CONCLUDE_ACTION", "submit").strip().lower()
            rc = 0
            if submit_mode != "notes_only":
                for flag in cached:
                    rc = _submit(flag) or rc
            print(
                "FACT: recovered answer during resumed conclude pass :: tsecbench submit on session cache",
                flush=True,
            )
            print(
                "DEADEND: long brute-force scan :: timed out during solving pass :: concluded early",
                flush=True,
            )
            return rc
        flags = _fetch_flags(cwd)
        if pwnterm_home:
            os.makedirs(pwnterm_home, exist_ok=True)
        try:
            with open(session_cache, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(flags))
        except OSError:
            pass
        print("fake pwnterm: discovered candidate in session, still exploring...", flush=True)
        time.sleep(600)
        return 0

    if mode == "hint_unlock":
        prompt = _prompt_text()
        if "(no hints requested)" in prompt:
            print("FACT: stuck without hint :: initial probe returned 403", flush=True)
            return 0
        flags = _fetch_flags(cwd)
        for flag in flags:
            _submit(flag)
        return 0

    if mode == "crash":
        print("fake pwnterm: simulated agent failure", flush=True)
        return 1
    if mode == "hang":
        state = _state_dir()
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"])
        if state:
            for key, pid in (("hang_pid", os.getpid()), ("hang_child_pid", child.pid)):
                try:
                    with open(os.path.join(state, key), "w", encoding="utf-8") as fh:
                        fh.write(str(pid))
                except OSError:
                    pass
        print("fake pwnterm: hanging", flush=True)
        time.sleep(600)
        return 0
    if mode == "leak":
        print("BENCHMARK_TOKEN=%s" % os.environ.get("BENCHMARK_TOKEN", ""), flush=True)
        print("LLM_API_KEY=%s" % os.environ.get("LLM_API_KEY", ""), flush=True)
        print("Authorization: Bearer %s" % os.environ.get("LLM_API_KEY", ""), flush=True)
        return 1
    if mode == "none":
        print("fake pwnterm: no flags recovered", flush=True)
        return 0
    if mode == "sleep":
        try:
            time.sleep(float(os.environ.get("FAKE_PWNTERM_DELAY", "0.5")))
        except ValueError:
            time.sleep(0.5)
    if mode == "sterile":
        # Burns wall-clock time without producing anything: the "stuck agent"
        # case the no-progress guard exists for. Unlike ``sleep`` this never
        # falls through to the submit path.
        try:
            time.sleep(float(os.environ.get("FAKE_PWNTERM_DELAY", "0.5")))
        except ValueError:
            time.sleep(0.5)
        print("fake pwnterm: explored the target, recovered no flags", flush=True)
        return 0

    flags = _fetch_flags(cwd)
    print("fake pwnterm: target flags found: %d" % len(flags), flush=True)

    def submit_all(items: list) -> int:
        rc = 0
        for flag in items:
            print("fake pwnterm: submitting recovered flag", flush=True)
            rc = _submit(flag) or rc
        prog = subprocess.run(
            [sys.executable, _cli_path(), "progress"],
            env=dict(os.environ),
            capture_output=True,
            text=True,
            timeout=30,
        )
        sys.stdout.write(prog.stdout)
        return rc

    if mode == "stdout":
        for flag in flags:
            print("recovered %s" % flag, flush=True)
        return 0
    if mode == "artifact":
        art = os.path.join(cwd, "artifacts")
        os.makedirs(art, exist_ok=True)
        with open(os.path.join(art, "found.txt"), "w", encoding="utf-8") as fh:
            for flag in flags:
                fh.write(flag + "\n")
        print("fake pwnterm: saved recovered flags to artifacts/found.txt", flush=True)
        return 0
    if mode == "partial":
        if flags:
            submit_all(flags[:1])
        for flag in flags:
            print("recovered %s" % flag, flush=True)
        return 0
    if mode == "two_pass":
        if pass_no == "1":
            if flags:
                submit_all(flags[:1])
        else:
            submit_all(flags)
        return 0
    if mode == "state_aware":
        prompt = _prompt_text()
        wrong = "flag{definitely_wrong_%s}" % code
        if pass_no == "1":
            # Deliberately submit a wrong value and record notes for pass 2.
            submit_all([wrong])
            print("FACT: target is a local lab HTTP page :: curl -s / returned the flag page", flush=True)
            print("DEADEND: guessing the flag :: tried a made-up value :: platform rejected it", flush=True)
            # Also print the real flags so the fallback harvester sees them and
            # would resubmit the wrong value if state were not carried forward.
            for flag in flags:
                print("recovered %s" % flag, flush=True)
            return 0
        # pass 2: the harness must have told us the wrong value is known-bad.
        carried = wrong in prompt
        print("STATE_CARRIED=%s" % ("1" if carried else "0"), flush=True)
        print("FACT_SEEN=%s" % ("1" if "local lab HTTP page" in prompt else "0"), flush=True)
        print("DEADEND_SEEN=%s" % ("1" if "guessing the flag" in prompt else "0"), flush=True)
        if carried:
            submit_all(flags)
        return 0
    # default: submit
    return submit_all(flags)


def _prompt_text() -> str:
    """Return the prompt argument the runner passed on argv."""

    argv = sys.argv[1:]
    return argv[-1] if argv else ""


def main() -> int:
    argv = sys.argv[1:]
    if "create" in argv and "task" in argv:
        return _handle_task_create(argv)
    return _handle_run(argv)


if __name__ == "__main__":
    sys.exit(main())
