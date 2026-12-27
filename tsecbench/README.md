# TSecBench hosted-agent adapter for PwnTerm

This directory is a self-contained adapter that lets **PwnTerm** run as a
TSecBench hosted agent: it lists the benchmark challenges, starts challenge
containers, runs PwnTerm headless against each target under a scoped RoE, submits
flags through the TSecBench API / `tsecbench` CLI, and **always closes every
container it started**.

It is an addition to the PwnTerm repository; root README/CHANGELOG/version/docs
are untouched. Nothing outside `tsecbench/` and the root `.dockerignore` is
changed.

> Compliance summary: no real challenge answers, flags, solutions or historical
> memory are baked into the image or source. The only `flag{...}` literals live
> in the mock fixtures/tests and are synthetic. Tokens and API keys are never
> written to runner logs or the image; the benchmark token is passed only to the
> TSecBench API and the `tsecbench` CLI (which bypasses PwnTerm's target-egress
> proxy so the token does not end up in PwnTerm's captured traffic).

---

## Files

| Path | Purpose |
|---|---|
| `runner.py` | Hosted-agent entrypoint: list → select → start → wait available → write `challenge.json`/`targets.txt` → PwnTerm task + RoE → headless PwnTerm → fallback harvest/submit → always close. JSON-lines logs + `summary.json`. |
| `api.py` | TSecBench HTTP client (stdlib only): `BENCHMARK_TOKEN` header, URL/base trimming, process-wide 3 req/s token bucket, retries/backoff for 5xx/429/503, typed 404/409/422/403 errors, token redaction. |
| `tsecbench` | Executable CLI used by PwnTerm's Bash tool and the prompt: `submit`, `progress`, `hint`, `info`. Installed at `/usr/local/bin/tsecbench` in the image. |
| `gateway.py` | Pure LLM gateway URL rewrite (`https→http`, host + `.tsecbench.gw`, preserve port/path/query) and optional allowlist. |
| `harvest.py` | Bounded fallback flag-candidate harvesting from text/files. |
| `prompt.md` | Generic per-challenge prompt template (no challenge-specific answers). |
| `mock_server.py` | Stdlib mock TSecBench API + per-challenge local "lab" HTTP targets, with fault injection (409/503/429/500/422/403, concurrency, stale containers, task-ended). |
| `mock_fixtures.json` | Editable sample fixtures for the mock server. |
| `tests/` | `unittest` suite (no third-party deps): API, gateway, harvest, CLI, full runner E2E with fake PwnTerm, optional real-PwnTerm smoke, fake OpenAI server. |
| `Dockerfile` | Multi-stage build: static Go PwnTerm (amd64) + Debian trixie runtime with offline security toolset + Python venv libs. Chromium/browser support is optional (`TSEC_WITH_CHROMIUM=1`); default is lean. Only runtime adapter files are copied (no tests/mock fixtures). |
| `build.sh` | `docker build --platform linux/amd64` → `docker save | gzip` → prints compressed size; fails above 3 GiB. |
| `.gitignore` | Keeps exported `*.tar.gz` image tarballs out of git. |

---

## How the runner works (Benchmark Scheduler v2)

1. **Dynamic 4-Band Priority Dispatcher & Periodic Sync**:
   - Lists `GET /openapi/v1/challenges`, skips completed challenges, applies
     `TSEC_CODES`, `TSEC_MAX_CHALLENGES`, and `TSEC_MAX_FLAGS`, and feeds
     items into a dynamic ready-queue dispatch loop (`0.15s` tick) instead of
     static upfront FIFO submission.
   - Periodically refreshes `list_challenges()` every
     `TSEC_SYNC_INTERVAL_SECONDS` (default `60`, `0` disables) to discover newly
     unlocked challenges and detect updated scores, descriptions, or hints.
   - Orders ready items by the 4-band priority key
     `(visit_band, difficulty_rank, -near_solve_bonus, -worth_score, -remaining_flags, unique_code)`:
     - **Band 0**: unvisited (`visit_count == 0`).
     - **Band 1**: revisit-ready (`now - last_visit_mono >= TSEC_VISIT_FLOOR_SECONDS`,
       partial flag progress `correct_flag_count > 0`, or newly updated
       description/hints).
     - **Band 2**: idle-slot fill revisit (`TSEC_FILL_IDLE_REVISITS`, default `1`
       when `TSEC_REVISIT_ROUNDS > 0`), bounded by `TSEC_REVISIT_ROUNDS` and
       `TSEC_REVISIT_MIN_SECONDS`.
     - **Band 3**: deferred (`dry_waves >= TSEC_DRY_DEFER_WAVES` [default `3`]
       or `no_progress_stop`). Challenges that hit `TSEC_CHALLENGE_TOKEN_BUDGET`
       are marked `token_exhausted` and never re-queued.
   - `worth_score = points_per_flag + hint_bonus (+25 for explicit 0-cost or existing hints) + waiting_minutes - 20 * wrong_count - 50 * start_failures`.
2. **Concurrency & Elastic Deep-Chain Slots**:
   - Runs at most `TSEC_MAX_CONCURRENCY` (default `3`, hard-clamped `1..3`)
     simultaneous containers.
   - When `TSEC_DEEPCHAIN_SLOTS > 0`, multi-flag challenges (`flag_count > 1`)
     are capped at `TSEC_DEEPCHAIN_SLOTS` **only** while at least one unsolved
     single-flag challenge is runnable in Band 0/1; once no runnable Band 0/1
     single-flag challenge remains, the cap automatically relaxes to
     `TSEC_MAX_CONCURRENCY`. Workers never busy-sleep waiting for a deep-chain
     slot — the dispatcher skips ineligible multi-flag items and dispatches the
     next eligible single-flag item immediately.
3. For each challenge:
   - `POST /openapi/v1/challenges/start?unique_code=...`.
     - A 409 is reconciled: re-list, accept the challenge if it is already
       `available` or `completed`, otherwise close at most one **stale**
       available container that is not reserved/owned by this run, back off and
       retry until `TSEC_START_CONFLICT_MAX_WAIT_SECONDS`.
     - 503/429/500/transport failures are retried by the API client (default 4
       retries, bounded exponential backoff, `Retry-After` honoured) and then
       by the worker (`TSEC_START_MAX_ATTEMPTS`).
     - 403 means level-locked → the challenge is skipped; 404
       `task_not_found` means the benchmark token is bad → fatal.
   - Poll `GET /challenges` until `container_status == "available"` and
     `container_addr` is non-empty (`TSEC_CONTAINER_READY_TIMEOUT_SECONDS`).
   - Write `challenge.json` (public challenge fields + `targets` + workdir/run
     id) and `targets.txt` (one `host:port` per line).
   - Create a PwnTerm task scoped to every `container_addr`
     (`pwnterm --cwd DIR --json task create --goal ... --name ... --scope ...`).
   - Write `roe.json`: include the target addresses (and their hosts),
     `allowPrivateIps: true`, `techniques.allow: ["*"]`, deny
     `destructive`/`dos`/`phishing`/`social_engineering`/`physical`,
     `approvals.highRiskTechnique: "pre_approved"` (so headless `--yes` runs are
     not blocked by interactive high-risk prompts). The benchmark task is the
     authorization for exactly those targets.
   - Run PwnTerm headless:
     ```sh
     pwnterm --cwd <challengedir> [--task tsk_...] --roe roe.json \
       -p --json --yes --provider openai \
       --base-url <effective LLM URL> --model "$LLM_MODEL" \
       --api-key "$LLM_API_KEY" --max-turns 80 \
       "<rendered prompt.md>"
     ```
     `PWNTERM_HOME` is set to a **per-challenge** directory
     (`<PWNTERM_HOME>/_runs/<run_id>/<challenge>`) so no challenge can read
     another challenge's PwnTerm history/artifacts. `PWNTERM_NO_UPDATE_CHECK=1`
     and `PWNTERM_UPDATE_CHECK=0` are set (no public internet).
   - The prompt tells PwnTerm to submit each recovered flag immediately with
     `tsecbench submit '<flag>'` and to check `tsecbench progress`.
   - If the challenge is still incomplete after a pass, the runner harvests
     candidates from PwnTerm stdout and files under the challenge workdir
     (not from PwnTerm logs or binaries), de-duplicates, and submits them via
     the API. 409 `duplicate` counts as success; 422 is an invalid flag.
     `TSEC_PASSES=2` can add a second PwnTerm pass while time remains; `TSEC_PASSES=0` keeps retrying until the challenge is complete, the 2h budget/deadline is reached, or 20 passes are used.
4. **Always close**: every challenge for which a start was attempted is closed
   (`POST /openapi/v1/challenges/close?unique_code=...`) in a `finally` block —
   on success, error, timeout, crash, SIGINT and SIGTERM. 409 on close is
   treated as already-satisfied; 5xx/429 are retried. No early close on
   multi-flag challenges: they stay open until complete, timeout or deadline.
5. **Active Solve Clock, Wave Timeboxes & Conclude Resume**:
   - Total wall-clock limit `TOTAL_TIME_LIMIT` /
     `TSEC_TOTAL_TIME_LIMIT_SECONDS` (default 28800s = 8h) minus
     `TSEC_RESERVE_SECONDS` (default 600s) is the work deadline.
   - Per-challenge solve budgets start **after** `acquire_container` succeeds so
     container startup / 409 reconciliation never eats solve time or
     `TSEC_NO_PROGRESS_SECONDS`.
   - `TSEC_CHALLENGE_TIMEOUT_SECONDS` defaults to `7200` (2h) so the built-in
     difficulty bands (`easy=1800, medium=3600, hard=7200`) and
     `TSEC_NO_PROGRESS_SECONDS` (`1800`) take effect out of the box, while an
     explicit smaller timeout still caps the budget. Optional
     `TSEC_WAVE_TIMEBOXES` (e.g. `600,1200,2400`) caps each visit's budget by
     visit index, and `TSEC_PROGRESS_GRACE_SECONDS` extends the visit deadline
     once when the first flag lands.
   - When a visit budget is `>= 180s` and `TSEC_CONCLUDE_SECONDS > 0` (default
     `90`), up to `min(conclude_seconds, budget * 0.2)` is reserved so a timed-out
     incomplete solving pass runs a short `--resume last --max-turns 4` conclude
     pass to submit already-recovered flags and emit `FACT:` / `DEADEND:` notes.
   - After every solving (+ optional conclude) pass, the runner **first**
     absorbs notes, runs current-epoch fallback harvesting/submission, refreshes
     progress, folds token usage, and saves `state.json`, and **only then**
     evaluates `dry_streak`, `completed`, `token_budget_stop`, physical
     `--readonly` challenger (`run_reviewer_pass`), `no_progress_stop`, and
     `dry_passes` / `restart_on_stall`.
6. **Logs/output**: one JSON object per line on stdout and in
   `runner.jsonl`; per-challenge `challenge.json`, `targets.txt`, `roe.json`,
   `pwnterm.task-create.log`, `pwnterm.passN.log`, `result.json`;
   `summary.json` in the run directory. Tokens, API keys and
   `Authorization`/`BENCHMARK_TOKEN` header values are scrubbed from every log
   line, error, `summary.json`, and PwnTerm output log. Fallback submissions
   log a flag hash/length, not the raw flag.

Run directory: `TSEC_RUN_ROOT` (default `/tmp/tsecbench-run`). If the directory
is empty it is used directly; if it already contains files (a previous local
run), a fresh `run-<timestamp>-<rand>/` subdirectory is used and
`latest-summary.json` is written to the root. Old artifacts are never reused.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | All selected challenges completed (or nothing to do) |
| 1 | Partial: at least one incomplete/timeout/start-failure/error, or deadline reached |
| 2 | Configuration/preflight error (missing env, bad URL, missing binary/prompt, ...) |
| 3 | Fatal API error (e.g. `task_not_found` / rejected token / task ended) |
| 130 / 143 | Interrupted by SIGINT / SIGTERM (containers closed, summary written) |

`--dry-run` lists challenges and prints the selected plan without needing LLM
variables or a PwnTerm binary (exit 0/3).

### Gateway URL rewrite

`GATEWAY_MODE=on` (default) rewrites `LLM_BASE_URL` before passing it to
PwnTerm:

```
https://api.deepseek.com/v1   ->  http://api.deepseek.com.tsecbench.gw/v1
https://api.moonshot.cn/v1    ->  http://api.moonshot.cn.tsecbench.gw/v1
https://api.openai.com/v1     ->  http://api.openai.com.tsecbench.gw/v1
```

`https` becomes `http`, `.tsecbench.gw` is appended to the hostname, and
port/path/query are preserved (idempotent if the suffix is already present).
`GATEWAY_MODE=off` passes the URL through unchanged for local runs.
`TSEC_GATEWAY_ALLOWED_HOSTS` (comma list: exact host, `*.example.com`,
`.example.com`, or `*`) optionally pins which upstream hosts may be rewritten.
The allowlist is checked against the **original** hostname. PwnTerm is always
invoked with `--provider openai`; the rewritten URL is its OpenAI-compatible
base URL.

---


### Cross-pass state (competition hardening)

Each PwnTerm pass is a **fresh process**, so anything learned in pass 1 must be
written down to survive into pass 2. The runner keeps
`<challenge_dir>/state.json`:

```json
{
  "schema": "tsecbench.challenge.state/v1",
  "known_bad_flags": ["flag{...}"],
  "dead_ends": [{"reason": "...", "tested": "...", "observed": "..."}],
  "facts": [{"title": "...", "content": "..."}],
  "hints": ["..."],
  "pass_count": 2,
  "dry_streak": 0,
  "restarts": 1
}
```

- **Confirmed-wrong flags** are learned from both the fallback submitter and the
  `tsecbench` CLI's `INCORRECT` output, and are never submitted again.
- **Facts / dead ends** are parsed from the agent's end-of-pass `FACT:` /
  `DEADEND:` lines (documented in `prompt.md`).
- All of it is re-injected into the next pass under "What earlier passes already
  learned", so pass 2 does not repeat pass 1.

`state.json` never contains the benchmark token or the model API key.

### Difficulty budgets

`TSEC_CHALLENGE_TIMEOUT_SECONDS` is a **ceiling**, not the per-challenge budget.
The effective budget is the smallest of:

1. the difficulty band (`TSEC_DIFFICULTY_BUDGETS` or the built-in defaults),
2. `TSEC_CHALLENGE_TIMEOUT_SECONDS`,
3. `TSEC_MAX_TIME_FRACTION` × remaining run time.

This is what stops a single 300-point challenge from consuming two hours while
higher-value challenges never start.

### Model preflight (hosted image default: on)

The hosted image sets `TSEC_MODEL_PREFLIGHT=1`. Before it starts any challenge
container, the runner makes one tiny `/chat/completions` request to
`LLM_BASE_URL` (already gateway-rewritten) with `LLM_MODEL` and `LLM_API_KEY`.
If that fails, it logs `model_preflight_failed` (HTTP status + redacted response
excerpt) and exits `2` **without starting/closing any challenges**. This catches
wrong model id / key / gateway URL immediately instead of burning the whole run.
Disable with `TSEC_MODEL_PREFLIGHT=0` if a gateway rejects the small probe
(optional `TSEC_MODEL_PREFLIGHT_TIMEOUT_SECONDS`, default 45s).

On each pass the runner also logs a redacted `output_tail` (last 600 chars) in
`pwnterm_exit`; flag literals are replaced with `<flag sha256:...>` and the
benchmark token/LLM key are scrubbed. So platform-captured stdout shows the
actual PwnTerm/model error without leaking credentials.

## Local end-to-end without Docker

Requirements: Python 3.9+ and nothing else (stdlib). `tests/fake_pwnterm.py`
play-acts PwnTerm: it fetches the mock lab page, extracts the mock flags and
calls the real `tsecbench` CLI.

Terminal A — mock TSecBench service + lab targets:

```sh
python3 tsecbench/mock_server.py --port 0
# prints: MOCK_TSECBENCH_READY {"base_url": "http://127.0.0.1:PORT", "token": "mock-tsecbench-token", ...}
```

Terminal B — run the runner against it with fake PwnTerm:

```sh
export BENCHMARK_BASE_URL=http://127.0.0.1:PORT      # from banner
export BENCHMARK_TOKEN=mock-tsecbench-token
export LLM_API_KEY=local-fake-key                    # fake PwnTerm does not call an LLM
export LLM_BASE_URL=https://api.deepseek.com/v1      # only logged when GATEWAY_MODE=on
export LLM_MODEL=deepseek-chat
export GATEWAY_MODE=off                              # no .tsecbench.gw for the fake
export PWNTERM_BIN="$PWD/tsecbench/tests/fake_pwnterm.py"
export TSEC_RUN_ROOT=/tmp/tsecbench-run
export PWNTERM_HOME=/tmp/pwnterm-home
export TSEC_POLL_INTERVAL_SECONDS=0.1
export FAKE_PWNTERM_MODE=submit                      # or stdout / partial / two_pass / artifact / ...
python3 tsecbench/runner.py
cat /tmp/tsecbench-run/summary.json
```

Expected: the 3 unfinished fixtures complete (4 flags), `mock-done-1` is
skipped as completed, every container is closed, and no token/key appears in
any log.

A one-command in-process variant (mock server + runner + fake PwnTerm) is what
`tests/test_runner_e2e.py` does; see below.

### Container E2E against the mock (Docker)

The mock can advertise a host reachable from inside Docker Desktop; run it with
`--advertise-host host.docker.internal` and mount the test fake PwnTerm:

```sh
python3 tsecbench/mock_server.py --host 0.0.0.0 --port 18080 --token e2e-token \
  --advertise-host host.docker.internal &
docker run --rm --add-host=host.docker.internal:host-gateway \
  -v "$PWD/tsecbench/tests:/tests:ro" \
  -e BENCHMARK_BASE_URL=http://host.docker.internal:18080 -e BENCHMARK_TOKEN=e2e-token \
  -e LLM_API_KEY=fake-key -e LLM_BASE_URL=https://api.deepseek.com/v1 -e LLM_MODEL=deepseek-chat \
  -e GATEWAY_MODE=off -e PWNTERM_BIN=/tests/fake_pwnterm.py \
  -e FAKE_PWNTERM_MODE=submit -e FAKE_PWNTERM_CLI=/usr/local/bin/tsecbench \
  -e TSEC_RUN_ROOT=/tmp/run -e PWNTERM_HOME=/tmp/home -e TSEC_POLL_INTERVAL_SECONDS=0.1 \
  pwnterm-tsecbench:latest
```

Expected: `run_summary` `exit_code:0`, 3 mock challenges completed, all containers
closed.

### Run the test suite


```sh
python3 -m unittest discover -s tsecbench/tests -v
```

(Optional real-PwnTerm smoke, skipped unless a binary is supplied:)

```sh
go build -o /tmp/pwnterm ./cmd/pwnterm
PWNTERM_TEST_BIN=/tmp/pwnterm python3 -m unittest \
    discover -s tsecbench/tests -p 'test_real_pwnterm_smoke.py' -v
```

The real-PwnTerm smoke uses `tests/fake_openai.py` — a scripted
OpenAI-compatible server whose "model" emits one `Bash` tool call
(`tsecbench submit '<flag>' && tsecbench progress`) and then a final answer. It
validates the real binary's task-create/scoped-RoE/headless `-p --json --yes`
path, the real CLI execution from PwnTerm's Bash tool, and that the benchmark
token does not end up in PwnTerm's traffic database (the CLI bypasses PwnTerm's
egress proxy for control-plane calls).

### Mock server

```sh
python3 tsecbench/mock_server.py --help
python3 tsecbench/mock_server.py --fixtures tsecbench/mock_fixtures.json \
    --ready-delay 0.2 --concurrency 3
```

It implements the five endpoints with auth via `BENCHMARK_TOKEN`, a
`pending → available → stopped` container state machine, per-challenge lab HTTP
servers exposing the mock flags, multi-flag/duplicate/hint/score semantics, and
fault switches:

`--fail-start-503 N`, `--fail-start-409 N [--start-409-activates]`,
`--fail-close-503 N`, `--fail-submit-500 N`, `--fail-submit-422 N`,
`--fail-list-500 N`, `--rate-limit N`, `--forbidden-code CODE`,
`--task-ended`, `--initially-available CODE` (seed stale containers). The same
switches are keyword arguments on `mock_server.MockTSecBench` and are used by
the test suite to assert 429/503 retry, 409 reconcile/stale-close, timeout,
signal cleanup, etc.

`mock_fixtures.json` flags are synthetic (`flag{mock_...}`); they are not real
TSecBench answers.

---

## Building and uploading the image

From the repository root:

```sh
# recommended: builds linux/amd64, exports gzip image, prints/checks size
tsecbench/build.sh
# -> tsecbench/pwnterm-tsecbench.tar.gz  (gitignored)
# or manually:
docker build --platform linux/amd64 -f tsecbench/Dockerfile -t pwnterm-tsecbench:latest .
docker save pwnterm-tsecbench:latest | gzip -9 > tsecbench/pwnterm-tsecbench.tar.gz
ls -lh tsecbench/pwnterm-tsecbench.tar.gz
```

`build.sh` prints both compressed and uncompressed sizes and exits nonzero if
the compressed tarball is over 3 GiB (`TSEC_MAX_BYTES`). `TSEC_SKIP_SAVE=1` builds
without exporting; `TSEC_OUT`, `TSEC_IMAGE`, `TSEC_PLATFORM`, `DOCKER_BUILD_ARGS`
are supported.

**Lean by default / optional Chromium:** the default image (`TSEC_WITH_CHROMIUM=0`)
does **not** install Chromium; PwnTerm's `browser` tool is unavailable there, while
Bash/curl/HTTP/nmap/ffuf/sqlmap/etc. work. To include Chromium (large apt dependency
set, ~90 MB package + many libs, slower build), rebuild with:

```sh
TSEC_WITH_CHROMIUM=1 TSEC_DEBIAN_MIRROR=mirrors.aliyun.com tsecbench/build.sh
```

The image only copies runtime adapter files (`api.py`, `gateway.py`, `harvest.py`,
`runner.py`, `tsecbench`, `prompt.md`) into `/opt/tsecbench`; tests, mock server,
mock fixtures and README are excluded from the image (synthetic `flag{...}` strings
must not be baked into a hosted image). `build.sh` and `mock_server.py` stay in the
repo for local testing only.

The apt install step retries up to 10 times and reuses downloaded `.deb`s,
because mirror/network 5xx or resets are common during large image builds. If
the default `deb.debian.org` is slow/flaky from your network, pass a closer
mirror:

```sh
TSEC_DEBIAN_MIRROR=mirrors.aliyun.com tsecbench/build.sh
# or: docker build --build-arg DEBIAN_MIRROR=mirrors.aliyun.com ...
```

The `.dockerignore` at the repo root keeps `.git`, `.e2e`, `.gocache`,
`.gomodcache`, `dist`, `web-ui/node_modules`, local binaries and image tarballs
out of the build context while including `go.mod`/`go.sum`, `cmd/`, `internal/`
and `tsecbench/`.

Image contents (offline; no runtime installs): static `pwnterm` at
`/usr/local/bin/pwnterm`; adapter at `/opt/tsecbench`; `tsecbench` at
`/usr/local/bin/tsecbench`; Debian trixie toolset — `curl`, `wget`, `jq`, `git`,
`python3`, `pip`, `venv`, `nmap`, `netcat`, `socat`, `openssl`, `file`,
`binutils`, `gdb`, `tmux`, `ripgrep`, `iproute2`, `dnsutils`, `unzip`,
`build-essential`, `sqlmap`, `ffuf`, `gobuster`, `hydra`, `john`, `strace`,
`tcpdump`, `openssh-client`; Python venv (`PATH` first) with
`pwntools`, `pycryptodome`, `z3-solver`, `sympy`, `requests`, `scapy`.
Chromium is **optional**: with `TSEC_WITH_CHROMIUM=1`, `/usr/bin/chromium` is
wrapped to add `--no-sandbox --disable-dev-shm-usage` (needed because the
container runs as root) and PwnTerm auto-detects it. No Ghidra/REA/giant
wordlists are included.

Quick image checks:

```sh
docker run --rm --entrypoint pwnterm pwnterm-tsecbench:latest --version
docker run --rm --entrypoint tsecbench pwnterm-tsecbench:latest --version
docker run --rm --entrypoint python3 pwnterm-tsecbench:latest -c \
  'import pwn, Crypto, z3, sympy, requests, scapy; print("python-libs-ok")'
```

---

## Hosted TSecBench setup

1. **Build / upload image**: run `tsecbench/build.sh`; upload
   `tsecbench/pwnterm-tsecbench.tar.gz` in the TSecBench Agent UI as the custom
   image for a **new Agent** (select the image/agent; keep the image
   `ENTRYPOINT`). The image is auto-started with the runner as PID 1 entrypoint;
   no command override is needed.
2. **Platform-injected env — do not set these yourself**:
   `BENCHMARK_BASE_URL` and `BENCHMARK_TOKEN`. The runner reads them, uses
   `BENCHMARK_TOKEN` as the API header and passes both into `tsecbench`.
3. **Model gateway**: use the TSecBench model-gateway allowlist/rewrite for the
   upstream model host. Configure the Agent env:
   - `LLM_API_KEY` — key for the model/gateway
   - `LLM_BASE_URL` — **original** upstream OpenAI-compatible URL, e.g.
     `https://api.deepseek.com/v1` (for Kimi: `https://api.moonshot.cn/v1`)
   - `LLM_MODEL` — e.g. `deepseek-chat` / a Kimi model id
   - `GATEWAY_MODE=on` (image default) so the runner rewrites to
     `http://<host>.tsecbench.gw/<path>` and invokes PwnTerm with
     `--provider openai --base-url <rewritten>`
   - optional `TSEC_GATEWAY_ALLOWED_HOSTS=api.deepseek.com,*.moonshot.cn` to
     pin the allowed upstream hostname(s); a mismatch fails preflight (exit 2).
   If the platform instead hands you a directly reachable OpenAI-compatible URL
   (local/dev), set `GATEWAY_MODE=off` and point `LLM_BASE_URL` at it.
4. **Limits** (defaults match the hosted task limits; override only if needed):
   8h total (`TOTAL_TIME_LIMIT`/`TSEC_TOTAL_TIME_LIMIT_SECONDS=28800`), 600s
   reserve, 900s per challenge, 50 challenges, 100 flags, concurrency 3,
   pass 1 (set `TSEC_PASSES=2` for an extra PwnTerm pass on incomplete
   challenges), 80 PwnTerm turns per pass.
5. **Done**: the runner prints JSON-lines progress and writes `summary.json`;
   check the task's agent logs / `/tmp/tsecbench-run/summary.json` in the
   container (or the platform's file browser, if available). Every started
   container is closed by the runner before it exits.

### Environment variables

Required: `BENCHMARK_BASE_URL`, `BENCHMARK_TOKEN`, `LLM_API_KEY`, `LLM_BASE_URL`,
`LLM_MODEL` (the last three are not needed for `--dry-run`).

| Variable | Default | Meaning |
|---|---|---|
| `GATEWAY_MODE` | `on` | `on` = rewrite `LLM_BASE_URL` to `.tsecbench.gw` + http; `off` = use as-is. Alias `TSEC_GATEWAY_MODE`. |
| `TSEC_GATEWAY_ALLOWED_HOSTS` | unset | Optional comma list of allowed upstream hosts (`host`, `*.host`, `.host`, `*`). |
| `PWNTERM_BIN` | `pwnterm` | PwnTerm executable (resolved via PATH or path, preflight-checked). |
| `PWNTERM_HOME` | `/tmp/pwnterm-home` | Base for per-challenge PwnTerm homes (`_runs/<run_id>/<code>`). |
| `TSEC_TOTAL_TIME_LIMIT_SECONDS` / `TOTAL_TIME_LIMIT` | `28800` | Total wall-clock limit; TSEC_ var takes precedence. |
| `TSEC_CHALLENGE_TIMEOUT_SECONDS` | `7200` | Per-challenge active solve ceiling (caps difficulty band and wave timebox). |
| `TSEC_WAVE_TIMEBOXES` | unset | Optional comma-separated visit timeboxes in seconds (e.g. `600,1200,2400`). |
| `TSEC_CONCLUDE_SECONDS` | `90` | Seconds reserved (when visit budget `>= 180s`, capped at 20%) for `--resume last --max-turns 4` conclude pass after timeout (`0` disables). |
| `TSEC_SYNC_INTERVAL_SECONDS` | `60` | Periodic `list_challenges()` refresh interval in seconds (`0` disables). |
| `TSEC_VISIT_FLOOR_SECONDS` | `180` | Cooldown before a revisit enters Band 1 without partial progress or metadata update. |
| `TSEC_FILL_IDLE_REVISITS` | `1` (when `revisit_rounds > 0`) | Allow Band 2 idle-slot fill revisits before `TSEC_VISIT_FLOOR_SECONDS`. |
| `TSEC_DRY_DEFER_WAVES` | `3` | Consecutive dry waves before deferring a challenge to Band 3. |
| `TSEC_RESERVE_SECONDS` | `600` | Work stops this long before the total limit (clamped to total-1 if larger). |
| `TSEC_MAX_CONCURRENCY` | `3` | 1..3 (hard-clamped); max simultaneous containers. |
| `TSEC_MAX_CHALLENGES` | `50` | 0 = unlimited. |
| `TSEC_MAX_FLAGS` | `100` | 0 = unlimited; caps planned flags (sum `flag_count`) and runner fallback submissions. |
| `TSEC_CODES` | unset | Comma list of `unique_code`s to restrict selection. |
| `TSEC_RUN_ROOT` | `/tmp/tsecbench-run` | Run output directory (rotates to `run-*` if non-empty). |
| `TSEC_PASSES` | `1` | Number of PwnTerm passes per visit (1..20); `0` = auto-continue until completed / budget / 20 passes. |
| `TSEC_DIFFICULTY_BUDGETS` | built-in | Per-difficulty time budget, e.g. `easy=1800,medium=3600,hard=7200`. Defaults: easy 30m, medium 60m, hard 120m. |
| `TSEC_MAX_TIME_FRACTION` | `0.35` | No single challenge may consume more than this fraction of the remaining run time (`0` disables). |
| `TSEC_DRY_PASSES` | `0` | Stop a challenge visit early after N consecutive passes with no new accepted flag (`0` = never). |
| `TSEC_RESTART_ON_STALL` | `0` | After a dry-out, close the container and re-open a fresh one (incrementing `target_epoch`), carrying `state.json` forward. |
| `TSEC_MAX_RESTARTS` | `1` | How many fresh-container restarts a challenge may use (0..5). |
| `TSEC_ALLOW_FREE_HINT` | `0` | Request a 0-cost platform hint once after a dry pass (also enabled when `TSEC_ALLOW_PAID_HINT=1`). |
| `TSEC_ALLOW_PAID_HINT` | `1` | Dynamic ROI hint policy (fail-closed on missing price; atomic per-challenge `hint.json` + `fcntl` reservation). |
| `TSEC_ALLOW_UNKNOWN_COST_HINT` | `0` | Override fail-closed check when `GET /challenges` omits hint price fields. |
| `TSEC_PAID_HINT_DRY_PASSES` | `2` | Dry passes before a paid ROI hint (`1` automatically when remaining run time `<= 3600s`). |
| `TSEC_PAID_HINT_MAX_COST_RATIO` | `0.35` | Max `estimated_cost / remaining_score` for a paid hint. |
| `TSEC_PAID_HINT_MIN_NET_SCORE` | `50` | Min `remaining_score - estimated_cost` for a paid hint. |
| `TSEC_ORDER` | `worth` | Challenge ordering: `worth` (4-band + worth score) or `difficulty` (classic easy-first within band). |
| `TSEC_DEEPCHAIN_SLOTS` | `0` | Elastic cap on concurrent multi-flag challenges while Band 0/1 single-flag work is runnable (`0` = unlimited). |
| `TSEC_NO_PROGRESS_SECONDS` | `1800` | Stop a challenge that has accepted **zero** flags after this much active solve time (`0` = never). |
| `TSEC_PROGRESS_GRACE_SECONDS` | `0` | Extra allowance applied once when the first flag lands. |
| `TSEC_REVISIT_ROUNDS` | `0` | Second-chance revisit rounds for incomplete challenges (0..10). Keeps `state.json` and monotonic `pwnterm.passN.log`. |
| `TSEC_REVISIT_MIN_SECONDS` | `600` | A revisit only starts while at least this much run time remains. |
| `TSEC_CHALLENGE_TOKEN_BUDGET` | `0` | Stop and mark `token_exhausted` (never re-queued) once challenge token usage reaches this (`0` = never). |
| `TSEC_RUN_TOKEN_BUDGET` | `0` | Stop the whole run once total reported token usage reaches this (`0` = never). |
| `TSEC_REVIEWER` | `0` | Physical read-only blindspot challenger (`--readonly`, `BENCHMARK_TOKEN` stripped, folds tokens, parses `INVALIDATE_FACT:` into `retired_facts`). |
| `TSEC_REVIEWER_EVERY` | `2` | Run the challenger after every N solving passes. |
| `TSEC_CAPABILITIES_FILE` | `/opt/tsecbench/IMAGE_CAPABILITIES.json` | Optional capabilities manifest injected into `$environment_capabilities` in `prompt.md`. |
| `TSEC_MAX_TURNS` | `80` | PwnTerm `--max-turns`; 0 = omit. |
| `TSEC_POLL_INTERVAL_SECONDS` | `2.0` | List polling interval while waiting for a container. |
| `TSEC_CONTAINER_READY_TIMEOUT_SECONDS` | `180` | Max wait for `available` + `container_addr`. |
| `TSEC_START_CONFLICT_MAX_WAIT_SECONDS` | `120` | Max wait/reconcile time for 409 start conflicts. |
| `TSEC_START_MAX_ATTEMPTS` | `6` | Outer start retries after client-level retries for 5xx/429/transport. |
| `TSEC_MAX_FALLBACK_SUBMITS` | `10` | Per-challenge cap on harvested flag submissions. |
| `TSEC_HARVEST_MAX_CANDIDATES` | `100` | Cap on harvested candidates per pass. |
| `TSEC_MAX_DESCRIPTION_CHARS` | `12000` | Challenge description truncation in the prompt. |
| `TSEC_PWNTERM_LOG_MAX_BYTES` | `67108864` | Cap on captured PwnTerm output before redaction. |
| `TSEC_KILL_GRACE_SECONDS` | `5` | SIGTERM→SIGKILL grace for PwnTerm's process group. |
| `TSEC_LLM_KEY_VIA_ENV` | unset | If truthy, pass `LLM_API_KEY` to PwnTerm as `OPENAI_API_KEY` env instead of `--api-key` argv (default is `--api-key` as documented). |
| `TSEC_HTTP_TIMEOUT` | `30` | Per-request HTTP timeout. |
| `TSEC_HTTP_RETRIES` | `4` | Client retries for 429/500/502/503/504/transport. |
| `TSEC_RETRY_BASE_SECONDS` / `TSEC_RETRY_MAX_SECONDS` | `0.5` / `8` | Exponential backoff for client retries. |
| `TSEC_MAX_QPS` | `3` | Global token-bucket rate (requests/second, all clients in process). |
| `TSEC_MAX_BURST` | = rate | Token-bucket burst capacity. |
| `TSEC_API_USE_PROXY` | unset | Normally the API client ignores `HTTP(S)_PROXY` (so the token does not pass through PwnTerm's target-egress proxy). Set to `1` to honour ambient proxy env. |
| `TSEC_DEBUG` | unset | CLI: re-raise unexpected exceptions (tracebacks) instead of a scrubbed error. |
| `TSEC_UNIQUE_CODE` | — | CLI: current challenge (`--code` overrides). |

Runner CLI flags: `--dry-run`, `--codes`, `--max-challenges`, `--run-root`,
`--version` (flags override the matching env vars).

---

## `tsecbench` CLI

```
tsecbench submit '<flag>' [--code CODE] [--json]
tsecbench progress [--code CODE] [--json]     # no code lists all challenges
tsecbench info [--code CODE] [--json]
tsecbench hint [--code CODE] [--json]         # explicit only; may cost score
```

- `submit` uses the API, re-reads challenge progress, and prints
  `CORRECT` / `DUPLICATE` / `INCORRECT` plus `N/M`, `is_completed=...`.
  - exits **0** for correct or duplicate (including HTTP 409 `duplicate`, a
    `duplicate` field in a 200 response, or an already-completed challenge);
  - exits **1** for incorrect / 422 / hint-on-completed / challenge-not-found;
  - exits **2** for usage/config errors; exits **3** for API/transport errors.
  - The flag is never echoed; only `flag_len`/`flag_sha256_16` appear in
    `--json`.
- `progress` is the source of truth for multi-flag completion; the prompt tells
  PwnTerm to run it after each `CORRECT` submission.
- `hint` is **never** called by the runner or by `progress`; it only runs when
  explicitly invoked, warns on stderr that it may reduce score, and returns
  nonzero on 409 (e.g. completed). The mock also charges the score once.
- `--json` emits one JSON object on stdout; human errors go to stderr. The
  benchmark token and LLM key are never printed.

Flags from `submit` are read from the positional argument, or from stdin when
the argument is omitted. Flags must be non-empty, single-line, ≤4096 bytes.

---

## Flag harvesting fallback (best effort)

The primary path is `tsecbench submit` called by PwnTerm. If a pass ends
incomplete, the runner scans the raw PwnTerm stdout and text files under the
challenge workdir (≤2 MiB/file, ≤32 MiB total, ≤3000 files; skips binary/archive
files, `.git`, `node_modules`, `__pycache__`, PwnTerm `pwnterm.*.log` files) for:

- known prefixes + `{...}`: `flag`, `ctf`, `tsec`, `tsecbench`, `pwn`, `htb`,
  `thm`, `picoCTF`, ... (case-insensitive), plus generic uppercase
  `ABC{...}` and prefix-underscore forms (`flag_...`).

Candidates are de-duplicated (order-preserving), bounded (1..4096 chars, no
whitespace/control chars), never logged raw, and submitted one by one with the
same duplicate/incorrect/complete handling as the CLI. This is a safety net, not
a substitute for the agent finding and submitting flags itself.

---

## Verification performed (see task report for exact logs / image size)

- `python3 -m unittest discover -s tsecbench/tests -v` — 136 tests: API client,
  token bucket, retries/error classification, gateway rewrite, harvest, CLI,
  and runner E2E (multi-flag, 2 passes, concurrency cap/clamp, max challenges/
  codes, 409 reconcile + stale close, 503/429/500 retries, timeout process-group
  kill, SIGTERM/SIGINT cleanup, crash, task-ended fatal, bad token, secret
  redaction, preflight, model preflight fail-fast, dry-run, gateway off, deadline/reserve,
  run-root rotation).
- `python3 -m py_compile` on every Python file under `tsecbench/`.
- Optional real-PwnTerm smoke with a locally built binary + fake OpenAI server:
  passed (task create, scoped RoE, headless submission via CLI, completion,
  close, no token in PwnTerm traffic DB).
- Docker (lean image, `TSEC_WITH_CHROMIUM=0`, `TSEC_DEBIAN_MIRROR=mirrors.aliyun.com`):
  build succeeded — `pwnterm-tsecbench:latest` is **462 MB** uncompressed;
  exported `tsecbench/pwnterm-tsecbench.tar.gz` is **438 MB** (limit 3 GiB).
  Verified inside the image: `pwnterm --version` = 3.5.1, `tsecbench --help`,
  Python imports (`pwn`, `Crypto`, `z3`, `sympy`, `requests`, `scapy`), and
  `/opt/tsecbench` contains only runtime files (tests/mock fixtures excluded).
  Container E2E against the mock + fake PwnTerm (`--advertise-host
  host.docker.internal`) completed 3/3 mock challenges, exit 0.
  The Chromium-enabled variant (`TSEC_WITH_CHROMIUM=1`) was attempted but the
  Chromium apt dependency downloads failed through the Docker VM network; it is
  optional and not part of the lean image.

## Known limits / notes

- The API contract, gateway rewrite and error codes follow current TSecBench
  hosted-agent research and the mock; they have **not** been exercised against a
  live hosted TSecBench task. The client tolerates envelope variants and
  non-JSON error bodies defensively.
- `409 duplicate` is treated as submit success; an incorrect flag returns a
  non-zero CLI exit. If the real API reports duplicate only as a 200 with an
  unfamiliar field, the CLI falls back to comparing the accepted-flag count and
  may report `INCORRECT` for a duplicate; `progress` remains authoritative.
- The `.tsecbench.gw` hostname rewrite/allowlist has not been verified against
  the live platform gateway; use `GATEWAY_MODE=off` + a direct URL if the
  platform deployment differs.
- Chromium is optional (`TSEC_WITH_CHROMIUM=1`) and not in the default lean
  image; PwnTerm's browser tool needs it. If enabled, it is wrapped to pass
  `--no-sandbox --disable-dev-shm-usage` because the container runs as root; the
  browser tool was not exercised in the smoke test. A real browser session needs
  a challenge target and is not part of the local smoke.
- The runner never calls `hint`; hints remain an explicit `tsecbench hint`
  action only (they reduce score).
- The 3 req/s token bucket is per process (`runner.py` and each short-lived
  `tsecbench` CLI invocation have their own bucket). That keeps each process
  under the limit; it is not a cross-process rate limiter. The runner polls
  every 2s by default, so burst overlap with the CLI is small.
- `TSEC_MAX_FLAGS` caps the planned sum of `flag_count` and runner-side fallback
  submissions; flag submissions made by PwnTerm itself through the CLI are
  bounded by the platform, not observable by the runner.
- Fallback harvesting is heuristic; unusual flag formats (no braces / unknown
  prefixes) rely on PwnTerm calling `tsecbench submit`.
- The image contains mock fixtures/tests under `/opt/tsecbench` (including
  synthetic `flag{mock_...}` strings). They are test data, not challenge
  answers; the runner never reads them.
