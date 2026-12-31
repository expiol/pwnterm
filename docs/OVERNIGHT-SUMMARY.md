# Overnight Capability Summary (2026-12-29)

This is the top-level summary of the overnight PwnTerm / PwnTerm-Eval work. The detailed
logs are:

- [CAPABILITY-IMPROVEMENTS.md](CAPABILITY-IMPROVEMENTS.md) — every trace-driven change
- [SRC-TRACE-SUMMARY.md](SRC-TRACE-SUMMARY.md) — per-target coverage and token/cache metrics
- [ARTEX-LAB-COMPARISON.md](ARTEX-LAB-COMPARISON.md) — isolated ARTEX vs PwnTerm comparison
- [REBOOT-RECOVERY.md](REBOOT-RECOVERY.md) — systemd, interrupted runs and resume

## What was tested

- An isolated local WAF lab (baseline 200, `/flag` 403, encoded `/%66lag` 200).
- ARTEX 0.7.2 deployed in an isolated lab network with the free `deepseek-flash` gateway.
- Authorized SERES SRC public-scope Web assets: `ir`, `auto`, `dcs`, `glms`,
  `idp-h5/ierp`, `selfbi:333`, `evm.dfsk/cjma/main`, plus earlier queue coverage.
- Free-gateway live eval scenarios: `basic`, `file`, `progressive`, `bola`.

No high-impact vulnerability was confirmed in the SRC batch. The medium `dcs` trust-gate
candidate and the earlier medium `selfbi` observations are intentionally not submitted as
high-impact findings. Out-of-scope CDN, API and OIDC hosts were blocked or not contacted.

## What was improved

### Offensive / WAF workflow

- Built-in `request_mutator` `waf_bypass` transforms (URL encoding, double encoding,
  path normalization, JSON unicode, case toggle).
- WAF playbook updated for managed challenge fingerprints, browser-solved JS challenges,
  TLS/JS-fingerprint replay, Accept-header soft-200s, 500 auth-failure leads and
  FineBI/FineReport product notes.
- `browser evaluate` now awaits promises; `open`/`navigate`/`new_tab` honor `timeout_ms`.
- `traffic_search` accepts bare hostnames and optional HTTP status filters.
- Candidate findings suggest matching recorded traffic, ranked by URL/path and 2xx/3xx.

### Trace / evidence

- Trace v2: prompt/cache metadata, retry/fallback/error fields, sanitized errors.
- `report_finding` accepts numeric-string CVSS/confidence and only suppresses traffic
  hints when real `TrustTarget` evidence is linked.
- `analyze_trace.py` correlates low-cache turns with prefix and tool-schema changes and
  reports message sizes/cache-read tokens, aggregate cache-read ratio, latency and cost.
- The eval runner now includes a loopback `waf` live scenario: the model must fetch the
  baseline, observe the 403, and reach `/admin` through an encoded raw path.
- Eval runner records `tool_schema_changes`; WAF loopback E2E and free-gateway live eval
  are part of the test surface.

### Runtime / operations

- `--max-turns` removed from all server run/queue scripts; sub-agent default is unlimited
  (explicit caps remain available).
- Scheduler default parallel worker pool raised to 4.
- Daemon, safety watchdog and ARTEX lab-net watcher run as systemd services with
  `Restart=always`; the daemon unit sets `HOME`/`PWNTERM_HOME`.
- `storage.UserHomeDir()` centralizes account-home fallback across storage, audit guard,
  permissions, path expansion, tmux, SSH/plugin/cloud-auth paths and Bash PATH discovery;
  no non-test code calls `os.UserHomeDir()` directly anymore.
- `pwnterm runs --status` helps find interrupted runs; `pwnterm resume` was verified on a
  real interrupted selfbi run (checkpoint_seq=147, 8 turns, 197 s, exit 0).
- `runs --status` and `finding list --status/--severity` reject unknown values instead of
  silently returning an empty table; finding severity is case-insensitive.
- Workspace `finding/task/asset list`, `task show`, `stats` and `target list` now honor
  `--json` instead of ignoring the global flag.

## Verification

- `go test ./... -count=1`: passing (one flaky Bash interrupt test was stabilized).
- `pwnterm-eval` non-live: **28 passed, 3 deselected**.
- Free-gateway live eval: `basic,file,progressive,bola` passed (v45 re-run: 111.7 s).
- Free-gateway `waf` scenario passed in 45.3 s / 6 turns with a high candidate finding
  bound to real traffic evidence.
- Combined `basic,file,progressive,bola,waf` run passed in 100.8 s.
- WAF lab E2E and the v22 traffic-hint E2E passed.

### v3.12.0 release verification

- `go test ./... -count=1`: passing; `go vet ./...`: clean;
  `golangci-lint run ./cmd/... ./internal/...`: 0 issues.
- Web UI: typecheck, **169** unit tests and production build passing.
- `pwnterm-eval` non-live on the v3.12.0 binary: **29 passed, 3 deselected**.
- Release workflow run `52740597387` (`v3.12.0`): success — test, race, lint and
  Web gates, all platform binaries, GitHub release, npm and Homebrew tap.
- Live `/remote` verification through ego-browser: Run Console context bar,
  engagement switch confirmation, session list/new/switch, run history and
  transcript viewer, run-grouped live stream, and a Web prompt round-trip
  (`run_cf41e1b9a6a5`, `run_fd680dc0842d`).
- Live CLI `--continue` on PWN-46: exit 0 and a new durable run
  (`run_6b4fe8de71d4`) in `ses_legacy_run_fe701e130c05`.
- Server migration: schema v23, 55 legacy runs backfilled into 55
  `ses_legacy_<runID>` conversations, all 58 runs linked to a session.

### v3.13.0 release verification

- `go test ./... -count=1`: passing; `go vet ./...`: clean;
  `golangci-lint run ./cmd/... ./internal/...`: 0 issues.
- Web UI: typecheck, **169** unit tests and production build passing.
- `pwnterm-eval` non-live on the v3.13.0 binary: **29 passed, 3 deselected**
  (footprint prompt ceiling aligned to the trace-driven guidance).
- Release workflow run `52874539421` (`v3.13.0`): success — test, race, lint and
  Web gates, all platform binaries, GitHub release, npm `pwnterm@3.13.0` and
  Homebrew formula.
- Trace-driven harness verification on the free gateway:
  - selfbi baseline `run_4620209071fa` (44 turns, 40 min timeout) vs
    post-fix `run_f4d08080c732` (42 turns, 19.3 min, final summary):
    prompt tokens −35.8%, output −55.2%, reasoning −60.6%, cost −51.9%,
    cache 85.2%→88.7%, tool-schema changes 2→1, evidence 2→7.
  - itsms candidate validation `run_6f3bb65d2a4a`: 10 turns / 3.2 min bounded
    pass, 4 target probes, final summary, medium **candidate** open-redirect
    finding `fnd_27122c2c8337` (evidence `evd_868f7f9a4b72`, unverified);
    OPTIONS method override ignored, `/douc` service not an open redirect.
  - Raw trace/RunEvent artifacts remain outside git; see
    [TRACE-DRIVEN-HARNESS-FIXES.md](TRACE-DRIVEN-HARNESS-FIXES.md).

### v3.14.0 release verification

- `go test ./... -count=1`: passing; `go vet ./...`: clean;
  `golangci-lint run ./cmd/... ./internal/...`: 0 issues.
- Web UI: typecheck, **169** unit tests and production build passing.
- `pwnterm-eval` non-live on the v3.14.0 binary: **29 passed, 3 deselected**.
- Release workflow run `52986471766` (`v3.14.0`): success — test, race, lint and
  Web gates, all platform binaries, GitHub release, npm `pwnterm@3.14.0` and
  Homebrew formula.
- Round-two trace verification (free gateway):
  - Workspace fresh-session memory A/B (`run_64f80dcdeb53` vs
    `run_d1e48594c4a1`): wall −62.6%, prompt tokens −48.3%, tool calls −39.2%,
    ToolSearch/load 2→1 and 29→21 tools, Bash 19→2, 5 traffic detail reads;
    recalled both prior candidates/facts/evidence and refined candidates.
  - Cross-run memory continuation (`run_3c9dc91e6c61`): 3 turns, 0 new probes,
    recalled candidate + evidence IDs; board binding fixed afterwards.
  - itsms candidate `fnd_27122c2c8337` and workspace candidates
    `fnd_64ff812cc9ba` / `fnd_f793a9bfa6cb` remain medium **candidates**
    (operator verification pending).
  - v3.14.0 read-only smoke `run_243afcc102fc`: 1 turn, 0 new probes, trace
    effective-message/thinking/omission/tail fields populated.
  - Raw artifacts remain outside git; see
    [TRACE-DRIVEN-MEMORY-V3.14.md](TRACE-DRIVEN-MEMORY-V3.14.md).

### v3.15.0 release verification

- `go test ./... -count=1`: passing; `go vet ./...`: clean;
  `golangci-lint run ./cmd/... ./internal/...`: 0 issues.
- `pwnterm-eval` non-live on the v3.15.0 binary: **29 passed, 3 deselected**;
  Web UI gate (typecheck, 169 tests, production build) passed in the release
  workflow.
- Release workflow run `53002267302` (`v3.15.0`): success — test, race, lint and
  Web gates, all platform binaries, GitHub release, npm `pwnterm@3.15.0` and
  Homebrew formula `3.15.0`.
- Live trace verification on the official v3.14.0 binary:
  - Workspace PWN-23 memory-reliant fresh session `run_e28080800d27`: 12 turns,
    13.1 min, final summary; recalled both candidates/facts, probed 9 new
    JS-derived endpoints (8/9 unique new), refined Feishu signature
    reproducibility; 16 prior `traffic_search` reads motivated bounded-review
    guidance.
  - Selfbi PWN-40 fresh session `run_d8cd05aa0876`: left the old
    `/decision/file`/`ReportServer` WAF loop for login/WebSocket/deployment
    surfaces; 15-minute external timeout with no final summary after a
    419-second single-turn gateway latency spike, motivating the visible run
    clock.
  - Official v3.14.0 read-only smoke `run_243afcc102fc` validated the
    effective-message/thinking/omission/tail trace fields.
- Official v3.15.0 read-only smoke after deployment
  (`run_f73adba1d2f8`): 1 turn, 18.1 s, zero new probes, concise summary;
  `effective_message_chars=68,748`, `thinking_chars=51,667`,
  `runtime_tail_chars=5,680`.
- Official v3.15.0 bounded live validation (`run_df5be8d063a5`, PWN-40 new
  conversation, 12-minute operator time box): 25 turns, 8.1 min, headless
  success and final summary; 38 HTTP probes, 1 prior `traffic_search`, no old
  WAF loop; new low candidate `fnd_d33625dc5e27` with 4 linked evidence.
  Run Clock became visible at the 5-minute boundary (`runtime_tail_chars`
  5,825→6,052), and the model explicitly wrapped up at "~7m18s elapsed" /
  "~8 min" and delivered the summary.
- v3.15 details and remaining work:
  [TRACE-DRIVEN-V3.15.md](TRACE-DRIVEN-V3.15.md).

## Current server state

- Release `v3.15.0` published: GitHub release, cross-platform binaries, Web UI bundle,
  npm package and Homebrew formula; server runs the official linux-amd64 asset.
- `pwnterm` binary: `3.15.0`, `sha256 07e9b2e52221f3c00c5d77ba087e3be50456cbf92af21d6d0c2c544a58584b39`; Web bundle `3.15.0`, `sha256 1613ebb138da94c32544de89f153dd6b797603f89d637561bcfd42a96a5abee2`.
- `/remote` daemon listens on `*:8787` with the original TLS certificate fingerprint.
- `pwnterm-daemon`, `pwnterm-safety-watchdog`, `pwnterm-artex-labnet`: active.
- `/remote` sessions survive daemon restarts via a persisted cookie secret;
  see [REMOTE-SESSION.md](REMOTE-SESSION.md).
- The headless daemon now exposes the server itself as a local brain node and
  Live CLI; see [LOCAL-NODE.md](LOCAL-NODE.md).
- Live CLI and terminal CLI now share the durable `RunEvent` transcript source;
  see [TRANSCRIPT-UNIFICATION.md](TRANSCRIPT-UNIFICATION.md).
- v3.12.0 adds durable Conversations (Sessions), a Run Console, run history and
  engagement/session/run navigation; see [SESSION-MODEL.md](SESSION-MODEL.md).
- v3.13.0 adds traffic-exchange detail reads, task-bound tool isolation,
  historical-reasoning omission, bounded-pass close-out/WAF timebox and
  trace-driven prompt/harness hardening; see
  [TRACE-DRIVEN-HARNESS-FIXES.md](TRACE-DRIVEN-HARNESS-FIXES.md).
- Round-two tracefix adds Engagement Memory (cross-run probe coverage, durable
  facts, last-run handoff), finding/evidence binding on the board, strong-match
  ToolSearch loading and prompt rotation/ledger hardening; see
  [TRACE-DRIVEN-MEMORY-V3.14.md](TRACE-DRIVEN-MEMORY-V3.14.md).
- v3.14.0 adds effective-token estimation (thinking omitted from estimates),
  effective/thinking/tail trace fields, bounded Situation Board output and
  durable memory-note projection on top of the engagement-memory work.
- SSH is key-only (`PasswordAuthentication no`, root `without-password`).
- `safety.log`: no new alerts; no SRC queue is auto-started.

## Suggested next work

1. Deeper authenticated/business-logic testing on a small number of high-value assets
   (credentials or disposable test accounts required).
2. A first-class browser-fetch action or same-origin API helper for TLS/JS-fingerprint
   WAFs, if it can be added without bloating the tool schema.
3. Automated resume-on-reboot for queued tasks, after deciding the safety policy for
   automatically resuming external traffic.
