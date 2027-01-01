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

### v3.16.3 release verification (published), v3.16.0 feature release

- Local gates: `go test ./... -count=1`, `go vet ./...`,
  `golangci-lint run ./cmd/... ./internal/...` and package race tests pass;
  `pwnterm-eval` non-live on the v3.16.x binary: **29 passed, 3 deselected**.
- Release chain: v3.16.0 workflow `53069161105` succeeded and was deployed, but
  post-release gate validation found the HTTP duplicate preflight skipped when
  the live host's default proxy resolver returned `ok=true`. v3.16.1 workflow
  `53072532597` failed Test/Race on a proxy-routing test that expected the now
  preflight-reused GET; v3.16.2 workflow `53107165259` failed Race on unrelated
  orchestrator scheduler timeouts; neither published assets/npm/Homebrew.
  **v3.16.3** (`9a629b0`) scales orchestrator test deadlines under `-race`,
  passed workflow `53111481487` (test, race, lint, Web UI, all binaries,
  GitHub release, npm, Homebrew) and is deployed.
- Release assets: `pwnterm-linux-amd64`
  `e421bfcc868e3c8ab4b2af428dd938ad962d7cd9d7a62cad3a92cd5f44ce4f69`;
  `pwnterm-web-ui.tar.gz`
  `a69968b5c4156790c06d93cdc1444baf8926d24914095dbb643fb39513010d8f`;
  GitHub release published `2027-01-01T08:26:36Z`; npm/Homebrew `3.16.3`.
- Live v3.15.0 concurrency wave (no `--max-turns`/token budget): 32 concurrent
  runs, 767 model requests, 40.1M prompt tokens, 82.5% cache hit, 734 HTTP
  probes, zero trace errors/retries; 30 success + 2 content_filter refusals.
  231/734 probes were exact duplicates; 137 Punish-Loc blocks/36 root 405s on
  PWN-23 and 157 405s on PWN-40 exposed the shared-WAF-pressure problem.
- v3.16.x changes: recent-duplicate GET/HEAD preflight with `force_retest`;
  `merge_findings` tool + `evidence_links` migration in `MergeFindings`;
  terminal refusal subtypes preserved instead of gate-rewritten to `partial`;
  live Shared Task WAF Pressure tail section across concurrent runs.
- Post-release v3.16.0 validation wave (14 concurrent, peak 14): 12 success +
  2 content_filter refusals, 322 requests, 79 HTTP probes, 79.7% cache;
  WAF-pressure tail signal worked live (599–601-char tail jump, 11 real runs
  cited shared block statistics), `merge_findings` consolidated PWN-43's three
  duplicate findings into one confirmed primary with 18 evidence links, and
  refused runs persisted as `refused/refused`. The v3.16.0 HTTP gate bug was
  caught by a 4-run deterministic gate test; after deploying v3.16.3 the same
  test produced only 6 new traffic rows for 16 calls (10 reused, 4
  `force_retest` fresh).
- Details and remaining work:
  [TRACE-DRIVEN-CONCURRENCY-V3.16.md](TRACE-DRIVEN-CONCURRENCY-V3.16.md).

### v3.17.0 release verification

- Feature commit `16c6af2`; release commit/tag `8d3047f`; release workflow
  `53118581876` success (test, race, lint, Web UI, all platform binaries,
  GitHub release, npm, Homebrew). GitHub release published
  `2027-01-01T09:37:58Z`; npm/Homebrew `3.17.0`; assets linux-amd64
  `7ba41e7b…4e1b`, Web bundle `f16be70c…23e`; deployed to the server with
  DB/binary backups; health/TLS/services verified.
- Live reproduction on v3.16.3: 6 concurrent PWN-25 runs, 1 content_filter
  refusal (no summary), 2 external-timeout interruptions whose cumulative
  provider time was 1,419/1,415 s of 1,500 s (single calls up to 353 s), 3
  success. Root check showed workspace/selfbi still 405 `Punish-Loc: keepper`
  >8 h after the main wave with zero traffic in the preceding hour.
- v3.17.0 changes: bounded tool-less neutral `content_filter` closeout from the
  live board/Engagement Memory snapshot with result/usage/event audit and
  deterministic fallback; persistent 24 h root-path WAF history + 456 WAF
  blocks in the shared WAF-pressure signal (cleared by a clean root baseline).
- Pre-release dev-binary live test: 3/3 content_filter runs produced closeout
  handoffs (1,416 / 2,019 / 2,152 chars; one closeout request tools=none,
  2,048 prompt / 895 output tokens) without continuing probes.
- Official v3.17.0 post-deploy validation: persistent-WAF 4/4 runs succeeded
  with turn-1 tails 6,808/7,196 chars, each sent exactly one root baseline
  (405), cited persistent 24 h history and stopped probing; PWN-25 6-run wave
  had 4 success + 2 provider-latency interruptions (up to 383.9 s in one call,
  no retries), and a 4-run short wave had 3 success + 1 timeout, with no
  content_filter re-triggered; the closeout path was live-validated on the
  pre-release dev binary with the same query code.
- Details/remaining work:
  [CONTENT-FILTER-CLOSE-OUT-V3.17.md](CONTENT-FILTER-CLOSE-OUT-V3.17.md).

### v3.18.0 release verification

- Feature commit `7aebf26`; release commit/tag `411fc38` (`v3.18.0`).
- Release workflow `53160278577`: **success** — version resolve, Test, Race,
  Lint, Web UI gates, all five platform binaries, GitHub release, npm and
  Homebrew formula. GitHub release published `2027-01-01T15:52:57Z`; npm
  `pwnterm@3.18.0` published `2027-01-01T15:57:14Z` (`latest`); Homebrew
  formula `3.18.0`; official checksums verified: `pwnterm-linux-amd64`
  `b27985b05dccc8eb0bc0a756950825fa90b55bb05e421a39174b292b22c97883`,
  `pwnterm-web-ui.tar.gz`
  `e33220be30fdc409bec2f19a2b9330f7b38cdf0c5e485d3a8de4ac04381d5a08`.
- Local gates: `go test ./... -count=1` all packages (incl. `cmd/pwnterm` E2E)
  pass; core package race tests pass; `go vet` clean; `golangci-lint` 0 issues;
  Web typecheck/169 tests/build pass; `pwnterm-eval` non-live **29 passed,
  3 deselected** on a local v3.18.0 binary.
- Server deployment: pre-deploy DB backup
  `/root/.pwnterm/backups/platform-pre-v3.18.0-20270101-165413.db` and binary
  backup `pwnterm-v3.17.0-official-7ba41e7b2f76`; official binary installed,
  Web bundle unpacked to `/root/.pwnterm/web/3.18.0` with matching
  `bundle-meta.json`; daemon restarted. Health:
  `version=3.18.0`, `webBundleVersion=3.18.0`,
  `webBundleSha256=e33220be…d5a08`, TLS fingerprint unchanged; daemon,
  safety-watchdog and artex-labnet active.
- Live dev itsms (`v3.18.0-dev`; env header/idle 90 s, stream total 120 s,
  agent retries 2): result `success` in 249.3 s, 9 turns, 10 LLM all ok/no
  retry, 10 HTTP probes, 369,618 input / 197,760 cache / 10,391 output,
  ¥0.2174, medium candidate + proof/control evidence + 2 facts + 3,439-char
  summary. Pre-fix v3.17.0 itsms attempts: 207.9/599.9/599.8 s, 0 target HTTP.
- Same-window ARTEX task 9 was a degraded slow-gateway window: timeout 784 s,
  26 LLM (24 ok/2 err; ok-only median 73.5 s, p95 165.1 s, max 196.0 s), only
  1 proxy exchange, 0/6 goals, no summary. It is not a stable ARTEX baseline;
  pre-fix task 8 remains 640 s / 66 LLM / 139 HTTP / 0 finding.
- Official v3.18.0 post-deploy validation (default timeouts, no env overrides):
  - lab smoke task `tsk_ce984a85887a` / run `run_1a83a90e674c`: success 98.7 s,
    8 turns / 9 LLM all ok, 6 HTTP probes, flag retrieved, high finding
    `fnd_5a2c16b893a4` promoted from candidate to **confirmed** by the
    deterministic `unauth-exposure` oracle; 2 evidence / 1 fact / 8 traffic
    refs; `run_finished=completed/verified`; 2,640-char summary; ¥0.1044.
  - itsms task `tsk_936152c7723b` / run `run_f9b00178a786`: result `success`
    in 565.7 s (within the 600 s external cap), 9 turns / 10 LLM all ok with no
    retry, 11 HTTP probes (10 `http_request` + 1 raw), 354,938 input /
    219,008 cache / 11,916 output / 5,369 reasoning, ¥0.1880; latency
    22.0–67.5 s (median 43.3 s, p95/max 67.5 s), all calls below the 90 s
    header/idle bounds; low open-redirect/unsafe-URL-reflection candidate
    `fnd_5f5fa6c3ef51` with 3 evidence and 1 recorded fact (one `record_fact`
    provenance error), 2,340-char Chinese summary; `run_finished=partial`.
  - workspace 在 16:09 UTC 短暂返回 200 后补了官方 v3.18.0 vs ARTEX
    task10 的 4 分钟配对：PwnTerm 的 3 次 live 探测仍全部 405，随后停止并
    交付 2,994 字总结（0 finding、1 evidence、1 fact、164.1 s）；ARTEX
    task10 在 16:11:51 之后抓到 72×200/4×405/1×456、47 次 LLM、0 finding
    但 335 s timeout（1/2 goals）。窗口内 WAF 解封时点不一致，两侧访问
    条件不对称，**本次 workspace 不可比**；16:18 UTC 复检 workspace 又
    回到 405，selfbi 仍 405。详见
    [BENCH-V318-ARTEX.md](BENCH-V318-ARTEX.md)。

## Current server state

- Release `v3.18.0` published: GitHub release, cross-platform binaries, Web UI bundle,
  npm package and Homebrew formula; server runs the official linux-amd64 asset.
- `pwnterm` binary: `3.18.0`, `sha256 b27985b05dccc8eb0bc0a756950825fa90b55bb05e421a39174b292b22c97883`; Web bundle `3.18.0`, `sha256 e33220be30fdc409bec2f19a2b9330f7b38cdf0c5e485d3a8de4ac04381d5a08`.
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
- v3.16.x adds the visible run clock, bounded prior-traffic review guidance,
  duplicate GET/HEAD preflight reuse, `merge_findings` with evidence-link
  migration, terminal refusal subtype preservation and shared live WAF-pressure
  context; see [TRACE-DRIVEN-CONCURRENCY-V3.16.md](TRACE-DRIVEN-CONCURRENCY-V3.16.md).
- v3.17.0 adds safe tool-less `content_filter` closeout handoff and persistent
  24 h root-path WAF punishment history (including 456 blocks) to the shared
  WAF-pressure context; see
  [CONTENT-FILTER-CLOSE-OUT-V3.17.md](CONTENT-FILTER-CLOSE-OUT-V3.17.md).
- v3.18.0 adds streaming provider response-header and idle timeouts (90 s
  defaults, env overrides), retryable idle interruption with parent-cancel
  precedence, separate stream/non-stream transports, 30 s provider dial
  timeout, and correct error-vs-interrupted classification when provider
  timeouts exhaust retries; see [BENCH-V318-ARTEX.md](BENCH-V318-ARTEX.md).
- SSH is key-only (`PasswordAuthentication no`, root `without-password`).
- `safety.log`: no new alerts; no SRC queue is auto-started.

## Suggested next work

1. Deeper authenticated/business-logic testing on a small number of high-value assets
   (credentials or disposable test accounts required).
2. A first-class browser-fetch action or same-origin API helper for TLS/JS-fingerprint
   WAFs, if it can be added without bloating the tool schema.
3. Automated resume-on-reboot for queued tasks, after deciding the safety policy for
   automatically resuming external traffic.
