# Changelog

All notable changes to PwnTerm are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Older releases (`1.1.6` and earlier) are documented on [GitHub Releases](https://github.com/expiol/pwnterm/releases).

## [3.19.0] - 2027-01-01

### Added

- Deterministic `open-redirect` oracle (`oracle:open-redirect:v1`): paired attack/control probes plus a random negative-control path verify that a caller-controlled marker reaches a navigation sink — `Location`/`Refresh` headers, `meta http-equiv=refresh`, or HTML/JS/JSON URL fields and navigation contexts such as `refresh_info.url`, `window.location`, `href`, `next`, `returnUrl`, form actions and callback URLs. The marker is any single-line URL-like string (absolute http(s), `javascript:`, `data:`, protocol-relative `//host/path`, relative path or same-host URL); any HTTP method with optional body/content-type is accepted; `control_url` is optional and defaults to the attack URL with query/fragment stripped. A positive verdict records oracle evidence, trusted deterministic verification and promotes the candidate finding to confirmed. The oracle never follows or dials the marker URL — only the in-scope attack/control and negative-control URLs are requested.
- New built-in `bughunt-open-redirect` playbook (priority 13, original MIT) auto-loads for open-redirect / SSO / OIDC / callback / state / refresh_info / returnUrl / URL-reflection intents. It teaches structured token decode→field enumeration→single-variable mutation→sink differential with no-parameter/benign/attacker three-sample controls, distinguishes automatic navigation from clickable refresh/link injection, maps OAuth/OIDC flow impact, and encourages recording the candidate and running the oracle early before broad sweeps.
- `run_oracle` schema/description and ToolSearch keywords now expose `open-redirect`; `report_finding` candidate next-step guidance includes the open-redirect oracle parameters (`url`=crafted attack URL, `control_url`=benign same-endpoint URL, `marker`=attacker-controlled target) when the finding context is redirect/URL-reflection related.
- Tests: verify unit tests for Location-header positive + trusted receipt/platform validation, HTML `refresh_info.url` sink positive, plain error echo insufficient, control-also-reflects insufficient, loose marker/method/control validation; tools E2E tests for HTML sink candidate→confirmed with exactly 3 in-scope dials, out-of-scope `Location` observed without dialing the marker host, and plain echo staying candidate; playbook routing/priority/trigger tests.

### Changed

- This round adds offensive capability and observation only: no new stop/WAF/rate-limit/budget/approval restrictions and no change to existing scope/RoE enforcement. All marker/method/encoding/sink choices remain model-driven; the oracle is a trusted verification option, not a required path.
- ARTEX trace review errata recorded in [docs/BENCH-V318-ARTEX.md](docs/BENCH-V318-ARTEX.md): the lab `/%66lag` was reused from a cross-task ARTEX asset, its 2,796 404s happened mostly after the flag was already retrieved, ARTEX itsms task9 read old task8 traffic, and workspace task10's 72×200 were SPA fallback/static resources with zero requests to the 85 JS-derived URL templates. Full capability analysis: [docs/ARTEX-CYBER-CAPABILITY-V3.19.md](docs/ARTEX-CYBER-CAPABILITY-V3.19.md).

### Verification

- Local gates: `go test ./... -count=1` all packages pass; `go test -race` on verify/tools/platform oracle and playbook tests passes; `go vet` clean; `golangci-lint` 0 issues; Web UI typecheck/169 tests/build pass.
- Live E2E with dev `3.19.0-dev` on itsms (task `tsk_5e8dc954cb99`, run `run_b35d3ff191e5`, env header/idle 90 s, stream total 120 s, agent retries 2): `bughunt-open-redirect` auto-loaded (`active_skills`), model decoded unsigned Base64-JSON `state`, compared no-param/benign/attacker samples, recorded proof+controls, reported candidate `fnd_436da656db68` (medium click-triggered open redirect via `refresh_info.url`), called `run_oracle{"oracle":"open-redirect","url":...,"control_url":...,"marker":"https://attacker.invalid/r-7f3a91"}`, received verdict `vulnerable` (all assertions passing), and the finding was promoted to **confirmed** via `ver_c3b5ef966b2b` / `oracle:open-redirect:v1`; result `success` in **314.1 s**, 12 turns, 13 LLM all ok/0 retry, 8 HTTP probes, 23 tool calls, 627,257 input / 339,712 cache (54.2%) / 10,466 output / 3,380 reasoning, ¥0.3362; `run_finished=completed/verified`; evidence `evd_e24f074cfcf6` + controls `evd_63af1c57711a`/`evd_7ddc21bd7c81`; facts `nod_18569e46256a`/`nod_9dc88763023a`/`nod_36c176a327e2`; summary 3,985 chars.
- E2E after the v3.18.0 timeout fix (for comparison): dev itsms 249.3 s success/candidate; official itsms #1 565.7 s success/low candidate; official lab 98.7 s success with high candidate promoted by `unauth-exposure` oracle; official itsms #2 (task `tsk_ed7405c66ca2`, run `run_29fcf7c4fafa`) was externally interrupted at 599.7 s after the new 90 s response-header timeout fired (`http2: timeout awaiting response headers`), an agent retry started, and the next streamed response consumed the remaining budget — confirming the header timeout works live while documenting the residual late-slow-generation/run-timebox risk.

## [3.18.0] - 2027-01-01

### Added

- Streaming provider timeouts: a response-header timeout (default **90 s**) and a per-read stream idle timeout (default **90 s**). Both are configurable with `PWNTERM_RESPONSE_HEADER_TIMEOUT` / `PWNTERM_STREAM_IDLE_TIMEOUT`; `PWNTERM_API_TIMEOUT` (non-streaming total, default 60 s) and `PWNTERM_STREAM_TIMEOUT` (streaming total, default 10 min) remain available. A stalled stream now fails with `ErrStreamInterrupted` + `ErrStreamIdleTimeout` and is classified retryable/fallback-eligible; run-context cancellation takes precedence over the idle timer and is never treated as a retryable timeout.
- Explicit retry/fallback classification for stream interruptions; OpenAI and Anthropic truncated-stream errors wrap `ErrStreamInterrupted`; `internal/api` re-exports `ErrStreamIdleTimeout`.
- Provider connection hardening: 30 s dial timeout (including the egress-gateway dial), separate stream/non-stream transports cloned from `http.DefaultTransport` (with a safe fallback when `DefaultTransport` is replaced), and tests for response-header timeout, idle timeout, idle timer reset on data, partial-stream no-replay, parent cancellation, truncated Anthropic streams, and engine timeout classification.

### Changed

- The response-header bound applies only to the streaming transport. Non-streaming calls remain bounded by `PWNTERM_API_TIMEOUT` and are not silently capped at the streaming header timeout.
- Provider timeout exhaustion is no longer reported as an interrupted run: the query engine now treats only run-context cancellation, operator abort, or `context.Canceled` as interruption; exhausted header/overall timeouts emit a normal `error` result with trace `error_type=timeout`.
- `PWNTERM_NO_RETRY` now also clears provider-level retries. Defaults are unchanged: provider HTTP retries `0`, agent retries `3`, streaming total `10m`, non-streaming total `60s`.

### Fixed

- A gateway that accepted the streaming connection but stalled for 324–599.9 s could consume an entire 8-minute SRC run with zero tools and zero target HTTP. Streaming calls now fail at the 90 s header/idle bound, are surfaced as retryable errors, and let the existing agent retry/fallback logic recover or terminate promptly.
- Provider timeout exhaustion was misclassified as `interrupted` on Go 1.26 because `http.Client.Timeout` / `ResponseHeaderTimeout` errors satisfy `errors.Is(err, context.DeadlineExceeded)`.

### Verification

- Local gates: `go test ./... -count=1` passed across all packages including `cmd/pwnterm` E2E; `go test -race ./internal/api ./internal/services/api ./internal/query ./internal/settings -count=1` passed; `go vet ./cmd/... ./internal/...` clean; `golangci-lint` 0 issues; Web UI typecheck, **169** unit tests and production build passing.
- Live dev binary `3.18.0-dev` on itsms (cold task `tsk_0510b2cd8e50`, same brief/ROE, env header/idle 90 s, stream total 120 s, agent retries 2): result `success` in **249.3 s**, 9 turns, 10 LLM calls all ok with no retry, **10 HTTP probes** (6 `http_request` + 4 `raw_http_request`), 369,618 input / 197,760 cache (53.5%) / 10,391 output / 5,752 reasoning tokens, ¥0.2174; medium **candidate** finding `fnd_8c8b98bc0a55` (open redirect via unsigned OIDC state reflected into the gateway error page `refresh_info.url`) with proof + control evidence `evd_35dfc1899c4f` / `evd_3a1fc7d0ab66`, facts `nod_64597b605b0c` / `nod_087727f6e7c9`, and a 3,439-char summary; the `run_finished` event is `partial` while the CLI result is `success` (final summary cites time-box convergence and WAF pressure). Pre-fix v3.17.0 itsms attempts took 207.9 s / 599.9 s / 599.8 s with **0 target HTTP**.
- Same-window paired ARTEX task 9: `timeout`, wall 784 s, 26 LLM records (24 ok / 2 error; median 76.9 s, p95 159.1 s, max 196.0 s), 1 proxy exchange, 0 finding; the pre-fix ARTEX task 8 baseline was 640 s / 66 LLM / 139 HTTP / 0 finding. Full data, caveats and the ARTEX latency volatility are recorded in [docs/BENCH-V318-ARTEX.md](docs/BENCH-V318-ARTEX.md).

## [3.17.0] - 2027-01-01

### Added

- Safe `content_filter` closeout: when the provider stops a turn with `content_filter` and refusal recovery is enabled, the engine makes at most one tool-less, neutral handoff request built only from the live Situation Board / Engagement Memory snapshot. It never resumes testing or emits payloads; the final `refused` result carries the handoff summary, normal usage/cost/trace are recorded, and the closeout assistant message is recorded for last-run handoff. If the snapshot is empty or the closeout is filtered/fails, a deterministic fallback notice is returned instead of an empty result.
- Persistent 24 h root-path WAF punishment history in the Shared Task WAF Pressure signal. When the latest usable root response is still a WAF block and no clean root baseline followed, the context shows the likely persistent egress-IP ban even after the 10-minute pressure window goes quiet; a clean root response clears it. Custom 456 WAF blocks are counted alongside 403/405/429.
- Tests for content_filter closeout (minimal fresh context, no tools, no leaked attack transcript, usage/event audit, fallback without retry loop) and persistent WAF history/render.

### Changed

- Shared WAF pressure counts and guidance now include 456 custom WAF blocks; quiet recent traffic no longer hides a long-lived full-site punishment recorded in the last 24 h.

### Verification

- Live pre-release dev binary on PWN-25 (`devcf-itsms-05-upload`): provider `content_filter` at turn 6 / 62.4 s; closeout request had `tools=none`, one user message, 2,048 prompt / 895 output tokens; result `refused` with a 2,033-char handoff citing `fnd_27122c2c8337`, evidence IDs and next steps; events `refusal`, `refusal_closeout`, `refusal_closeout_result`; no further probes.
- Live target check before release: workspace and selfbi roots still returned Tengine `405 Punish-Loc: keepper` more than 8 h after the main wave, so the 10-minute window alone was insufficient; persistent history covers this quiet-ban case.
- Local gates: full Go tests, `go vet`, `golangci-lint`, and package race tests pass.

## [3.16.3] - 2027-01-01

### Fixed

- Race-test stability (test-only): orchestrator scheduler tests now scale their outer test deadlines 3× when built with the race detector (and the verifier polling helper gets the same headroom). v3.16.2 release attempts hit 10–15 s timeouts in two different scheduler tests under race/CI load; the product code is unchanged from v3.16.2. v3.16.3 is the published build.

## [3.16.2] - 2027-01-01

### Fixed

- Release gate only: updated `TestProxyProfileNoOverrideKeepsGlobalRoute` to use `force_retest=true` on its final identical GET after the v3.16.1 gate fix made the duplicate preflight run with default/global proxy routes. The v3.16.1 tag failed Test/Race gates on this pre-existing test expectation before any binary, GitHub release, npm package or Homebrew formula was published; v3.16.2 is the first published build containing the v3.16.1 duplicate-preflight fix.

## [3.16.1] - 2027-01-01

### Fixed

- Duplicate GET/HEAD preflight was skipped whenever the CLI host installed a proxy-route resolver that returned the default/global route with `ok=true` (`haveProxyRoute=true`), which is the normal live-server configuration. The condition now keys only on the resolved route being default and on explicit proxy args, so the preflight runs in production. Added a regression test with a default-route resolver that mirrors the live host and verifies reuse plus `force_retest`.
- Live v3.16.0 duplicate-gate validation caught this: four concurrent lab runs each re-sent their repeated `/%66lag` GET (12/12 calls returned new traffic IDs). Unit tests without a resolver had passed. v3.16.1 is the patched release; the v3.16.0 gate behavior is superseded.

## [3.16.0] - 2027-01-01

### Added

- Duplicate-probe preflight for `http_request` and `raw_http_request`: an identical unauthenticated GET/HEAD already captured on the same task within 5 minutes is reused instead of re-sent when the request has no caller-supplied headers, body, mutator, proxy, redirect-following or raw-path override. The tool returns the recorded status/headers/body plus the existing `traffic_id`; `force_retest=true` explicitly bypasses the preflight for state-change retests.
- `merge_findings` platform tool: consolidate same-task duplicate findings by ID. Duplicates become `status=duplicate` with `merged_into=primary`; evidence (legacy `finding_id` and modern `evidence_links`) moves to the primary; cross-task merges, terminal findings and merging a confirmed finding into a candidate primary are rejected. Reported duplicate hints now point agents at ToolSearch + `merge_findings`.
- Live "Shared Task WAF Pressure" tail section: aggregates the task's last 10 minutes of HTTP outcomes across concurrent runs and warns when WAF punishment headers, root-path blocks or a 60%+ 403/405/429 block storm is present, so parallel runs pause low-value probes instead of burning time in an IP-wide penalty window.
- Tests for duplicate GET/HEAD reuse + force retest + header/redacted-URL safety, raw HTTP reuse, finding merge evidence-link migration, merge-tool guards, terminal run subtype persistence, WAF pressure aggregation/rendering, and updated tool inventory.

### Changed

- `MergeFindings` now reparents and deduplicates modern `evidence_links` rows (and refreshes affected evidence documents) instead of only the legacy `evidence.finding_id` column.
- Terminal non-error result subtypes (`refused`, `blocked`, `needs_operator`, `interrupted`) are mapped to their run statuses before the goal gate runs; run history no longer rewrites a provider content-filter refusal to plain `partial`.

### Fixed

- Duplicate findings created by concurrent agents no longer lose their proof links when merged; lab concurrency produced three findings for the same `/{percent-encoded}flag` exchange before this fix.
- Persisted refusal subtype now matches the headless result, preserving refusal analytics under an unverified goal gate.

### Verification

- Local v3.16.0 gates: `go test ./... -count=1`, `go vet ./...`, `golangci-lint run ./cmd/... ./internal/...`, and `go test -race ./internal/cli ./internal/platform ./internal/tools ./internal/query` all pass; `pwnterm-eval` non-live suite passes on the v3.16.0 binary.
- Live v3.15.0 concurrency wave (no `--max-turns` or token budget): 32 concurrent runs (24 real SRC + 4 lab + 4 local smoke), peak 32 run/API concurrency, 767 model requests, 40.1M prompt tokens, 82.5% cache hit, 734 HTTP probes, 0 trace errors/retries, 30 success + 2 provider `content_filter` refusals.
- Trace evidence for the changes: 231/734 new traffic rows were exact duplicates (158 unauthenticated GET/HEAD repeats fell inside a 300 s window); PWN-23 logged 137 `Punish-Loc` WAF blocks and 36 root-path 405s, PWN-40 logged 157 405s across the wave; context reached 145,978 prompt tokens without overflow or compaction (DeepSeek 1M window), and 24/32 runs explicitly used the Run Clock/time box to converge.

## [3.15.0] - 2026-12-31

### Added

- Visible run clock tail notice after five minutes (`[RUN CLOCK: XmYYs elapsed ...]`): no harness deadline or turn cap is added; the model gets wall-clock awareness so it can honor an operator-stated pass window and deliver a summary before an external timeout.

### Changed

- Engagement Memory guidance now warns not to drain every prior traffic record: open `traffic_search(traffic_id=...)` only for finding/evidence-linked IDs or a specific unresolved lead, and start new probes earlier.

### Verification

- Live v3.14.0 trace verification: workspace PWN-23 fresh session `run_e28080800d27` (13 requests, 13.1 min) recorded 9 new JS-derived endpoints, 9/9 HTTP probes new except one control, recalled both prior candidates/facts, refined the Feishu signature reproducibility, and delivered a final summary; it made 16 prior `traffic_search` reads, motivating the guidance above.
- Selfbi PWN-40 `run_d8cd05aa0876` pivoted away from the old `/decision/file`/`ReportServer` WAF loop to new login/websocket/deployment surfaces (2 new HTTP probes, 11 local Bash analysis calls); the run was interrupted at the 15-minute external limit after a single 419-second gateway latency spike, with no final summary — motivating the visible run clock.
- Existing v3.14.0 smoke `run_243afcc102fc` validated effective-message/thinking/omission/tail trace fields and one-turn zero-probe wrap-up.

## [3.14.0] - 2026-12-31

### Added

- Engagement Memory tail section: prior/current-run HTTP probe ledger (method+host+path counts, status mix, latest traffic ID, repeat signal), durable NodeFact projection, and last-run final-summary handoff extracted from durable `assistant_message` events.
- Engagement Memory now also projects active durable memory notes/constraints (kind, importance, refs) as historical hints, not evidence.
- Situation Board findings now carry finding IDs, status and bound/control evidence IDs; evidence lines identify `finding=...` vs `task-wide/unbound`.
- New tests for coverage memory, handoff/facts projection, board evidence binding, strong-match ToolSearch and settings skill trigger false positives.

### Changed

- ToolSearch loads only strong name/alias matches instead of padding `max_results` with weakly related tools (legacy fallback retained when no strong match exists); catalog names hypothesis, fact and finding tools explicitly.
- Prompt: one initial 4–6-tool ToolSearch with default max_results; WAF rotation by mechanism-family outcomes (no request_mutator/Skill-reference advertising that had zero calls); depth-over-coverage clarified for consistently blocked endpoints; World Graph/record_fact/record_evidence are the durable ledger while TodoWrite is scheduling-only; hypothesis wording is conditional on loaded tools.
- `pwnterm-settings` no longer auto-loads for bare "proxy" mentions in SSO/web-assessment prompts; explicit proxy/runtime phrases still trigger it.
- Token estimation excludes historical assistant thinking when the provider strips it (DeepSeek history-reasoning omission), so `token_scale`, trailing message estimates and compaction/context decisions use effective prompt content; calibration keys distinguish the mode.
- Trace requests now expose `thinking_chars`, `effective_message_chars`, `history_reasoning_omitted` and `runtime_tail_chars` for context/cache attribution.
- Situation Board caps total output (6000 runes) and truncates oversized goal/scope/dead-end/finding lines.

### Fixed

- Fresh sessions under an engagement inherit prior findings/evidence/facts/probe coverage and last-run summary via tail context, without replaying the whole transcript.
- Memory continuation over-reporting of task-wide evidence as finding-bound proofs is mitigated by explicit per-finding binding labels.

See [docs/TRACE-DRIVEN-MEMORY-V3.14.md](docs/TRACE-DRIVEN-MEMORY-V3.14.md).

## [3.13.0] - 2026-12-30

### Added

- `traffic_search` detail mode (`traffic_id`, `part`, `offset`, `max_chars`) to reread one recorded exchange's headers and request/response bodies, hydrate cold blobs, page through large bodies and bind the traffic id as evidence.
- ToolSearch now reports already-loaded strong matches separately from newly loaded tools.
- Trace-driven prompt rules: bounded-pass close-out with no-finding summaries, WAF rule-isolation timebox plus `request_mutator` `waf_bypass` / tradecraft WAF reference guidance, proof ledger/evidence timing, read-only batching, and Skill switching.

### Changed

- DeepSeek thinking endpoints stop replaying historical chain-of-thought by default; historical tool-call turns keep an empty `reasoning_content` protocol field. `PWNTERM_REPLAY_HISTORY_REASONING=1` restores the old behavior.
- Reasoning-only `max_tokens` truncation now prompts for an immediate tool action or concise final answer instead of "continue where you left off".
- Bash/prompt/situation-board wording now states that HTTPS CONNECT/SOCKS tunnels are scope-checked but not captured in task traffic; evidence-bearing probes should use the native HTTP tools.
- Task-bound tool isolation tightened for traffic search, identity upsert, replay matrix baselines and cold artifact slices.
- Runtime CLI errors no longer print the full Cobra usage block; flag parsing errors still do.
- Prompt footprint gates raised for the trace-driven rules (base 9000→10800; eval/recon system 11500→13500); tool-count/schema gates unchanged.

### Fixed

- Recorded traffic bodies can be read without re-sending probes; hidden `task_id` overrides cannot escape the bound engagement; cross-engagement traffic baselines and artifacts are rejected.
- `analyze_trace.py` treats missing cache metrics on full misses as 0% and reports reasoning token ratios.

See [docs/TRACE-DRIVEN-HARNESS-FIXES.md](docs/TRACE-DRIVEN-HARNESS-FIXES.md) for baseline/post-fix trace evidence.

## [3.12.0] - 2026-12-30

### Added

- Durable **Conversation (Session)** model: `conversations` table, `runs.session_id`/`runtime_id`, migration and legacy backfill. An Engagement (Task/PWN-N) can now own multiple conversations; Runs belong to a conversation; Engagements remain the sole authorization/evidence boundary.
- CLI session lifecycle: `--session <id>`, `--continue`, `--fork`, `/sessions`, `/session open|new|rename|fork`, `/new`, and `/engagement` (with `/task` compatibility). Task switching preserves the old conversation and opens the target engagement's latest/new conversation instead of destroying context.
- Web **Run Console** (formerly Live CLI) with a page-level context bar for Engagement / Session / current Run, searchable task switching with confirmation, session list/new/rename, run history/transcript viewer, run-grouped live stream, explicit runtime selection for dispatch, and deep links for runtime/task/session/run.
- Banner/prompt now show engagement, session and run; unbound sessions display `unscoped, no RoE` instead of `scope auto`.
- TUI/REPL/headless/print run finalization is unified, and interactive `/resume` folds RunEvent history.

### Changed

- Web terminology: Live CLI → Run Console, Fleet → Runtimes; Issue “CLI” tab → “Runs”; “Run on CLI” → “Dispatch run” with explicit runtime selection and side-effect confirmation.
- `--session-continuous` is deprecated; conversations are preserved across engagement switches by default and the flag maps to fork semantics.
- `/task use` and `/engagement use` no longer unconditionally reset the query engine; only a real conversation switch resets context and seeds the target conversation's RunEvent surface.

### Fixed

- Switching engagement no longer silently destroys the current chat; old conversations and their RunEvent history remain available.
- CLI TUI/REPL turns no longer leave runs stuck in `running`; resume in interactive mode restores the folded surface.
- Legacy runs without a session are backfilled into `ses_legacy_<runID>` conversations without modifying evidence provenance.

## [3.11.2] - 2026-12-30

### Changed

- Unified the Web `/remote` Live CLI transcript with the durable CLI `RunEvent` log. `LiveTurnEntry` is now a display projection of `RunEvent` history, not a separate persistent format; the in-memory `LiveTranscriptBuffer` is a live tail that hydrates from recent run events on daemon restart.
- Added `pwnterm runs show <run-id>` to render one run's transcript from the same `RunEvent` projection used by the Web CLI.

### Fixed

- Headless Live CLI turns now create/finalize a durable run and clear the active run afterward, so they no longer leave `runs.status=running` after the assistant finishes.
- After a daemon restart, the local Live CLI transcript is rebuilt from recent `RunEvent` logs, so page refresh/restart no longer loses the server's own CLI history.

## [3.11.1] - 2026-12-30

### Fixed

- `/remote` session cookies now use sliding renewal: a valid session with less than 3 hours remaining is reissued for another 12 hours on an authenticated request, so active operators are not logged out at the fixed expiry mark while idle sessions still expire.
- The daemon now persists its 32-byte session-signing secret at `~/.pwnterm/cookie-secret.hex` (mode 0600) by default, so `ap_session` cookies survive full service restarts and updates even without a server-specific `PWNTERM_COOKIE_SECRET_HEX` environment variable. `PWNTERM_COOKIE_SECRET_HEX` still takes precedence when explicitly set.
- The `/remote` login form now says it accepts both `ap_...` and legacy 64-character hex daemon tokens, matching the token file format used by older installs.
- Headless `pwnterm daemon` now wires its own initialized CLI as the local LiveController, so the server itself appears as a `local` brain node in Fleet and its Live CLI can run prompts without enrolling another machine.

## [3.11.0] - 2026-12-30

### Added

- **Evidence-Carrying Harness P0 hardening**: fail-closed target-gate and RoE read errors; nonce-tagged target-output fencing across HTTP/raw/browser/session/MCP/C2/Bash; resume manifest for loaded tools, skills, compaction and token calibration; shared explicit ARTEX-style task/intent token, turn and cost budgets with forced stop/wrap-up; task-isolated sessions by default (`--session-continuous` opt-in); and an `off|auto|required` OS sandbox for core Bash (default `auto` when a backend is available). See [docs/P0-HARNESS-HARDENING.md](docs/P0-HARNESS-HARDENING.md).
- **Evidence sufficiency**: `report_finding` accepts `claim_type`, verbatim `quote`, `control_request` and `control_evidence_ids`; quotes are verified against bound evidence; high/critical authz/authn findings require a quote plus bound control evidence; claim-typed high/critical findings are not verified with trusted contradictory evidence; `proofLevel`/`quoteVerified`/`controlVerified` are exposed; reports store an evidence fingerprint and are marked stale when findings/evidence/verifications change. See [docs/P1-EVIDENCE-SUFFICIENCY.md](docs/P1-EVIDENCE-SUFFICIENCY.md).
- `pwnterm finding audit --task <id>` summarizes proof levels and quote/control coverage for evidence-quality review.
- `pwnterm proof replay --clean-room` performs a read-only claim-blind replay in a fresh process, withholds finding/evidence/verification identifiers, and refuses `--record`; the existing `--record` path remains the operator retester primitive.
- Operator-only `pwnterm finding override-contradiction <id> --reason ...` can explicitly override a trusted contradiction on high/critical claim-typed findings; the override is stored with operator/reason/timestamp and surfaced in verification truth.
- Operator-only `pwnterm finding adjudicate <id> --verdict ... --reason ...` records TP/TP-extra/weak/debatable/FP/unsupported adjudication; `finding audit` now reports ESR and UBQ alongside proof-level coverage.
- `pwnterm finding retest <id>` re-exports a verified finding's latest proof capsule, replays it through the scope/RoE gateway, and records AddRetest plus redacted replay traffic without promoting evidence/verification.
- `finding audit` now reports token/cost-to-verified metrics from top-level runs, alongside ESR/UBQ and proof-level coverage.
- All high/critical findings with an explicit `claim_type` now require a verbatim quote (deterministic-oracle verification is exempt); `PWNTERM_SCHEDULER_VERIFIER=1` enables an opt-in independent read-only verifier run with a restricted toolset.
- Task lifecycle prompt now covers round acceptance, quantitative acceptance, scoped negative results, duplicate suppression, depth over coverage, serial dependency chains and measured report handoff; planner/worker/sub-agent role prompts carry the same management discipline.
- `GET /api/v1/exploration?task_id=...`, `GET /api/v1/tasks/<ref>/exploration` and `pwnterm task exploration <ref>` expose the read-only exploration projection.
- The topology page adds an "Exploration graph" lens with layered layout, search, kind filters, relation legend, spotlight, node/edge inspector, evidence packets and asset/finding references; the existing attack topology remains the default.
- The issue activity tab now shows a compact task pulse (coverage, hypothesis/finding counts, pending approvals and jump links); the issue drawer and attack-tree tab link directly to the task's exploration graph.
- Finding detail can open the exploration lens focused on one finding, with "hide excluded" and "current finding lineage" filters.
- `propose_hypothesis` now rejects exact duplicates of active hypotheses with an actionable existing-ID message; the task detail API exposes derived hypothesis readiness/blockers/dependsOn and a read-only `goalGate`.
- The task drawer now shows acceptance criteria, goal-gate blockers, ready/blocked hypotheses and top untested assets.

### Fixed

- `run_oracle` URL binding now decodes percent-encoded RFC 3986 unreserved characters before path normalization, so a WAF-bypass finding on `/%66lag` can be verified against its literal `/flag` control without relaxing `%2F`/reserved-path semantics.
- `unauth-exposure` accepts `flag` as a literal sensitive JSON marker for CTF/lab flag retrieval, in addition to password/hash/secret/token/email and the existing markers.
- Candidate `report_finding` output now names the next verification step: bind real traffic evidence first, then run a deterministic oracle or operator verification; it also lists missing quote/control evidence for high/critical authz/authn claims.
- A positive deterministic oracle now links its new evidence to criteria already bound to the finding's supporting evidence and promotes partial/unmet criteria to verified, so GoalGate can open instead of staying blocked after the finding is verified.
- `goal_met` and run finalization now honor `EvaluateGoalGate` even when a task has zero criteria: without trusted-verified evidence the run is `partial` and `goal_met` is refused; with trusted-verified evidence it still completes as `verified`.
- `manage_criteria action=set_objective` preflights all criteria before writing, preventing a rejected criterion from leaving a partial objective/criteria update behind.
- A `completed`/`in_review` milestone comment now warns when it did not generate a report or move the board, and points to `configure_engagement action=report` or an explicit `board_status`.
- Agent-facing `configure_engagement board_status=done` is now blocked by GoalGate while required criteria or trusted evidence are missing, closing the direct board-done bypass seen in a live lab trace.

## [3.10.0] - 2026-12-30

### Added

- **WAF-aware offensive workflow**:
  - `request_mutator` now includes a built-in `waf_bypass` recipe with `url_encode`, `double_url_encode`, `path_normalize`, `json_unicode` and `case_toggle` transforms over `path`/`query`/`body`/`all`.
  - Bughunt playbooks and the `pwnterm-tradecraft` WAF reference treat WAFs as filters rather than stop signals: managed-challenge fingerprints (Aliyun/Tengine), JS-challenge solving in a real browser, TLS/JS fingerprint replay, `Accept: text/html` 200 error-page caution, 500 auth-handler differentials, and FineBI/FineReport product notes.
- **Trace v2 and evidence workflow**:
  - Trace v2 adds prompt/cache/retry/fallback/error metadata and sanitized errors.
  - `traffic_search` accepts bare hostnames with ports and an optional HTTP `status` filter.
  - Candidate findings without trusted evidence receive relevance-ranked traffic hints pointing at `record_evidence traffic_id=...`; model-authored evidence alone no longer suppresses the hint.
  - `report_finding` accepts numeric-string CVSS and confidence values.
- **Browser automation**:
  - `browser evaluate` awaits promises by default, so async `fetch(...)` returns its resolved value.
  - `browser` `open`/`navigate`/`new_tab` honor `timeout_ms` (default 45s, max 180s).
- **Recovery and operations**:
  - `pwnterm runs --status` filters durable runs by lifecycle status and rejects unknown values.
  - Account-home resolution is centralized in `storage.UserHomeDir()`; when `HOME` is unset, storage, audit guards, permission checks, path expansion, tmux sockets, SSH binary cache, CLI sensitive-resource detection, plugin/Sliver paths, proxy profiles, remote-hub SSH keys and AWS/Vertex credentials fall back to the OS account home.
  - Added reboot and interrupted-run recovery guidance, including verified `pwnterm resume` from a durable checkpoint.
- **Evaluation and runtime**:
  - Sub-agent max turns default to unlimited; the scheduler default parallel worker pool is raised to 4.
  - The eval runner adds a loopback `waf` live scenario (baseline 200 → `/admin` 403 → `/%61dmin` 200 → flag) and a five-scenario free-gateway live run.
  - The trace analyzer reports aggregate cache-read ratio, latency min/median/max and cost; eval trace summaries record tool-schema changes.
- **CLI automation**:
  - `finding list`, `task list`, `asset list`, `task show`, `stats` and `target list` honor `--json`; empty arrays serialize as `[]`.
  - `finding list --status/--severity` and `runs --status` validate values; finding severity is case-insensitive.

### Fixed

- RoE command-target extraction is quote-aware, restricted to network tools, and ignores header URLs, loop filenames, user-agent versions and shell-variable suffixes, avoiding false out-of-scope kills.
- `browser evaluate` no longer returns an empty object for async fetch, and slow/blackholed navigation respects caller timeouts.
- HOME-unset path and credential helpers no longer resolve to relative or empty locations.
- Global `--json` is no longer silently ignored by workspace list/show/stats commands.

## [3.9.2] - 2026-12-29

### Added & Improved

- **Full Run-Tree Trajectory Recording & Eval Observability (P0)**:
  - **Durable Sub-Agent & DAG Scheduler Run Trees**: Delegated `Agent` sub-agents and autonomous Hypothesis DAG passes (`planner`, `challenger`, `worker`) now create linked durable `runs` rows (`parent_run_id`) and persist complete append-only `run_<id>.events.jsonl` trajectories (including reasoning/thinking blocks, tool calls/results, checkpoints, cold raw-output artifacts, and terminal `run_finished` summaries) with strict cross-task rollout and taint-signal isolation.
  - **Mid-Run Unbound-to-Bound Rollout Adoption**: Runs starting unbound at Turn 0 automatically adopt their `runs.task_id` and migrate `GlobalRunsDir()` JSONL rollouts into `engagements/<PWN-N>/sessions/` on `configure_engagement` (`Store.BindRunToTask`), while keeping `Store.LatestRun` pinned to `main` session runs first for `--resume` and closing/re-allocating runs cleanly across task switches.
  - **Tree Token Usage & Cost Roll-Up**: Sub-agent token usage, prompt-cache hits, API latency, and USD/CNY spend now fold thread-safely into parent `QueryEngine` totals and headless `--json` `ResultMessage` (`usage` / `total_cost_usd` plus `own_usage`, `children_usage`, `own_cost_usd`, `children_cost_usd`, `child_runs`, and `run_id`).
  - **Correlated `TraceEvent` & Structured `RunEvent.DecisionContext`**: `PWNTERM_TRACE_FILE` request/response pairs now stamp `trace_call_id`, `run_id`, `parent_run_id`, `session_id`, `task_id`, `agent_role`, `hypothesis_id`, `turn_index`, `active_skills`, `sticky_skill`, `cache_hit_rate`, `cost_usd`, and `tool_use_names`; `RunEvent.DecisionContext` records per-turn model/cache/skill provenance and per-tool truncation byte ratios, `ToolSearch` unlocked tools/misses, explicit `Skill` loads, and skipped/denied tool classifications while preserving 1:1 `tool_result` pairing for `FoldSurface` crash recovery.

## [3.9.1] - 2026-12-28

### Changed & Fixed

- **`/remote` Web UI & Daemon live update check**:
  - Replaced the duplicate bottom-left sidebar language switcher with a live **检查更新 / Updates** action button (keeping the single language switcher in the top-right header across desktop and mobile viewports), un-dismissing the topbar one-click update chip whenever a newer release is found.
  - Added serialized `?force=1` live update probing on `GET /api/v1/update` (`updateCheckMu` burst coalescing + post-completion cooldown + WebSocket `update_status` broadcast) while preserving fail-closed egress proxy and kill-switch isolation.

## [3.9.0] - 2026-12-28

### Added

- **Two-layer default Operational Tradecraft & OPSEC (`pwnterm-tradecraft`) and Target Cleanup Ledger**:
  - **Layer 1 task-bound red-lines** (`internal/prompt/prompt.go`, `subagent.go`, `situation.go`): zero-idle-cost engagement guardrails active across the main session, delegated sub-agents, and parallel DAG workers — enforcing passive WAF/CDN/rate-limit sensing first, progressive port discovery (never opening with `1-65535` sweeps), realistic locale-matched test personas (banning `pentest*`/`hacker`/`test123`) bound via `upsert_identity`, self-owned object isolation, lockout/SMS/email/payment/billing circuit breakers, and minimal non-destructive proof (`version()`/`COUNT(*)` or `LIMIT 1-3` redacted rows — no DB dumps by default).
  - **Layer 2 built-in `pwnterm-tradecraft` skill** (`internal/tools/builtin/pwnterm-tradecraft/`): resident catalog entry + auto-triggering operational guide with three progressive references (`recon-and-waf.md`, `identity-and-safety.md`, `minimal-proof-and-cleanup.md`).
  - **Target cleanup ledger wiring** (`memory_note` `record_cleanup`, `update_cleanup`, read-only `list_cleanup`): task-scoped `evidence_id` validation, canonical `cln_...` IDs, `/cleanup` visibility, and redacted `cleanup_manifest.json` bundle exports.
- **Offline AD / Cloud / Binary triage tools (`80 → 83` built-ins) & 4 new MIT `bughunt-*` playbooks (`11 → 15`)**:
  - Pure-Go (`CGO_ENABLED=0`), symlink-guarded offline auditors deferred behind `ToolSearch`: `ad_triage` (BloodHound/Certipy ADCS `ESC1..ESC8`, delegation, RBCD, Kerberoast/AS-REP), `cloud_audit` (AWS IAM `PassRole`/`AssumeRole`, K8s privileged/RBAC manifests, Terraform state), and `bin_triage` (ELF/PE/Mach-O NX/PIE/RELRO/Canary/ASLR, sections, RPATH, dangerous imports).
  - Four new trigger-loaded playbooks: `bughunt-ad-adcs`, `bughunt-ad-kerberos`, `bughunt-cloud-iam`, and `bughunt-privesc-linux`.
- **Single-connection HTTP/2 single-packet race engine (`h2_single_packet`)**:
  - `http_race_probe` now supports true single-TCP/TLS HTTP/2 multi-stream final-frame release (`protocol: "h2_single_packet" | "auto"`) with bounded HPACK header decoding.
- **Runtime step/cost salvage, role model profiles, output distillation & AI surface tags**:
  - `QueryEngine` 80% `MaxTurns` warning + `ConcludeOnMaxTurns` toolless final synthesis salvage, `PerRunBudgetUSD` 70%/100% guards, `RoleProfiles` (`planner`, `challenger`, `worker`, `subagent`) & `PerAgentMaxCostUSD`, `SessionManager` 3× empty-poll `[STALE SESSION]` & interactive prompt detection, `FoldRepetitiveLines` log compression, lossless arbitrary-depth chat-control-token neutralization (`<|im_start|>`, `<|eot_id|>`, ...), and 11 `ai:*` service fingerprint tags (`ollama`, `qdrant`, `milvus`, `ray`, `mlflow`, `gradio`, `comfyui`, `openai-compatible`, `mcp`, `vllm`, `litellm`).
- **CVSS v3.1, SARIF 2.1.0, `pwnterm gate`, Web HITL `Edit & Allow` & Capability Ladder**:
  - Deterministic FIRST CVSS v3.1 Base Score calculator + `cvss_vector`, `counterevidence`, and `assumptions` on `report_finding`; `SARIF 2.1.0` and HackerOne/Bugcrowd report templates; `pwnterm gate` CI/CD subcommand (26th CLI subcommand); `/remote` Web UI `Edit & Allow` (`改参放行`) HITL parameter rewrite with task-scoped prechecks + authenticated CAS screenshot media preview; HMAC-signed `chain-of-custody.jsonl` + `[Re-review required]` cascade on `contradicted` evidence; and 6-stage 16-bit Capability Ladder + `blind`/`hinted` XBOW & CVE-Bench adapters.

## [3.8.0] - 2026-12-27

### Added

- **Hybrid engagement storage (`Schema v22` — Codex-style SQLite index + JSONL / asciinema files)**:
  - Per-engagement workspace directories (`~/.pwnterm/engagements/<PWN-N>/` at `0700` dir / `0600` file permissions) plus `~/.pwnterm/{config,logs,runs,sessions}/` pair relational SQLite indexing with human-inspectable, crash-tolerant files.
  - Retired 21 high-churn streaming, chunk, log, and config SQLite tables (`53 → 32` core relational/FTS5/authority tables) with lossless automatic `v21 → v22` migration draining (materializing legacy `session_chunks` + CAS blobs into `.cast` streams, durable runs into `runs/<run_id>.jsonl`, and evidence/topology manifests).
  - Standard **asciinema v2** (`sessions/<ses_id>.cast`) terminal session recording + `InlineSessionChunks` eliminates 250 ms `.blob` write amplification while preserving interactive Web/CLI replay and hash-chained JSONL durable run rollouts.
  - `pwnterm backup` snapshots `platform.db` alongside a consistent redacted copy of the companion engagement/config/runs/sessions directories.
- **Graph-native evidence (`pwnterm.evidence/1`) & 4-zone attack topology (`pwnterm.topology/1`)**:
  - Structured evidence documents (`evidence/<evd_id>.json`) record hop provenance (`fromRuntime`, `viaRuntime`, `proxyProfile`, `identityRoles`, `targetHost`, `targetPort`, `sessionId`) while recomputing verification truth and oracle receipts strictly at read time from `verifications` (`verification_ledger`), preventing file tampering from spoofing verified status.
  - Live 4-zone topology projection (`control_plane`, `relays_and_proxies`, `external_surface`, `internal_subnets`) with root-domain and RFC1918 CIDR grouping, OpenAPI endpoint anti-hairball rollups (`>8` routes), multi-hop causal attack path synthesis, and exited `.cast` session projection.
  - Authenticated Daemon REST endpoints (`GET /api/v1/topology`, `GET /api/v1/tasks/{ref}/topology`, `GET /api/v1/evidence/{id}`, `GET /api/v1/sessions/{id}/cast`) and offline `VerifyBundle` authority cross-checking for exported evidence ZIPs.
- **Interactive 4-Zone Attack Topology & Evidence Graph Web UI**:
  - Dedicated **Attack topology** view (`TopologyView`) featuring pointer-anchored pan/zoom (`Ctrl/Cmd + wheel`, keyboard `0`/`+`/`-`/`Esc`, auto-glide into view), situation strip metrics, clickable multi-hop attack-path spotlighting, compound domain/subnet frames, and directional Bezier links with provenance pills.
  - Right-hand node & hop inspector embedding collapsible **Graph-Native Evidence** packets (provenance chain, SHA-256 copy, read-time verification truth & oracle receipt timeline, HTTP/CLI proof body) and a zero-dependency **Asciinema v2** ANSI terminal player (scrubbing, `1×`/`2×`/`4×` speed, full-output toggle, `.cast` download, dark terminal palette across Light & Dark themes).

### Security & Fixes

- Enforced strict `ValidateEvidenceID` validation against Zip-Slip path traversal and cross-task runtime evidence sync poisoning, `VerifyBundle` cross-verification of `topology.json` and `evidence/<id>.json` against recomputed verification ledgers, and post-`DeleteTask` engagement directory tombstoning.
- Bounded ANSI terminal cursor column jumps (`MAX_ANSI_COLS = 512`) against malformed `.cast` allocation DoS and guarded rapid session/evidence switching with `AbortController` + request sequence fencing.
- Fixed a fast-redirect CDP `EventResponseReceivedExtraInfo` race in controlled Chrome HTTPS traffic capture so `302` `Set-Cookie` headers are reliably preserved when a reused `RequestID` completes in under 1 ms, honored `Config.Timeout` via `chromedp.WSURLReadTimeout` + `--disable-dev-shm-usage` on headless browser launches, and gated Fleet runtime online visibility until initial `hello` RoE synchronization completes.

## [3.7.0] - 2026-12-26

### Added

- **Progressive capability discovery & live-operator-approved `tool_install` (80 built-in tools)**:
  - Host binary probing (`Catalog (* = on PATH)`) across `PATH` and managed user tool directories (`$GOBIN`, `$GOPATH/bin`, `~/go/bin`, `~/.local/bin`, `~/.cargo/bin`, Homebrew) lets the agent see upfront which of the 40 embedded red-team CLI adapters are ready to run without wasted `command -v` turns, while caching the summary across turns to preserve prompt KV-cache prefixes.
  - `tool_install` (deferred behind `ToolSearch`, main interactive session only): lets the agent propose installing a missing catalog adapter `SKILL.md` and/or its whitelisted `brew`/`apt`/`go`/`pipx`/`cargo` package after a live interactive `[y/N]` approval card (`--yes`, `bypassPermissions`, non-interactive/print/JSON runs, subagents, `plan` mode, `--readonly`, and locked egress proxy kill-switches all fail closed; one-shot task-bound SHA-256 ticket, detached `Setsid` process-group tree cancellation, `sudo -n` non-interactive safety).
  - Expanded `ToolSearch` index & aliases covering all native SecOps primitives and install flows while reducing the resident base system prompt footprint.
- **SecOps v1 & v2 native offensive primitives (+12 built-in tools)**:
  - **Protocol, race, mutator & OAST**: `raw_http_request` (HTTP/1.1 wire-level framing via scope/RoE gateway), `http_race_probe` (barrier-synchronized HTTP/2 single-packet & HTTP/1.1 last-byte TOCTOU race engine), `request_mutator` (reusable declarative transforms + OS-sandboxed `sandbox_js` / `sandbox_python` signing), `ws_probe` (gateway-enforced WebSocket & SSE probing with multi-identity CSWSH auth matrices), and `oast_allocate` / `oast_poll` (correlated out-of-band blind interaction tracking).
  - **Recon, whitebox SAST-to-DAST, session lifecycle & ID dataflow**: `js_recon` (JS bundle/sourcemap endpoint & secret extractor), `openapi_diff` (shadow/undocumented route diffing against live traffic and GraphQL/gRPC `sync_recon`), `code_route_recon` (Express/Next.js/FastAPI/Flask/Spring/Gin/Laravel static route & missing-guard extractor), `identity_session` (RFC-6265 browser cookie sync, canary health probes & macro renewal), `id_flow_graph` (passive JSON object ID graph & cross-role BOLA candidate ranking), and `vuln_intel` (deterministic offline SemVer advisory matching).
- **Zero-MITM Chrome CDP HTTPS traffic capture**: controlled `browser` sessions automatically ingest scoped HTTP/HTTPS exchanges and `ExtraInfo` wire headers directly into `platform.db` (`traffic` + FTS5 `trigram` `traffic_fts` + CAS binary spill, Schema `v20`–`v21`) without requiring custom CA certificates.
- **4 new deterministic verification oracles & Proof Capsule mutator replay**: added `oast-callback`, `bfla-write`, `boolean-diff`, and `timing-diff` (7 built-in live oracles total) plus signed `mutator_id` replay in `pwnterm proof` capsules and `VerifyFactProvenance` on hypothesis/scheduler gates.
- **Physical `--readonly` & `--disallow-tools` CLI boundaries + TSecBench v2**: hard tool-surface and precheck enforcement even under `--yes` / `bypassPermissions`; FGS blindspot challenger; and 4-band dynamic competition scheduler with active solve clocks, conclude salvage, dynamic ROI hints, and full offline container packaging.

### Security

- Hardened mutated request target pinning (`validateMutatedTargetURL` + per-request `DialContext` scope checks), loopback-only `proxy_url` / named `proxy_profile` enforcement on `oast_poll` and `ws_probe`, fail-closed empty-scope browser CDP ingestion, RFC-6265 host/domain/path cookie isolation on `identity_session(sync_from_browser)`, signed `request_mutator` capsule digest verification, `worker_traces` secret scrubbing, and thread-safe `catalog.Manager` state locking.

## [3.6.0] - 2026-12-25

### Added

- **Adversarial finding review (`pwnterm review`)** — the second opinion PwnTerm was missing:
  - `pwnterm review [findings.json]`: deterministic skepticism rules over a finding's own material. No network, no model call — the verdict is reproducible.
  - Rules that **refute** a claim: `unobserved_privilege` (asserts an internal outcome the agent cannot have observed, e.g. "we obtained domain admin"), `self_described_evidence` (evidence is the target's own account of itself), `asserted_verdict` (conclusion stated without the observation that forces it).
  - Rules that ask for more evidence: `missing_exchange`, `missing_reproduction`, `speculative_impact`, `reflection_only`, `error_not_impact`, `evidence_not_exchange`.
  - The reviewer can only refute or ask for more — it **never upgrades** a finding — and it **abstains** when a deterministic oracle receipt or workspace-verified state already decided the claim.
  - `pwnterm review --task <id>` reviews every finding of an engagement from the local workspace, reading evidence and the evidence-derived verification state (`SplitFindingsByVerification`); refuted findings are listed as "must not be delivered as verified".
  - `--json` for tooling and `--exit-code` (10 refuted / 20 needs-evidence) for CI gating.

- **Scope-drift detection in the egress gateway** — point-wise denial could not see the shape of an engagement:
  - Every denial (scope, RoE, kill-switch, WAF — `recordBlockMeta` is the single funnel) is scored over a sliding window across distinct hosts **and** subnets.
  - `Config.OnDrift` fires at most once per cooldown with the hosts involved; `Gateway.DriftVerdict` / `ResetDrift` let callers query and clear state after an RoE re-review.
  - Deliberately conservative defaults (8 events, 5 hosts, 2 subnets, 15m cooldown) so one or two typos never trigger it. **It never widens scope**: the only action is to ask the operator to re-review the RoE.

- **TSecBench competition hardening (adapter)** — see the TSecBench section below.

### TSecBench adapter

- **Cross-pass state**: `ChallengeState` (`state.json`) persists confirmed-wrong flags, dead ends, facts and hints, and every later pass starts from them. Wrong flags are learned from both the fallback submitter and the `tsecbench` CLI's `INCORRECT` output, so a rejected value is never re-submitted.
- **Difficulty budgets**: effective per-challenge budget is the smallest of the difficulty band (`TSEC_DIFFICULTY_BUDGETS`, defaults easy 30m / medium 60m / hard 120m), `TSEC_CHALLENGE_TIMEOUT_SECONDS`, and `TSEC_MAX_TIME_FRACTION` (0.35) of remaining run time — one challenge can no longer consume the engagement.
- **`TSEC_DRY_PASSES`**: stop a challenge early after N consecutive passes with no new accepted flag.
- **`TSEC_RESTART_ON_STALL` / `TSEC_MAX_RESTARTS`**: close and re-open the container with a fresh context, carrying state forward.
- **`TSEC_ALLOW_FREE_HINT`**: request a platform hint only when `hint_cost_radio == 0` (never spends score).
- **Model preflight** (`TSEC_MODEL_PREFLIGHT`) and redacted `pwnterm_exit.output_tail` for hosted diagnostics.
- `prompt.md` gained prior-knowledge sections, a `FACT:` / `DEADEND:` end-of-pass protocol, a submission self-check and an explicit give-up instruction.

## [3.5.1] - 2026-12-19

### Added

- **v3.5.1 real plugin UX (replaces demo-first onboarding)**:
  - `pwnterm plugin catalog`: 5 real bundled first-party entries with requirements, state and exact add/setup commands; `c2-mock` is hidden test-only (never listed in default catalog/help/completions; only reachable via hidden `--test-only` dev flags).
  - `pwnterm plugin add <id> [--task] [--dry-run]`: bundled first-party install+enable+task allow (mcp-cve-kb, playbook, report) with persistent local operator signing key (auto-created `default` key; still Store.Install/Verify, `official=false`).
  - `pwnterm plugin setup c2-caldera --url ... [--task]` / `setup c2-sliver --config ... --bridge-url ... [--task]`: real C2 configuration flow. Validates URL/config (https non-loopback, loopback http, no creds/query/fragment; Sliver cfg JSON+PEM), rewrites `permissions.network` to host:port, signs with local operator key, installs, enables and authorizes the task; `--dry-run` no writes; relative/`~/` Sliver config paths are canonicalized; secrets are not put in manifest/lockfile/audit/logs.
  - **Operator plugin env store**: `plugin setup` prompts for the API key and stores `~/.pwnterm/plugin-env/<id>.env` (0600 dir 0700, atomic/symlink-safe, manifest-declared `env:` refs only; process env wins; files removed on `plugin remove`); `/plugin secret set|clear|list` and `pwnterm plugin secret ...`; `--no-store` / `--api-key-env` / `--stdin` modes; `doctor` shows `set (stored, hidden)` / `set (env)` / `not set` and never the value. HTTP-MCP plugins cannot declare `env:` secrets (no header mapping yet) and are rejected instead of falsely reporting ready.
  - **Agent plugin discovery + operator-approved install**: `plugin_search` (read-only, always resident, main+subagents) searches bundled catalog + installed plugins, reports requirements/state/task auth/secret set|missing names/can_install (never values, excludes c2-mock). `plugin_install` (ToolSearch-deferred, main only) lets the agent PROPOSE installing a bundled first-party plugin; every call shows a live approval card (id/version/kind/source+sha256/permissions/network/secret names/task/url/config/bridge_url) and installs only after the operator types `y`; `--yes`/AutoApprove/bypassPermissions cannot bypass, non-interactive/print/daemon/subagent/plan denied; one-shot 2-min ticket bound to the request. C2 secrets are never model-supplied: result gives `/plugin secret set ...` instructions. Supports add-ables and c2-caldera (url)/c2-sliver (config+bridge_url); arbitrary bundles/dirs/URLs and test-only adapters rejected. Audit `agent_install` + RunEvent policy decisions; help/quickstart updated (`model can search/recommend/propose; live operator approval required`).
  - TUI: `/plugin` dashboard no demo; `/plugin catalog|add|setup|secret|use|inspect|doctor|help`; catalog/add/setup output with real next steps; `c2-mock`/test-only flags hidden; strict arg parsing retained.

### Security

- v3.5.1 agent-install hardening: `plugin_install` runs task RoE checks (kill-switch, expiry, explicit local_admin deny) + taint/injection warning before the approval card; headless/non-interactive is denied before any config-path stat (no host-file probing); c2-sliver config paths are canonicalized (session cwd/`~`/symlinks), shown in the card and bound in the one-shot ticket; preflight rejects same-id conflicts/task restrictions without prompting; delegated subagent contexts are explicitly denied via `ProxyRunScope.Delegated`; `plugin_install` config under `~/.pwnterm` is blocked; hidden test adapters never named in agent errors.
- v3.5.1 hardening: `plugin-env` parent dir Lstat/permission checks, `--no-store` warns about existing stored file; setup export hints only for missing/no-store values; hidden test-only adapters removed from user-facing help/catalog/tool descriptions; agent install always live-approved, ticket-bound, no secret parameters; `plugin_search` read-only in plan mode; agent install denied in subagents/read-only.

## [3.5.0] - 2026-12-19

### Added

- **v3.5 plugin UX P0 — lower-friction operator onboarding without weakening boundaries**:
  - **Embedded demo catalog**: `pwnterm plugin examples` / `plugin demo` lists six bundled first-party examples (`c2-mock`, `c2-caldera`, `c2-sliver`, `mcp-cve-kb`, `playbook-authz-review`, `report-executive-brief`) with requirements and current state. `pwnterm plugin demo <id> --task <ref>` installs offline from the binary's embedded catalog, enables, and grants the task in one step (idempotent; verifies embedded-catalog provenance; uses a fresh ephemeral local demo signature recorded in the lockfile, `official=false`; still goes through `Store.Install`/signature/lockfile verification). Prints what is now available and the next prompt.
  - **`pwnterm plugin use <id|dir|zip|.pwnterm-plugin> --task <ref> [--dry-run]`**: one-step verify → install (if a path/bundle) → enable → task allow; installed ids are just enabled/granted; validates the task before mutating; idempotent; `--dry-run` validates and prints the plan without writing. `plugin install` also accepts `.pwnterm-plugin` bundles.
  - **Built-in signing/packaging**: `plugin keygen [--name]` (Ed25519 PKCS#8, 0600 under `<home>/plugin-keys/`), `plugin sign <dir|zip> --key` (detached raw Ed25519 signature outside the package), `plugin pack <dir|zip> --key` → single-file `.pwnterm-plugin` (signed manifest + public key + package); bundle install/use accepts optional `--pubkey`/`--sha256` pins, auto-trusts local keys from the operator keyring, and requires an explicit pin for executable bundles signed by an unknown external key.
  - **Inspect/doctor**: `plugin inspect <id>` (concise summary: signature/fingerprint, permissions, tools, C2 ops, sandbox, task auth, next command); `plugin doctor <id> [--task]` gives ✓/✗/○ per step with exact next commands (installed/enabled/verified/restricted/task-authorized, signature, sandbox backend, C2 env/network requirements) and returns non-zero when not usable.
  - **TUI `/plugin`**: `/plugin examples`, `/plugin demo <id>`, `/plugin use <id>`, `/plugin inspect <id>`, `/plugin doctor <id>`, `/plugin help` quickstart; improved `/plugin list` with next-step hints; slash completion; `/plugin` args (`--dry-run`, `--task`) parsed strictly and unknown args rejected.
  - Docs/copy: `plugin help` subcommand; stale v3.3/v3.4 help text fixed (`--pubkey` for sandboxed binary, third-party binary support, read-only MCP wording).

### Security

- Bundle hardening: strict `.pwnterm-plugin` entry allowlist/format/size/compression-ratio checks (zip-bomb/traversal/symlink/duplicate/encrypted rejected), embedded pubkey/signature/package digest consistency, optional external pins, local-keyring matching; demo provenance digest check (same id installed from a different package is not reported as embedded demo); `doctor` never echoes env values/secrets in URL/config errors; TUI `/plugin` never silently ignores trailing flags; demo/bundle signatures remain `official=false` and recorded.

## [3.4.0] - 2026-12-19

### Added

- **v3.4 OS sandbox for third-party binary plugins** — new `internal/sandbox` provides a macOS Seatbelt (`sandbox-exec`) backend and a Linux bubblewrap (`bwrap`) backend; Windows/unsupported systems fail closed. Default-deny profiles expose only the plugin package (read-only runtime/system paths + package dir), a private writable work dir, and network only when the manifest declares `permissions.network` (macOS additionally filters TCP/UDP ports; Linux is offline vs shared-net). `entrypoint.type=binary` plugins signed by an operator `--pubkey` trusted key (or an official key) now install and run **only through the sandbox**; signature remains mandatory and official is just a trust label. `LaunchModeSandboxedBinary` / `SandboxArgv` structurally prevent raw binary spawning; both MCP stdio launcher and C2 ProcessRunner launch via the sandbox; network-enabled sandboxed adapters respect the host egress/kill-switch guard. Real E2E: unsandboxed canary reads a host secret/writes outside/dials/execs a child, sandboxed helper is denied all of those while reading its package, writing its private dir and calling MCP/C2 tools works; macOS Seatbelt and Ubuntu 24.04 bubblewrap both verified. CI installs bubblewrap (with userns sysctl) and adds a `sandbox-macos` job; unsupported OS fail-closed tests.

### Security

- v3.4 sandbox hardening: canonical real-path SBPL/bwrap mounts, symlink target/escape rejection, read-only package/root, private-only writes, macOS process-fork/child-exec denial, Linux userns probe fail-closed, network-enabled adapters refused when host egress is locked/pinned, sandbox errors mapped to safe fail-closed errors. Operator-signed binary only, no unsigned path.

## [3.3.0] - 2026-12-19

### Added

- **Codex-CLI-style update UX** — old startup `stderr` 3-line "Update available / Release / Run pwnterm update or curl" banner and `notifyUpdate()` removed; non-interactive/`-p`/`--json`/pipes/subcommands are silent. TUI home shows a single local-cache-only nudge (`update   v3.1.0 → v3.2.0 available · /update to upgrade`), hidden when current/dismissed/disabled/locked/dev. `/update` (and `/upgrade`) no longer accepts `check|force`: it forces a fresh check and, if newer, directly asks via TUI picker (`Update now` default / `Skip` one-time / `Skip until next version`) or cooked `[y/N]`; on confirm it runs the existing SHA-256-verified updater asynchronously with progress, Esc/Ctrl+C cancel, 2-minute timeout and `Updated … Please restart` notice. `dismissed_version` cache supports skip-until-next-version; decline/EOF never dismisses. `pwnterm update` remains explicit (no `--force`). Background 24h-TTL refresh is non-blocking/silent; global lock, pinned proxy, task `DefaultProxyProfile` and `PWNTERM_EGRESS_PROXY` are respected (in-session update tunnels through the resolved route, daemon `GET /api/v1/update` now guarded, standalone refuses task-profile direct dial). Atomic cache writes; `installedVersion` suppresses nags after update; `/plugin` added to slash completion.
- **v3.3 first-party plugin platform (content packs + registry)** — strict `pwnterm-plugin.json` (schema v1, exact IDs, semver/compat, kind-specific fields, path→SHA-256, unknown/duplicate keys rejected); safe immutable zip/local install with zip-slip/symlink/duplicate/case/zip-bomb/size rejection; mandatory SHA-256 + optional minisign and Ed25519 (own BLAKE2b-512), execution kinds require verified signatures, binary entrypoints require a compiled-in official key; immutable `plugins/packages/<id>/<version>/` + 0600 atomic `plugin-lock.json` + archive/signature retention + audit log; no install hooks, no auto-upgrade/marketplace. Operator CLI `pwnterm plugin hash|install|list|show|verify|enable|disable|remove|task allow|deny|list|restrict|render` and `/plugin`; `--yes` rejected; per-task `allowed_plugins` (migration v18) + `TaskRestricted` lock semantics (empty + restricted = none; grant/deny only modify task side); content packs: `plugin:<id>` playbooks (task-authorised, never auto-injected, no builtin shadowing, manifest.files-only sidecars) and placeholder-only report templates; example playbook/report packs. Legacy backdoors closed: model-side `tool_catalog install/uninstall` removed, `catalog.d` and `~/.pwnterm/plugins/*.json` auto-load removed, compiled-in DomainPacks only, builtin skill files not overridable; agent Bash/session sentinel + CLI guard prevents model-driven plugin/tools mutation.
- **Read-only MCP plugin adapters** — `mcplauncher` independent of the generic MCP manager: first-party builtin stdio via `pwnterm __plugin-adapter <id>` (clean env/private HOME/TMPDIR, fixed argv, process-group kill, 30s/1MiB frame/256KiB result caps, crash circuit, 0 auto-retry), read-only HTTPS/loopback HTTP MCP with network allowlist and pinned-IP DNS defense; manifest-declared readOnly tools only (server `readOnlyHint` ignored, undeclared tools dropped), namespaced `mcp__<plugin-id>__<tool>`, untrusted fenced results; scopeArgs strict type+scope check, Target Gate precheck/call check, egress guard (pinned/locked/task-profile → fail-closed), task/run context authorization, subagent exposure; first-party reference adapter `mcp-cve-kb` (offline CVE lookup, deliberately undeclared write tool hidden) + example manifest.
- **`pwnterm-c2/1` C2 broker + reference adapters** — NDJSON JSON-RPC 2.0 protocol (handshake/list_sessions/list_listeners/list_operations/task_execute/task_output/task_stop; 1MiB frames, 30s timeout, structured envelope, command hash); fixed six `c2_list_*` / `c2_task_*` tools (no RPC passthrough); task + specific-plugin + manifest-operation precheck; read lists task-authorized; execute/stop interactive-only per-call approval tickets (plugin/version/session/host/operation/command/args shown; `--yes`/AutoApprove/noninteractive denied); `c2_actions` state machine (pending/accepted/completed/stopped/failed/unknown_crash; no automatic retry; action-id idempotency, v19 partial unique index); Activity + RunEvent audit, outputs as artifacts + TrustAgent evidence (never verified/no finding/asset promotion/no graph edge); clean env/no-retry adapter runner; first-party `c2-mock`, `c2-caldera` (Caldera REST v2) and `c2-sliver` (operator config + HTTP/JSON bridge) reference adapters, examples. Third-party executables remain blocked until OS sandbox (v3.4); no C2 server/listener/payload/implants bundled.

### Security

- Plugin review hardening: agent-subprocess sentinel + shell-wrapper guard; `TaskRestricted` fix; egress-aware URL downloads with metadata/link-local rejection; manifest.files-only skill sidecars; Ed25519/minisign algorithm downgrade fix; plugin skill task-context; read-only MCP scopeArgs strictness/Target Gate/egress guard; C2 approval-card full args display, single-ability Caldera selection, redirect/HTTPS/pinned-IP hardening, reserved env names, strict JSON-RPC id, redacted stderr.
- Update review hardening: task proxy profile tunnel/fail-closed, daemon update endpoint guard, atomic update cache, TUI event draining/apply timeout, honest skip/dismiss semantics.

## [3.2.0] - 2026-12-19

### Added

- **P0 server truth — candidate vs verified authority** — `report_finding` now defaults to `candidate` and no longer auto-mints `TrustTarget` evidence from model-authored text; `record_evidence` pure text is `TrustAgent`, only real traffic/artifact-derived evidence is `TrustTarget`; only trusted `operator`/`deterministic_rule` evidence verifications promote findings, `verifier_agent` is advisory; AttackPath `FullyVerified` is recomputed at read time from same-task trusted evidence (deletion/contradiction downgrades); reports split verified findings (§4) from an unverified-candidates appendix (§11), `FindingCount` counts verified findings only, Markdown/HTML/CSV/export/daemon API/board/stats/coverage are consistent; `verify-bundle` recomputes and checks `finding_verification.json` authority; `pwnterm evidence verify --task … --evidence … --result …` is the operator-only promotion surface.
- **P0 built-in oracle verification + `run_oracle`** — schema v15 adds `traffic.identity_role`; three deterministic built-in oracles (`bola-diff`, `unauth-exposure`, `auth-boundary`) send live requests through the Egress Scope gateway (no cached-traffic assertions, fail-closed if no scoped egress hook), record per-probe traffic/evidence, and write trusted `deterministic_rule` verification receipts; random nonexistent-path negative controls prevent soft-200 SPA false positives; finding↔URL binding, owner/attacker credential-fingerprint + privileged-attacker guards, metadata-only `volatile_fields`, non-empty scalar sensitive markers + schema-document rejection, receipt digest/task/assertion validation, auth-boundary controls never attach to findings; `deterministic_rule` methods are whitelisted to the three built-in oracle methods (custom-http can never verify); failures are `insufficient` and never poison the ledger with `contradicted`.
- **P0 Proof Capsule v1 (`pwnterm proof export|replay`)** — verified findings export a deterministic `pwnterm.proof-capsule/1` JSON (scope/RoE hash snapshot, role names only, positive+negative-control requests and recorded nonce, oracle params/assertions/verdict/baseline hashes/digest); replay injects credentials from `--identities-file`/env, validates capsule digest/schema/oracle whitelist/current task scope/active RoE before any request, defaults to two runs that must agree, and returns coded exits (0 PASS, 10 FIXED, 20 INCONCLUSIVE, 30 SCOPE/ROE, 40 invalid/tampered/missing credentials); write methods require `--confirm-writes` + one run; `--record` is opt-in and never rewrites the verification ledger; real Kestrel E2E covers PASS/FIXED/INCONCLUSIVE/scope/tamper/zero-request gates and token-free capsules.
- **P0 bug-hunt playbooks (11 classes)** — eleven original MIT playbooks: BOLA/IDOR, auth-boundary/auth-bypass, backup/unauth exposure, SSRF, SQL injection, XSS (reflected/stored/DOM), upload/path traversal/LFI, JWT, GraphQL, race/TOCTOU, and LLM red-team (prompt injection/jailbreak/RAG injection/system-prompt leakage/tool-MCP abuse/insecure output handling; PyRIT/OWASP LLM Top 10/ATLAS-inspired), each with a shared seven-question triage/evidence-hygiene gate, CWE/ATT&CK/VRT mappings, negative controls, false-positive checks, evidence requirements and reporting templates; trigger-only loading (not resident), recon discovery via `ToolSearch`→`Skill`, per-task/session sticky playbook on follow-up turns, subagent/scheduler tiered intent matching (subtask/hypothesis first, parent goal fallback only), untrusted target text never steers the playbook; untriggered first-prompt delta ≤500 tokens.
- **P0 endpoint×role coverage + OpenAPI import + native Kestrel scorer** — `EndpointRoleCoverage` computes (method, path template) × (identity roles + unauth) from OpenAPI endpoint assets and `traffic.identity_role` (Kestrel 9 paths × 3 roles = 27; candidate-only, empty-role, NC/decoy/unmatched traffic never fill cells); `sync_recon` accepts inline/file/in-scope-URL OpenAPI 3/Swagger 2 (`openapi_json`) and seeds endpoint assets with security/excluded/blocked metadata; `http_request` gains `role` attribution and replay normalizes unauth/strips session headers; `scripts/eval/native_score.py` scores platform.db verified authority (2 expected findings + control, decoy/soft-200 must stay candidate, trap/unexpected verified fail) instead of handwritten reports; `compare_agents.py --native`; board-sync restores `proxy_profile` alongside `identity_role`.
- **P1 attack-chain prerequisites, target gate, evidence grade** — migration v16 adds immutable `hypotheses.depends_on_json`, `target_approvals`, `tasks.target_gate_enabled`; dependencies must be same-task/acyclic; scheduler claims only hypotheses whose dependencies are trusted-evidence verified (model claim/checkpoint doesn't count), cascades terminal dependency failures to falsified and waits instead of marking done, resets leftover running→pending on restart; new hosts discovered into a wildcard scope become pending target approvals (exact-scope include/known hosts auto-approved, denied sticky, endpoints skipped), enforced in egress after scope/RoE and in scheduler claim, with operator-only `pwnterm target list|approve|deny` and `/targets`; `AttackPath.EvidenceGrade`/`HypothesisTruth` expose `evidence_backed|possible` with report/tool provenance labels.
- **P1b worker trace sharing** — migration v17 adds `worker_traces`; scheduler branch workers/planner and subagent query engines record redacted, bounded tool-call summaries (input 800 / output 1500 / error 600 runes; newest 2000 rows per task) through their existing `OnToolCall` hooks; Authorization/Cookie/token/password/API-key/URL userinfo/PEM/image data are scrubbed before persistence and no raw I/O column exists; `search_worker_traces` is a read-only, task-scoped search over those summaries with worker-kind/tool/worker-ref/hypothesis/agent-run filters, limit/snippet budgets, an explicit UNTRUSTED-data note and bound-worker foreign-task rejection; planner+worker+subagent fake-model E2E prove real capture and search. The main interactive engine's raw run_events, assistant reasoning and internals inside a single tool call are deliberately not indexed; redaction is heuristic and summaries are untrusted data.
- **P2 evidence hygiene + report templates** — `ExportBundle` now exports a redacted copy of `identities.json` (header values, cookies, secret-like notes/source masked; role/header names kept), best-effort redacts free-text activity/task/session/hypothesis/cleanup/detection/report-extra fields, adds a bundle README + `identitiesRedacted`/redaction note in the manifest, while preserving captured finding/evidence/traffic/artifact bodies as evidence; tests scan every zip entry for injected secrets, verify DB rows are unchanged and offline `verify-bundle` still passes. Additive `ReportOptions.Template` presets: `standard` (unchanged default), `executive` (scope + verified title/severity/CVSS + key impact/remediation + candidate count/limitations; no raw request/response/reproduction/evidence/identity values), `technical` (standard detail + evidence inventory, verification ledger, host/endpoint×role coverage and attack-path appendices); exposed via `pwnterm report generate --template`, `configure_engagement(report_template=…)`, `/report … --template`, and the daemon report endpoint; unknown templates reject; real CLI + bundle-scan E2E.

- **Proxy Profiles (v3.2) — per-task / per-execution named egress routes** — operator-defined `proxyProfiles` in the 0600 `config.json` (URL with `${ENV}` credentials resolved in memory; `remoteDns`, `allowedTasks`, `description`; `includeLlm: true` rejected explicitly). The model only ever selects a profile **id** via additive `proxy_profile` on `http_request`, `traffic_replay_matrix`, `WebFetch`, `Bash`, `session_open`, `browser open` (session-level binding) and `Agent`/`browser_agent` (run-level inheritance). Priority: execution override > Agent/browser_agent run inheritance > task default > global `/proxy` (unchanged when unused). A new `egress.ProfileRouter` lazily starts one loopback gateway per profile, sharing the base gateway's ScopePolicy/RoE resolvers, TrafficStore, audit hooks and hostGuard/WAF registry (switching profiles cannot bypass scope, excludes, time windows, rate limits or WAF cooldowns), with independent upstream fail-closed circuits and no fallback to default/direct egress. Profile failures never invoke the global `handleProxyDisconnect` cleanup (no scratchpad wipe/session kill/task pause) and never lock the global `/proxy`; a locked global `/proxy` kill-switch denies every profile route until the operator reconnects/clears. Local DNS + `ValidateDialIP` guard now applies to profile upstreams (including local HTTP/Burp) before any upstream connection; `remoteDns: true` or `socks5h://` opts out. Shared per-profile gateways require a random proxy token for HTTP/SOCKS5 (placed in the Bash/session proxy env), and `${ENV}` proxy credentials are stripped from Bash/session/MCP child env; the whole `~/.pwnterm` directory (not only `config.json`) is hard-blocked from agent `Read`/`Glob`/`Grep`. Task binding: `defaultProxyProfile`/`allowedProxyProfiles` on the task, set by operator `/proxy task set …` or conjoined `configure_engagement` fields (`default_proxy_profile`/`allowed_proxy_profiles`), where task-policy mutations always require interactive-only confirmation and `--yes`/`AutoApprove`/`bypassPermissions` cannot widen the allowlist; overrides require a bound task and default/allowlist membership (unknown/unlisted ids list allowed ids only). Audit/traffic attribution: `traffic.proxyProfile`, activity payload `proxyProfile`/`proxyScheme`/`proxyHost`, blocked events, timeline record only profile id + scheme/host; passwords/userinfo never appear in errors/status. UX: `/proxy profiles` (list state, no secrets), `/proxy profile reconnect <id>`, `/proxy task [show|set|clear]`; all existing `/proxy` commands unchanged. Explicit errors for `proxy_profile` on unsupported tools (MCP, session_send, etc.), browser non-open actions, and any `node`/`via` combination. SQLite migration v14 adds task proxy columns + `traffic.proxy_profile` (additive; legacy DBs/configs behave exactly as before). Tests: egress router with two mock upstreams (default A vs profile B, no fallback when B down, global lock/unlock, profile lock isolation, loopback/cloud-metadata DNS guard before B connects, `remoteDns` opt-out, shared WAF cooldown, proxy-token 407/200, redaction, concurrency); CLI App + real mock-upstream E2E for HTTP tools/WebFetch/replay matrix/Bash (real `curl`)/session_open/real-Chrome browser session/Agent+browser_agent inheritance and child overrides; allowlist/no-task/global-lock denials under `--yes`+`bypassPermissions`; interactive-only task-policy confirmation; PwnTerm-home read guard; profile-failure isolation from global kill-switch state; settings legacy-config/`${ENV}`/0600 tests. Deferred: MCP profiles, Fleet/drone passthrough, rotation/pools, per-request switching, per-profile LLM routing, Web UI display and hot-reload of profile definitions. Profile listener egress for an explicit run task is bound to that task (per-task credentials / fixed per-session browser gateway); default-route listeners keep the pre-existing active-task behaviour.

### Fixed

- **Proxy Profiles implementation-review must-fix hardening** — (1) **Listener gateways bind the run task**: `ApplyProfileEnv` now issues a server-side task-scoped proxy token (`<taskID>:<token>@`) and HTTP/SOCKS5 listeners map the token (not the client-supplied username) back to the task, putting it on the request context for ScopePolicy/RoE and TrafficStore attribution; per-session browser gateways are created with a fixed task id. `Agent(task_id="B")` Bash/session/browser traffic now enforces B's narrow RoE even while a broader task A is UI-active, with no UI task bound it still enforces B instead of running as an open proxy, and gateway traffic is attributed to B. (2) **`~/.pwnterm` hard-block is no longer taint-dependent and is no longer Read-only**: `Read`/`Glob`/`Grep`, `Write`/`Edit`/`MultiEdit`, `Bash`, `session_open` and `session_send` (command/cwd/input, `.pwnterm`/`PWNTERM_HOME`/resolved-home matching, symlink-aware) are denied at the permission gate; the autonomous `Scheduler` now runs the same host precheck in worker `canUse` and attaches the task to its run context. (3) **Revocation bypasses closed**: `browser action=open` reusing an existing session unconditionally re-validates its bound profile against the task allowlist and rejects mismatched explicit/inherited profiles (revoked profile can no longer be reused via default-route open); `SessionInfo.ProxyProfile` records the session binding and `session_send` re-validates it; tmux passes proxy env via the per-pane `env` wrapper (not the tmux global environment, documented). (4) **Leaks/reconnect**: a browser-session gateway whose upstream probe fails is closed immediately (no leaked loopback port/coroutines); `/proxy profile reconnect <id>` reconnects locked per-session browser gateways; profile gateway creation/probing no longer holds the router mutex; WebFetch clones the transport instead of mutating a shared client and closes idle connections. (5) **Fleet compatibility + task scope**: a task `DefaultProxyProfile` no longer breaks `node`/`via` calls that did not explicitly pass `proxy_profile` (local task-default suppressed; explicit override + node/via still errors); `WebFetch` scope validation reads the run task from ctx; guarded `a.task` read in `/proxy profiles`. (6) Redacted upstream URLs now drop path/query/fragment; DNS-rebinding second resolution and `curl -v` token echo are documented as remaining later items. Tests: listener task-binding (`TestProxyProfileListenerEnforcesSubagentTaskScopeAndNilUITask`, `TestProxyProfileSessionOpenListenerBindsSubagentTask`, `TestProxyProfileBrowserSessionUsesRunTaskScope`), home guard (`TestUntaintedBashAndWritesCannotTouchPwntermHome`), revocation (`TestProxyProfileBrowserSessionRealChrome` open-reuse + `TestProxyProfileSessionOpenInheritsRoute` send), leak/reconnect (`TestProfileRouterBrowserGatewayClosedWhenProbeFails`, `TestProfileRouterReconnectReconnectsBrowserSessionGateways`), URL redaction, Fleet compatibility (`TestProxyProfileTaskDefaultDoesNotBreakFleetNodeVia`), WebFetch run scope (`TestProxyProfileWebFetchUsesRunTaskScope`), scheduler (`internal/orchestrator/proxy_precheck_test.go`).

## [3.1.0] - 2026-12-18

### Added

- **In-session `/update` slash command** — `/update` checks and installs the latest SHA-256-verified release via the same updater as `pwnterm update`; `/update check` reports availability, `/update force` reinstalls. It appears in `/help` and the slash palette and tells the operator to restart after a successful install.
- **Browser interaction hardening** — snapshots now include bounded `elements` (visible interactive controls with usable selectors); `browser` exposes `press` (Enter/Tab/Escape/Backspace/Delete/Arrow*) and `type` accepts an omitted selector (first visible editable field). Hidden-only selectors return a fast, actionable error instead of hanging; stale-selector typing falls back to the first visible editable with `fallback:true`; every CDP action has a bounded timeout (navigate 45s, other actions 20s). Fixes real Baidu home search (`#kw` is now a hidden legacy input; the visible textarea is `#chat-textarea`).
- **Remote browser Web workspace, lease, annotations and timeline** — a shared coordinator-side remote hub (`internal/browser/remote_hub.go`, attached to the process-wide `browser.Manager`) now holds remote Fleet session metadata (task/node/via/runtime/url/title/tab/profile/headed), the operator takeover lease, bounded annotations (same 200-note/4 KiB limits as local) and the 500-event safe-summary timeline. `GET /api/v1/browser/sessions` lists local sessions unchanged plus remote sessions with additive `remote:true`, `node`, `via`, `task_id` (and runtime/profile/headed); remote `/frame`, `/control`, `/input`, `/annotations` GET/POST/DELETE, `/events` and `/events/{eventId}/screenshot` all work through the existing auth/CSRF/Origin/no-store/method/validation guards. Remote `/frame` uses the Fleet screenshot RPC without creating artifacts; `/input` maps normalized click/text/key/scroll onto bounded remote actions. Operator takeover blocks agent remote page actions and `close` (annotations list still allowed), lease expiry releases control, and agent activity never refreshes the lease. Remote annotations are returned by the `browser` tool `annotations` action; successful remote actions, control and operator input are recorded as safe summaries (no typed text, cookie values, evaluate expressions/results or page content); remote screenshot events reference coordinator artifacts/evidence and can be served from the persisted artifact. Web UI adds remote badges + node/via/task details in the session list/header and keeps local behavior unchanged.
- **Remote browser action parity on drones** — `RemoteBrowserActionRequest`/`RemoteBrowserOpenRequest` and the drone executor/whitelist now support `press`, `dialog` (accept/prompt_text) plus `dialog_auto_dismiss` on remote `open` and existing sessions, `console`/`console_clear`, `har`/`har_clear`, `upload`/`download`/`downloads`/`download_wait`; remote `snapshot` includes `elements` and dialog history, and remote `type` mirrors omitted-selector/first-visible-editable fallback. Upload validates local files with the existing `ResolveUploadPaths` rules and default permission confirmation, then transfers bytes bounded to 8 files / 8 MiB per action over RPC; the drone stages them in a private per-session dir kept until teardown (≤32 MiB per session) and returns names/sizes only. Downloads transfer completed files back under the same 8 MiB / 8 files cap and are persisted as `browser_download` artifacts + `file` Evidence on the coordinator (over-cap transfers fail explicitly, never truncated; drone paths are not exposed). Internal operator-input actions (`click_at`, `type_text`, `dialog_auto`) are drone-whitelisted but not exposed to the agent action list. `profiles`/`profile_delete` remain the only local-only actions. Covered by real-Chrome + in-process real-drone E2E tests (remote Web workspace, lease/expiry/annotations/timeline/privacy, upload/download/console/HAR/dialog/type-fallback) and hub/daemon unit tests. Limitations: the remote hub/lease/notes/timeline are in-memory (lost on coordinator restart or transport disconnect), remote transfer is bounded at 8 MiB/8 files per action, and remote viewport recording is unavailable. Remote TrafficStore capture and local video-like replay are covered by separate entries below.
- **Remote browser traffic captured into coordinator TrafficStore** — `egress.Config.TrafficSink` + bounded `TrafficBuffer` (128-record drop-oldest) let node-only drone browser gateways buffer allowed plain-HTTP proxy exchanges; `RemoteBrowserResult` drains batches on open/action/close (64 records / 2 MiB per reply cap, `TrafficDropped`), and BrowserTool persists them with the owning task, `Source=remote_browser` and trusted runtime/via ids. Real-Chrome + real in-process drone + real store E2E verifies host/status/method/body/headers (secrets redacted), no duplicates, out-of-scope attempts unstored, and close-time flush of delayed requests. Counts only appear in tool payloads/timeline. Limits: via/relay tunnel sessions and HTTPS CONNECT are not captured; Web-takeover frame RPCs bypass BrowserTool; failed RPC replies retain the buffer for the next action/close.
- **Local browser screencast recording and Web replay player** — automatic `Page.startScreencast` on the active local tab (JPEG q60, ≤1280×900) into a bounded 300-frame / 5-min / 20-MiB ring (oldest evicted, monotonic frame indexes, `dropped`); `PWNTERM_BROWSER_RECORDING=0` disables. Auth/no-store endpoints `GET .../recording` (manifest with relative `time_ms` + absolute `at`, bounds) and `GET .../recording/{index}` (image/jpeg, nosniff). Web Browser workspace adds play/pause, scrub, step, event→nearest-frame jump and an explicit remote-unavailable state. Cleared on Close; active tab only; no audio/downloadable video/restart recording; remote sessions not recorded.
- **Optional external browser bridges (docs)** — `docs/BROWSE-ADAPTER.md` documents connecting opencode `browse` via MCP to a real logged-in browser; `docs/BROWSER-USE-ADAPTER.md` documents the `browser-use --mcp` bridge. Both are user-installed and outside PwnTerm's egress scope/kill-switch, lease, annotations and timeline; they do not replace the controlled `browser` engine.


## [3.0.0] - 2026-12-18

### Added

- **Browser named persistent profiles + per-session headed override** — `browser` `open` gains additive `profile` (1-64 lowercase letters/digits/dash/underscore; directories under `<pwnterm home>/browser-profiles`, override `PWNTERM_BROWSER_PROFILES_DIR`; 0700 root/profile dirs, symlink and path-escape guards, one live session per profile name, ephemeral default unchanged) and `headed` (bool per-open override of the global `PWNTERM_BROWSER_HEADED` default; true needs a desktop session). Adds local-only `profiles` (read-only name/existence/active listing, never cookie contents) and `profile_delete` (local admin; refuses active sessions; never follows symlinks) actions; open results report effective `headed`/`profile`. Named-profile cookies and localStorage persist across close/reopen in a real-Chrome test (ephemeral does not). Remote `browser_open` carries `profile` + tri-state `headless`; the drone validates the name, scopes profiles per task (`<root>/tasks/<sha256(taskID)[:32]>/<name>`), rejects duplicate live same-task use and echoes `profile`/`headed`. RoE classifies `profiles` as non-target/none and `profile_delete` as local_admin/none; `profiles` is read-only and `profile_delete` requires a one-off operator confirmation in the default permission policy (profile name only). Real-Chrome local and drone persistence tests plus manager/tool/protocol/drone validation tests; docs updated.
- **Browser file transfer, dialogs, console and HAR** — local `browser` actions `upload` (CDP file inputs; explicit paths, 8 files/64MiB, workspace-symlink guard, one-off permission confirmation, names only in events), `download`/`downloads`/`download_wait` (per-session download dir, unique names, bounds, optional task artifacts + file Evidence), `dialog` (auto-dismiss default + one-shot/explicit accept/prompt), `console`/`console_clear` and bounded/redacted `har`/`har_clear`; all local-only (explicit error on remote sessions) and covered by real-Chrome/unit tests. Also auto-allows and RoE classifies `browser_agent` as non-target delegation.
- **`browser_agent` high-level browser delegation** — a specialized Agent wrapper takes a natural-language browser task (+ optional `start_url`, node/via, background) and synthesizes a browser-first sub-agent prompt sharing the normal AgentRunner/RoE/model/evidence stack. Supports foreground/background via the existing Agent semantics; `browser-use` engine adapter remains separate work.
- **Browser annotations + action timeline/replay UI** — per-session in-memory operator annotations (bounded 200; text ≤4KB; optional normalized x/y; URL/title snapshot) with `browser` read action `annotations`, auth-guarded GET/POST/DELETE daemon endpoints, and Web UI pins/list/add/delete. Per-session 500-event timeline covers successful browser tool actions, operator input, control lease changes and annotations; `GET .../events` plus screenshot event artifact thumbnail; Web UI timeline with prev/next/latest stepping. "Replay" is the action timeline, not video. Docs updated; Go + 75 web tests/typecheck/build pass.
- **Full RoE sync for remote browser gateways** — `RoESyncPayload` now carries the full versioned RoE; `pushRoEForTask` includes it, and per-session drone browser gateways use it for pre-dial time-window/expiry/kill-switch/forbidden-system checks (legacy non-RoE sync falls back to ScopePolicy). Real drone test covers a KillSwitch denial.
- **Remote browser sessions over Fleet/Drone** — `browser` tool `open` accepts additive `node`/`via`; drone-side per-session browser Manager runs behind a task-scoped egress gateway (node-only) or per-session tunnel proxy (via). Actions route by session_id/node across navigate/snapshot/screenshot/click/type/evaluate/wait/scroll/storage/dom/tabs/cookies/close; remote screenshots become coordinator artifacts + screenshot Evidence. On-demand RoE sync, task ownership, 8-session cap, egress scope denial verified by in-process two-drone real-Chrome E2E. Optional Fleet `BrowserExecutor` interface keeps existing mocks working. Limitations: headless only, no remote takeover, no TrafficStore capture, in-memory registry. Full versioned RoE sync is described in the dedicated entry above.
- **Browser CLI end-to-end test** — mock-model E2E binds a real task, loads the deferred browser tool via ToolSearch, opens a local page through the App egress gateway, waits, snapshots, captures full-page screenshot evidence, closes the session and verifies the screenshot Evidence row.
- **Cost state survives resume** — safe-point checkpoints now persist the per-response cost accumulator alongside usage; `Continue` restores it and still decodes legacy bare-Usage checkpoints. This keeps peak/off-peak/mixed-model cost totals accurate across resume, with round-trip and legacy tests.
- **Browser multi-tab + CDP cookie management** — sessions now support stable tab ids (`tab-1` initial), `tabs`/`new_tab`/`switch_tab`/`close_tab` actions with active-tab semantics and last-tab-close rejection; cookie actions `cookies` (CDP export including HttpOnly, bounded 512 entries/4KB values), `cookie_set` and `cookie_delete` with validated bounded parameters and no value echo. Real-Chrome tests cover tab switching/screenshots/lifecycle and HttpOnly set/delete across tabs; RoE classification and IsReadOnly updated.
- **Native CNY task budget** — `TaskBudget.maxCostCny`, `configure_engagement(max_cost_cny=...)`, permission detail and query-engine enforcement are added alongside the USD compatibility cap. The engine checks both before the next model call; CN stores the native DeepSeek estimate. Covered by `TestCostBudgetCNYStopsBeforeNextModelCall` and the documented JSON example.
- **Compact resident tool set for recon workflow** — recon sessions now keep only Bash, Read, Write, WebFetch and configure_engagement resident (ToolSearch remains always available; workbench tools load on demand). Local Kestrel 2-trial result stays 100/100 with 6 initial tools / 14.1KB schema / 7,077 first-prompt tokens; avg input 146,439 vs 208,252 before (-29.7%), 9–10 turns, wall 61.6–72.9s. `/mode` and settings load refresh the resident set; other workflows keep the full core set.
- **Browser subresource/redirect scope E2E** — real-Chrome test proves a page on an in-scope host can fetch in-scope subresources while page-initiated fetches and 302 redirects to an out-of-scope host are blocked by the gateway and never render target payload.
- **Browser takeover controls in Web UI** — the Browser workspace gains explicit Take control / Release control, clickable live viewport with normalized coordinates, text input, special keys (Enter/Tab/Esc/Backspace/arrows) and scroll buttons, with lease/error feedback. Agent browser actions remain blocked while the operator lease is active.
- **Operator takeover lease + input API** — browser sessions support an expiring operator lease (`TakeControl`/`ReleaseControl`, 5 min default); daemon adds auth-guarded `POST /api/v1/browser/sessions/{id}/control` and `/{id}/input` (normalized click, text, special key, scroll). Input requires an active operator lease (409 otherwise) while the agent `browser` tool is refused during takeover. Real-Chrome daemon/tool tests cover take → click/type/Enter → release.
- **Read-only Browser Web UI live view** — new Browser workspace lists live controlled-browser sessions (cached id/url/title) and shows an authenticated, no-store viewport PNG refreshing about once a second, with pause/resume, manual refresh, search, and empty/error states. Backend adds auth-guarded `GET /api/v1/browser/sessions` + `/{id}/frame`; browser sessions gain best-effort URL/title metadata. Wired through `daemon.Config.Browser` at all three App-backed daemon constructors. Real-Chrome handler tests + 56 web tests/typecheck/build pass.
- **Browser takeover input primitives** — `internal/browser` now exposes `ClickAt` (CSS-pixel left click), `TypeText` (`Input.insertText`) and `PressKey` (Enter/Tab/Escape/Backspace/Delete/arrows) for the upcoming Web UI human-takeover layer, with a real-Chrome input test.
- **Browser observation/interaction expansion** — `browser` now supports bounded selector `wait` (timeout), vertical `scroll`, a page-visible `storage` dump (cookie/localStorage/sessionStorage; HttpOnly cookies need the later CDP cookie action) and bounded `dom` HTML for selector discovery. Read-only where appropriate for plan/permission policy and non-target for RoE.
- **Controlled browser engine + agent tool** — new `internal/browser` package starts isolated Chrome/Chromium sessions through native Go CDP, routes them through the PwnTerm Egress Scope Gateway (including loopback via `--proxy-bypass-list=<-loopback>`), and provides navigation, bounded accessibility/body snapshots, screenshots, selector click/type and page evaluation. A deferred `browser` action tool is mounted for app/subagent sessions (auto-allowed under scope enforcement; RoE classifies navigate/open as recon, click/type/evaluate as controlled_poc); screenshots become task artifacts + `screenshot` Evidence when a task is bound and fall back to a 0600 temp PNG otherwise. Real-Chrome tests cover snapshot/screenshot/interaction, screenshot evidence, and an in-scope vs out-of-scope gateway policy; tests skip when Chrome is absent. Requires `chromedp v0.14.2`.
- **Every-launch update check** — the CLI now forces a fresh GitHub Releases check on each launch (except `update`/`upgrade`/`drone`, opted-out environments and pinned-proxy sessions), prints the existing short stderr notice when a newer version exists, and keeps the 1.5s timeout/0600 cache. `PWNTERM_NO_UPDATE_CHECK` / `PWNTERM_UPDATE_CHECK` opt-outs remain.
- **Time-aware DeepSeek cost estimates** — `deepseek-flash` / `deepseek-v4-pro` use the current CNY peak/off-peak schedule, price each response with the answering model and timestamp, expose `total_cost_cny` / `cost_currency` / `cost_period` / price provenance alongside the compatible `total_cost_usd`, and display CNY-native cost in the footer. The live `max_cost_usd` task budget is now enforced before the next model call.
- **Durable-proof prompt + evaluation instrumentation** — audit-report workflows are instructed to mirror findings/evidence into the workspace; `compare_agents.py` captures PwnTerm tool-name sequences and first-request footprint.

### Fixed

- **Eval scorer accepts route templates with concrete evidence** — `compare_agents.py` no longer rejects a valid BOLA finding just because its `path` is `/api/v1/invoices/{id}` while the item's title/claim/evidence/curl carries concrete invoice `1001`; it still requires the correct three-role status map. Offline regression test added; a local A/B against v2.2.0 now scores the durable-proof arm 100/100.
- **Preflight relay audit covers relay-capable tools** — the denied `relay_audit` hook now resolves target from the tool action classification and covers any tool carrying `node`/`via` (tested for `http_request` and `Bash`), not only `http_request`.

### Known follow-ups after 3.0.0

- The Web Browser live view/takeover/annotations/timeline currently lists and controls **local** sessions only; remote Fleet browser sessions are agent-driven (headless by default, headed per open when the drone has a desktop) and return explicit unsupported errors for Web-only/local-only actions.
- Remote browser traffic is not persisted into the coordinator TrafficStore; remote sessions are in-memory per tool instance and have no remote operator lease.
- `browser_agent` is a browser-specialized Agent wrapper over the existing runner; the optional `browser-use` Python engine adapter is not shipped.
- "Replay" is the 500-event action/annotation timeline with persisted screenshot-artifact thumbnails, not video/frame-by-frame recording.
- The matched-harness multi-arm Kestrel benchmark has not been rerun on v3.0.0; local 2-trial tuning evidence is recorded in `docs/EVAL-3.0.md`.

Several of these follow-ups are addressed in the `[Unreleased]` v3.1.0 section above (remote Web workspace/lease, remote action parity, remote TrafficStore capture, local screencast replay).

## [2.2.0] - 2026-12

### Added

- **Matched-harness security lab and comparison runner** — `scripts/eval/kestrel_lab.py` is a deterministic, disposable authorization-audit lab (BOLA, unauthenticated backup exposure, working admin controls, request telemetry and an out-of-scope trap). `scripts/eval/compare_agents.py` gives PwnTerm, Pi, Claude Code and Codex the same DeepSeek-model task, isolates each harness's config/working directory, correlates claimed findings with server-observed requests, and reports pass/100-point score, coverage, wall time and token usage. DSH is measured as a fresh harness subagent. Offline fixture/scoring tests run in CI (`make eval-lab`); `docs/EVAL-2.2.md` records the two-trial comparison and the public CVE-Bench/Cybench/CyberGym/AutoPenBench follow-up options. The fixtures and tokens are synthetic and lab-only.

### Fixed

- **Preflight relay denials now appear in Relay Audit** — an `http_request` blocked by active RoE before reaching the Fleet stream creates a `denied` relay audit row with canonical source/via runtime IDs, target host, RoE hash and reason. Previously the policy decision was recorded but the Fleet Relay Audit panel omitted these denied cross-node attempts. Covered by a `canUseTool` + in-process drone regression test.
- **Fleet SSH nodes no longer drop offline after enrollment** — the SSH drone supervisor now lives for the server lifetime instead of inheriting the enrollment tool/HTTP request context, and `pwnterm node add` no longer panics from its `-p` shorthand colliding with the root `--print` flag. The CLI's `--no-upload` opt-out is preserved by the API handler's default-on upload behavior.
- **Split-Pin now shows work running on each remote node** — Fleet-pinned `Agent` runs retain their canonical target runtime attribution, and each split pane merges the agent steps attributed to its node instead of showing “Waiting for execution…” while work streams elsewhere.
- **Workspace provenance stores canonical runtime IDs** — explicit aliases such as `node="@recon-box"` passed to `insert_assets`, `report_finding`, or `record_evidence` are resolved to the runtime ID so node filters and provenance joins keep working.
- **Relay audit no longer double-counts a stream** — the `allowed` start record and `closed` completion now share one ID and a single settled row carries byte counts for both cross-node HTTP relays and direct `DialViaNode` connections.
- **Remote OOB callbacks are useful and task-scoped** — `listener_list` exposes the captured Summary and bounded full request payload inside `<untrusted_target_data>` fences with a SHA-256, HTTP capture reads the complete Content-Length/chunked body under a bounded deadline, and listener open/list/close enforce task ownership. Remote Fleet listener RPCs now carry a TaskID, so Coordinators and drones must be upgraded together.
- **Remote HTTP exchanges are recorded once** — the drone no longer emits a duplicate traffic `sync_delta`; the coordinator's `http_request` path remains the single canonical writer with the real Host header and credential redaction.

## [2.1.1] - 2026-12

### Added

- **Structured Security Proof Vault (`finding_proof` · `control_verified` · `surface_proof`)** — refactored the Evidence pipeline (SQLite migrations `v12`/`v13`) with semantic proof categories, 1-line claims, POSIX-safe copyable `curl` reproduction commands (omitting `<redacted>` auth headers with an explicit credential note), structured side-by-side HTTP Request/Response & Multi-Role Authorization Matrix metadata (`meta_json`), and 2-query batch enrichment of `evidence_links` (Findings, verified/falsified Hypotheses, and Criteria) while preserving canonical SHA-256 `VerifyBundle` integrity.
- **Automatic proof materialization across tools** — `http_request` captures real wire request headers (`Host`, `User-Agent`, redacted caller headers); `traffic_replay_matrix` automatically records a conservatively classified `auth_matrix` proof referencing per-role `trf_` IDs; `update_hypothesis` auto-converts `trf_` IDs into `control_verified` / `finding_proof` records; `report_finding` auto-materializes a structured `finding_proof` card whenever HTTP or reproduction data is supplied; and `distiller` no longer pollutes cold `artifacts` on empty 0-result small scanner runs.
- **Rebuilt Web UI Proof Vault & Compaction Anchor Hardening** — replaced the mixed file-manager grid in `EvidenceView` with a semantic **Security Proof Vault** (separating raw `Scanner Archives`, adding a sidebar proof counter and a dedicated **Evidence** tab inside `IssueDrawer`), injected `RecentEvidence` into the every-turn `SituationBoard`, and hardened `QueryEngine` compaction with pre-truncation World Graph ID extraction (`evd_`, `fnd_`, `hyp_`, `trf_`, `idn_`, `ast_`), initial goal-anchor budget priority, and an oversized-message oscillation guard.

## [2.1.0] - 2026-12

### Added

- **Multi-node distributed `/remote` control plane (`pwnterm drone` & `pwnterm node`)** — coordinate multiple machines (attack boxes, internal jumpboxes/relays, and OOB callback servers) from one browser workspace or Coordinator CLI. Edge nodes run as stateless, zero-credential `pwnterm drone` workers (`--stdio` zero-port over SSH via `pwnterm node add user@host` or reverse WebSocket `--connect` with `--token-stdin`) holding zero LLM API keys and zero SQLite databases while automatically probing egress IP, internal CIDRs, role, and installed security tooling.
- **Cross-node multiplexed TCP relay (`node` + `via`) with dual-end RoE audit** — `Bash`, `http_request`, persistent PTY sessions (`session_open/send/read/resize/close`), OOB callback listeners (`listener_open/list/close`), and background `Agent(node, via, task_id)` sub-agents execute directly on any `@node` and tunnel traffic through any `@relay` jumpbox (`via`) with Coordinator + relay `roeHash` verification, fail-closed egress enforcement, and full `relay_audit` telemetry.
- **Fleet Web UI & end-to-end node provenance** — added a dedicated **Fleet** machine control view (role & default-relay `via` selectors, one-click SSH / `pwn_rt_` enrollment modal, token revocation, and live Relay RoE Audit table), multi-node **Live CLI** modes (**Single**, **Split-Pin Grid**, and **Unified Fleet Stream** with `@node` mention autocomplete and `via @relay` routing), and SQLite schema `v11` provenance (`runtime_id` / `via_runtime_id` badges & node filters across Assets, Findings, Evidence Vault, HTTP Traffic, and offline-verifiable ZIP bundles).

## [2.0.6] - 2026-12

### Fixed

- **Embedded `/remote local` CLI runtime ID routing (`runtime "rt_..." is offline`)** — `/api/v1/cli/prompt`, `/api/v1/cli/interrupt`, `/api/v1/cli/approve`, and task dispatch (`Run on CLI` / comment steering) now match the embedded `LiveController` by its advertised `Snapshot().RuntimeID` / `RuntimeName` (e.g. `rt_<hostname>`) in addition to `""` / `"local"` / `"local-cli"`, preventing local `/remote` prompts from falling through to the remote WebSocket `RuntimeHub`.

## [2.0.5] - 2026-12

### Fixed

- **Web UI nested inline Markdown crash (`**PWN-N**`)** — `renderInline` in `Markdown.tsx` now allocates a fresh per-call `RegExp` instance with bounded nesting depth instead of sharing a module-global `/g` `RegExp` across recursive `**bold**` / `~~strike~~` calls, fixing an infinite `lastIndex` reset loop (`Aw, Snap! Error code: 5`) when opening issues whose comments contain bolded `**PWN-N**` keys or nested inline spans.

## [2.0.4] - 2026-12

### Added

- **Rich GFM Markdown rendering across Web Workspace & live CLI stream** — added a pure-React, zero-XSS `<Markdown />` renderer across Issue Timeline comments, Live CLI streaming entries, task goals/descriptions, hypothesis conclusions, and finding narratives (headings, syntax-labeled fenced code blocks with copy buttons, GFM pipe tables, task checkboxes, blockquotes, inline code pills, safe external links, and clickable `PWN-N` issue keys), plus collapsible live reasoning blocks and active tool execution spinners.
- **Terminal CLI live pending-line Markdown preview** — `markdownStream.PendingPreview` now applies live heading, bullet, checkbox, blockquote, diff, inline code, and bold styling directly on the unfinished streaming line so terminal output never flashes raw Markdown symbols before newline commit.

### Fixed

- **Real-time CLI-to-Web streaming mirror (`stream_event`)** — `mirrorEngineEventToLive` now matches `QueryEngine`'s `stream_event` messages (including `thinking_delta`, `text_delta`, `tool_running`, `system`, and `ResultMessage`) and threads `taskId` / `issueKey` + `cli_status` over WebSocket so both `Live CLI` and per-issue `CLI` tabs render token-by-token in real time.
- **Session-bound `X-PwnTerm-CSRF` header & version-checked `web/current` bundle** — `/api/v1/auth/status` and `/api/v1/auth/login` now issue an HMAC-SHA256 `csrfToken` paired with `X-PwnTerm-CSRF` / `X-PwnTerm-UI` auto-recovery, eliminating `cross-origin state-changing request rejected` false positives caused by Clash fake-IP, privacy extensions rewriting `Origin: null`, or local proxy header rewrites while keeping cross-site CSRF blocked. `HasCachedWebBundle` also verifies `bundle-meta.json` before falling back to `~/.pwnterm/web/current` so older uploaded bundles never mask newer releases.

## [2.0.3] - 2026-12

### Added

- **Web UI live update push & one-click auto-restart** — `/remote` and `pwnterm hub` poll for newer releases in the background (respecting `PWNTERM_NO_UPDATE_CHECK` and pinned egress proxies) and push `update_status` over WebSocket. Clicking the topbar update pill invokes `POST /api/v1/update/apply` to download and SHA-256 verify both the `pwnterm` binary and `pwnterm-web-ui.tar.gz`, streaming progress over WebSocket; standalone `pwnterm hub` / `daemon` processes gracefully self-restart (`syscall.Exec` on Unix preserving the active session cookie key, `.old` swap + spawn on Windows, or `os.Exit(0)` under systemd) while embedded TUI `/remote` hot-swaps the Web UI bundle and stages the new binary without interrupting active turns or PTYs.
- **Active-language dropdown selector** — replaced the inverted toggle button across `Topbar`, `Sidebar`, `LoginView`, and the embedded fallback console with an accessible `<LanguageSelect />` dropdown that displays the current active language (`简体中文` / `English`) and persists selection to `localStorage`.

### Fixed

- **Instant `<50ms` `/remote` local launch** — `/remote` (`local` / `open`) no longer blocks server startup or system browser launch on synchronous GitHub Web UI downloads (up to 60s). `daemon.Server` starts immediately using the exact or best cached bundle (hot-swapping in the background once fetched) and opens the browser through a 60s loopback bootstrap cookie endpoint (`/api/v1/auth/bootstrap?nonce=...`) with bounded launcher error reporting.
- **Loopback CSRF / WebSocket origin alias false positives (`cross-origin state-changing request rejected`)** — literal loopback aliases (`127.0.0.1`, `localhost`, `[::1]`) sharing the exact same scheme and port are now treated as same-origin across CSRF state checks, CORS preflight, and WebSocket `CheckOrigin` (while still blocking cross-port local CSRF), and stale cross-port loopback `sessionStorage` API bases are automatically cleared on boot.
- **`bypassPermissions` secondary confirmation & zero-prompt execution** — switching into `bypassPermissions` via `/permissions` or `configure_runtime` now requires an explicit secondary `[y/N]` confirmation, and once active, `PermissionManager` and RoE `scope_unverifiable` / engagement / runtime actions auto-approve without repetitive prompts (while preserving hard shell-safety blocks, explicit deny rules, and authorized RoE target boundaries). Non-scope `configure_engagement` actions (`comment`, `report`, `subtask`, board status notes) also proceed without approval prompts in `default` mode.

## [2.0.2] - 2026-12

### Added

- **Agent-driven conversational proxy setup (`probe` → scope choice → `set`)** — `configure_runtime` (`action="proxy"`) adds non-mutating `proxy_action="probe"` pre-flight checks (protocol auto-detection for bare `host:port`, handshake latency, and active Model API tunnel reachability verification) plus automatic self-lockout protection before enabling `proxy_include_llm=true`. Built-in `pwnterm-settings` guides the agent to probe connectivity first, clarify whether to proxy **tools/testing egress only** or **both tools + Model API** when unspecified, and pin the fail-closed proxy directly from natural language.

### Changed

- **Minimal `/model` surface** — removed manual proxy entries/flags from `/model` and `pwnterm config set` so `/model` focuses exclusively on model selection and API credentials while all proxy/runtime settings are operated conversationally by the agent.

## [2.0.1] - 2026-12

### Added

- **Model-native context windows & `/model` proxy workflow** — automatic context-window metadata expanded across 2026 model families (DeepSeek V4.1 Flash 1M, Claude 4.6 1M, Gemini 3 1M, MiniMax 1M, Qwen-Plus/Long 1M, GLM-4.5/5 200k, Grok-4 256k), surfaced directly in `/model` picker badges and `pwnterm config show`. First-run onboarding and `/model` now include a dedicated `⇄ Configure proxy…` row, `--proxy` / `--proxy-llm` flags, and proxy-routed remote `/models` discovery; `pwnterm config set` adds `--proxy`, `--proxy-llm`, and `--clear-proxy`.
- **External-target OPSEC egress proxy guidance** — when an operator binds an external (non-local) target while outbound egress is unpinned, the harness surfaces a non-blocking 1-line OPSEC tip so the agent can offer to hard-pin a fail-closed SOCKS5/HTTP proxy (SSH tunnel, jumpbox, Clash, Burp/Caido) via `configure_runtime`.

### Fixed

- **TUI rendering & scope/finding polish** — universally compatible `●` tool bullets, compact single-line tool input/output summaries, terminal-width-clamped Markdown tables, scheme-less `host[:port]/path` scope exclusions (e.g. `!localhost:8080/admin`), and automatic `trf_*` traffic-to-evidence promotion in `report_finding`.

## [2.0.0] - 2026-12

### Added

- **Durable runs & crash recovery** — append-only event log, slim checkpoints, and `pwnterm resume` (`/resume`, `pwnterm runs`) recover interrupted or crashed engagements without replaying mutating tool calls.
- **Unified PTY / tmux sessions & async listeners** — persistent `pipe`, `pty`, and `tmux` interactive sessions (`session_open`, single-RTT `session_send`, `session_read`, `session_resize`, `session_attach_info`) plus loopback callback listeners (`listener_open`, `listener_list`, `listener_close`).
- **Structured Rules of Engagement (`--roe` & `/roe`)** — versioned authorization boundaries (target scope, forbidden systems, time windows, technique policies, and emergency stop) enforced both pre-execution and at the egress socket gateway.
- **Evidence-gated completion & Bundle v2 offline verifier** — verifiable engagement objectives/criteria (`manage_criteria`, `record_evidence`, `sync_recon`, `record_graph_edge`, `attack_paths`, `memory_note`), `pwnterm.evidence-bundle/2` exports, and offline cryptographic/chain verification via `pwnterm verify-bundle`.
- **Untrusted target isolation & refusal recovery** — streaming terminal control/OSC-52 sanitization, cross-boundary host credential taint guard, and automatic recovery from false-positive model refusals within authorized scope.

## [1.2.1] - 2026-12

### Fixed

- **Contextual Ctrl+B guidance** — while a foreground Bash command or sub-agent is armed for background detach, the busy area now shows a Claude Code-style line directly under the running operation: `↳ Ctrl+B to run in background · Esc to interrupt`. The footer only advertises `Ctrl+B background` when Ctrl+B is actually actionable; it is no longer shown for thinking/read/non-backgroundable tools. Non-TUI `--repl`/`-p` modes remain cooked input and cannot receive raw Ctrl+B.
- **Prompt-cache prefix stability** — volatile runtime context (Live Situation Board, active playbooks) moved out of the system prompt into a per-request tail block (`QueryEngineConfig.ContextSections`), never persisted into conversation history. Because system+tools+history now stay byte-identical while assets/hypotheses/traffic/findings change, DeepSeek prompt-cache hits on task-bound sessions rise substantially: v1.2.1 real-provider eval shows progressive `13.6% → 44.3%` session cache hit rate, BOLA `31.1% → 72.5%`, with stabilized turns at ~89–96% (a dedicated probe measured BOLA 85.2% and progressive 61.0%). First requests, the initial task-bind system change, and ToolSearch tool-schema loads still miss by design; the fix is covered by `internal/query/context_cache_test.go` asserting stable system/tools/prefix hashes across changing board content.

### Added

- Regression tests for the tail-context cache contract (`context_cache_test.go`) and contextual background hint rendering (`background_hint_test.go` + TUI integration assertion).
- `docs/EVAL.md` v1.2.1 real-provider cache/UX run and archived artifact `docs/eval/pwnterm-1.2.1-deepseek.json`.

## [1.2.0] - 2026-12

This release focuses on P0 security hardening, P1 reliability fixes for providers/MCP/sessions/egress, and first-class background tasks. Several defaults are intentionally stricter; see **Upgrade notes** below.

### Security

- **Fail-closed default permission policy** — unmatched tools no longer fall through to allow. Read-only inspection, benign classified shell commands, and scoped workbench primitives proceed; writes/edits, `WebFetch`, mutating or unannotated MCP tools, `TaskKill`, `goal_met`, `configure_engagement`/`configure_runtime` mutations, and unknown tools now require interactive approval. `--yes`/`bypassPermissions` approve session prompts, but hard shell-safety deny rules still win; `/tools install --yes` approves only that install recipe. Secrets are masked in approval detail cards, and scope expansion requires explicit confirmation.
- **Egress and scope bypasses closed** — Bash/session tools reject proxy-bypass flags and environment tricks (`curl --noproxy/--proxy/-x/--socks*`, `wget --no-proxy`, proxy assignments/`export`/`unset`, `git -c http.proxy=...`); raw-socket/DNS tools that ignore proxy settings (`nmap`, `masscan`, `nc`, `socat`, `ssh`, `dig`, `openssl s_client`, ...) ask before running. `WebFetch` checks path/redirect scope against the active engagement policy and dials through the Egress Scope Gateway, refusing metadata/loopback/private IPs by default. `scope: ["*"]` no longer authorizes loopback, RFC1918, or cloud-metadata IPs; metadata targets additionally require `allow_private_ips` plus an exact metadata IP/CIDR include.
- **Remote control-plane hardening** — `/remote` and `pwnterm hub` state-changing requests require JSON plus a same-origin or explicitly allowlisted `Origin` (or `Sec-Fetch-Site: same-origin|none`); null/cross-site origins and form-style CSRF are rejected. Approval requests require a non-empty, pending `promptId` owned by the target runtime. Loopback daemons generate an access token by default; non-loopback listeners require a token/admin account and TLS 1.3 unless explicitly overridden behind an encrypted tunnel. The fallback console uses DOM `textContent`, event delegation, and a nonce-based CSP without inline handlers; Web bundle installation fails closed on missing/mismatched checksums and records bundle metadata.
- **Credential and provider isolation** — provider resolution happens before API-key lookup, cross-provider key fallback is removed, and missing Bedrock/Vertex/Foundry configuration fails closed instead of falling back to `api.anthropic.com`. HTTP 200 error envelopes, HTML/non-SSE bodies, unknown stream events, and streams missing a terminal event are rejected for Anthropic/OpenAI.
- **Session, MCP, and agent isolation** — session IDs are randomized, and session `Exec`/`Close`/`List` enforce task ownership (session tools require a task-bound session). MCP stdio connections are decoupled from the handshake context, reap child processes, mark failed connections, drop stale tools, fail in-flight RPCs, tear down process groups, and reconnect/retry once when a transport dies. Background agents enforce concurrency and timeout bounds with a reduced tool allowlist.

### Added

- **Background tasks and harness controls** — `Ctrl+B` moves the running foreground Bash command or sub-agent to the background in place (no restart), and `Esc` interrupts a turn and terminates the command process group. The model can start managed background work with `run_in_background` for dev servers/watchers/fuzzers, long scans/builds/tests, and parallelizable tasks (default 30 min, max 2 h, `timeout=0` for servers that must stay up). `TaskGet` (with `wait_ms` up to 10 min), `TaskList`, `TaskKill`, and `/jobs` cover inspection and stopping; start/completion notices and the idle cue `◎ N background task still running · /jobs` keep the operator informed.
- **Background-task guidance** — prompt, tool descriptions, and `/help` teach when to background work, when not to, and never to append shell `&` or busy-poll. Sub-agents default to a 50-turn bound, and stale background tasks are cleaned up on startup/`/jobs`.
- **Governance documentation** — added [MIT `LICENSE`](LICENSE), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), this changelog, GitHub issue/PR templates, and `CODEOWNERS`; added MIT license metadata to the npm package and Homebrew formula, and Security/License/Contributing sections to both READMEs.
- **Self-verifying evidence bundles** — `pwnterm report bundle`, `/report zip|bundle` and the Web evidence vault now export a ZIP containing `report.md`/`report.html`, findings/assets/evidence/identities/hypotheses JSON, `traffic.json`, cold-stored artifact blobs, a `manifest.json` with per-file SHA-256/size plus counts/warnings, and `sha256sums.txt`.
- **Database maintenance** — `pwnterm backup` runs `PRAGMA integrity_check` and writes a consistent owner-only snapshot via `VACUUM INTO`; `pwnterm prune --older-than 720h [--yes]` removes old terminal tasks and their dependent rows/blobs (dry-run by default).
- **Debug and cost telemetry** — `--debug` or `PWNTERM_LOG_FILE` now configures the structured logger and emits redacted, metadata-only API query/success/error logs (no prompts, keys or Authorization headers) alongside the existing privacy-preserving JSONL trace. `duration_api_ms` is populated, `reasoning_tokens` is propagated through streaming/result/trace, and DeepSeek/China provider pricing populates `total_cost_usd` instead of reporting `$0` for unpriced models.
- **Hub runtime-token bootstrap** — cloud Hub auto-deploy generates the master token on the VPS (stored only in `/etc/pwnterm/hub.env`, mode 0600), waits for a healthy hub, mints a pre-bound revocable `pwn_rt_` runtime token through the admin API, and auto-connects with that token + TLS pin. The master token is never sent over SSH, put in a one-click URL, or saved in CLI profiles; deploy output prints admin credentials and the clean workspace URL instead.
- **Release/CI/Web UI gates** — release workflow now takes an explicit stable SemVer input for manual dispatch, validates tags/versions, serializes per-version releases with `cancel-in-progress: false`, grants `contents: write` only to the publish job, runs gofmt/vet/test/race/lint/Web UI gates before building, and propagates the resolved version to binaries/tag/checksums/npm/Homebrew (with `dry_run` support and LICENSE included in the npm package). CI adds a `v*` tag trigger, version consistency check, and Web UI job (`npm ci`, `tsc --noEmit`, 37 Vitest tests, Vite build); `tsbuildinfo` is no longer generated or tracked.
- **Builtin skill/schema contracts** — reference docs now match the actual `configure_runtime`, `configure_engagement`, MCP, proxy, report/evidence and Hub schemas, backed by contract tests that parse every JSON example and assert schema field coverage, enum/type validity, SKILL link integrity and absence of stale names.

### Changed

- **Print/JSON error exits** — runs that fail or are interrupted now exit non-zero (`130` on interrupt, `1` on other errors) and return a structured result; a second signal force-exits after aborting subprocesses.
- **Provider and model routing** — bare model names route by family (`gpt`/`qwen`/`deepseek`/`claude`/...), and unknown provider, profile, prompt style, workflow, or permission-mode values are rejected during config validation.
- **Parallel Anthropic tool results** — parallel `tool_result` turns are merged into one user message with real result ordering and content preserved.
- **SQLite safety and permissions** — migrations are applied in strict ascending order, one transaction per version, self-healing previously half-applied `ADD COLUMN` migrations; deleting a task explicitly removes all dependent rows, clears runtime/parent bindings and removes unreferenced content-addressed blobs. Workspace DB/WAL/SHM files are created/forced to `0600` and the DB directory to `0700`; remote Hub deploy enforces `0700` directories, `0600` state files and systemd `UMask=0077`.
- **Prompt-history credential redaction** — `/remote connect ...` commands typed in the TUI now have `pwn_rt_…`/`ap_…` tokens replaced before being written to `~/.pwnterm/prompt-history.jsonl` (mode 0600).

### Fixed

- **Cloud provider protocols** — Bedrock now uses the Messages API (`anthropic/v1/messages`, `anthropic_version`, SigV4 with body hashing/bearer); Vertex uses `rawPredict`/`streamRawPredict` (project/region/model URL, `vertex-version` body, ADC/service-account JWT); Foundry uses `/anthropic/v1/messages` with `x-api-key`.
- **Egress proxy body streaming** — plain-HTTP request/response bodies are forwarded in full instead of being silently truncated at 256 KiB with a rewritten `Content-Length`. Only the stored traffic capture remains bounded; truncated captures are explicitly annotated with `X-Pwnterm-Capture-Truncated`, `X-Pwnterm-Captured-Bytes`, and `X-Pwnterm-Original-Bytes`.
- **MCP lifecycle** — stdio connection lifetime, unexpected-exit detection, stale tool removal, in-flight RPC failure, reconnect/retry, and process-group teardown are fixed.
- **Background agent lifecycle** — fixed the `ToolUseId` race via registry update, removed dangerous tools (`goal_met`, `TaskKill`, `add_task_scope`) from the sub-agent allowlist, ensured a single terminal notification for kills, and corrected killed `TaskGet` status.

### Documentation

- [README.md](README.md) and [README.zh-CN.md](README.zh-CN.md): added Security, License, and Contributing sections with links to the new policy files.
- Added [SECURITY.md](SECURITY.md) (private vulnerability reporting, supported versions, scope, safe harbor, operator guidance) and [CONTRIBUTING.md](CONTRIBUTING.md) (development setup, tests, PR flow, security constraints, commit style).
- Added `.github/ISSUE_TEMPLATE/` (bug report, feature request, security-contact links) and `.github/pull_request_template.md`.

### Upgrade notes

- In the default permission mode, writes/edits, `WebFetch`, mutating or unannotated MCP tools, `TaskKill`, `goal_met`, scope/proxy/permission/runtime changes, and unknown tools now prompt. Non-interactive runs that relied on implicit allow should add explicit permission rules or `--yes` (hard shell-safety denials still apply).
- `scope: ["*"]` no longer authorizes loopback, RFC1918, or cloud-metadata targets; add explicit includes and `allow_private_ips` where required.
- MCP servers that exit unexpectedly now surface as failed connections and may be retried once; restart the session if a server cannot be reconnected.
- Scripts that check only stdout for print/JSON failures should also check the exit status (non-zero on errors, `130` on interrupt).
- Traffic captures remain capped at 256 KiB per body; evidence viewers now show truncation markers for bounded captures.
- Homebrew formula and npm package metadata now declare the MIT license; the formula is still generated by `scripts/render-brew-formula.sh`.
