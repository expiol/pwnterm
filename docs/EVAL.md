# Prompt / Tool-Loading, Token Accounting & TUI Evaluation — v1.2.1

Date: 2026-12-17 (HST)
Model: DeepSeek `deepseek-flash` (real provider) + a zero-cost local mock for deterministic footprint/compaction measurement.
Artifacts: [`docs/eval/pwnterm-1.2.1-deepseek.json`](eval/pwnterm-1.2.1-deepseek.json), [`docs/eval/pwnterm-1.2.0-deepseek.json`](eval/pwnterm-1.2.0-deepseek.json), [`docs/eval/pwnterm-1.2.0-footprint.json`](eval/pwnterm-1.2.0-footprint.json), [`docs/eval/pwnterm-1.1.6-deepseek.json`](eval/pwnterm-1.1.6-deepseek.json), [`docs/eval/pwnterm-1.1.5-deepseek.json`](eval/pwnterm-1.1.5-deepseek.json), [`docs/eval/pwnterm-1.1.4-deepseek.json`](eval/pwnterm-1.1.4-deepseek.json), [`docs/eval/pwnterm-1.1.3-baseline-deepseek.json`](eval/pwnterm-1.1.3-baseline-deepseek.json), [`scripts/eval/run_e2e.py`](../scripts/eval/run_e2e.py).

## What changed in 1.2.1

- **Contextual Ctrl+B hint** — while a foreground Bash command or sub-agent is armed for detach, the busy area renders `↳ Ctrl+B to run in background · Esc to interrupt` directly under the running operation (Claude Code-style). The footer only advertises `Ctrl+B background` when Ctrl+B is actionable; it is omitted for thinking/read/other non-backgroundable tools.
- **Prompt-cache-friendly volatile context** — the Live Situation Board and active playbooks (`dynamicContextSections`) moved out of the system prompt into a per-request tail block (`QueryEngineConfig.ContextSections`), never persisted into history. Previously every asset/hypothesis/traffic/finding mutation changed the system prompt at the very start of the request, invalidating DeepSeek's prefix cache for the whole session; now system+tools+history stay byte-identical and only the tail changes. Trace hashes (`system_sha256`, `tools_sha256`, `prefix_sha256`) remain stable while the board changes, guarded by `internal/query/context_cache_test.go`.
- **Measured effect** (real DeepSeek, same fixtures): task-bound session cache-hit rate rose from **13.6% → 44.3%** (progressive) and **31.1% → 72.5%** (BOLA); once the initial task bind and ToolSearch tool loads settle, per-turn hits are ~89–96% (v1.2.1 run: progressive `11.9 → 11.5 → 48.8 → 92.8%`, BOLA `11.8 → 11.1 → 94.3 → 93.8 → 93.1 → 88.7 → 92.8%`). A dedicated probe measured BOLA 85.2% session (89.9–96.1% per turn) and progressive 61.0% session (81.0–94.8% per turn). The unbound file loop is unchanged at ~98% per-turn after its first request.
- **What still misses by design**: the first request of a new prefix; the one-time task-bind system change; each `ToolSearch` tool-schema change; and any session/system change (model/workflow/prompt mode/compaction). All are visible in the trace via changing `system_sha256`/`tools_sha256`; the session-level footer ratio is cumulative and includes these cold requests.

## 1. v1.2.1 real-provider run (cache/UX patch)

Each scenario ran with the v1.2.1 candidate and a temporary `PWNTERM_HOME` copied from the operator config; all scenarios passed. Cost is populated for DeepSeek.

| Scenario | Prompt tokens | Cache read | Cache hit rate | Output | Turns | Wall | Cost (USD) | Pass |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Footprint (mock) | 100 | 0 | 0.0% | 5 | 0 | 47 ms | $0 | ✅ |
| Basic (single turn) | 9,638 | 1,152 | 12.0% | 2 | 0 | 415 ms | $0.00237 | ✅ |
| File loop | 29,859 | 20,992 | 70.3% | 462 | 2 | 3,168 ms | $0.00437 | ✅ |
| Progressive engagement | 45,993 | 20,352 | 44.3% | 1,159 | 3 | 5,056 ms | $0.00962 | ✅ |
| Local BOLA workflow | 86,192 | 62,464 | 72.5% | 3,286 | 6 | 16,027 ms | $0.01439 | ✅ |

All functional checks passed (basic `OK`; file exact `ALPHA-42`; progressive task/asset/finding; BOLA task, identities, traffic, finding). First-request hit rates are ~11–12% (provider warm prefix) and are included in the cumulative session ratio; after the initial task-bind and tool-set changes, per-turn hits reach 89–96%. The v1.2.0 baseline directly below shows the same fixtures before the tail-context fix (progressive 13.6%, BOLA 31.1%).

## What changed in 1.2.0

- **Background work harness**: Ctrl+B backgrounds a running foreground Bash command or sub-agent (Claude Code-style), Esc interrupts the turn and terminates the process group, and `/jobs` (alias `/bg`) lists, inspects and kills background tasks. Bash gained `run_in_background`, `description` and long-running timeouts (30m default / 2h max); TaskGet/TaskList/TaskKill gained wait/kill/output semantics with completed/killed notices. Prompt and tool descriptions gained explicit long-running-work guidance; background sub-agents are bounded by concurrency (default 4), wall-clock timeout (default 30m) and turns (default 50), and sub-agents can no longer call `goal_met`, `TaskKill` or `add_task_scope`.
- **P0 security hardening**: explicit default permission policy (read-only/benign auto-allow; writes, mutations, unknown MCP and goal actions ask; plan-mode MCP restricted to readOnly hints); egress enforcement against `--noproxy`/proxy env bypasses plus scoped WebFetch and private/metadata IP blocks; daemon JSON/Origin/Sec-Fetch-Site CSRF checks, loopback default token, prompt-ID-scoped approvals, XSS-free fallback UI with CSP and fail-closed web bundle checksum/version metadata.
- **P1 reliability**: provider-first API-key/endpoint routing with bare-model inference and strict provider/profile/prompt/workflow/permission validation; correct Bedrock Messages API, Vertex rawPredict/streamRawPredict and Foundry `/anthropic/v1/messages` protocols with SigV4/body hashing, ADC/service-account auth and fail-closed configuration; Anthropic parallel tool results merged into one user turn; HTTP 200 error envelopes, HTML bodies, truncated streams and unknown events rejected; MCP stdio process lifetime decoupled from the handshake context with exit tracking and reconnect; session IDs randomized and task-bound; plain-HTTP proxy forwards full bodies while traffic capture marks truncation; print/JSON errors and interrupts return structured results and non-zero exit codes (130 on interrupt) with second-signal force exit.
- **P2 engineering**: self-verifying evidence ZIP (`traffic.json`, evidence/identities/hypotheses, artifact blobs, `manifest.json` SHA-256 table and `sha256sums.txt`; `/report zip`); sorted transactional self-healing SQLite migrations, cascade task deletion with blob cleanup, 0600/0700 database permissions, `pwnterm backup` (`VACUUM INTO` + integrity check) and `pwnterm prune`; `--debug`/`PWNTERM_LOG_FILE` redacted API logs and traces, reasoning-token propagation, DeepSeek/regional pricing and populated `total_cost_usd`; MIT license/security/contribution governance; release workflow version/tag/dispatch hardening; Web UI typecheck/vitest/build CI and untracked buildinfo; Hub auto-connect via remotely minted revocable `pwn_rt_` runtime tokens (master token stays server-side); builtin skill-reference/schema contract tests.
- **Prompt footprint**: the added background-task guidance raises the base prompt from v1.1.6's 7,849 chars / 25,462 B tool schema to **9,497 chars / 28,711 B** while keeping the same **14 resident tools** and a 38,664 B first request body. The deferred task/session tools remain outside the resident set.

## v1.2.0 baseline: real-provider run

Each scenario ran with the v1.2.0 binary and a temporary `PWNTERM_HOME` copied from the operator config; all resolved the auto DeepSeek window (`1,048,576`, auto-compact at `1,032,192`). All scenarios passed. Cost is now populated for DeepSeek (previously $0.00 for unpriced models).

| Scenario | Prompt tokens | Uncached input | Cache read | Cache hit rate | Output | Turns | Wall | Cost (USD) | Pass |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Basic | 9,640 | 9,256 | 384 | 4.0% | 20 | 0 | 1,931 ms | $0.00255 | ✅ |
| File loop | 39,699 | 9,107 | 30,592 | 77.1% | 410 | 3 | 4,922 ms | $0.00505 | ✅ |
| Progressive engagement | 32,970 | 28,490 | 4,480 | 13.6% | 1,001 | 2 | 4,725 ms | $0.00911 | ✅ |
| Local BOLA workflow | 61,246 | 42,174 | 19,072 | 31.1% | 2,309 | 4 | 8,389 ms | $0.01526 | ✅ |

Per-turn cache-hit rates (from the trace; `cacheRead / prompt_tokens`):

- File loop: `11.9% → 97.5% → 98.2% → 98.4%` — repeated prefix reuse after the first call.
- Progressive engagement: `11.9% → 11.3% → 17.2%` — tool-surface changes invalidate part of the prefix.
- BOLA workflow: `11.8% → 10.5% → 16.5% → 97.7% → 14.6%` — cache-friendly stretches between tool-loading changes.

First-request prompt estimates were +3.5% to +3.8% above actual provider usage; calibrated last-request estimates were within −0.6% to −1.8% (basic is a single uncalibrated request). All checks passed: basic `OK`; file `eval_note.txt` exact match; progressive task/asset/finding recorded; BOLA task, two identities, three traffic pairs and a finding recorded. Absolute trajectories vary stochastically between runs; the deterministic footprint and hard security/reliability contract tests below are the stable regression signals.

## v1.2.0 baseline: deterministic and security checks

- **Footprint** (`run_e2e.py --scenarios footprint`): 14 resident tools, tool schema 28,711 B, system prompt 9,497 chars, first request body 38,664 B; `background_guidance=true`, `task_tools_deferred=true`. Compared with v1.1.6 (+3,249 B schema / +1,648 chars), the increase is the explicit long-running-work/background-task contract; the resident tool count is unchanged.
- **Public Go suite**: `go test ./... -count=1`, `go test ./... -count=1 -race`, `make lint` (golangci-lint v2.12.2, 0 issues), `make eval`, `make check`.
- **Private eval gate**: CLI/token contracts, mock eval, daemon CSRF/Origin/CSP black-box checks, and the new v1.2.0 security suite (provider/key routing, bare-model routing, parallel Anthropic tool results, cloud provider protocol/fail-closed contracts, HTTP 200 error/HTML/truncated-stream rejection, error/interrupt exit codes, evidence ZIP manifest SHA-256 verification, backup permissions, debug log redaction, cost/reasoning/API duration, governance/release/web-ui static contracts) all pass against the candidate binary.
- **Web UI**: `npm --prefix web-ui ci`, `npm run typecheck`, `npm test` (37 Vitest tests across API/fragment-login, formatting, normalization and evidence helpers), `npm run build`; `tsbuildinfo` no longer produced or tracked.
- **Lifecycle/contract tests**: MCP stdio handshake-timeout vs process-lifetime, crash state, reconnect and single-notification tests; randomized/task-owned session tests; background-agent concurrency/timeout/kill tests; SQLite migration order/atomicity/self-healing, cascade/blob cleanup, backup and prune tests; proxy 400 KiB and 6 MiB full-forwarding + capture-truncation tests; builtin reference ↔ schema contract tests.

## v1.1.6 baseline: compact TUI, cache-hit footer and prompt diet

### What changed in 1.1.6

- **Compact banner + information diet**: the banner now shows `◆ PwnTerm vX.Y.Z`, model · provider · prompt style · workflow, a token-context meter with progress bar, task/scope and only non-default flags (custom endpoint, pinned/locked proxy, installed adapters, setup warning). Retry policy, resident/total tool counts, `adapters none`, default endpoints and long hints moved to `/status` and `/doctor`.
- **TTY-only startup animation**: ~230ms gradient `PWNTERM` wordmark reveal + staggered banner rows. Skipped on pipes, `--json`, `NO_COLOR`, `TERM=dumb` and `PWNTERM_NO_ANIMATION=1`; no fake loading delay.
- **DeepSeek-Harness-style cache-hit footer**: `↑uncached-input ↓output · cache <rate>%`, where `rate = cacheRead / (uncachedInput + cacheRead + cacheWrite)`. A cumulative `usage` system event updates the TUI footer live after every model response; `/status` and `/context` show exact read/write/uncached/context totals.
- **Correct token/cost semantics**: footer counts now use `PromptTokens - cacheRead - cacheWrite` for the uncached input; cost uses the same uncached billing base and is omitted for unknown-price models instead of printing `$0.0000`.
- **TUI/CLI fixes**: SIGWINCH resize reflows the composer (34–100 columns); cooked-REPL terminal prompts suspend/clear the stderr spinner so `Proceed? [y/N]` and plan/credential prompts cannot be overwritten; `/help` and the `/` palette now cover the full slash command set (context, prompt, mode, finding, goal, stats, copy).
- **Tests**: banner layout/narrow width/endpoint/task rows, animation gates/frames, DSH cache math for DeepSeek (inclusive) and Anthropic (exclusive) usage, live TUI footer update, `/status`+`/context` cache lines, `/help` completeness, resize geometry, spinner suspension and prompt clearing. Full Go suite, race, lint and `make eval` pass.

## 1. v1.1.6 real-provider run

Each scenario ran with the v1.1.6 binary and a temporary `PWNTERM_HOME` copied from the operator config; all resolved the auto DeepSeek window (`1,048,576`, auto-compact at `1,032,192`). All scenarios passed.

| Scenario | Prompt tokens | Uncached input | Cache read | Cache hit rate | Output | Turns | Wall | Pass |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Basic | 8,582 | 7,686 | 896 | 10.4% | 2 | 0 | 561 ms | ✅ |
| File loop | 35,453 | 8,445 | 27,008 | 76.2% | 408 | 3 | 3,345 ms | ✅ |
| Progressive engagement | 41,070 | 32,494 | 8,576 | 20.9% | 900 | 3 | 4,086 ms | ✅ |
| Local BOLA workflow | 79,263 | 50,207 | 29,056 | 36.7% | 2,901 | 6 | 11,087 ms | ✅ |

Per-turn cache-hit rates (from the trace; `cacheRead / prompt_tokens`):

- File loop: `8.9% → 97.5% → 97.7% → 98.1%` — repeated prefix reuse after the first call.
- Progressive engagement: `10.4% → 8.9% → 46.5% → 14.6%` — tool-surface changes invalidate part of the prefix.
- BOLA workflow: `10.3% → 8.5% → 15.3% → 98.0% → 97.3% → 12.9% → 11.5%` — cache-friendly stretches between tool-loading changes.

Mapping to the TUI footer: Basic renders `↑7.7k ↓2 · cache 10.4%`, File renders `↑8.4k ↓408 · cache 76.2%` for the session total; each turn footer/status line uses the same formula and exact `/status` breakdown.

Token-estimate calibration was re-verified in the same run: first-request estimates were +2.3% to +2.6% above actual prompt tokens, and calibrated last-request estimates were within −1.6% to −0.7% (scales settled at 0.977–1.017). Note that scenario trajectories and token totals vary stochastically from the v1.1.5 run; prompts, resident tools and per-request estimates remain consistent.

## 2. v1.1.6 deterministic UI/cache checks

- `make eval` (mock suite) passes; deterministic footprint remains 14 resident tools, 25,462 B tool schema and 7,849-char system prompt.
- `make check`, `go test ./... -count=1 -race`, `golangci-lint` (0 issues), `make dist VERSION=1.1.6`.
- New UI/cache regression coverage: compact banner/no noise/narrow width; custom endpoint + task row; startup animation frames and all disable gates; DeepSeek inclusive vs Anthropic exclusive cache math; live TUI footer via `usage` event; `/status` and `/context` cache lines; per-turn footer cost omission; `/help` covers all 24 slash commands; resize geometry clamping; spinner suspend/resume and prompt clearing.
- Real PTY preview confirmed the animated banner renders and clears cleanly; interactive behavior remains covered by the existing TUI PTY suite.

## v1.1.5 baseline: token-native context accounting

### What changed in 1.1.5

- **Token-native context accounting (Pi-style)**: every model response's real prompt + completion usage is the context anchor; trailing messages, the first request and compaction cut sizing use model-aware token estimates. Auto-compaction triggers at `contextTokens > contextWindow - reserveTokens` (`reserveTokens = 16384`, `keepRecentTokens = 20000`); a provider context-overflow error triggers one compact-and-retry recovery.
- **Per-model windows and profiles**: model metadata supplies context windows (for example DeepSeek V4 `deepseek-flash` = 1,048,576; GPT-4.1 = 1,047,576; GPT-4o = 128,000; Claude = 200,000; local fallback 32,768). Operators can set `300k` / `1m` token windows with `--context-window`, `/context set`, `contextWindow`, or environment variables. Tokenizer-family profiles (DeepSeek, OpenAI, Anthropic, Gemini, Qwen/GLM/Kimi, Llama, local, default) are calibrated online from provider usage; no external tokenizer runtime is bundled.
- **Trace/eval observability**: request traces now include `system_tokens`, `tool_tokens`, `message_tokens`, `estimated_prompt_tokens`, `token_profile`, `token_scale`, `context_window_tokens` and `context_limit_tokens`; responses include `prompt_tokens` and `context_tokens`.
- **Legacy migration**: v1 `contextChars` migrates 1:1 to tokens only when it fits the model window; oversized char budgets fall back to auto model metadata. Deprecated `PWNTERM_CONTEXT_CHARS` is capped to the model window. A real operator config with `contextChars: 2200000` resolves to DeepSeek's 1,048,576-token window (auto-compact at 1,032,192), not a 2.2M-token budget.
- **Non-forced `/remote` update detection**: `GET /api/v1/update` + a dismissible top-bar chip in the React workspace and embedded fallback UI; clicking opens the release, and nothing is downloaded/installed/forced.
- **Tests**: model-profile, calibration, prefix-delta, reserve/keep clamping, legacy migration, auto-compaction, manual `/compact`, REPL `/context set 300k`/`1m`/`auto`, overflow compact-and-retry and `/remote` update endpoint (success, cache, disabled, error).

### 1. v1.1.5 token accounting (real provider)

Each scenario ran with the release-candidate `v1.1.5` binary and a temporary `PWNTERM_HOME` copied from the operator config (legacy `contextChars: 2200000`). All runs resolved the auto DeepSeek window: `1,048,576` tokens, auto-compact limit `1,032,192`, reserve `16,384`, keep-recent `20,000`.

| Scenario | Requests | Estimated prompt (first → last) | Actual prompt tokens (first → last) | Calibration scale (first → last) | Context tokens (last reply) | Pass |
| --- | ---: | --- | --- | --- | ---: | :---: |
| Basic | 1 | 8,784 | 8,584 | 1.000 | 8,648 | ✅ |
| File loop | 4 | 8,820 → 9,273 | 8,616 → 9,356 | 1.000 → 0.986 | 9,404 | ✅ |
| Progressive engagement | 4 | 8,874 → 11,164 | 8,651 → 11,225 | 1.000 → 0.980 | 11,461 | ✅ |
| Local BOLA workflow | 8 | 8,897 → 13,808 | 8,695 → 14,000 | 1.000 → 1.021 | 14,456 | ✅ |

Observations:

- **First-request accuracy**: the uncalibrated DeepSeek profile overestimated by only +2.3% to +2.6% on these workloads (it includes system + tool schemas, which dominate the prompt).
- **Calibration**: after the first response, the learned scale settled between 0.975 and 1.021; last-request estimates were −0.5% to −1.4% against provider usage. Provider-reported tokens remain the anchor; calibration only improves trailing/prefix estimates.
- **Context reality**: all scenarios ran far below the 1M window (last context 8.6k–14.5k tokens). The 1M auto window and `reserve`/`keepRecent` settings were still exercised through the smaller-window deterministic tests below.
- **Trajectory variance**: absolute input/output totals differ from the v1.1.4 baseline table below (for example BOLA used 92,766 input tokens / 3,430 output tokens across 8 requests vs 78,658 / 2,797 / 6 requests in v1.1.4); prompts and resident tools are unchanged, so this reflects stochastic model trajectories, not a regression in prompt footprint.

### 2. v1.1.5 deterministic footprint and compaction checks

- **Footprint** (`run_e2e.py --scenarios footprint`): 14 resident tools, tool schema 25,462 B, system prompt 7,849 chars. That is +204 B schema / +14 chars versus v1.1.4 (25,258 B / 7,835 chars), from the new token-context fields/descriptions in `configure_runtime`; still ~36% below v1.1.3's tool schema (40,010 B).
- **Auto-compaction under small windows** (`TestEvalContextCompactionKeepsLongEngagementWithinBudget`, window 12,000 / reserve 1,000 / keep-recent 1,500): token accounting triggered compaction during a long mocked engagement, reduced context tokens, and the next real provider-usage request was smaller than the pre-compaction context; model profile `local` + calibration handled the mock provider's usage.
- **Overflow recovery** (`TestQueryEngineOverflowRecoveryCompactsAndRetriesOnce`): a provider `context_length_exceeded` error produced a `compacted` event with `reason=overflow` and exactly one retry.
- **Manual compaction** (`TestEvalInteractiveREPLCompactWithRealMessages`): `/compact` reduced token counts and `contextTokens` tracked the post-compaction request.
- **Repeated compaction** (`TestCLIEndToEndLongTaskCompactionAndMaxTurns`): a 40-turn long task with repeated auto-compaction passed under a 16k-token window with 2k reserve / 2k keep-recent.
- **Config/slash/tokenizer** tests cover `300k`, `1m`, `auto`, reserve/keep clamping, DeepSeek-vs-OpenAI profile differences, multiplicative calibration, and legacy `contextChars` capping.
- `make eval` (deterministic mock suite) passed.

## v1.1.4 baseline: prompt/tool-loading experiment

### What changed in 1.1.4

- **Progressive tool loading (`ToolSearch`)**: the resident set is now a 13-tool core plus the `ToolSearch` meta-tool. Specialized workspace, persistent-session, plan, task and MCP tools are deferred and activated on demand. The loaded schemas remain available for subsequent turns.
- **Compact prompt and tool descriptions**: the base system prompt was compressed and the verbose built-in tool descriptions were reduced by ~55% without removing operational/security constraints.
- **Stable prompt prefix**: tool schemas are deterministically sorted instead of iterating a Go map, so identical tool sets produce identical request prefixes across processes.
- **Prompt-cache observability**: OpenAI-compatible usage parsing now captures DeepSeek `prompt_cache_hit_tokens` / OpenAI `cached_tokens`; streaming requests opt into `stream_options.include_usage` for known providers; `duration_api_ms` now measures actual API time; result usage JSON uses snake_case keys.
- **Opt-in trace**: `--debug` or `PWNTERM_TRACE_FILE` writes privacy-preserving JSONL request/response metrics (tool count/names/schema bytes, system/message sizes, SHA-256 prefixes, latency, token/cache usage). No prompts, tool output or credentials are recorded.
- **Eval suite**: deterministic mock tests assert initial footprint budgets, progressive activation, tool ordering and trace output; `make eval` runs them without an API key.

### 1. Deterministic footprint (zero-cost local mock)

Measured with `run_e2e.py --scenarios footprint` (OpenAI-compatible local mock, `--prompt-style relaxed`, one trivial request; no task bound). Both binaries ran under the same conditions.

| Metric | v1.1.3 | v1.1.4 | Change |
| --- | ---: | ---: | ---: |
| Request body | 50,735 B | 33,507 B | **−34.0%** |
| System prompt | 10,229 chars | 7,835 chars | **−23.4%** |
| Resident tools | 18 | 14 (13 core + `ToolSearch`) | **−22.2%** |
| Tool schema | 40,010 B | 25,258 B | **−36.9%** |

v1.1.4's resident set: `Agent`, `AskUserQuestion`, `Bash`, `Edit`, `Glob`, `Grep`, `Read`, `Skill`, `TodoWrite`, `ToolSearch`, `WebFetch`, `Write`, `configure_engagement`, `configure_runtime`. Task-bound sessions still make the full workbench discoverable, but only the used schemas become resident. Loading a tool changes the tool prefix once (a cache-invalidation tradeoff); after that the prefix is stable again.

### 2. Real-provider E2E (same prompts/fixtures, v1.1.3 vs v1.1.4)

Run with the release binary (`v1.1.4`) and the preserved `v1.1.3` binary. Each scenario gets a fresh temporary `PWNTERM_HOME`; the operator config is copied to it for the run and deleted afterward. `--yes` is used for non-interactive print mode. All scenarios passed.

| Scenario | Version | Input tokens | Output tokens | Cache-read tokens | Turns | Tool results | Wall | Pass |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Basic (no tools) | v1.1.3 | 12,329 | 59 | n/a* | 0 | 0 | 687 ms | ✅ |
| Basic (no tools) | v1.1.4 | 8,438 | 18 | 896 | 0 | 0 | 454 ms | ✅ |
| File write/read loop | v1.1.3 | 63,556 | 591 | n/a* | 4 | 4 | 3,696 ms | ✅ |
| File write/read loop | v1.1.4 | 26,008 | 276 | 17,920 | 2 | 2 | 2,613 ms | ✅ |
| Progressive engagement | v1.1.3 | 78,323 | 2,103 | n/a* | 4 | 6 | 9,007 ms | ✅ |
| Progressive engagement | v1.1.4 | 41,107 | 1,004 | 8,576 | 3 | 5 | 6,502 ms | ✅ |
| Local BOLA workflow | v1.1.3 | 295,443 | 6,321 | n/a* | 14 | 19 | 28,387 ms | ✅ |
| Local BOLA workflow | v1.1.4 | 78,658 | 2,797 | 29,056 | 6 | 8 | 12,161 ms | ✅ |

\* v1.1.3 did not parse or report provider cache-hit token fields; its `0` cache-read value is a reporting limitation, not evidence that no provider-side caching occurred. v1.1.4 reports `cache_read_input_tokens` as a subset of the provider's total prompt tokens (DeepSeek `prompt_cache_hit_tokens`). For v1.1.4, total prompt tokens are represented by the `input_tokens` column.

Scenario checks (v1.1.4, all true):

- **Basic**: `success` result and `OK` in assistant output.
- **File**: `eval_note.txt` exists and contains exactly `ALPHA-42`.
- **Progressive engagement**: task, asset and high-severity finding created; `ToolSearch` used twice before `insert_assets`/`report_finding`; no network traffic.
- **Local BOLA**: task, two identities, recorded traffic and a finding created; model used `ToolSearch` before `upsert_identity` and `traffic_replay_matrix`.

### Observations

- **Deterministic footprint**: the per-request base cost is smaller even before any tool loading; the tool-schema reduction is the largest single saving.
- **The model discovers deferred tools**: DeepSeek successfully called `ToolSearch` and then used the loaded tools in both progressive-engagement and BOLA runs. Two searches were needed in the progressive case because the agent loaded capabilities in stages.
- **Cache reuse within a loop**: in a file-loop trace (same resident tool set across turns), the request prefix hash stayed constant (`7246bd0549c0f75e`) and DeepSeek cache hits grew from 768 → 8,448 → 8,576 tokens across turns. The new usage fields make this measurable.
- **BOLA variance**: model trajectories are stochastic. A second exploratory BOLA run produced 65.6k input tokens / 5 turns for v1.1.4 and 151.1k / 8 turns for v1.1.3 under the same prompt/fixture; the scripted table above is a separate run. All runs in both versions completed the BOLA workflow. The robust result is the deterministic footprint plus the consistent direction of the real-provider token reduction.

## 3. Reproduce

```bash
# Deterministic eval suite (mock model; no API key needed)
make eval

# Zero-cost footprint only
python3 scripts/eval/run_e2e.py --binary ./pwnterm --scenarios footprint

# Real-provider eval (consumes API tokens; reads config via a temp home, never prints keys)
python3 scripts/eval/run_e2e.py --binary ./pwnterm --scenarios all \
  --config ~/.pwnterm/config.json --label v1.2.1 \
  --out /tmp/pwnterm-eval-1.2.1.json

# Evidence bundle, database backup and retention commands
pwnterm report bundle <task-id> --out evidence.zip
pwnterm backup --output ~/pwnterm-backup.db
pwnterm prune --older-than 720h          # dry run; add --yes to delete
```

`run_e2e.py` creates loopback-only fixtures, runs the selected binary with `-p --json --yes`, parses the JSON result/usage fields plus the trace file, checks scenario artifacts, and prints a JSON summary. API keys are only copied into the temporary PWNTERM home (mode 0600) and removed with it. The local fixtures are intentionally vulnerable test services; use authorized targets only.

## 4. Limitations

- Single-run comparison for each real scenario; provider output and tool trajectories vary between runs. Absolute token counts are not guarantees.
- One model family (`deepseek-flash`) was exercised against a real provider in this report. Tokenizer profiles and calibration for other families are covered by deterministic tests, not live-provider runs here.
- The local estimator is heuristic (not a bundled byte-exact tokenizer); provider usage is authoritative whenever available. Calibration adapts per model during a session but is not persisted across restarts.
- The footprint mock reports fixed usage (100 prompt / 5 completion tokens), so its token metrics do not validate tokenizer accuracy; real-provider scenarios do.
- The real-provider run exercises cache accounting through provider usage; the cache-hit footer formula itself is additionally covered by deterministic DeepSeek/Anthropic unit tests.
- Startup animation and live footer rendering are covered by unit tests plus a manual PTY preview; headless CI cannot verify pixel-level terminal aesthetics.
- The footprint measurement uses a trivial one-request mock session (best for isolating system/tool overhead); real task conversations add message history and tool output costs.
- Loading deferred tools changes the tool prefix and can invalidate provider prompt caches once per load. The design favors lower resident schema cost and explicit capability discovery; models that load many tools lose part of the savings.
- Baseline cache-hit tokens and API latency were not instrumented in v1.1.3; those comparisons are limited to the new metrics.
