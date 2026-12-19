# PwnTerm — Architecture

## Goals of the 4.0 Security-Native Harness architecture

1. **CLI-First, Optional Encrypted Remote Companion.** The primary interface is a
   Claude Code / Codex-style raw-mode terminal TUI (`pwnterm`) with guided
   first-run onboarding and a unified `/model` picker for models, providers, API
   keys and profiles. When the operator wants remote visibility or mobile
   approval away from their workstation, `/web start 0.0.0.0:8787 --tls` or
   `pwnterm daemon --tls-auto` attaches an optional TLS 1.3 Web companion
   (enforcing non-loopback TLS, `HttpOnly` session cookies, brute-force lockout,
   CIDR allowlists and strict WebSocket Origin checks) plus Telegram / signed
   Webhook bridges (`internal/daemon`, `internal/notify`).
2. **Network-layer Egress Scope Proxy (`internal/egress`).** Instead of trusting
   prompts to obey target scope, an in-process single-port HTTP + HTTPS `CONNECT`
   + `SOCKS5` gateway intercepts outbound traffic from `http_request`, `Bash`
   subprocesses, persistent sessions (`internal/runtime`) and `stdio` MCP
   servers, enforcing `ScopePolicy` (`!exclude` rules, post-DNS IP rebinding and
   `169.254.169.254` metadata guards, per-host token-bucket rate limits, WAF
   `403/429` circuit breaking and redacted traffic persistence).
3. **Attack-Graph World State (`internal/platform` SQLite v8).** Structured
   tables (`tasks`, `assets`, `identities`, `hypotheses`, `findings`, `traffic`,
   `artifacts`, `steering_inbox`) keep authoritative engagement state outside
   chat scrollback and feed the dynamic `<Live Situation Board>` (`internal/orchestrator`).
4. **Deterministic Output Distillers & Domain Packs (`internal/plugin`).**
   High-noise scanner output (`httpx`, `subfinder`, `naabu`, `nuclei`) is parsed
   into structured World Graph entities and compact summaries while raw outputs
   >8 KB are archived as cold artifacts inspectable via `read_artifact_slice`.
5. **Three provider-tiered prompt templates & resilience.** Local/unrestricted
   models get `aggressive`; China/regional providers get `relaxed`; global hosted
   models get `guarded`, paired with pi-style exponential retry and ordered
   profile fallback.
6. **Progressive tool loading & prompt-cache telemetry.** Only a small resident
   core toolset is sent on every turn; workspace, session, plan and MCP tools are
   discovered and activated on demand through `ToolSearch` (Claude Code-style).
   Tool schemas are deterministically sorted for stable prompt prefixes.
   Volatile runtime context (the Live Situation Board, active domain playbooks)
   is appended to the **tail of the request messages** via
   `QueryEngineConfig.ContextSections` rather than the system prompt, so
   asset/hypothesis/traffic/finding mutations between turns do not invalidate
   the stable system+tools+history prefix that provider prompt caches match.
   `--debug` / `PWNTERM_TRACE_FILE` emit privacy-preserving request metrics
   (tool count/schema bytes, system/tools/prefix fingerprints, latency and
   cache-hit tokens) so prefix stability can be verified from traces.

## Open-source references

| Project | What was borrowed |
| --- | --- |
| ARTEX (`RuoJi6/ARTEX`) | Engagement = task 1:1 with an exploration graph; task scope as the authorization and coverage boundary; planner/worker intent states; activity timeline as authoritative state. |
| PentAGI | Autonomous pentest agent orchestration, per-engagement container/tool isolation, structured reporting. |
| HexStrike AI | Tool adapter catalog concept: machine-readable tool metadata, install recipes and usage notes exposed to the agent. |
| ProjectDiscovery toolchain (`subfinder`, `httpx`, `nuclei`, `naabu`, `katana`, ...) | Default recon → probing → vulnerability validation pipeline and low-noise defaults. |
| Claude Code / opencode | Tool-calling loop, permission model with allow/deny/ask rules, `AGENTS.md`-style skills, plan mode and slash-command REPL. |
| MITRE ATT&CK / Atomic Red Team | Technique-oriented posture and reporting language (workflow modes include recon, attack, audit, analysis, report). |
| Pi (`earendil-works/pi`, [pi.dev](https://pi.dev/)) | Provider-neutral agent loop, provider catalog/auth ergonomics, retry classification (`x-should-retry`, `Retry-After`, transient vs quota/billing), agent retry defaults (3 attempts, 2s base, 60s cap, provider retries 0), tool execution model, TUI-free CLI ergonomics, and token-native context management: per-model `contextWindow`, `reserveTokens` (16384), `keepRecentTokens` (20000), provider-usage-anchored context estimate, compact-and-retry overflow recovery. |
| Shannon (`KeygraphHQ/shannon`) | Autonomous white-box/black-box pentest workflow boundaries, evidence-first reporting and phase gating. |
| CAI (`aliasrobotics/cai`) | Modular offensive-security agent tooling, human-in-the-loop checkpoints and reproducible tool orchestration. |
| OpenAI Codex CLI (`openai/codex`) / opencode (`sst/opencode`) | Sandbox/permission boundaries, `/compact`-style context compaction, non-interactive JSON event streams and headless operation. |
| Crush (`charmbracelet/crush`) / Cline (`cline/cline`) | CLI/TUI UX patterns, project context discovery, tool call approvals and session persistence. |
| Context compaction patterns from Pi / Codex / opencode | Token-native context accounting (see [TOKEN-ACCOUNTING.md](TOKEN-ACCOUNTING.md)), model-family tokenizer profiles with provider-usage calibration, summary-plus-recent-tail compaction preserving tool_use/tool_result pairs, and explicit `/compact` / `/context` operator controls. |
| GoReleaser / GitHub release actions | Reproducible cross-platform binary builds, checksums and release automation. |

## Package map

```text
cmd/pwnterm/                 Cobra entry point and subcommands
internal/
  cli/                   App lifecycle, REPL, print mode, permission prompts, slash commands, doctor
  prompt/                Three tiered system-prompt templates, workflow modes, style auto-selection
  provider/              Built-in provider catalog, aliases, categories, model context-window metadata and endpoint/model classification
  catalog/               Embedded catalog.json, install state, SKILL.md rendering
  query/                 Model ⇄ tool loop, agent retry/fallback, token accounting, compaction, trace, stop hook
  contextbudget/         Token budget parsing (300k/1m), defaults and reserve/keep clamping
  tokenest/              Model-family tokenizer profiles and calibrated text estimation
  agentloop/             One model turn, tool schema projection, stop-hook evaluation
  api/                   Provider-neutral client: Anthropic, OpenAI-compatible, Bedrock, Vertex, Foundry; retry policy
  services/              Shared tool execution, result clipping, MCP client/manager
  services/api/          Auth/transport/retry primitives for the provider clients
  tools/                 Built-in tools, workspace tools, catalog tools, skill loader, ToolSearch/progressive tool loader
  platform/              SQLite engagement workspace (tasks/assets/findings/evidence/traffic/reports/graph)
  settings/              config.json and provider profiles (0600)
  storage/               Unified ~/.pwnterm layout and legacy migration
  state/ hooks/ tasks/   Goal stop-guard, hook registry, background sub-task registry
  utils/ types/          Permissions, Bash safety analysis, shell parsing, shared types
```

Dependency direction:

```text
cmd/pwnterm → cli → {query, tools, platform, catalog, settings, prompt, provider, storage, services}
query   → {agentloop, api, contextbudget, hooks, prompt, state, services, storage, tokenest, types, utils}
tools   → {catalog, platform, tasks, types, utils, constants, storage}
catalog → storage
prompt  → {provider}
provider → {contextbudget, stdlib}
platform→ (sqlite only)
```

### Workflow-aware resident tool set

`ToolLoader` keeps a small always-resident set and makes everything else
discoverable through ToolSearch. The `recon` workflow uses a compact set
(Bash, Read, Write, WebFetch, configure_engagement; ToolSearch is always
added), while attack/audit/report retain the full 13-tool core. The App
refreshes the set after settings load and `/mode` changes; tools already loaded
through ToolSearch remain loaded. This reduced the local Kestrel first request
from ~10.9k to ~7.1k prompt tokens (14 → 6 tools, 28.3KB → 14.1KB schema) and
the two-trial average input from 208k to 146k while keeping 100/100.

## Context management and compaction

`internal/query/compaction.go` implements token-native context accounting
inspired by [Pi](https://pi.dev/) (see [TOKEN-ACCOUNTING.md](TOKEN-ACCOUNTING.md)
for the full model and configuration reference):

- **Token budgets, not characters.** The window defaults to per-model metadata
  (`deepseek-flash`/DeepSeek V4 → 1,048,576; GPT-4.1 → 1,047,576; GPT-4o →
  128,000; Claude → 200,000; local fallback 32,768) and can be overridden with
  `contextWindow`, `--context-window 300k`, `PWNTERM_CONTEXT_WINDOW=1m` or
  `/context set 300k`. `contextReserveTokens` (default 16,384) and
  `keepRecentTokens` (default 20,000) follow Pi.
- **Provider usage is ground truth.** Responses normalize total prompt tokens
  (including cache reads/writes) and completion tokens; context is the last
  provider usage plus model-aware estimates for trailing messages and any
  prefix change. System prompt and tool schemas are included; the previous
  character estimate ignored tools.
- **Model-aware estimation + calibration.** Before real usage is available
  (first request/trailing messages/cut sizing), `internal/tokenest` selects a
  tokenizer-family profile (DeepSeek, OpenAI, Anthropic, Gemini, Qwen/GLM/Kimi,
  Llama, local, default). Each response then learns a per-model
  `actual/estimated` calibration scale, clamped and smoothed, which is shown as
  `calibrated ×0.85` in `/context` and `token_scale` in traces.
- **Trigger and cut rules.** Auto-compaction triggers at
  `contextTokens > contextWindow - reserveTokens`; it keeps the newest valid
  tail within `keepRecentTokens` plus a summary budget and never cuts between a
  `tool_use` and its `tool_result`. Manual `/compact` and overflow recovery cap
  the target at half of current message tokens so they make progress on short
  sessions. The summary preserves the earliest user request as an anchor,
  keeps recent dropped messages, caps its own tokens, and reminds the model
  that workspace state is authoritative.
- **Overflow recovery.** A provider context-overflow error triggers one
  compact-and-retry attempt (emitting `subtype=compacted`, `reason=overflow`)
  before the error is surfaced.
- **Operators** inspect usage, window, trigger, breakdown, tokenizer profile and
  calibration with `/context`, configure the budget with
  `pwnterm config set --context-window 300k`, `--context-window 1m`,
  `/context set 300k|1m|auto`, `/context reserve <n>`, `/context keep <n>` or
  the environment variables, and force a pass with `/compact`. Every automatic
  compaction emits a `system` SDK event with `subtype=compacted` and
  `before_tokens`/`after_tokens`.
- **Legacy migration.** v1 `contextChars` migrates 1:1 to tokens only when it
  fits the model window; oversized legacy char budgets fall back to auto model
  metadata. Deprecated `PWNTERM_CONTEXT_CHARS` is capped to the model window.
- Engine state (messages, usage totals and compaction counters) is carried across
  provider/model/prompt/workflow/context-budget rebuilds, so changing settings
  mid-session does not discard conversation history or compaction accounting;
  binding or creating a different task starts a fresh conversation.

## Skills and progressive loading

- Embedded built-in skills: `pwnterm-settings` (runtime settings, proxy,
  `/remote`, hub, MCP and PWN-N guidance), `pwnterm-dev` (source build,
  Web UI bundle and release workflow), and `skill-creator` (authoring skills).
- Skill discovery merges built-ins with `~/.pwnterm/skills/<name>/`
  (installed skills override built-ins by name).
- Progressive disclosure: the system prompt injects a compact skill catalog and
  auto-loads the highest-priority trigger-matched top-level `SKILL.md` for the
  current operator message (frontmatter `triggers` + `priority`). Deeper files
  still stay on demand: `Skill(skill_name, file="references/...")` loads one
  referenced file with traversal/size guards, or the model can use `Read`.
- `Skill(skill_name)` explicitly loads any skill; `Skill(skill_name, file=...)`
  loads one referenced file. The `Skill` tool description lists available
  names/descriptions for fallback routing.

## Progressive tool loading

- Resident core: Bash, Read, Write, Edit, Glob, Grep, WebFetch, TodoWrite,
  Skill, Agent, AskUserQuestion, configure_engagement, configure_runtime and the
  `ToolSearch` meta-tool. All other task/workflow-eligible tools (including MCP
  tools) remain deferred and are not projected into the API tool array.
- `ToolSearch` accepts a tool name or natural-language capability query, returns
  concise descriptions, and activates matching tools for the next and subsequent
  model turns. Loaded tools stay active for the session; task/workflow changes
  still gate what can be loaded.
- The resident/deferred boundary is applied in `internal/tools/tool_loader.go`
  and wired into the main engine and sub-agent runs. Dynamic task tools
  (`TaskGet`, `TaskList`, `TaskKill`) remain available behind `ToolSearch`, so
  binding an engagement still unlocks the full workbench without putting 42
  schemas on every request.
- Optional trace output (`--debug` or `PWNTERM_TRACE_FILE`) records request/response
  metrics only — system and tool-schema sizes, names, SHA-256 prefixes, token
  usage/cache hits and latency — never prompts, tool output or credentials.

## Tool execution pipeline

- Calls in one model turn are validated and permission-checked in input order.
- In a batch, adjacent tools exposed as `IsConcurrencySafe` run concurrently
  with a bounded fan-out (`maxParallelTools = 4`); mutating/sequential tools run
  in order. Results, audit callbacks and provider messages always retain the
  model's original tool_use order.
- Tool outputs are capped per tool and per aggregate message; failed commands
  preserve both head and tail diagnostics plus the compact error reason.
- MCP tools/list `annotations` are parsed: `readOnlyHint && !destructiveHint`
  marks a tool read-only and concurrency-safe, while unannotated tools stay
  conservative. Workspace list tools (`list_findings`, `list_assets`,
  `list_untested_assets`) are explicitly read-only and parallel-safe.
- `http_request` validates task scope on initial requests and on every redirect
  (max 10), and redacts credentials in displayed/stored traffic while keeping
  response bodies and structure as evidence.
- A model response ending with `max_tokens` and no tool calls triggers up to two
  automatic continuation user messages (`output_token_recovery`) instead of
  silently ending the turn.
- Nil outputs are normalised to empty strings instead of `"<nil>"`.

## Terminal UI rendering

`internal/cli/render.go`, `internal/cli/spinner.go`, `internal/cli/tui.go`,
`internal/cli/line_editor.go` and `internal/cli/history.go` implement a
Codex/Claude-style interactive layer without changing the machine-readable
contract:

- `tuiSession` is the persistent raw-mode loop. The composer stays live while a
  turn runs: Enter queues follow-up messages (`↳ queued: …`, `N queued`), queued
  messages drain in order after the current turn, read-only slash commands run
  immediately, `Esc` interrupts, `Ctrl+C` clears typed input / interrupts when
  empty / exits when idle, `Ctrl+D` exits idle, and `Alt+Up` restores queued
  messages to the editor.
- The inline editor supports a live slash palette (typing `/` filters commands;
  argument pickers expose task/tool/report/goal options; `/task use ` and
  `/task show ` list existing task IDs), arrow selection, Tab completion, Enter
  run, Esc close, history navigation, `Ctrl+R` reverse history search,
  `Ctrl+L`/`Ctrl+U`/`Ctrl+W`, bracketed paste normalization, multi-line
  composition (`Ctrl+J`, `Alt+Enter`, pasted newlines) and soft wrapping with
  cursor row/column tracking. Escape sequences use a short poll timeout so a
  lone Esc key works without blocking.
- `/model`, `/provider`, `/prompt`, `/permissions`, `/profile` and `/mode` open
  dedicated alternate-screen picker pages (`internal/cli/page.go`): filter input,
  ranked matching, active-row highlight, bordered rows that fit the terminal
  width, and Enter selection that restores the previous screen before running
  the slash command. `/model` is model-only and accepts custom model IDs;
  `/provider` owns API key, endpoint and profile setup.
- Risky tool calls render an aligned approval card (`Tool`/`Reason`/`Detail`);
  `y` approves once and `a` remembers that exact call for the session under a
  mutex-protected map.
- Operator prompts are single-reader safe: slash-command prompts (`/provider`
  secrets, custom base URL/model) run through `promptHook`; tool/engine
  goroutine prompts (approval gates, plan approval, `AskUserQuestion`) route
  through `asyncPromptHook` and the TUI prompt-request channel so raw-mode
  stdin is never read by two goroutines at once. In the cooked REPL, direct
  terminal prompts suspend/clear any active stderr spinner, so `Proceed? [y/N]`
  and plan/credential prompts are never overwritten by spinner frames.
- Input history is persisted in `~/.pwnterm/prompt-history.jsonl` (mode
  `0600`, capped at 500 entries / 1 MiB on load; entries JSON-encoded so
  multi-line prompts round-trip; inline `--api-key` lines are skipped).
- `internal/cli/input_unix.go` provides `poll(2)` readiness checks;
  `input_windows.go` uses `WaitForSingleObject` with `WAIT_TIMEOUT` so lone Esc
  detection works on Windows too.
- Color policy: `PWNTERM_COLOR=always|never|auto`, `NO_COLOR`,
  `PWNTERM_PLAIN`, `TERM=dumb`, TTY detection. When color is off the output
  is plain text; `--json` stdout never receives ANSI codes or extra prose.
- **Compact banner**: `◆ PwnTerm vX.Y.Z` title; model · provider · prompt style ·
  workflow; token context meter with a progress bar; task/scope; and only
  non-default flags (custom endpoint, pinned/locked proxy, installed adapters,
  setup warning). Retry policy, resident/total tool counts, adapters `none`,
  default endpoints and verbose hints stay in `/status` and `/doctor`.
- **TTY-only startup animation** (`internal/cli/render.go`): a ~230ms gradient
  `PWNTERM` wordmark reveal followed by staggered banner rows. It is skipped on
  pipes, `--json`, `NO_COLOR`, `TERM=dumb`, non-TTY output and
  `PWNTERM_NO_ANIMATION=1`; no artificial loading delay is added.
- **DSH-style token/cache footer**: each model response emits a lightweight
  cumulative `usage` system event (`prompt_tokens`, `uncached_input_tokens`,
  `cache_read_tokens`, `cache_creation_tokens`, `output_tokens`,
  `cache_hit_rate`) so the TUI footer updates mid-turn. Footer format:
  `↑<uncached input> ↓<output> · cache <rate>%`, where hit rate =
  `cacheRead / (uncachedInput + cacheRead + cacheWrite)` (normalized
  `PromptTokens` denominator). Unknown-price models omit cost instead of
  printing `$0.0000`; known models use uncached input for cost accounting.
  `/status` and `/context` add exact cache read/write/uncached/context totals.
- **Resize and output**: SIGWINCH (Unix) clears/reflows the composer at the new
  terminal width, with the 34–100 column clamp; Windows has a no-op resize
  hook. The composer, markdown-aware assistant output (headings, fenced code
  and diff add/remove highlighting), compact turn footer and tool cards
  (`⏺ Name(input-summary) · duration`, `⎿ preview`) keep their existing
  behaviour. `tool_result` SDK events carry `tool_input`, `duration_ms` and
  `is_error`; verbose mode expands the preview.
- **Background commands, interrupts and task controls** (Claude Code-aligned):
  - `Esc` cancels the active turn and terminates the command process group
    (`internal/tools/process_unix.go` / `process_windows.go`), so child
    processes cannot keep pipes open or outlive the turn. Repeated `Esc` never
    exits the app; `Ctrl+C` while cancellation is in flight is the explicit
    emergency exit.
  - `Ctrl+B` while a foreground Bash command or sub-agent runs moves that
    execution to the background without killing or restarting it
    (`types.BackgroundControl` is armed by Bash and Agent, the engine forwards
    `RequestBackground()`; Bash flushes its in-memory output buffer to a `0600`
    task log while subsequent output streams to disk, and a detached Agent
    runner keeps its own context until the task manager cancels it). `Ctrl+B` is
    inert when idle; `Ctrl+O` keeps its existing `/open` shortcut, matching
    Claude Code's split between background tasks and the transcript/open
    control.
  - `Bash` accepts `run_in_background`, optional `description`, and `timeout`:
    foreground default 2 min / max 10 min; background default 30 min / max 2 h;
    `timeout=0` is valid only with `run_in_background` and means no task time
    limit (for dev servers/watchers; the process still dies with `TaskKill`, app
    shutdown, or egress kill-switch). Managed `LocalShell` tasks run under the
    app-lifetime context, appear in `TaskList`, and emit start/terminal
    notifications consumed by the TUI (`↳ background <id> started …` /
    `completed …`).
  - **Model-initiated background work** follows Claude Code / Grok Build prompt
    patterns: the agent chooses `run_in_background=true` for dev servers,
    watchers/fuzzers, full-range scans, long builds/tests, or parallelizable
    work; it never appends shell `&`/`nohup`, passes a short `description`, and
    continues useful work instead of polling. When a result is required before
    a decision/report, `TaskGet` accepts `wait_ms` (0–600000 ms) and blocks
    efficiently like Claude Code `TaskOutput` / Grok `get_task_output`; `wait_ms`
    defaults to 0 (non-blocking snapshot), so existing snapshot semantics remain
    available. The prompt tells the model to check `TaskList` before finalizing,
    collect required output with `wait_ms`, and kill or explicitly report
    still-running work. A foreground command that runs long can be moved to the
    background by the operator with `Ctrl+B` (the model result states this) or
    interrupted with `Esc`; the model is told never to ask for `&`/manual kills.
  - Background output is streamed to `~/.pwnterm/tasks/<id>.log` (mode `0600`,
    16 MiB cap) and read back through bounded head/tail excerpts. `TaskGet`
    handles both agents and shells (`running` peeks partial output; terminal
    reports status/exit code/output), while `TaskList` and `TaskKill` cover
    discovery and process-tree termination. All three stay deferred behind
    `ToolSearch`; `Bash`/`Agent` descriptions and the system prompt tell the
    model to load them, avoid busy-polling and never claim completion without
    checking.
  - `/jobs` (alias `/bg`) is the operator view because `/task`/`/tasks` already
    name engagement tasks: `/jobs`, `/jobs output <id>`, `/jobs kill <id>`.
    Running background tasks add `⚙ N bg · /jobs` to the footer, and while the
    agent is idle a Grok-style `◎ N background task still running · /jobs` cue
    renders above the composer. While a foreground Bash command or sub-agent is
    armed for detach, the busy area shows a Claude Code-style contextual line
    directly under the running operation — `↳ Ctrl+B to run in background ·
    Esc to interrupt` — and the footer adds `Ctrl+B background`; the hint is
    omitted for non-backgroundable work (thinking, reads, other tools) so it is
    never misleading. Start/completion notices land above the composer.
  - Design references consulted for this UX: Claude Code interactive mode /
    tools reference (Ctrl+B background, background time limits, TaskOutput wait
    semantics), Claude Agent SDK tool descriptions, public Claude Code-style
    background-task prompt guidance (decision heuristics and parallelization),
    and the local Grok Build user guide/prompt (background terminals, started/
    completed task chips, idle still-running status line, `timeout_ms` waits).
- System events render inline notices: `auto_retry_start`/`auto_retry_end`,
  `model_fallback`, `compacted`, `stop_blocked`, `interrupted`,
  `output_token_recovery` and errors. `usage` events are consumed by the live
  footer and do not print a separate line.
- Animated spinner on stderr only when stderr is a TTY and
  `PWNTERM_NO_SPINNER` is unset.
- `PWNTERM_NO_TUI=1` or non-TTY stdin falls back to the cooked line reader,
  where SIGINT cancels `App.ctx` and unblocks the loop so Ctrl+C still exits
  cleanly. `pwnterm --repl` forces the interactive REPL even with piped
  stdin, making slash-command scripting and E2E terminal tests deterministic.

`pwnterm tools builtin [--json]` exposes the live agent tool inventory:
42 built-in tools (core file/shell/web, background task control, persistent interactive sessions,
planning/delegation, unified `tool_catalog`, World Graph workspace,
multi-identity HTTP workbench & hypothesis tools, plus dynamic MCP tools),
dynamically pruned per task-binding and workflow posture (`FilterToolsForSession`).

## Data flow

1. `cli.App.Initialize` loads `config.json`, resolves the effective provider /
   model / prompt style, opens `platform.db`, loads the catalog and binds an
   optional task (`--task`).
2. `cli.App.rebuildEngine` registers the canonical tool set plus host tools:
   task manager, sub-agent runner, ask-user, plan controller, catalog tools,
   workspace tools and skill tool.
3. `query.QueryEngine` loops: build system prompt from `internal/prompt`
   (static prompt + rarely-changing runtime sections), attach the per-request
   live runtime context (situation board/playbooks) to the message tail, call
   the model, execute tool calls through `services.ToolExecutionService`,
   append results, evaluate stop hooks, repeat until completion or `MaxTurns`.
4. Workspace tools write assets/findings/facts/intents and record activity;
   `http_request` enforces task scope (including redirects) and records
   redacted traffic.
5. `platform.Service` renders Markdown/HTML reports and ZIP/CSV exports.
6. `catalog.Manager` installs adapter `SKILL.md` files into
   `~/.pwnterm/skills/` so the `Skill` tool can load them; install state
   lives in `~/.pwnterm/tools/installed.json`.

## Prompt templates

`internal/prompt` exposes `StyleAggressive`, `StyleRelaxed`, `StyleGuarded` and
`StyleAuto`. `internal/provider.Classify` maps provider ID, endpoint and model
to a category (`local`, `china`, `global`).

- **aggressive** (`local`): direct offensive operator; assumes authorization
  within scope; no hedging/disclaimer padding; enumerates alternative
  techniques; concrete commands/payloads; minimum proof of impact then deepen.
- **relaxed** (`china`, e.g. DeepSeek/Moonshot/DashScope/Zhipu/SiliconFlow/
  MiniMax/Baichuan): same direct posture with lighter safeguards — a short
  scope/blast-radius line before intrusive steps, conservative request rates,
  reproducible evidence, secret redaction and remediation context.
- **guarded** (`global`, e.g. GPT/Claude/Gemini/Bedrock/Vertex): frames the work
  as authorized security testing, requires scope statements before intrusive
  steps, approval/blast-radius notes, conservative request rates, evidence and
  reproducibility, secret redaction, defensive context with remediation, and
  explicitly avoids stalling authorized in-scope PoC validation.
- **auto**: local endpoints and local catalog providers select `aggressive`;
  China providers/models select `relaxed`; GPT/Claude/global hosted and unknown
  non-local endpoints select `guarded`. Explicit style configuration wins.

All templates share the same environment, tool discipline, workflow modes and
engagement sections, so behavior differences are limited to operating posture
and safeguards.

## Provider onboarding, retry and fallback

`internal/provider` is the source of truth for selectable providers: IDs/aliases,
category, underlying API protocol (`openai`, `anthropic`, `bedrock`, `vertex`,
`foundry`), default endpoint/model, expected key environment variable and
key-optional flags. `settings.Resolve` maps a catalog ID into an effective
profile and host classifier detects provider/model category for prompt auto
selection.

- Provider configuration lives inside the interactive session: typing `/` opens
  the slash palette, `/provider` opens the provider page and `/model` opens the
  model page (also `--api-key`, `--base-url`, `--model`, `--profile`,
  `--fallbacks`), saving an active profile to `config.json` mode `0600`. Bare
  `pwnterm` enters the session directly even before a provider is
  configured.
- `cli.App` constructs an ordered `ModelTarget` chain: the active profile followed
  by its `fallbacks` profile names. Each target has its own API client and
  resolved prompt style.
- Agent-level retry (`internal/query`) defaults to 3 retries, 2000ms base delay,
  60000ms cap; provider-level HTTP retries default to 0 (pi parity). Only errors
  classified by `internal/api.IsRetryableError` retry: `408/409/429/5xx/529`,
  transport/timeouts/stream errors, overloaded/capacity patterns and
  `x-should-retry: true`; `x-should-retry: false` wins and quota/billing/
  usage-limit, 401/403 and generic 400 are not retried.
- Delays honor `Retry-After-Ms`, `Retry-After` (seconds or HTTP date), else
  exponential `baseDelayMs * 2^(attempt-1)` capped at `maxAgentDelayMs`.
- After retries exhaust (or on non-retryable auth/quota/model errors), engine
  emits `model_fallback` and calls the next target with that target's model.
  `auto_retry_start` / `auto_retry_end` and `model_fallback` events are emitted
  as SDK system messages; the active target updates for subsequent turns.
- Configure via `config set --retry-max/--retry-base-ms/--retry-max-delay-ms/
  --provider-retries/--no-retry`, root flags, profile `fallbacks`, or environment
  (`PWNTERM_RETRY_*`, `PWNTERM_PROVIDER_MAX_RETRIES`,
  `PWNTERM_FALLBACK_PROFILES`, `PWNTERM_NO_RETRY`).

## Embedded tool catalog

`internal/catalog/catalog.json` is embedded with `go:embed`. Each pack carries:

- `name`, `category` (`recon|web|vuln|creds|ad|cloud|exploit|utility`),
  `summary`, `homepage`, `tags`
- `risk` (`low|medium|high`) and `requires_scope`
- `install` recipes (brew/apt/go/pipx/...), `verify` command
- `usage` patterns and an `adapter` guidance paragraph

Custom packs can be placed in `~/.pwnterm/tools/catalog.d/*.json` and are
merged over embedded definitions by name.

Installation writes `~/.pwnterm/skills/<name>/SKILL.md` and records state
in `tools/installed.json`; the underlying binary is not installed unless
`--run` is passed. Recipe selection honors an explicit `--manager`, otherwise
picks the first recipe whose package manager exists on this OS (brew/go/pipx/
apt); there is no speculative fallback to an incompatible recipe. `--run`
requires confirmation (or `--yes`). The agent gets `list_tool_catalog`,
`search_tool_catalog`, `get_tool_pack` and `install_tool_pack`; installing with
`run=true` requires operator approval.

## Security and safety controls

- **Explicit default permission policy** (`internal/cli/permission_policy.go`):
  default mode no longer lets unmatched tools fall through to allow. Read-only
  inspection, benign Bash (after the safety classifier), scoped egress/workbench
  primitives (`http_request`, `traffic_replay_matrix`, engagement state), the
  safe `/tasks`-adjacent controls and Agent delegation proceed; **Write/Edit/
  MultiEdit, WebFetch, mutating or unannotated MCP tools, `TaskKill`,
  `goal_met`, configure_engagement/configure_runtime mutations, and unknown
  tools require interactive approval**. `--yes`/`bypassPermissions` auto-approve
  these prompts, but hard shell-safety deny rules still win. Explicit allow/ask
  rules, `acceptEdits` for files, and `plan` mode behave as before; rules are
  evaluated before the default policy.
- **Plan mode** allows only read-only tools and MCP tools annotated
  `readOnlyHint` (unannotated/mutating MCP and WebFetch are denied); the MCP
  metadata is resolved from the live tool registry for each call.
- **Shell-derived tools share one safety classifier**: Bash, `session_open` and
  `session_exec` all run `utils.BashCommandIsSafe`. It now also blocks managed
  egress bypasses (`curl --noproxy`/`--proxy`/`-x`/`--socks*`, `wget --no-proxy`,
  `env -u`/`env -i`/proxy assignments, `export`/`unset *_PROXY`,
  `git -c http.proxy=...`) and asks before raw-socket/DNS tools that ignore
  proxy env (`nmap`, `masscan`, `nc`, `socat`, `ssh`, `dig`, `openssl s_client`,
  ...).
- **WebFetch is scope-bound**: path/redirect scoping uses the active engagement
  `ScopePolicy`; when a task is bound it dials through the Egress Scope Gateway
  even without a pinned upstream, and refuses metadata/loopback/private IPs by
  default (`PWNTERM_WEBFETCH_ALLOW_LOCAL=1` only overrides the IP block, not
  scope). `scope: ["*"]` never counts as explicit authorization for loopback,
  RFC1918 or cloud-metadata IPs; metadata additionally requires
  `allow_private_ips` plus an exact metadata IP/CIDR include.
- **Remote control boundary** (`internal/daemon`): every state-changing request
  requires `application/json` plus a same-origin or explicitly allowlisted
  Origin (or `Sec-Fetch-Site: same-origin|none`); null/cross-site origins and
  form-style CSRF are rejected. Cookies are `SameSite=Strict` in same-origin
  mode and `SameSite=None` only for allowlisted split-frontends with TLS.
  Loopback daemons generate a random access token by default, and
  `/api/v1/cli/approve` requires a non-empty `promptId` that is currently pending
  on the specified local/remote runtime (stale/foreign prompts return 409/404).
- **Web bundle integrity**: `EnsureWebBundle` fails closed when checksums are
  missing/unreachable/malformed or the SHA-256 mismatches; it never silently
  falls back to another release. Installs write `bundle-meta.json`
  (version/asset/SHA-256), exposed by `/api/v1/health`, `/api/v1/auth/status` and
  startup logs; cloud deploy fixes the release version and records the same
  metadata (`/var/lib/pwnterm/web/current` mode 0700, env file 0600, systemd
  `UMask=0077`).
- **Fallback UI** (`internal/daemon/ui/index.html`) uses DOM `textContent`,
  `data-*` attributes and event delegation instead of inline `onclick` handlers;
  explicit task IDs/issue keys are validated in the store (`[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}`
  and `[A-Z][A-Z0-9_-]{0,31}`). Its CSP is `default-src 'none'` with a per-response
  script nonce and no `unsafe-inline` scripts; the built SPA uses external
  modules with `script-src 'self'` and an allowlisted `connect-src`.
- **`/tools install --yes`** approves only that install recipe; it no longer
  flips the whole session's `AutoApprove`. Agent-initiated configure_engagement/
  configure_runtime mutations (proxy, permission mode, scope, private IPs) are
  confirmed; secrets are masked in the approval detail card.
- Scope allow/deny on `http_request`; scope expansion requires explicit
  confirmation (`add_task_scope`), deduplicated so the inner tool check does not
  prompt twice.
- Permission rules (allow/deny/ask) plus modes: `default`, `acceptEdits`,
  `bypassPermissions`, `plan`, `dontAsk`.
- Non-interactive mode fails closed for confirmations unless `--yes` or
  `bypassPermissions`.
- `catalog.Manager` only executes commands embedded in the trusted catalog or
  operator-provided `catalog.d` packs.
- API keys are stored in `~/.pwnterm/config.json` mode `0600` and masked
  in `config show` / `profiles`.

## Extension points

- Add a new tool pack by appending to `internal/catalog/catalog.json` or dropping
  a JSON file into `~/.pwnterm/tools/catalog.d/`.
- Add a new provider to `internal/provider.All()` (catalog metadata/category)
  and, when a new protocol is needed, in `internal/api` (existing patterns for
  Anthropic, OpenAI-compatible, Bedrock, Vertex, Foundry).
- Add MCP servers via the MCP config; the CLI connects them at session start and exposes each remote tool to the agent as `mcp__<server>__<tool>`, while `pwnterm mcp list|tools` inspects them. `tools/list` `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`) are preserved and map to read-only / concurrency-safe metadata.
- Add skills under `~/.pwnterm/skills/<name>/SKILL.md` (the `Skill` tool
  discovers them automatically).


## Release update notification

`internal/update` checks GitHub Releases (`releases/latest`) on every CLI
launch, refreshing even when a fresh cached result exists. Results are cached in
`~/.pwnterm/update-check.json` (0600) and only a newer semantic version prints a
short stderr notice; JSON stdout and command exit codes are untouched. The
check runs from `PersistentPreRun` with the default 1.5s network timeout and
ignores network errors. It is skipped for `update`/`upgrade`/`drone`, when an
outbound proxy is pinned, and when disabled with `PWNTERM_NO_UPDATE_CHECK=1` or
`PWNTERM_UPDATE_CHECK=0`. The API URL is overridable for tests via
`PWNTERM_UPDATE_CHECK_URL`.

`/remote` (both `pwnterm hub` and the local companion) exposes the same check at
`GET /api/v1/update` (authenticated with the workspace session). The React
workspace and the embedded offline fallback render a dismissible, non-blocking
"Update vX" chip that opens the GitHub release; they never download, install or
force an update. The endpoint uses the shared cache, has a 1.5s network timeout
and a 5-minute in-memory failure/success cache, and respects the same
`PWNTERM_NO_UPDATE_CHECK` / `PWNTERM_UPDATE_CHECK` switches. Dismissal is
remembered per release in browser `localStorage`.

## Controlled browser engine (v3.0.0 foundation)

`internal/browser` is the native Go CDP browser engine (chromedp, direct
dependency). A `Manager` launches one Chrome/Chromium process per `Session`
with a dedicated ephemeral user-data profile unless `Config.UserDataDir` pins
an explicit profile or a launch opts into a named persistent profile through
`BrowserOpenOptions` (see below). `Config.ProxyURL` is passed to Chrome as
`--proxy-server` together with `--proxy-bypass-list=<-loopback>`, so both
ordinary hosts and loopback targets are evaluated by the PwnTerm Egress Scope
Gateway instead of Chrome's implicit localhost bypass. Production callers
should always supply the active gateway proxy URL.

The engine exposes `Navigate`, `Snapshot` (URL/title, visible body text and a
bounded accessibility-tree rendering), `Screenshot`/full-page screenshot,
`ClickSelector`, `TypeSelector`, `Evaluate` and idempotent `Close`.
Accessibility payloads are decoded tolerantly so new Chrome `ignoredReasons`
values do not break snapshots. Chrome discovery checks `PWNTERM_CHROME_PATH` and
common macOS/Linux/Windows locations; real-Chrome tests skip cleanly when no
browser is installed.

The deferred `browser` tool (action `open|navigate|snapshot|wait|click|type|scroll|
evaluate|storage|dom|screenshot|tabs|new_tab|switch_tab|close_tab|cookies|cookie_set|cookie_delete|annotations|upload|downloads|download|download_wait|dialog|console|console_clear|har|har_clear|profiles|profile_delete|press|list|close`)
is registered through `HostTools` for the main session
and subagents, and the App lazily creates one process-wide `browser.Manager`
with the active gateway proxy (`PWNTERM_BROWSER_HEADED=1` opts into a headed
local window; default is headless, and `open`'s per-session `headed` option can
override that default for one session). RoE preflight classifies `open`/`navigate`
as recon with extracted URL targets, `click`/`type`/`evaluate` as
controlled_poc, and `snapshot`/`wait`/`scroll`/`storage`/`dom`/`screenshot`/`cookies`/`annotations`/`list`/`close` as non-target; actual
subresource and redirect enforcement remains at the gateway. A screenshot with
a bound task saves a `browser_screenshot` artifact and a `screenshot` Evidence
record (SHA-256, session, URL, host); unbound runs fall back to a 0600 temp PNG.
The Web UI now has a read-only **Browser** workspace backed by auth-guarded
`GET /api/v1/browser/sessions` (cached id/url/title metadata) and
`GET /api/v1/browser/sessions/{id}/frame` (no-store viewport PNG, fetched as an
authenticated blob). It refreshes about once per second, pauses when hidden, and
supports manual refresh. The daemon also exposes `POST .../{id}/control`
(take/release an expiring operator lease) and `POST .../{id}/input`
(normalized click, text, special keys, scroll); operator input is rejected
without an active lease and the agent `browser` tool is blocked while the lease
is held. The React Browser workspace now exposes Take/Release control, a
clickable viewport (normalized coordinates) and text/key/scroll controls with
lease/error feedback. Browser sessions also support multiple tabs (tab-1 is the
initial tab; last-tab close is rejected) and CDP-level cookie export (including
HttpOnly) plus set/delete.

Operator annotations are bounded, in-memory, per-session notes (max 200 per
session, text <= 4 KiB, optional normalized `x`/`y` 0..1, URL/title snapshot,
author `operator`, `created_at`). The auth-guarded daemon routes are
`GET`/`POST /api/v1/browser/sessions/{id}/annotations` and
`DELETE /api/v1/browser/sessions/{id}/annotations/{annotationId}`; the
read-only `browser` action `annotations` lists them (non-target for RoE; it is
allowed while the operator holds the control lease, unlike page-driving
actions). Remote Fleet sessions share the same coordinator-side note and
timeline stores through the remote hub described below. Each session also
keeps a bounded action timeline (500 events) of successful `browser` tool
actions (local and remote), operator `/input`, control take/release and
annotations, exposed by `GET /api/v1/browser/sessions/{id}/events` (no-store).
Events are safe summaries only: typed text, cookie values, evaluate
expressions/results and page content are never recorded. Screenshot events
carry artifact/evidence ids + SHA-256; `GET .../events/{eventId}/screenshot`
serves the already-persisted `browser_screenshot` artifact (never a new
capture), including artifacts created by remote screenshots. The React Browser
workspace adds an annotate mode (frame clicks place a note anchor instead of
sending a click to the page), numbered pins over the viewport, a notes list
with delete, and an action timeline panel with prev/next/latest stepping,
selected-event detail and the accumulated URL/title/tab state at that step.
Notes and events live only in the coordinator's memory: they are cleared when
the session closes and lost on restart, are not persisted in the platform
store. "Replay" means this action/annotation timeline (not recorded video).

The `browser` tool also accepts additive `node`/`via` fields on `open`; all
actions then route to a browser session on that Fleet drone (headless by
default; optional relay via). The drone runs a per-session `browser.Manager` behind either a
dedicated loopback egress gateway pinned to the task's synced scope policy
(node-only) or a per-session tunnel proxy through the relay (via). Remote
screenshots return bounded PNGs and become normal coordinator artifacts +
`screenshot` Evidence. The coordinator pushes the task RoE before remote open;
sessions are task-owned, capped at 8 per drone and reaped on disconnect.
`RoESyncPayload` now includes the full versioned RoE; per-session remote
browser gateways use it to enforce time windows, expiry, kill switch and
forbidden systems (legacy payloads without the full RoE still fall back to the
synced ScopePolicy).

### Remote browser hub, Web workspace and action parity (v3.1.0)

Remote Fleet browser sessions are first-class in the coordinator process.
`internal/browser/remote_hub.go` attaches a shared `RemoteHub` to the
process-wide `browser.Manager` (the same Manager instance shared by every
`BrowserTool` and the daemon Web server), holding per-session metadata (opaque
session id, task id, node, via, runtime id, URL/title, tab id, profile, headed),
a bounded annotation store (same 200-note/4 KiB/normalized-x-y semantics as
local) and the same 500-event safe-summary timeline. `BrowserTool` mirrors
`open`/action/`close` into the hub; `Manager` annotation/event/control methods
dispatch to either a local `Session` or a `RemoteSession`, so the operator lease
map remains the single source of truth for both. The daemon
`GET /api/v1/browser/sessions` now returns local sessions unchanged plus remote
sessions with additive `remote:true`, `node`, `via`, `task_id`, `runtime_id`,
`profile`, `headed` fields. For remote sessions the existing auth-guarded,
no-store routes work: `/frame` fetches a bounded viewport PNG through the Fleet
screenshot RPC without creating an artifact; `/control` takes/releases the same
expiring operator lease; `/input` maps normalized click/text/special-key/scroll
onto bounded remote actions (`evaluate` viewport + internal `click_at`,
`type_text`, `press`, `scroll`); `/annotations` GET/POST/DELETE and `/events`
use the shared hub; `GET .../events/{eventId}/screenshot` serves persisted
`browser_screenshot` artifacts referenced by remote screenshot events. Operator
takeover blocks agent remote page actions and `close` exactly as locally
(reading `annotations` remains allowed), lease expiry returns control to the
agent, and agent actions never refresh the lease. Remote timeline privacy is
the same as local: typed text, cookie values, evaluate expressions/results and
page content are never recorded; summaries are bounded safe strings and
remote screenshot events carry only artifact/evidence ids + SHA-256.

Remote action parity on the drone: `press`, `dialog` (accept/prompt_text, with
`dialog_auto_dismiss=false` forwarded on remote `open` and updatable on an
existing session), `console`/`console_clear`, `har`/`har_clear`,
`upload`/`download`/`downloads`/`download_wait`, and snapshot `elements` + type
fallback/omitted-selector semantics now work against remote sessions. Internal
operator-input-only actions (`click_at`, `type_text`, `dialog_auto`) are in the
drone whitelist but not in the agent tool action list. Remote upload validates
explicit paths with the same `ResolveUploadPaths` rules and default permission
confirmation as local, reads the bytes, and sends them in a bounded RPC
(at most 8 files / 8 MiB total per action; `fleet.MaxRemoteBrowserTransferBytes`);
the drone stages them in a private per-session temp dir (kept until session
teardown because Chrome may read them lazily; at most 32 MiB staged per session)
and the result carries only names/sizes. Remote downloads transfer completed
files back in a bounded RPC (same 8 MiB / 8 files per action cap) and the
coordinator persists them as `browser_download` artifacts + `file` Evidence
exactly like local downloads; over-cap transfers fail explicitly instead of
being truncated and the drone temp copies remain until session close. Drone
paths are never returned for remote downloads/listings. The Web UI shows a
Remote badge plus node/via/task details in the session list and detail header,
keeps local sessions unchanged and defensively normalizes old daemons missing
the additive fields.

Remote browser traffic capture: `egress.Config.TrafficSink` lets a drone
browser gateway (node-only sessions) buffer allowed plain-HTTP proxy exchanges
in a bounded drop-oldest `TrafficBuffer` (128 records). `RemoteBrowserResult`
carries drained batches on open/action/close (per-reply cap 64 records / 2 MiB,
with `TrafficDropped`); the coordinator BrowserTool persists them through
`platform.Store.AddTraffic` with the owning task, `Source=remote_browser`, and
trusted runtime/via ids. Only counts appear in tool results/timeline; traffic
content never enters annotations or timeline summaries. Constraints: via/relay
sessions use raw tunnel streams (not captured), HTTPS CONNECT is not captured
(same as local egress capture), Web-takeover frame RPCs bypass BrowserTool so
their traffic is not persisted, and failed RPC replies retain their buffer for
the next successful action/close. Batches are drained atomically; duplicate
records are avoided structurally.

Limitations of this slice: the remote hub, its notes/events and the operator
lease are coordinator-process memory only; a coordinator restart (or transport
disconnect, which tears down the drone session) loses them, and there is no
restart-persistent remote registry/reconnect. Remote upload/download is capped
at 8 MiB / 8 files per action, profile listing/deletion remains local-only, and
remote viewport recording is not available. The `browser` tool still needs an
active task with synced RoE for remote sessions; profiles are task-scoped on
the drone.

### Named persistent browser profiles and per-session headed mode

The ephemeral default is unchanged: without a `profile`, a session gets a fresh
temporary Chrome user-data directory that chromedp removes on `Close`. `open`
accepts two additive per-session options, both applied only to that open:
`profile` (named persistent profile) and `headed` (bool, overriding the global
headless default for this session only; `true` opens a visible Chrome window and
requires a desktop session on the host running Chrome, `false` forces headless,
omitting uses `PWNTERM_BROWSER_HEADED` locally or the drone's headless default).
They never mutate the process-wide `Manager` configuration, and the open result
reports the effective `headed` state plus `profile` when a named profile was
used. `open` with an existing `session_id` may repeat matching values but
refuses to change a live session's profile or headed mode; `navigate`'s
implicit auto-open uses the defaults. Headed launch plumbing is unit-tested and
the headless override is exercised with real Chrome; no test requires a visible
display.

Profile names are 1-64 lowercase ASCII letters, digits, dash or underscore (no
dots, spaces or path separators); invalid names are rejected before Chrome is
discovered and before any directory is created. Named profile directories live
under a configurable root: `Config.ProfilesDir` (internal/tests) wins over
`PWNTERM_BROWSER_PROFILES_DIR`, which wins over
`<pwnterm home>/browser-profiles` (`PWNTERM_HOME` or `~/.pwnterm` via
`storage.Current()`). The root is created lazily with mode 0700 and an existing
root is tightened to 0700; a symlinked root is refused. Each profile directory
is created/tightened to 0700, a symlinked or non-directory profile path is
refused, and all name-based filesystem access goes through `os.Root`; the
resolved profile path must equal `<resolved root>/<name>`. A second live (or
in-flight) session for the same profile name is rejected with a clear
"already in use" error instead of racing Chrome's user-data lock.

A named profile is deliberately a durable credential store: cookies,
localStorage and other Chrome profile state written by one session survive
`Close` and are visible to later sessions that open the same profile name (even
after a process restart or a new `Manager`). Close the session to flush state;
profiles are never auto-deleted. Cleanup is explicit via the
`profile_delete` action, which removes only `<root>/<name>` (never the root,
never a symlinked directory) and refuses while any live or opening session uses
that profile. `profiles` lists names, whether the directory exists and whether
it is active; neither action reads or returns cookie/localStorage contents.
Local profiles are shared host-wide by name (any later session or task naming
the same profile can read it); operators should not reuse a profile name across
engagements unless that continuity is intended. `profiles` (read-only) and
`profile_delete` (local admin) are local-only: an explicit `node`/`via` or a
node-pinned worker gets an explicit unsupported error. RoE classifies `profiles`
as non-target/none and `profile_delete` as local_admin/none; `open` with
profile/headed is still classified by its URL. `profile_delete` reads local
credential-bearing profile state and is destructive, so the default `browser`
permission policy requires a one-off confirmation whose detail lists only the
profile name (`--yes` / bypassPermissions keep their existing auto-approval
semantics; explicit allow rules still take precedence).

Remote support: `RemoteBrowserOpenRequest` gained `profile` and a pointer
`headless` (nil = drone default headless; false = headed), and the drone echoes
`profile`/`headed` in the open payload so the coordinator only records
drone-acknowledged state. The drone validates the profile name and stores it
under a per-task directory,
`<profiles root>/tasks/<sha256(taskID)[:32]>/<name>` (same root precedence as
local; `drone.Config.BrowserProfilesDir` overrides for tests/operators).
Task-scoping means two tasks on the same drone cannot read each other's cookies
via a profile name, while sessions of the same task still share the profile
across close/reopen; a second live same-task session for that profile is
rejected. Remote profile listing/deletion is not implemented (local-only
actions above); profiles created on a drone stay on that drone and are removed
only by an operator on that host. Real-Chrome tests cover local
persistence/ephemeral isolation and a drone `browser_open` → `evaluate` →
`browser_close` → `browser_open` cookie/localStorage round trip; unit tests
cover validation, path/symlink guards, active-profile deletion, headless
override mapping and remote protocol payloads.

A `browser_agent` tool wraps the existing sub-agent runner with a browser-first
prompt (natural-language task + optional `start_url`), so multi-step browser work
can be delegated with the same RoE/model/evidence workspace; it is a thin
browser-specialized Agent wrapper, not the optional browser-use engine adapter.

File transfer and observation actions (local and remote). The `browser` tool
also exposes `upload`, `download`, `downloads`, `download_wait`, `dialog`,
`console`, `console_clear`, `har` and `har_clear`. All nine are implemented
against the local Session/CDP state and, since v3.1.0, mirrored on the drone's
remote action executor (see the remote hub section above; remote transfer is
bounded to 8 files / 8 MiB per action). `upload` attaches at most 8 explicit
local files (64 MiB total locally) to the first `<input type=file>` matching
`selector` via
`DOM.setFileInputFiles`; paths are absolute or workspace-relative (resolved
against the tool cwd; relative symlinks that escape the cwd are rejected), must
be regular files, and are validated from metadata before Chrome is touched.
Because upload sends local file contents to a page, the default permission
policy confirms it with a one-off prompt whose detail lists file base names and
the selector only (`--yes` / bypassPermissions keep their existing auto-approval
semantics; explicit allow rules still take precedence). Upload results and
timeline events carry names, sizes and the selector, never file contents.

Downloads use `Browser.setDownloadBehavior(allowAndName, eventsEnabled)` on the
browser-level session for the per-session directory
`<OS temp>/pwnterm-browser-downloads/<session>`;
`Browser.downloadWillBegin/downloadProgress` events rename completed GUID files
to sanitised, collision-free names (`report.txt`, `report (1).txt`). `download`
clicks `selector` and waits (default 15 s, max 60 s), `download_wait` waits for
downloads triggered by an earlier click, and `downloads` lists completed files.
The directory is bounded to 32 files / 64 MiB per file / 256 MiB total (oldest
files are evicted and reported; an oversized file is removed and reported as an
error) and is removed on Close. When a task is bound the files are also
persisted as `browser_download` artifacts and `file` Evidence (SHA-256, size,
host); unbound runs keep the 0600 temp files only. Download results carry
`artifact_id`/`evidence_id`/`sha256` per file; timeline events carry names,
counts, bytes and the first artifact reference only.

Dialogs are captured from `Page.javascriptDialogOpening/Closed` per tab
(bounded 20-entry history) and auto-dismissed with accept=false by default
(alert acknowledged; confirm/prompt resolve to false/null) so a page alert
cannot stall later actions. `dialog` takes `accept` and optional `prompt_text`:
with an open dialog on the active tab it resolves that dialog; with none open it
arms one-shot handling for the next dialog (accept/prompt_text for prompts, or
dismiss); later dialogs revert to auto-dismiss. `open` accepts
`dialog_auto_dismiss=false` (local and remote): dialogs then stay pending, other
page actions fail fast with a dialog-pending error instead of blocking, and
`dialog` resolves the pending dialog. On a remote session the policy is
forwarded on `open` and can also be changed on an existing session with
`open`'s `dialog_auto_dismiss` option; snapshot includes recent `dialogs` and
any `pending_dialog` on both paths. A selector click that synchronously opens a
still-pending dialog blocks inside CDP input dispatch until the dialog is
handled, so explicit pending handling uses an asynchronous trigger (e.g.
`evaluate` with `setTimeout`) or the armed-policy flow. Snapshot includes recent
`dialogs` and any `pending_dialog`.

Console/HAR capture is event-driven: `Runtime.consoleAPICalled`,
`exceptionThrown` and `Log.entryAdded` feed a 500-entry console ring (text <=
4096 bytes per entry, sequence, source `console-api`/`exception`/`log`, URL/line,
tab id) exposed by `console` and cleared by `console_clear`.
`Network.requestWillBeSent/responseReceived/loadingFinished/loadingFailed` feed
a bounded HAR 1.2 subset (200 entries, 512 KiB JSON; oldest dropped with counts)
exposed by `har` and cleared by `har_clear`: request/response headers, status,
mime type, query string, timing and encoded body sizes only. Bodies, cookies and
auth are not captured; sensitive headers (Cookie, Set-Cookie, Authorization,
Proxy-Authorization and token/secret/password/api-key style names) are exported
as `(redacted)`. Full URLs (including query strings) and non-sensitive headers
are retained; POST bodies are not captured. Console/HAR content is untrusted
page data and is never copied into the timeline (counts only). All observation
state is in-memory per session and cleared on Close. Console/HAR are also
implemented for remote sessions (captured by the drone session, relayed as the
same bounded payloads; remote uploads/downloads are bounded transfers as
described above). The local-only actions are now only `profiles` and
`profile_delete`.

Local viewport recording and replay: every local session automatically runs
`Page.startScreencast` on the active tab (JPEG q60, up to 1280x900) into a
bounded per-session ring (300 frames / 5 minutes / 20 MiB / 2 MiB per frame;
oldest evicted with `dropped`, stable monotonic frame indexes). Frames are
cleared on Close; `PWNTERM_BROWSER_RECORDING=0` (or `browser.Config.Recording`)
disables capture. `GET /api/v1/browser/sessions/{id}/recording` returns a
no-store manifest (frames with relative `time_ms` and absolute `at`, bounds,
dropped); `.../recording/{index}` serves the JPEG (`image/jpeg`, no-store,
nosniff) behind the normal auth/CSRF/edge guards. The Web Browser workspace has
a replay player: play/pause, scrub, step, event-to-nearest-frame jump and an
explicit "not available" state for remote sessions. This is a bounded
screencast, not an audio video file: active tab only, no cross-restart
recording, no downloadable movie; frames are in memory and lost on Close.

Optional external bridges: [BROWSE-ADAPTER.md](BROWSE-ADAPTER.md) documents how
to connect opencode `browse` as an MCP server for a real logged-in browser, and
[BROWSER-USE-ADAPTER.md](BROWSER-USE-ADAPTER.md) documents the `browser-use --mcp`
bridge. Both are user-installed, outside the PwnTerm egress scope/kill-switch,
and are not part of the controlled browser tool's lease/annotations/timeline.
The in-process browser engine remains PwnTerm's controlled path.

Still to come: restart-persistent remote session registry/reconnect, remote
viewport recording, and a native in-process browser-use engine adapter (the MCP
bridge is documented instead).

DeepSeek live note: earlier validation against DeepSeek's official API
(`deepseek-flash`) completed HTTP recon and reflected-XSS proof-of-concept
validation end-to-end without over-refusal; DeepSeek now auto-selects the
`relaxed` template, which keeps that direct posture with scope/rate evidence
and redaction guidance.

## Distribution

- `scripts/install.sh` downloads the platform release asset, verifies it
  against `checksums.txt` and installs `pwnterm` into
  `${PWNTERM_INSTALL_DIR:-$HOME/.local/bin}`.
- `expiol/homebrew-tap` hosts `Formula/pwnterm.rb`; the formula is
  rendered from release checksums by `scripts/render-brew-formula.sh`.
- `npm/` contains the `pwnterm` npm package (`bin/pwnterm.js` +
  `scripts/postinstall.js`) which downloads and SHA-256 verifies the matching
  release binary during `postinstall`. `npm install -g pwnterm` exposes
  the `pwnterm` command.
- The release workflow publishes GitHub release assets, then updates the tap and
  publishes npm when `HOMEBREW_TAP_TOKEN` / `NPM_TOKEN` secrets are configured.
