# AutoPentest Go — Architecture

## Goals of the 3.0 refactor

1. **Pure CLI.** The Wails desktop app, its Vue frontend, the desktop service
   layer, the desktop-only memory subsystem and the traffic-capture shell have
   been removed. One Cobra binary owns the product surface.
2. **Red-team automation, not a generic coding assistant.** The runtime keeps an
   engagement workspace (task, scope, assets, findings, evidence, reports) and
   drives real security tools through a small set of workspace-aware tools.
3. **Embedded tool adapters.** A catalog of 40 common red-team tools ships inside
   the binary with install recipes, verification commands, usage patterns and
   operating guidance. Adapters can be installed manually (`autopentest tools
   install`) or selected by the model during a conversation.
4. **Two prompt templates.** Local/unrestricted models get an aggressive
   offensive-operator prompt; hosted commercial models get a guarded prompt with
   authorization framing, approval gates, scope discipline, conservative rates,
   evidence preservation and redaction.
5. **Boring dependencies.** Only `cobra`, `go-sqlite3`, `doublestar` and
   `gorilla/websocket` (MCP WebSocket transport) remain.

## Open-source references

| Project | What was borrowed |
| --- | --- |
| ARTEX (`RuoJi6/ARTEX`) | Engagement = task 1:1 with an exploration graph; task scope as the authorization and coverage boundary; planner/worker intent states; activity timeline as authoritative state. |
| PentAGI | Autonomous pentest agent orchestration, per-engagement container/tool isolation, structured reporting. |
| HexStrike AI | Tool adapter catalog concept: machine-readable tool metadata, install recipes and usage notes exposed to the agent. |
| ProjectDiscovery toolchain (`subfinder`, `httpx`, `nuclei`, `naabu`, `katana`, ...) | Default recon → probing → vulnerability validation pipeline and low-noise defaults. |
| Claude Code / opencode | Tool-calling loop, permission model with allow/deny/ask rules, `AGENTS.md`-style skills, plan mode and slash-command REPL. |
| MITRE ATT&CK / Atomic Red Team | Technique-oriented posture and reporting language (workflow modes include recon, attack, audit, analysis, report). |
| pi-mono (`badlogic/pi-mono`) / pi coding agent | Provider-neutral agent loop, tool execution model, session context management/compaction patterns and TUI-free CLI ergonomics. |
| Shannon (`KeygraphHQ/shannon`) | Autonomous white-box/black-box pentest workflow boundaries, evidence-first reporting and phase gating. |
| CAI (`aliasrobotics/cai`) | Modular offensive-security agent tooling, human-in-the-loop checkpoints and reproducible tool orchestration. |
| OpenAI Codex CLI (`openai/codex`) / opencode (`sst/opencode`) | Sandbox/permission boundaries, `/compact`-style context compaction, non-interactive JSON event streams and headless operation. |
| Crush (`charmbracelet/crush`) / Cline (`cline/cline`) | CLI/TUI UX patterns, project context discovery, tool call approvals and session persistence. |
| Context compaction patterns from pi-mono / Codex / opencode | Deterministic context budgeting, summary-plus-recent-tail compaction that preserves tool_use/tool_result pairs, and explicit `/compact` / `/context` operator controls. |
| GoReleaser / GitHub release actions | Reproducible cross-platform binary builds, checksums and release automation. |

## Package map

```text
cmd/cli/                 Cobra entry point and subcommands
internal/
  cli/                   App lifecycle, REPL, print mode, permission prompts, slash commands, doctor
  prompt/                Two system-prompt templates, workflow modes, style auto-selection
  catalog/               Embedded catalog.json, install state, SKILL.md rendering
  query/                 Model ⇄ tool loop (SDK-style events, usage, stop hook)
  agentloop/             One model turn, tool schema projection, stop-hook evaluation
  api/                   Provider-neutral client: Anthropic, OpenAI-compatible, Bedrock, Vertex, Foundry
  services/              Shared tool execution, result clipping, MCP client/manager
  services/api/          Auth/transport/retry primitives for the provider clients
  tools/                 Built-in tools, workspace tools, catalog tools, skill loader
  platform/              SQLite engagement workspace (tasks/assets/findings/evidence/traffic/reports/graph)
  settings/              config.json and provider profiles (0600)
  storage/               Unified ~/.autopentest-go layout and legacy migration
  state/ hooks/ tasks/   Goal stop-guard, hook registry, background sub-task registry
  utils/ types/          Permissions, Bash safety analysis, shell parsing, shared types
```

Dependency direction:

```text
cmd/cli → cli → {query, tools, platform, catalog, settings, prompt, storage, services}
query   → {agentloop, api, hooks, prompt, state, services, storage, types, utils}
tools   → {catalog, platform, tasks, types, utils, constants, storage}
catalog → storage
prompt  → (stdlib only)
platform→ (sqlite only)
```

## Context management and compaction

`internal/query/compaction.go` implements a provider-agnostic context budget:

- Budget is measured in characters (`DefaultContextCharBudget = 300000`, override
  with `AUTOPENTEST_CONTEXT_CHARS`) so it works identically for Anthropic,
  OpenAI-compatible and local endpoints.
- Before every model request the engine estimates system + message size. When
  over budget it replaces the oldest messages with a compact summary while
  keeping the most recent complete `tool_use`/`tool_result` sequence intact.
- The summary preserves the earliest user request as an anchor, keeps recent
  dropped messages, caps its own size, and reminds the model that workspace
  state is authoritative.
- Operators can inspect usage with `/context`, configure the budget with
  `autopentest config set --context-chars <n>`, `--context-chars`, `/context set <n>`
  or `AUTOPENTEST_CONTEXT_CHARS`, and force a half-size pass with `/compact`;
  every automatic compaction emits a `system` SDK event with `subtype=compacted`
  and before/after counters.
- Engine state (messages, usage totals and compaction counters) is carried across
  provider/model/prompt/workflow/context-budget rebuilds, so changing settings
  mid-session does not discard conversation history or compaction accounting;
  binding or creating a different task starts a fresh conversation.

## Skills and progressive loading

- Embedded built-in skills: `autopentest-config` (safe configuration guide for
  models) and `skill-creator` (how to author skills/custom catalog packs).
- Skill discovery merges built-ins with `~/.autopentest-go/skills/<name>/`
  (installed skills override built-ins by name).
- Progressive disclosure: the system prompt/tool description only exposes skill
  names + descriptions; `Skill(skill_name)` loads `SKILL.md` and lists bundled
  files (no eager file contents); `Skill(skill_name, file="references/...")`
  loads one referenced file with traversal/size guards, or the model can use
  `Read`.

## Tool execution pipeline

- Calls in one model turn are validated and permission-checked in input order.
- In a batch, adjacent tools exposed as `IsConcurrencySafe` run concurrently
  with a bounded fan-out (`maxParallelTools = 4`); mutating/sequential tools run
  in order. Results, audit callbacks and provider messages always retain the
  model's original tool_use order.
- Tool outputs are capped per tool and per aggregate message; failed commands
  preserve both head and tail diagnostics plus the compact error reason.
- Nil outputs are normalised to empty strings instead of `"<nil>"`.

## Data flow

1. `cli.App.Initialize` loads `config.json`, resolves the effective provider /
   model / prompt style, opens `platform.db`, loads the catalog and binds an
   optional task (`--task`).
2. `cli.App.rebuildEngine` registers the canonical tool set plus host tools:
   task manager, sub-agent runner, ask-user, plan controller, catalog tools,
   workspace tools and skill tool.
3. `query.QueryEngine` loops: build system prompt from `internal/prompt`, call
   the model, execute tool calls through `services.ToolExecutionService`,
   append results, evaluate stop hooks, repeat until completion or `MaxTurns`.
4. Workspace tools write assets/findings/facts/intents and record activity;
   `http_request` enforces task scope and records traffic.
5. `platform.Service` renders Markdown/HTML reports and ZIP/CSV exports.
6. `catalog.Manager` installs adapter `SKILL.md` files into
   `~/.autopentest-go/skills/` so the `Skill` tool can load them; install state
   lives in `~/.autopentest-go/tools/installed.json`.

## Prompt templates

`internal/prompt` exposes `StyleAggressive`, `StyleGuarded` and `StyleAuto`.

- **aggressive**: direct offensive operator; assumes authorization within scope;
  no hedging/disclaimer padding; enumerates alternative techniques; concrete
  commands/payloads; minimum proof of impact then deepen.
- **guarded**: frames the work as authorized security testing for online models;
  requires scope statements before intrusive steps, confirmation/blast-radius
  notes, conservative request rates, evidence and reproducibility, secret
  redaction, defensive context with remediation, and avoids unnecessary
  disclaimers when clearly in scope.
- **auto**: local endpoints (`localhost`, `127.0.0.1`, Ollama, vLLM, LM Studio),
  custom OpenAI-compatible endpoints and non-commercial providers select the
  aggressive template; hosted endpoints (Anthropic, OpenAI, DeepSeek, Moonshot,
  Groq, Mistral, Silica, DashScope, OpenRouter, Bedrock, Vertex, etc.) select
  the guarded template.

Both templates share the same environment, tool discipline, output style,
workflow modes and engagement sections, so behavior differences are limited to
operating posture and safeguards.

## Embedded tool catalog

`internal/catalog/catalog.json` is embedded with `go:embed`. Each pack carries:

- `name`, `category` (`recon|web|vuln|creds|ad|cloud|exploit|utility`),
  `summary`, `homepage`, `tags`
- `risk` (`low|medium|high`) and `requires_scope`
- `install` recipes (brew/apt/go/pipx/...), `verify` command
- `usage` patterns and an `adapter` guidance paragraph

Custom packs can be placed in `~/.autopentest-go/tools/catalog.d/*.json` and are
merged over embedded definitions by name.

Installation writes `~/.autopentest-go/skills/<name>/SKILL.md` and records state
in `tools/installed.json`; the underlying binary is not installed unless
`--run` is passed. Recipe selection honors an explicit `--manager`, otherwise
picks the first recipe whose package manager exists on this OS (brew/go/pipx/
apt); there is no speculative fallback to an incompatible recipe. `--run`
requires confirmation (or `--yes`). The agent gets `list_tool_catalog`,
`search_tool_catalog`, `get_tool_pack` and `install_tool_pack`; installing with
`run=true` requires operator approval.

## Security and safety controls

- Scope allow/deny on `http_request`; scope expansion requires explicit
  confirmation (`add_task_scope`), deduplicated so the inner tool check does not
  prompt twice.
- Bash safety gate (`utils.BashCommandIsSafe`) denies or asks for dangerous
  constructs (`curl | sh`, `eval`, command substitution).
- Permission rules (allow/deny/ask) plus modes: `default`, `acceptEdits`,
  `bypassPermissions`, `plan`, `dontAsk`.
- Non-interactive mode fails closed for confirmations unless `--yes` or
  `bypassPermissions`.
- `catalog.Manager` only executes commands embedded in the trusted catalog or
  operator-provided `catalog.d` packs.
- API keys are stored in `~/.autopentest-go/config.json` mode `0600` and masked
  in `config show` / `profiles`.

## Extension points

- Add a new tool pack by appending to `internal/catalog/catalog.json` or dropping
  a JSON file into `~/.autopentest-go/tools/catalog.d/`.
- Add a new provider in `internal/api` (existing patterns for Anthropic,
  OpenAI-compatible, Bedrock, Vertex, Foundry).
- Add MCP servers via the MCP config; the CLI connects them at session start and exposes each remote tool to the agent as `mcp__<server>__<tool>`, while `autopentest mcp list|tools` inspects them.
- Add skills under `~/.autopentest-go/skills/<name>/SKILL.md` (the `Skill` tool
  discovers them automatically).


## Release update notification

`internal/update` checks GitHub Releases (`releases/latest`) at most once per
24 hours. Results are cached in `~/.autopentest-go/update-check.json` (0600)
and only a newer semantic version prints a short stderr notice; JSON stdout and
command exit codes are untouched. The check runs from `PersistentPreRun`,
ignores network errors, and can be disabled with
`AUTOPENTEST_NO_UPDATE_CHECK=1` or `AUTOPENTEST_UPDATE_CHECK=0`. The API URL is
overridable for tests via `AUTOPENTEST_UPDATE_CHECK_URL`.

Guarded-prompt note: live validation against DeepSeek's official API
(`deepseek-flash`) completed HTTP recon and reflected-XSS proof-of-concept
validation end-to-end without over-refusal or redundant confirmation stalls;
the template explicitly permits authorized in-scope PoC validation while
keeping scope, blast-radius, evidence and redaction guidance.
