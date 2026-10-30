# AutoPentest Go — Current State Map

Snapshot of `main` @ `5c8cba8`. **Caveat:** other agents were modifying the working tree during this
survey (`internal/desktop/service.go`, `internal/storage/layout.go`, a new `internal/platform/`,
`docs/refactor/plan.md`). Numbers below come from the working tree at survey time; treat them as
±a few hundred LOC. No source file was modified for this document.

| Metric | Value |
|---|---|
| Module / files | `autopentest-go`, `go 1.26.5` · 265 Go files (194 non-test, 73 test) · 299 tracked |
| LOC | 56,348 non-test / 13,225 test · 444 test functions · 18 internal package dirs (+4 nested) |
| Frontend | 1 JS entry (6,136 lines) + 4,256 lines CSS, Vite 8, no framework |

---

## 1. Entry points and build

| Entry | File | Build |
|---|---|---|
| Desktop (Wails v2) | `main.go` (30 lines) | `wails build`, `make desktop-build` |
| Desktop adapter | `app.go` (283) | root package; `//go:embed all:frontend/dist` |
| CLI (Cobra) | `cmd/cli/main.go` (~230) | `go build -o autopentest-go ./cmd/cli` |

`main.go`'s `//go:embed all:frontend/dist` means the **root package cannot compile from a clean
clone**. Every CI job and `make build` therefore scopes to `./cmd/... ./internal/...`
(`GO_PACKAGES`). `make desktop-go-build` depends on `frontend-build` to work around it.

`app.go` binds exactly one struct, `*DesktopApp`, exposing **46 methods** and **6 Wails events**
(`chat:event`, `memory:compact`, `permission:request`, `task:notification`,
`tool-repository:progress`, `evidence:recorded`). ~30 `type X = internal/...` aliases exist solely
to keep the Wails binding generator out of `internal/` — the adapter's only real job.

`wails.json`: `frontend:install=npm install`, `frontend:build=npm run build`, `productVersion 2.1.99`.
Version is duplicated in `wails.json`, `cmd/cli/main.go:version`, and `internal/constants/product.go`.

Makefile targets: `build`, `cli`, `frontend-install/build/test`, `desktop-build/dev/go-build`,
`fmt`, `fmt-check`, `vet`, `lint`, `test`, `test-all`, `race`, `cover`, `check`, `tools`, `clean`.

**Desktop vs CLI sharing:** shared are `agentloop`, `api`, `tools`, `services`, `memory`, `storage`,
`state`, `tasks`, `types`, `hooks`, `utils`. **The loop itself is not shared** —
`query/engine.go` (CLI) and `desktop/service_stream.go` (desktop) both drive turns, and desktop
*additionally* instantiates `query.QueryEngine` for sub-agents, so both loops run in one process.

---

## 2. Package inventory (`internal/`)

`files` = non-test `.go` files, `loc` = non-test lines.

| Package | files | loc | Purpose | Key exports |
|---|---|---|---|---|
| `agentloop` | 1 | 203 | One model turn; the only real shared loop piece | `ToolsForAPI`, `RunModelTurn`, `TurnSink`, `EvaluateStopHook` |
| `api` | 7 | 1,675 | Provider-neutral client + Anthropic/OpenAI providers | `Client`, `MessageRequest/Response`, `ContentBlock`, `StreamChunk` |
| `cli` | 3 | 747 | Terminal host (Bubbletea TUI) | `App`, `Config`, `Initialize`, `Run` |
| `commands` | 2 | 876 | Slash-command registry | `Registry`, `CommandHandler`, `ParseCommand` |
| `constants` | 23 | 3,345 | Prompt text, tool names/descriptions/schemas, limits, pricing | `Tool*`, `Desc*`, `Get*ToolSchema`, `AsyncAgentAllowedTools` |
| `desktop` | 18 | 7,469 | **The product**: sessions, streaming, permissions, MCP, tool repos, cron | `Service` (121 methods), `AppSettings`, `SubmitSessionTurn` |
| `hooks` | 1 | 279 | Hook event registry | `Registry`, `HookEvent`, `HookInput/Output` |
| `memory` | 32 | 7,256 | Sessions, memories, FTS+vector, evidence, redaction, compaction, usage | `Service`, `Settings`, `Entry`, 12 interfaces in `store.go` |
| `query` | 1 | 800 | CLI/SDK turn loop, reused for sub-agents | `QueryEngine`, `SubmitMessage`, `RunToCompletion` |
| `services` | 36 | 13,007 | Junk drawer: compaction, cron, plugins, LSP, worktree, analytics, auth, MCP | `CronScheduler`, `WorktreeManager`, `ToolExecutionService`, `Compact*` |
| `state` | 4 | 813 | Goal mode (keyword/regex/cmd) + session state | `GoalManager`, `Goal`, `ParseGoalCommand` |
| `storage` | 2 | 703 | Home-dir layout + legacy migration | `Layout`, `Current()`, `Project()`, `MigrateLegacy*` |
| `tasks` | 6 | 1,469 | Background task registry/executor, teammate bus, teams | `Manager`, `Executor`, `TeammateBus`, `TeamManager` |
| `tools` | 15 | 3,666 | ~30 tool implementations, registry, skill loading | `Registry`, `BaseTool`, `NewToolRegistry`, `LoadSkillDefinitions` |
| `types` | 9 | 2,321 | Cross-package domain types (no tests) | `Tool`, `Message`, `PermissionMode/Rule`, `TaskState` |
| `ui` | 7 | 2,162 | Bubbletea TUI (chat, dialogs, input, status) | `AppModel`, `RunUIWithConfig` |
| `utils` | 20 | 8,655 | Shell AST/safety, quoting, command prefixes, permissions, git, LRU | `PermissionManager`, `BashCommandIsSafe`, `ParseCommandStatic` |
| `vim` | 2 | 718 | Vim keybinding FSM for the TUI | `State`, `Transition` |

Nested: `services/api` (15 files, 3,878 loc), `services/mcp` (12, 3,038), `services/oauth` (2, 594),
`ui/components` (6, 1,680).

### 2.1 Coarse dependency edges

```
constants  -> (none)            storage -> (none)      vim -> (none)
types      -> storage
utils      -> constants, storage, types
hooks      -> utils
api        -> constants, services, services/api     <-- inverted: api depends on services/api
services   -> constants, hooks, services/mcp, storage, types, utils
memory     -> api, services, storage, utils
state      -> hooks, storage, utils
tasks      -> types
tools      -> constants, services, storage, tasks, types, utils
commands   -> storage, utils
agentloop  -> api, hooks, types
query      -> agentloop, api, constants, hooks, services, state, storage, tools, types, utils
ui         -> query, types, ui/components, vim
cli        -> api, commands, constants, hooks, query, services, state, storage, tasks, tools, types, ui, utils
desktop    -> agentloop, api, constants, hooks, memory, query, services, services/mcp, state,
              storage, tasks, tools, types, utils
```

Leak worth naming: `memory` imports `services` for exactly two helpers
(`RoughTokenCountEstimation`, `TruncateToolResultContent`).

---

## 3. The turn engine — one message, end to end (desktop)

1. `frontend/src/main.js` → `DesktopApp.SubmitSessionTurn` via `frontend/wailsjs/go/main/DesktopApp.js`.
2. `app.go:DesktopApp.SubmitSessionTurn` → `desktop.Service.SubmitSessionTurn`
   (`desktop/service.go:517`). Empty prompt + attachments → `"请分析我上传的文件。"`;
   `/goal …` short-circuits to `handleGoalCommandTurn` (no model call); a busy session queues the
   turn in `stream.hints` and returns `{Queued:true}`; else `go runSessionStreamLoop` → `runStreamTurn`.
3. `service_stream.go:21 runStreamTurn`: `parseDesktopPromptMode` strips prefixes ·
   `tools.NewToolRegistry()` (14 tools) + 13 host tools + `registerMCPTools` · `api.NewClient` ·
   `prepareChatAttachments` · `memory.BeginUserTurnForSession` · `memory.LoadRules` ·
   `memory.StartTaskRun` + `AddRunObservation` · emit `ChatMessage{Type:"message"}`
4. Loop `for turn := 0; budget.CanContinue(turn); turn++`: `compactMessagesIfNeeded`
   (`service_compact.go`, writes `session_summaries`; force-compacts and retries once on
   `IsContextTooLongError`) → `drainQueuedHints` → `prepareModelContext` (`memory.ContextPreparer`)
   → `api.MessageRequest{Model, MaxTokens:4096, Messages, System: desktopSystemPrompt(), Tools: agentloop.ToolsForAPI(...)}`
5. `agentloop.RunModelTurn(ctx, client, req, true, sink)`. `sink.OnText` → `{Type:"delta"}`;
   `sink.OnToolCall` → `observeToolCall` + `{Type:"tool_call"}` (`streamTurnSink`, `:367`).
6. `runStreamToolUseBatch` (`:613`) → `services.NewToolExecutionService().RunToolUseBatch` with
   `CheckPermission: a.checkToolPermission`. `OnResult` → `memory.RecordToolEvidence` + run
   observation + `{Type:"tool"}` event + `appendAuditEvent` JSONL.
7. Persistence: `memory.AppendAPIMessagesForSession` (assistant + each tool result);
   `recordEstimatedTokenUsage` → `usage_events`.
8. Termination: no tool blocks → stop hook → `completeRunAndGenerateMemories` (LLM memory + evidence
   agents) → `{Type:"result"}` with duration/usage. Budget exhausted → one final no-tools call with
   `budget.FinalInstruction()`, then the same completion path.
9. `app.go` `EventSink.EmitChat` → `wailsruntime.EventsEmit(ctx,"chat:event",…)`.

**CLI:** `cmd/cli/main.go:runMain` → `cli.App.Initialize` (`cli/app.go:81`, builds command registry,
tool registry, task/goal/hook/worktree/teammate/team/permission/cron subsystems) → `Run` →
`runPrintMode` (drains `<-chan any` of `query.SDKMessage`/`ResultMessage`) or `runInteractiveMode`
(`internal/ui`). `query.SubmitMessage` (`query/engine.go:131`) → `executeQueryLoop` (`:176`) does its
own compaction and tool batches but **persists no sessions and no memories**.

---

## 4. Tools, permissions, sandbox, MCP, skills

**Base registry** (`tools/tools.go:120`), 14 tools: `Bash`, `Read`, `Write`, `Edit`, `MultiEdit`
(name is a literal, not a `constants.Tool*`), `Glob`, `Grep`, `WebFetch`, `TodoWrite`, `TaskGet`
(registered with a `nil` manager by default), `LSP`, `Skill`, `PowerShell` (self-guards off-Windows),
`ToolSearch`. **There is no `WebSearch` tool** — only `WebFetch`.

**Host-registered** (+13, identical in `desktop/service_stream.go:26-41` and `cli/app.go:144-158`):
`Agent`, `AskUserQuestion`, `EnterPlanMode`, `ExitPlanMode`, `EnterWorktree`, `ExitWorktree`,
`SendMessage`, `TeamCreate`, `TeamDelete`, `CronCreate`, `CronDelete`, `CronList`, `SyntheticOutput`.
Desktop also exposes every connected MCP tool. Static surface: **27 tools** (desktop: 26 + N MCP,
since `TaskGet` is re-registered and overwrites the nil-manager instance).

**Dead constants, zero implementations:** `ToolWorkflow`, `ToolSleep`, `ToolBrief`,
`ToolDiscoverSkills`, `ToolMCP` (`"mcp__"`). MCP tools are registered under their **raw** server tool
name, so the `mcp__` prefix is unused in practice.

**Permissions — two vocabularies coexist.** `types.PermissionMode` =
`default | acceptEdits | bypassPermissions | dontAsk | plan | auto | bubble` (used by
`utils.PermissionManager` and the CLI) vs desktop strings `ask | approve | full`
(`desktop/service.go:39`, persisted in `AppSettings`). Order
(`service_permissions.go:16 checkToolPermission`): `full` → allow unless plan mode active ·
`validateToolScope` (path gate, denial audited with `Source:"sandbox"`) ·
`utils.PermissionManager.CheckPermission` (deny → allow → ask, `tool(arg-prefix)` + wildcard rules) ·
`ask` → block on a channel until the UI answers, optionally persisted per session/project/global.
Every decision is a `permission_decision` JSONL record.

**Sandboxing is static analysis, not OS isolation** (no seatbelt/landlock/container).
`SandboxMode: workspace | strict | off` (default `workspace`); `strict` runs
`commandEscapesAllowedRoots` + `pathInsideDir` against `settings.Cwd` and `layout.Home`, and
`BashCommandIsSafe` parses the command with a hand-written shell AST
(`utils/bash_parser.go` 1,247 + `utils/shell_ast.go` 1,113 + `utils/bash_security.go` 958) to catch
redirection/`cd`/substitution escapes. The Bash tool also rejects stderr suppression and clamps
timeouts to 120 s / 600 s.

**MCP:** `services/mcp` `ConnectionManager` (stdio + HTTP + WebSocket, `mcp.json` global and
per-project, env expansion, allowlists). Desktop connects non-blocking at startup
(`mcp_integration.go:initMCPAndPlugins`, errors audited) and rebuilds `registerMCPTools` at the start
of **every** turn. CLI only offers `mcp list` / `mcp tools`. Plugin install from URL/git is a stub
(`"URL installation not yet implemented"`).

**Skills:** `tools/skill_loader.go` (158 lines) scans **only** `$HOME/.autopentest-go/skills/*/SKILL.md`;
`cwd` is accepted and explicitly ignored, despite comments about "the current project". Hand-rolled
frontmatter parsing for `name`/`description`, name validated by `^[a-z0-9][a-z0-9-]{0,63}$`.

**Tool repositories:** `desktop/service_tool_repository*.go` (1,654 lines / 4 files) registers
external security-tool repos, syncs each into a generated skill, and runs an LLM verification pass
that actually executes the tool via a `query.QueryEngine`.

---

## 5. Persistence

One SQLite DB, `$HOME/.autopentest-go/usage.db`, opened by `memory.NewService` (`ncruces/go-sqlite3`,
`_txlock=immediate`, `busy_timeout=10000`, `SetMaxOpenConns(1)`, FTS5 registered).

Tables (`memory/schema.go`, versioned via `schema_migrations`): `sessions`, `messages`,
`message_artifacts`, `usage_events` **and** `usage_events_v2` (both live), `session_summaries`,
`memories`, `memory_edges`, `memory_audit`, `evidence_entries`, `settings_state`, FTS5 `memory_fts`,
blob tables `memory_vec` / `summary_vec`. `probeFeatures` creates `__memory_probe_fts` to decide
whether FTS5/vector paths are available and reports `FeatureStatus` to the UI.

Home layout (`storage/layout.go`, override `AUTOPENTEST_HOME`, legacy `AUTOPENTEST_CONFIG_HOME`):
`settings.json`, `config.json`, `usage.db`, `audit.log`, `scheduled_tasks.json`, `state.json`,
`mcp.json`, `.credentials.json`, `.oauth.lock`, `skills/`, `disabled-skills/`, `tool-repos/`,
`plugins/`, `plugin-cache/`, `scratchpad/`, `tasks/` (output logs), `rules/global.md`,
`projects/<slug>-<hash>/{project.json,mcp.json,rules,plugins}`, `worktrees/<id>/`, `legacy/`.
`storage/migrate.go` (520 lines) moves legacy cwd-local state into it.

**Audit log:** `desktop.appendAuditEvent` (`service_permissions.go:329`) appends JSONL, mode 0600,
fields `timestamp, type, sessionId, turnId, toolUseId, toolName, toolInput, decision, behavior,
riskLevel, reason, source, durationMs, content, error`, all free text through
`memory.RedactSensitiveText`. Types seen: `permission_decision`, `tool_call`, `mcp_load_config_error`,
`mcp_connect_error`, `plugin_init_error`.

---

## 6. Memory subsystem

12 interfaces in `memory/store.go` are a genuinely good seam; `Service` (`service.go`) implements all
of them over one `*sql.DB`, and `sqliteStore` is a thin delegating facade — **not** a rival engine.

| Concern | Implementation | Reality |
|---|---|---|
| Session/transcript | `session_store.go`, `message_artifacts.go` | works, persisted |
| Durable memory CRUD | `memory_store.go`, `writer.go`, `memory_audit` | works |
| Lexical search | FTS5 `memory_fts` via `indexer.go` | works (degrades if probe fails) |
| Vector search | `vector_store_sqlite.go` (cosine over blobs) or `vector_store_qdrant.go` | works, but see embeddings |
| Embeddings | `embedding_builtin.go`: SHA-256 bag-of-tokens + trigram shards, 384-d | **not semantic**; real semantic needs `ollama`/`openai_compatible`/`main_provider` |
| Rerank | `reranker.go` (HTTP endpoint), `RerankEnabled:false` by default | works when configured |
| Retrieval | `retriever.go`, session-scoped merge of lexical+vector | works, isolation tested |
| Context build | `context_builder.go`, `context_preparer.go`, `context.go` | works; hard `TokenBudget`, never truncates the live request |
| Compaction | `services/compact.go` (653) + `compact_prompt.go` (505) + `desktop/service_compact.go` (624) | works |
| Rules | `rules.go` (global rules + rule files + AGENTS.md) | works |
| Evidence | `evidence_capture.go` (367, regex/heuristic), `evidence_agent.go`, `evidence_store.go` | works but heuristic; LLM proposals gated by `rejectEvidenceProposal` |
| Memory write agent | `memory_agent.go` (462), LLM proposes from run digest | works, no-op without a model |
| Redaction | `redaction.go` (92) applied to messages, artifacts, audit, evidence | works, single chokepoint |
| Usage | `usage.go`, `desktop/token_usage.go` | works but **estimated**, not measured |
| Run state | `run_state.go`, `run_state_store.go` | works, survives restart |

Weak spots: hashed "embeddings"; `DisableDurableMemoryOnExternalContext` defaults `true`;
`memory_edges` has essentially no writer.

---

## 7. Tasks / agents

- `tasks.Registry`/`Manager` (`framework.go`, `executor.go`): persisted task states, output logs in
  `tasks/<id>.log`, notification channel consumed by `desktop.watchTaskNotifications`.
- `tasks.Executor`: `ExecuteLocalAgent` / `ExecuteLocalShell` / `ExecuteRemoteAgent`, `KillTask`.
- `tasks.TeammateBus`: name→`AgentId`, 100-message pending queue, `Drain(id)`; used by `SendMessage`
  and the sub-agent runner for mid-flight steering.
- `tasks.TeamManager`: name→task IDs, create/delete/list. **In-memory only, not persisted.**
- Background agents: `desktop/service_background_agents.go` links an `Agent` tool call to a task ID,
  injects the result back into the originating session on notification, and queues an internal resume
  turn (`queueBackgroundAgentResumeIfIdle`, `dequeueInternalResumeTurnLocked`).
- Sub-agents: `desktop.newSubAgentRunner` builds a **second `query.QueryEngine`** with
  `FilterToolsForAgent(agentType)` (`constants.AsyncAgentAllowedTools`).
- Cron: `services.CronScheduler` (`robfig/cron/v3`) → `scheduled_tasks.json`; `CronCreate/Delete/List`
  tools + UI bindings; `runCronCommand` executes shell commands only (no agent-prompt path wired).

---

## 8. Frontend

Framework: **none** — vanilla ES modules and template-string rendering; no React/Vue/Svelte, no
router library, no state library. Bundler: Vite 8, zero runtime dependencies.

```
frontend/src/main.js                             6,136 lines — whole app (47 render* fns)
frontend/src/style.css                           4,256 lines
frontend/wailsjs/go/main/DesktopApp.{js,d.ts}      179 lines, 44 bound functions (generated)
frontend/wailsjs/go/models.ts                    the only TypeScript (generated)
frontend/wailsjs/runtime/                        EventsOn, OnFileDrop
frontend/test/evidence-session-badge.test.mjs    the only frontend test
```

Views are tab-driven, not routed: `activeTab` = `chat | settings | history | memory | evidence`, with
`settingsPage` sub-navigation. Rendering is hand-rolled (`renderSidebar`, `renderSettingsSidebar`,
`renderChat`, `renderHistoryPanel`). State is one mutable module-level object (~250 keys) plus
`scheduleRender()` debounce and focus-snapshot restore — whole-subtree re-render, no diffing.
The only API surface is generated Wails bindings; no fetch/HTTP layer.
**TypeScript: ~0% hand-written** (one generated `.ts` model file).

**Stray root-level `*.js` files — NOT part of this project.** `fruitprefs.js`, `index.js`,
`loginview.js`, `onboarding.js`, `todayview.js` are Vite build output from an unrelated Chinese
"每日水果" (Daily Fruit) Vue 3 + Supabase app: `./index-CRSXBvPG.js` chunk imports,
`__vite__mapDeps`, `/daily-fruit/` router base, `signInWithPassword`, fruit preference/onboarding/
today views, hardcoded `https://frzbbpocyzlqxljsrsiw.supabase.co`. Nothing in this repo references
them. `index.js` also contains a `sb_publishable_…` Supabase key — publishable, therefore low
severity, but it should not be committed anywhere.

---

## 9. Quality state

- **Tests**: 73 files / 444 funcs / 13,225 LOC, concentrated in `desktop` (68 funcs, 2,901 loc),
  `memory` (9 files), `tools` (12), `utils` (7). No tests for `internal/types` or `internal/ui`.
  Table-driven with fake `api.Provider`s; **no end-to-end test driving a Wails turn**, no golden-file
  tests for system prompts.
- **Lint**: `.golangci.yml` v2 — errcheck, govet, ineffassign, staticcheck, unused, revive, gosec,
  misspell, bodyclose, errorlint + gofmt. 15 justified gosec exclusions (G204, G304, G702, G703 …)
  appropriate for an offensive-security tool.
- **CI**: `.github/workflows/ci.yml`, 3 jobs — `build-test` (frontend regression + gofmt + vet +
  build + coverage), `race`, `lint`. Go 1.26.5, Node 24, golangci-lint v2.12.2.
- **TODOs / stubs (22)**: `services/plugin_loader.go:695,701` (URL/git install),
  `services/api/auth_vertex.go:183` (`"service account token generation not implemented"`),
  `services/api/logging.go:93-214` (5), `constants/system.go:26-71` (5, prompt fingerprinting),
  `state/manager.go:85,265` (`SessionStart` always 0), `query/engine.go:280` (no recovery loop).
- **Dead code**: `internal/ui` + `internal/vim` are reachable only from `internal/cli`;
  `commands`/`cli` exist only for the CLI binary; 5 unused `constants.Tool*` names; `usage_events` v1
  and v2 both live; `utils.GetAutoPentestConfigHome/DataHome` marked deprecated.
- **Duplicate / competing implementations**: (1) two turn engines, both live in one process;
  (2) `internal/api` vs `internal/services/api` with the dependency pointing *downward*;
  (3) two permission vocabularies; (4) six `*_store.go` files whose names hide that they are layers of
  one design; (5) three UIs (Wails JS, Bubbletea `ui`, `vim`); (6) tool descriptions duplicated
  between `constants/tools.go` and per-tool `Description()`; (7) four token-counting call sites.

---

## 10. Keep / refactor / delete

| Package | Verdict | Rationale |
|---|---|---|
| `agentloop` | **keep, grow** | Correct seam; push tool-batch and budget here to kill loop duplication. |
| `api` | **refactor** | Sound provider abstraction, but imports `services/api`; invert or merge. |
| `cli` | **keep (conditional)** | Real entry point, but duplicates desktop wiring; keep only if the CLI is a supported product. |
| `commands` | **keep** | Small, cohesive, CLI-only consumer. |
| `constants` | **refactor** | 3,345 loc mixing prompt text, tool schemas, names and limits; split `prompt/`, `tools/`, `limits`. |
| `desktop` | **refactor** | It *is* the product, but 7,469 loc / 121 `*Service` methods in one package needs splitting (sessions / stream / permissions / toolrepos / mcp). |
| `hooks` | **keep** | 279 loc, one concern, already used for goal stop hooks. |
| `memory` | **refactor** | Best-designed package, but 7,256 loc / 32 files; split storage, retrieval, evidence, LLM agents. Fix or document non-semantic default embeddings. |
| `query` | **refactor** | 800 loc, used as both CLI loop and desktop sub-agent runtime; promote to the single loop or confine to CLI. |
| `services` | **refactor / split** | 13,007 loc / 36 files junk drawer — at minimum split `mcp`, `plugins`, `lsp`, `compaction`, `auth`. |
| `state` | **keep** | 813 loc, clear purpose. |
| `storage` | **keep** | 703 loc, single source of truth for paths and migrations. |
| `tasks` | **keep** | Actively used; persist `TeamManager` or document it as ephemeral. |
| `tools` | **keep, refactor** | Registry design is sound; separate implementations from registry, fix the `MultiEdit` literal, resolve the 5 dead constants. |
| `types` | **keep** | Pure types, no tests (low risk); collapse the two permission vocabularies into one. |
| `ui` | **delete or freeze** | 2,162 loc TUI used only by `cli` — a second divergent UI for a desktop-first product. |
| `vim` | **delete** | 718 loc FSM reachable only from `ui/components/input.go`. |
| `utils` | **refactor** | 8,655 loc, 26 files of shell parsing/safety (parser 1,247 + AST 1,113 + security 958 + prefixes 848 + specs 646). Highest-risk area — extract to its own package and fuzz it. |

---

## 11. Repo hygiene

- **Remote**: `origin https://github.com/expiol/autopentest-go.git`. Branch `main` at `5c8cba8`.
- **Uncommitted at survey start**: only 5 untracked files — the foreign fruit-app bundles (§8).
- **Mid-survey drift**: `git status` later showed `M docs/refactor/artex-architecture.md`,
  `M internal/desktop/service.go`, `M internal/storage/layout.go`, `?? docs/refactor/plan.md`,
  `?? internal/platform/`, plus an earlier transient `M go.mod` (`go 1.26.5`→`go 1.26`, toolchain
  rewrite) and `?? .cache/`. These are **concurrent agents**, not this survey. Only
  `docs/refactor/current-state.md` was written here.
- **Committed artifacts**: `build/appicon.png`, `build/darwin/Info{,.dev}.plist`,
  `build/windows/{icon.ico,info.json,wails.exe.manifest}` (intentional Wails scaffolding) and
  `docs/images/*.png` (6 screenshots). No binaries tracked — `.gitignore` covers
  `/autopentest-go`, `/autopentest-go-test`, `coverage.out`, `frontend/dist/`, `build/bin/`,
  `*_result*.json`, `scripts/import-sub2api-json.mjs`.
- **Untracked / ignored junk present**: root `coverage.out` (709 KB), `httpx_result.json`,
  `naabu_result.json`, `nuclei_results*.json`, `__pycache__/`, `output/`, `cmd/.DS_Store`, and
  `engagements/` — a real target's recon output including `.pem` key material that should not live in
  the application repo.
- **`docs/`** contained only `docs/images/` before this file; there was no architecture or design
  documentation. `docs/refactor/` was created for this document.
