# ARTEX Architecture Map

Snapshot: `/tmp/artex-inspect` @ `0ed68d9` (Merge PR #100), version `0.3.18` (`CHANGELOG.md`),
module `github.com/Autumn-27/artex`, Go 1.26.10 (`go.mod`). Read-only inspection; this is the only
artifact. ARTEX is an **LLM multi-agent autonomous pentest platform**: a Go monolith (`net/http` +
embedded Next.js static export) on PostgreSQL, delegating agent execution to the
`github.com/Autumn-27/norma` SDK (`agentcore`/`tool`/`permission`/`harness`/`memory`/`transcript`/`llm`).

## 0. Fast facts

| Item | Value |
|---|---|
| Backend | ~76.5k LOC production Go in 17 packages (`server` 30.8k, `db` 22.1k, `agent` 8.1k, rest ~15.5k); ~194 `_test.go` files / ~42k LOC tests |
| Frontend | 214 `.ts/.tsx` files, ~67k LOC; Next.js 16.2.9 / React 19.2.7 / Tailwind 4 / shadcn+radix / zustand / Biome |
| DB | PostgreSQL only (pgx `database/sql`); SQLite survives **only** as the traffic-index sidecar |
| Tables | 60 in `db/schema.sql` + runtime `llm_usage` / `llm_records` = 62 |
| HTTP / realtime | Go 1.22 `http.ServeMux` method patterns; ~300 method+path routes; SSE only (4 streams), no WebSocket |
| Auth / tenancy | Single hard-coded user `ARTEX`, bcrypt password in `settings`, HS256 JWT (7 d), optional HTTP Basic gate; single-tenant |
| Deploy | Single binary (`-tags embedui`) or Docker; supervisor handles self-update via exit code 75 |

## 1. Module inventory

Counts = production `.go` files / LOC (tests excluded).

| Dir | Purpose | Size | Key types / entry points |
|---|---|---|---|
| `cmd/artex` | Process entry: flags, banner, log capture, self-update bootstrap, shutdown | 1 / 160 | `main.go:run`, `shutdownContext` |
| `config` | JSON config + env precedence, base-dir (`go run` detection), skill dir, Postgres DSN | 1 / 192 | `config.go:BaseDir`, `Path`, `SkillDir`, `PostgresDSN` |
| `db` | Persistence: PG open/migrate/seed + 30+ stores (assets, exploration, tasks, findings, conversations, intercept, notify, LLM ledgers) | 55 / 22,114 | `db.go:Open`, `applySchemaWithRetry`, `seedBuiltins`; `assets.go:AssetStore`, `exploration.go:ExplorationStore`, `tasks.go`, `findings.go`, `schema.sql` |
| `server` | HTTP API, task Manager, event-driven Engine, DTOs, orchestration tools, archive, scheduler, notifier | 73 / 30,819 | `server.go:Handler` (284 routes), `manager.go:Manager/Task`, `engine.go:Engine`, `task_llm.go`, `dto.go`, `orchestration.go`, `scheduler.go` |
| `agent` | Agent roles + prompt construction + tool sets over norma | 33 / 8,096 | `planner.go:Plan`, `worker.go:Execute`, `mainagent.go:Chat`, `chat.go:ChatAgent`, `goals.go:DecomposeGoalsWithProvider`, `tools.go:ToolSet`, `toolcatalog.go:BuiltinToolSeeds`, `capture.go:captureRun` |
| `intercept` | Tool-call rule engine, LLM fallback judge, shell/script static analysis | 11 / 3,416 | `intercept.go:Interceptor`, `JudgeConfig`, `reviewWithRetry`; `scripts.go`, `python_shell_environment.go`, `static_sed.go` |
| `traffic` | MITM recording proxy, exchange file tree + SQLite index, `traffic_*` tools, GC/archive | 3 / 2,555 | `traffic.go:Open/Start/Tools`, `sink` addon, `archive.go` |
| `evidence` | Immutable content-addressed finding-evidence snapshots | 1 / 419 | `store.go:Record/Bind/OpenBody/Collect/RunGC` |
| `guard` | PreToolUse hook: audit, intercept bridge, failure attribution | 1 / 197 | `guard.go:Guard.Hooks`, `AuditEntry` |
| `report` | Markdown/CSV rendering of findings and engagement report | 2 / 309 | `report.go:Markdown`, `findings.go:FindingsMarkdown/SingleFindingMarkdown/FindingsCSV` |
| `enrich` | Async DNS/HTTP asset enrichment pool | 1 / 292 | `enrich.go:New`, `jobDNS`/`jobHTTP` |
| `llmpool` | Failover chain implementing `llm.Provider` + health registry | 2 / 483 | `pool.go:Pool`, `Member`, `RankActive`; `health.go:Registry` |
| `llmrec` | Recording decorator for `llm.Provider` | 2 / 550 | `llmrec.go`, `capture.go:WithTaskID` |
| `notify` | Stateless IM/email adapters, rendering, signing, SSRF/redaction guards | 15 / 2,561 | `notify.go:Channel`, `event.go:Snapshot`, `render.go`, `filter.go` |
| `selfupdate` | GitHub-release self-update: stage, SHA256, smoke test, swap, rollback | 4 / 988 | `selfupdate.go:ExitRestart`, `bootstrap.go:Bootstrap`, `stage.go:Stage`, `github.go:FetchLatest` |
| `sidequestion` | "btw" Q&A isolated from harness/tools, own context budget | 4 / 762 | `service.go:Answer/Respond`, `context.go`, `capture.go` |
| `mcphttp` | Streamable-HTTP + legacy SSE MCP client → norma `CoreTool` | 1 / 578 | `client.go:ToolName` |
| `skills` | Filesystem skill packs (`SKILL.md` + scripts), loaded by norma, visibility in DB | 3 dirs | `api-recon`, `playwright-cli`, `scopesentry` |
| `web` | Next.js UI (App Router), exported statically and embedded | 214 files | `next.config.mjs`, `src/lib/api.ts`, `src/lib/types.ts`, `src/navigation/sidebar/sidebar-items.ts` |
| `docs` | One design note (`漏洞流量证据.md`) | 1 md | — |

Dependency direction: `cmd → server → {agent, db, traffic, evidence, intercept, guard, report,
enrich, llmpool, llmrec, notify, selfupdate, sidequestion, mcphttp} → config`. `notify` is a
stdlib-only leaf; `llmpool`/`llmrec`/`mcphttp` depend only on norma + db.

## 2. Core domain model

### 2.1 Task = engagement
One `tasks` row **1:1 with an `explorations` row** (`tasks.exploration_id UNIQUE`,
`db/schema.sql:505`). Runtime type `server.Task` (`server/manager.go:30`): `ID string`, `ExpID`,
`Description`, `Goal`, `Status` (`created|running|paused|done|failed|timeout`), `Paused/Queued`,
`LLMProfileID(s)/ActiveLLMProfileID/LLMFailoverState`, `TimeoutSeconds`, `PlanHeartbeatSeconds`,
`CoverageEnabled`, `WorkerCount`, `SourceTaskIDs` (inheritance), `CompanyIDs`, plus
`Store *db.ExplorationStore`, `Guard`, `notify chan`, a lifecycle mutex and pending planner
triggers. Lifecycle fields mutate only via `updateLifecycle`/`SetTaskStatusGuarded` CAS under
`lifecycleMu` (`manager.go:85-160`). Creation (`db/tasks.go:199`), one transaction: `explorations`
row → **origin fact** (`kind=fact,state=origin`) holding description+goal → `tasks` row →
`task_relations`/`task_asset_links`/`task_llm_profiles`/`task_scope`. `server/goals.go:launchTask`
then seeds root assets and, in a goroutine, runs the **goals agent** to LLM-decompose the goal into
`goal` nodes before `Engine.Run` starts.

### 2.2 Exploration graph + asset graph ("dual graph")
- **Exploration graph** (per task): `exploration_nodes` with `kind ∈ {begin(deprecated), goal,
  intent, fact, finding, hint, digest}` and per-kind state machines (`intent: open|running|paused|
  done|blocked|exhausted|stopped|deleted`; `fact: confirmed|dismissed|origin`; `finding:
  confirmed|dismissed`; `hint: active|consumed`; `digest: active|superseded`; constants in
  `db/constants.go`). Payload is JSONB. Edges `exploration_edges` `rel ∈ {spawns, derived_from,
  yields, proves, covers}`.
- **Asset graph** (global truth): `companies` → `assets` (`root_domain|ip|subdomain|app|service|
  endpoint`, DNS/HTTP/fingerprint/auth/params JSONB) → `company_scope`; assets carry `company_id`,
  `company_source ∈ {explicit,scope}`, `task_ids BIGINT[]`.
- **Anchors** `exploration_anchors(node_id, asset_id)` join both graphs → coverage and "which
  intents touched this asset" reverse lookups.
- **Task scope** `task_scope` (`kind ∈ company|root_domain|subdomain|ip|cidr|icp|keyword`, `source
  ∈ auto|agent`) is the coverage denominator and per-task authorization edge (`db/task_scope.go`);
  `coverage_enabled=false` hides `add_task_scope`/`list_untested_assets` and coverage computation.

### 2.3 Sessions and turns
Four layers: (1) **Task** = engagement; (2) **main-agent segments** — `main_sessions(exploration_id,
seq)`, each chat turn stamped with `main_seg` in activity rows (`db.Activity.MainSeg`) so the UI
shows conversation segments (`POST /api/exploration/main-session/new`); (3) **transcript
sessions** — raw LLM conversations on disk via norma `transcript.Store` in `data/transcripts`, ids
`exp<id>-main` / `WorkerSessionID(explorationID,intentID)` (`agent/worker.go:94`), letting an
interrupted worker resume; (4) **standalone conversations** — `conversations` +
`conversation_activities` for the chat page and every custom-agent run (triggers, reporter,
retests), independent of the graph (`db/schema.sql` §I). Turns are: a **chat turn** (`POST
/api/chat`, one per task via `chatBusy`), a **planner round** (`explorations.round_no`, activity
`kind=round`), a **worker intent execution** (`runIntent`), or a **conversation message**.

### 2.4 Agent loop lifecycle (`server/engine.go`)
1. `Engine.Run` starts one `plannerLoop` + N `workerLoop` goroutines (slots from `workerPools`:
   profile-pinned workers or legacy global count).
2. Graph change / worker completion / finding / kill / resume → `t.notify`; periodic
   `planHeartbeatSeconds` timer as deadlock backstop. `runRound` debounces bursts and checks:
   planner exists, not paused/deleting/terminal/settling, open goals exist.
3. Planner round: emit `round` marker → drain triggers → `planner.Plan(...)` (one LLM session over
   `graph_overview` prefetch, coverage/scope, shared todolist) → 0..N intents (`add_intent` with
   `asset_ids` + `derived_from`). `met=true` ⇒ task `done` + `cancelExec(AbortGoalMet)`.
4. Worker loop: `claimNext` (DB `open→running`) → `runIntent`: per-intent child context (so
   `kill_work` cancels only that work), steer hooks, task clock (`agent/taskclock.go`),
   `worker.Execute` (norma harness LLM⇄tool loop), then a state transition from the terminal
   reason (`done|blocked|exhausted|stopped|paused`) with a `model_error` retry loop; user pause
   returns the intent to `open` for resumption.
5. Write-back: `record_fact`, `insert_assets`, `report_finding` mutate PG; every step emits an
   `activity` row → `Engine.emitActivity` writes DB then `Broadcaster.Publish`.
6. Termination: all goals proven ⇒ done; `goal_met` tool (unbound by default); task timeout ⇒
   settlement/wrap-up (`agent/wrapup.go`, `Engine.isSettling`); pause; delete (`BeginDelete`
   barrier); concurrency queue (`Queued` + FIFO `queued_at`).

### 2.5 Tool registry and execution
- **Base**: norma `actool.DefaultTools()` (Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash) + per-run
  domain tools from `agent.ToolSet` (`tools.go`, `tools_insert.go`): `graph_overview, list_facts,
  list_findings, node_detail, add_intent, prove_goal, goal_met, record_fact, report_finding,
  add_hint, set_goals, set_constraints, insert_assets, list_assets, list_companies,
  add_company_scope, add_task_scope, list_untested_assets, expand_digest, get_worker_output,
  get_worker_trace, search_all_worker_traces, list_worker_traces, kill_work, steer_work,
  record_intelligence`.
- **Per role**: `PlannerTools` (`tools.go:2054`), `WorkerTools` (`tools_insert.go:653`),
  `MainAgentTools` (`:673`), `AllDomainTools` for generic agents.
- **DB overlay**: `tools` seeded from `toolcatalog.go:BuiltinToolSeeds()`; server installs
  `agent.ToolResolve`, which drops unbound/disabled tools and may override description/schema/
  defaults. Handlers stay code-only; the DB changes prose/defaults (`goal_met` is `defaultUnbound`).
- **Host tools** (`server/orchestration.go:hostTools`): traffic tools, cross-task orchestration
  (`spawn_task`, `pause_task`, `get_task_graph`, `list_task_findings`, `get_task_worker_trace`,
  `add_task_hint`, finding-traffic tools), platform tools (`create_skill`, `create_custom_tool`,
  `create_mcp`, `delete_assets_by_host`), user custom tools (command/script/http, optional deferred
  schema), finding-retest tools.
- **Augmentation**: `agent.ToolAugment` adds visible skills (packed into one `Skill` meta-tool) and
  MCP servers (`mcp__server__tool`), schemas optionally withheld until a skill unlocks them
  (`UnlockSet`, `agent/deferred.go`); every tool is wrapped by `guardPanic` so handler panics become
  tool errors, not process crashes.
- **Gate**: `PreToolUse` = `guard.Guard.Hooks()` → `intercept_rules` (priority DESC,
  `match_target/match_type`, actions `allow|deny|ask`); `ask` creates `intercept_pending` +
  SSE-visible approval, optional LLM judge with retry/fail action and timeout action. Approvals link
  back to the original activity row (`db/intercept_execution.go`), never by matching command text.

### 2.6 Streaming to UI
Single emit point `Engine.emitActivity` (`engine.go:656`): persist the `activity` row, then publish
to `Broadcaster` (per-task, buffer 256, non-blocking drop). `GET /api/exploration/activity/stream`
subscribes **before** replaying the DB backlog in 500-row batches, emits `id: <seq>` (browser
reconnect sends `Last-Event-ID`), pings every 20 s. DB is authoritative, broadcast is a lossy fast
path. Chat handlers return `202 accepted` and run the agent on a background context; the answer
arrives via the same stream.

## 3. Server

### 3.1 HTTP stack
`server/server.go:709 Handler()` builds one `http.ServeMux`; some groups self-register
(`repeater.go:59`, `finding_traffic.go:84`, `side_questions.go:453`). `/api/` is wrapped by
`cors(requireAuth(mux))`; everything else is the embedded SPA (`server/webui_embed.go`, tag
`embedui`; non-embed build 404s via `webui_stub.go`); the root is wrapped by `requireBasicAuth`.
Handlers use `writeJSON`/`writeErr` (`{"error": "..."}`). No middleware framework, no OpenAPI, no
generated client.

### 3.2 Route groups (≈300 method+path; counts approximate)
| Group | ~# | Representative endpoints |
|---|---|---|
| Auth / basic-auth | 7 | `GET /api/auth/status`, `POST /api/auth/{init,login,change-password}`, `GET/PUT /api/settings/basic-auth` |
| Health / logs / stats | 7 | `GET /api/health`, `/stats`, `/system/metrics`, `/logs`, `/logs/history`, `/logs/stream` |
| Self-update | 6 | `/api/update/{settings,check,apply,rollback,stream}` |
| Tasks | 45 | CRUD `/api/tasks`, `/control[/batch]`, `/intercept-rules`, `/scope`, `/goals`, `/constraints`, `/llm[/resolution]`, `/coverage[/-graph]`, `/assets`, `/asset-refs`, `/intent-assets`, `/topology-mapping`, `/intents/{iid}/{control,messages,rerun}`, `/intents/rerun-blocked`, `/archive`, `/chat[/status|/stop]`, `/intelligence` |
| Task meta | 20 | `/api/task-categories`, `/task-templates`, `/schedules` (+`/{id}/{pause,resume,run-now,remark,metadata}`), `/task-archives` (+restore/delete/batch) |
| Workspace | 8 | `/api/workspace/{list,read,write,mkdir,delete,download,preview,upload}` |
| Assets / companies | 10 | `/api/assets` (list/counts/insert/delete), `/api/companies` (+scope, reattribute), `/api/assets/{id}/intelligence` |
| Exploration / findings | 40 | `/api/exploration/{frontier,intents,graph,nodes,activity,activity/history,activity/stream,tokens,main-sessions}`; `/exploration/findings*` (stats, groups, asset-tree, lineage, deepen, export, retests, cases, case-review, suggestions) |
| Traffic / repeater | 8 | `GET/DELETE /api/traffic`, `/traffic/hosts`, `/exchange`, `/blob`, `POST /api/repeater/send` |
| Finding traffic evidence | 7 | `GET/POST /api/exploration/findings/{id}/traffic`, `/{binding_id}[/body]`, `/order` |
| Commands / LLM ledger | 8 | `/api/commands[/stats]`, `/api/llm/records*`, `/api/tokens/*` |
| LLM config | 9 | `/api/llm`, `/api/llm/{test,profiles,retry-policy,pool,pool/reset,models}` |
| Agents / prompts / tools / MCP | 35 | `/api/agents` CRUD, `/config`, `/prompt[/reset|/preview|/versions]`, `/wrapup*`, `/triggers`, `/variables`, `/visibility`; `/api/tools*`; `/api/mcp*` |
| Conversations / chat | 12 | `/api/conversations*` (messages, stop, profile, batch delete), `/api/chat`, `/chat/upload`, `/chat/mentions` |
| Notifications | 7 | `/api/notify/{meta,channels,channels/{id}/test,deliveries,deliveries/{id}/retry}` |
| Intercept / approval | 23 | `/api/intercept/{rules,pending,history,history/{id}/execution,task/{taskID},tool-config,judge,judge/usage}`, `/api/asset-intercept/rules` |
| Skills | 13 | `/api/skills`, `/upload`, `/{name}/{usage,meta,dirs,files,file...}`, `/api/skills/missing` |
| Side questions | 14 | `{GET,POST,DELETE} {conversation,task chat,worker intent,approval}/…/side-questions`, `/api/side-questions/{requestID}/{events,cancel}` |
| ScopeSentry / misc | 9 | `/api/sync/scopesentry/*`, `POST /api/active`, `GET /api/audit`, `POST /api/gc`, `GET /api/report` |

### 3.3 Auth model
**No users/roles/tokens.** Username hard-coded `ARTEX` (`server/auth.go:authLogin`); bcrypt hash in
`settings` key `auth.password_hash`. First-run `POST /api/auth/init` is guarded by a read check
**and** `INSERT … ON CONFLICT DO NOTHING`, so a racing/forged init cannot overwrite a password; read
failures return 503 rather than "not initialized". Login issues HS256 JWT (`sub=ARTEX`, 7 d);
`requireAuth` accepts `Authorization: Bearer`, cookie `artex_token`, or `?token=` (for
`EventSource`); exempt: `/api/auth/*`, `/api/health`, `/api/basic-auth/check`. Signing key: 32
random chars in `<baseDir>/jwt.key` (0600), deliberately outside browsable `data/` (legacy
`data/jwt.key` migrated + removed). Optional **HTTP Basic Auth** (`basic_auth.go`): settings
`auth.http_basic`, bcrypt, HMAC-signed `artex_basic_auth` cookie (12 h), revision invalidation,
wrapping UI+API. Password reset is out-of-band (`reset-password.sh`, pgcrypto in DB). `/api/*` CORS
is `*` (credentials only for loopback origins).

### 3.4 Realtime channel and event types
All SSE (`text/event-stream`, `X-Accel-Buffering: no`, 20 s `: ping`):
| Stream | Cursor | Payload |
|---|---|---|
| `GET /api/exploration/activity/stream?task=&intent=&since=` | `id:` = activity seq; honors `Last-Event-ID`; DB replay then live | `db.Activity`: `seq, node_id, worker, kind, tool, tool_use_id, is_error, summary, created_at, tokens…` |
| `GET /api/logs/stream?since=` | in-memory `logSink` sequence | `{seq, ts, level, tag, text}` |
| `GET /api/update/stream` | one-shot | update stage/progress |
| `GET /api/side-questions/{requestID}/events` | `id:` sequence; `event: snapshot` / `cleared` | side-question snapshot |

Activity `kind`: `text`, `thinking`, `tool_use`, `tool_result`, `result`, `round`, `user`, `usage`
(norma harness + ARTEX markers); `worker` is `planner`, `worker-<slot>`, `mainagent`, `system`, or
a named agent. **Multi-tenancy**: none — one workspace, one global asset graph, global settings;
isolation is logical only (per-task stores/scope/visibility), and two instances against one DB are
unsupported because engine/chat/trigger state is in memory.

## 4. Persistence

**Engine.** PostgreSQL via `pgx/v5/stdlib` (`db/db.go`); DSN precedence `ARTEX_PG_DSN` >
`config.json` (`database.dsn`, or assembled from components), no default (errors if absent). `Open`
best-effort creates the target DB via `/postgres`, sets `maxOpenConns=32`, pings, applies schema.

**Migration.** `db/schema.sql` (1,635 lines) is `go:embed`-ed and `Exec`-ed on **every startup**
under session advisory lock `7337741001`, with deadlock retry (`applySchemaWithRetry`). Idempotency
is by construction (`CREATE TABLE/INDEX IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`, `CREATE OR
REPLACE FUNCTION`, `DO $$` blocks recreating stale CHECKs, `DROP TRIGGER IF EXISTS`). Long archive
transactions take `pg_advisory_xact_lock` on the same key. No version table, no down-migration, no
backup step. `seedBuiltins` then idempotently seeds agents, prompt-variable catalogue, browser MCP,
skill visibility, intercept rules (v1/v2/v3), asset blocklist — each guarded by a `settings` flag
so user deletions are not resurrected.

**Tables (62).**
| Group (schema §) | Tables |
|---|---|
| A assets | `companies`, `assets`, `company_scope` |
| B exploration | `explorations`, `exploration_nodes`, `exploration_edges`, `exploration_anchors`, `task_constraints`, `activity`, `main_sessions` |
| C LLM | `settings`, `llm_profiles`, `llm_profile_health` |
| D tasks | `task_categories`, `tasks`, `task_archives`, `task_templates`, `task_relations`, `task_asset_links`, `task_llm_profiles`, `task_scope` |
| E–H agents/MCP/tools | `agents`, `agent_prompts`, `agent_prompt_vars`, `mcp_servers`, `mcp_tools_cache`, `agent_visibility`, `agent_skill_visibility`, `skill_usage`, `tool_usage`, `tools` |
| I conversations | `conversations`, `conversation_activities` |
| J triggers/schedules | `agent_triggers`, `scheduler_state`, `task_schedules`, `task_schedule_tasks`, `task_schedule_history` |
| K intercept | `intercept_rules`, `intercept_pending`, `asset_intercept_rules`, `task_intercept_rules` |
| L findings/evidence | `findings`, `finding_retests`, `traffic_evidence_snapshots`, `finding_traffic_bindings`, `finding_cases`, `finding_case_members`, `finding_case_events`, `finding_case_suggestions`, `finding_case_suggestion_members`, `finding_case_blocks`, `finding_case_review_runs` |
| M misc | `server_logs`, `side_question_sessions`, `side_question_requests`, `task_intelligence`, `notification_channels`, `notification_events`, `notification_deliveries` |
| runtime-created | `llm_usage` (always-on token ledger), `llm_records` (gated full request/response) |

**File/blob storage** (root = `-data`, default `<exe dir>/data`): `data/traffic/` (`_index/
index.sqlite`, `_blobs/sha256/<xx>/<hash>.bin`, `_ca/mitmproxy-ca-cert.pem`, per-host trees,
`_delete_staging/`); `data/transcripts/` (norma transcript store); `data/tasks/<taskID>/` (agent
CWD: uploads, run dirs, `cmd-output/`); `data/evidence/blobs/<hash[:2]>/<sha256>.bin`;
`data/archives/tasks/task-<id>-<archiveID>.tar.zst` (+ manifest/SHA-256, `.staging/` journal);
`data/sessions/<busyKey>/`; `jwt.key` next to the binary (not under `data/`).

## 5. Pentest-specific subsystems

**MITM traffic capture** (`traffic/`). `traffic.Open(data/traffic, 127.0.0.1:8788)` starts
`go-mitmproxy` when `-proxy` is non-empty. The `sink` addon hashes/stores bodies, writes each
exchange into a per-host tree plus a SQLite index (host, method, URL template, status, content-type,
lengths, ts). Workers get `HTTP_PROXY/HTTPS_PROXY/ALL_PROXY`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`,
`NODE_EXTRA_CA_CERTS`… (`agent/worker.go:proxyEnv`) so Bash/curl/Python/node traffic is recorded
transparently. Recording toggles at runtime (`Manager.SetTrafficEnabled`); `traffic_search`/
`traffic_get`/`traffic_blob` are augmented only when recording is on. GC/reclaim/delete staging and
archive live in `traffic/archive.go`; an upstream proxy is configurable (capture on ⇒ MITM forwards
through it). **Replay**: `POST /api/repeater/send` (`server/repeater.go`) re-issues raw requests
(method/URL/headers/body/timeout, 2 MiB cap, hop-by-hop stripping, TLS/`syscall` error mapping,
loopback guard behind `ARTEX_REPEATER_ALLOW_LOCAL`).

**Evidence chain** (`evidence/`, `traffic_evidence_snapshots`). Recording a finding with traffic
refs freezes exchanges into immutable snapshots: head text, `req_hash`/`resp_hash` (SHA-256),
lengths, URL/method/status; bodies are copied into `evidence/blobs` content-addressed and
hash/length-verified on read (`verifyFile`, `writeBody`). `finding_traffic_bindings` (role/note/
position) survive traffic deletion/GC. **No signatures, HMACs, trusted timestamps or external
anchoring** — integrity is content-addressing plus mutable DB rows (`docs/漏洞流量证据.md`).

**Findings, cases, retest, reporter.** `findings` (severity `critical|high|medium|low`, status
whitelist `pending|in_progress|confirmed|resolved|fixed|false_positive|ignored|duplicate|
risk_accepted`, Markdown `report`, GIN index on `asset_ids`) come from `report_finding` →
`db.RecordFindingInput`. Similar findings group into `finding_cases` (+members/events/suggestions/
blocks/review runs) via an agent-assisted merge workflow (`agent/finding_cases.go`,
`finding_workflow.go`). Manual retest runs in its own conversation (`finding_retests`, verdict
`reproduced|fixed|inconclusive`, one active per finding via partial unique index) with the
`reporter` agent; `POST …/generate-report` re-queues it so a crash does not lose the narrative.

**Reporting** (`report/`). `report.Markdown` renders a per-engagement report from findings + asset
counts; `FindingsMarkdown`/`SingleFindingMarkdown`/`FindingsCSV` back
`GET /api/exploration/findings/export?scope=all|filtered|selected&format=md|csv|json&mode=
consolidated`; exports stage bodies into a temp dir and stream a ZIP (case expansion included) via
`finding_cases_export.go`/`finding_traffic_export.go`. No PDF/DOCX engine — deliverables are
Markdown/CSV/JSON/ZIP + traffic attachments.

**Scope, guard, approval.** (a) `task_scope` + `company_scope`, surfaced as `add_task_scope`/
`list_untested_assets`; (b) `asset_intercept_rules` — global exact/fuzzy domain·IP·URL·CIDR
blocklist (seeded `.gov`, `.edu`…) enforced in `server/assets.go` and asset tools; (c) tool-call
interception — `intercept_rules` (seeded `[内置]` destructive-command and delete-endpoint denies),
`guard` audit/failure attribution, `intercept_pending` approvals via
`POST /api/intercept/pending/{id}/decide`. Optional LLM **judge** (`JudgeConfig`: profile, prompt,
per-attempt timeout, retry count/interval, `fail_action`, ask timeout/action,
`incomplete_script_action`) reviews `ask` calls with a bounded script snapshot (path/size/SHA-256/
source, `ReviewScript`) and refuses to guess when extraction is incomplete; static shell analysis
(`static_sed.go`, `python_shell_environment.go`) tells it whether a script's Python env is
predictable.

**Skills** (`skills/`, `server/skill_zip.go`, `db/skill_usage.go`). A skill is a directory with
`SKILL.md` (frontmatter: name, description, optional `mcps:`) + scripts/references. Files live on
disk (`ARTEX_SKILL_DIR` > config `skill_dir` > `<base>/skills`); the DB holds only per-agent
visibility (`agent_skill_visibility`) and a usage ledger including `found=false` misses
(`GET /api/skills/missing`). ZIP uploads are guarded against traversal/zip bombs; the UI edits files
via `/api/skills/{name}/files/{file...}`. Visible skills are packed into one `Skill` meta-tool that
can unlock deferred MCP tools.

**MCP** (`mcp_servers`, `mcp_tools_cache`, `server/mcpdiscover.go`, `mcphttp/`). Transports `stdio`
(norma SDK, e.g. seeded-disabled Playwright `npx @playwright/mcp --headless`) and remote
Streamable-HTTP/legacy SSE (`mcphttp`, protocols `2025-06-18`/`2024-11-05`, headers from `env`).
Tools are `mcp__<server>__<tool>`, cached per server, refreshed via `POST /api/mcp/{id}/refresh`;
startup discovery is serialized to avoid many `npx` processes. Browser MCP args/proxy/CA follow the
capture toggle (`Manager.syncBrowserMCPProxy`).

**LLM profiles, pool, retry, recording, metering.** `llm_profiles` (format `openai|anthropic|
openai-responses`, base URL, key, model, priority, context window, rate limits, retry overrides,
health) + per-task ordered chains (`task_llm_profiles`, `llm_chain_revision`, `active_llm_profile_
id`) + pinned worker pools (`worker_pools` JSON). `agent/provider.go` builds the provider; `llmrec`
records full request/response (gated `settings.llm_record`); `llm_usage` gets one row per call
regardless of outcome; `llmpool.Pool` fails over across a ranked chain (active profile first, then
priority, load-spreading equal ranks, skipping members whose window cannot hold the request) backed
by a shared `health.Registry`; `db/llmretry.go` stores a five-layer retry policy in
`settings.llm_retry_policy` (`attempts`/`interval_ms`, `-1` disables a layer). Task-level failover is
audited via `llm_failover_state`/transition events.

**Notifications** (`notify/` + `server/notifier.go`). Event fan-out is transactional with finding
writes; `notification_events.snapshot` freezes severity/status at event time so later edits don't
rewrite history. Channels: DingTalk, Feishu, WeCom, generic Webhook (method/headers/JSON template),
Telegram, Email — stateless adapters taking credentials per call. `Notifier` polls
`notification_deliveries`, renders per-channel Markdown/cards, applies token buckets, supports
realtime vs digest batches and public back-links, redacts/masks outbound content, checks SSRF, and
exposes manual retry.

**Enrichment** (`enrich/`). A 4-worker async pool resolves domains (`dnsx`/`miekg/dns`) and probes
web assets over HTTP through the recording proxy, writing ports/DNS/HTTP/technologies/titles back to
`assets`. DNS is ungated; HTTP probing follows recording/RoE state and lands in the traffic store.

**Self-update** (`selfupdate/`, `cmd/artex/main.go`, `start.sh`). `POST /api/update/apply` → GitHub
Releases (`FetchLatest`, proxy-aware) → download + `SHA256SUMS` verify → ZIP extract → stage
`artex.new` → exit **75**. The supervisor relaunches; `Bootstrap` re-verifies, smoke-tests, swaps to
`artex.old`, exits 75; the new build bumps an upgrade marker and `Settle` clears it. Three failed
boots (`maxAttempts=3`) roll back. `InDocker` is surfaced so the UI can explain that a container
rebuild reverts the swap; `HasBackup` + rollback endpoint allow manual recovery.

**Side questions** (`sidequestion/`, `server/side_questions.go`, `web/src/hooks/use-side-questions.ts`).
A "btw" question alongside a parent (conversation, task chat, worker intent, approval): one LLM
call with **no harness, no tools, no transcript writer, no failover chain**, a bounded context
budget (`CONTEXT_BUDGET.md`) with at most one overflow recovery, streamed over a dedicated SSE
stream and persisted per parent.

**Scheduling/triggers** (`server/scheduler.go`, `db/triggers.go`). (a) `task_schedules`: calendar/
time-rule task creation with run history, pause/resume/run-now. (b) `agent_triggers` for **custom
agents only**: interval, on_finding, on_goal_met, on_task_timeout, on_tool_call, on_task_create,
with persisted watermarks (`scheduler_state`) so restarts don't double-fire; fires enqueue
conversations per agent and the per-agent pump enforces serial (limit 1, optional merge) or parallel
strategy.

**Archives, intelligence, credentials.** Task archive/restore (`server/task_archives.go`,
`task_archive_package.go`) soft-deletes (`archived_at`) then packages DB rows + task files into a
`tar.zst` with manifest + SHA-256 using a staging journal for crash recovery; restore re-installs
rows/files/traffic snapshots. `record_intelligence` stores structured observations (kind/title/
content/evidence/confidence/status, asset links, content-hash dedupe); credential extraction
(`credential_processor` agent, feature-flagged) parses captured traffic into accounts
(user/pass/token/cookie/endpoint/protocol) with bounded excerpts and traffic refs.

## 6. Frontend

- **Framework/build**: Next.js 16 App Router, React 19 with `reactCompiler`, TypeScript, Tailwind 4,
  shadcn/radix/base-ui, `@tanstack/react-table`, `@antv/g6` + `@xyflow/react` graphs, CodeMirror,
  Recharts, FullCalendar; Biome. Static export (`NEXT_EXPORT=1 next build` → `web/out`,
  `output:"export"`, `trailingSlash`, unoptimized images) copied to `server/webui/dist` and embedded
  via `//go:embed all:webui/dist`.
- **Routing/pages (30)**: `(auth)/login|setup`; `(main)/dashboard|chat`; `function/{tasks,
  tasks/detail, schedules, findings, findings/detail, findings/case, traffic, repeater, commands,
  llm-records, assets, sync, workspace}`; `system/{llm, agents, agents/detail, mcp, skills, tools,
  notify, intercept, intercept/assets, intercept/approvals, logs, settings}`; plus a marketing
  `(external)/page`. Nav in `web/src/navigation/sidebar/sidebar-items.ts`.
- **State**: minimal — React local state/URL params; `zustand` only for UI preferences
  (`src/stores/preferences`); no react-query/SWR/Redux. Server data is fetched imperatively per page;
  SSE feeds merge into component state (`src/lib/activity-merge.ts` dedupes by `seq`).
- **API layer**: `src/lib/api.ts` (1,489 lines) — `http<T>` injects `Authorization: Bearer`,
  redirects to `/login` on 401, unwraps `{error}`, plus a large typed `api` object;
  `src/lib/types.ts` (1,935 lines) is the canonical wire contract referenced by `server/dto.go`.
  `openSSE` handles the dev cross-port base (`NEXT_PUBLIC_SSE_BASE`), token query param and loopback
  credentials. `NEXT_PUBLIC_MOCK=1` swaps the backend for `src/lib/mock/handler.ts` (Vercel demo,
  deployed by `.github/workflows/demo.yml`).
- **Auth UX**: static export disables middleware, so `(main)/layout.tsx` gates client-side on
  `localStorage.artex_token` + the `artex_token` cookie (read by `src/proxy.ts` for redirects);
  `lib/auth.ts` decodes the JWT `sub` for display only.
- **Notable UX**: per-task activity transcript with collapsible tool-step detail and lazy
  `/activity/{seq}` fetch; exploration/coverage/asset-topology graph canvases; traffic viewer with
  "link traffic to finding"; approval workspace with execution focus + inline side questions; task
  LLM-chain editor; task templates; agent editor (prompt/variables/triggers/visibility); radix
  `cmdk` pickers; theme presets.

## 7. Deployment and ops

- **Single binary**: `go build -tags embedui ./cmd/artex` embeds the UI; without the tag only `/api`
  is served. `build.sh` cross-compiles linux/darwin/windows × amd64/arm64, optionally UPX-compresses
  and zips for GitHub Releases.
- **Docker**: `Dockerfile` is runtime-only (no in-image build): `python:3.12-slim-bookworm` +
  ripgrep/curl/vim/nmap/dnsutils/telnet/whois + Node 22 + global `@playwright/mcp`,
  `@playwright/cli`, Chromium; copies prebuilt `dist/<arch>/artex`, `start.sh`, `skills/`;
  `VOLUME /app/data`, `EXPOSE 8787 8788`. `docker-compose.yml` runs `postgres:16-alpine`
  (healthcheck, `pgdata`) + `ruoji6/artex`, wires `ARTEX_PG_DSN`, exposes `8787` and loopback-only
  `8788`, bind-mounts `./data` and `./skills`.
- **Config**: `config.json` (`database.*`, `skill_dir`) or env: `ARTEX_CONFIG`, `ARTEX_PG_DSN`,
  `ARTEX_SKILL_DIR`, optional `ANTHROPIC_API_KEY`/`OPENAI_API_KEY`/`ARTEX_LLM_*` (bootstrap only;
  normal LLM config lives in the DB via the UI). Flags: `-addr :8787`, `-data <dir>`,
  `-proxy 127.0.0.1:8788` (empty disables capture).
- **Scripts**: `install.sh` (interactive Docker/local build, generates `.env` with random PG
  password), `update.sh` (git/docker pull or rebuild), `start.sh` (supervisor: 0 stop, 75 immediate
  relaunch, other exponential backoff to 60 s, SIGTERM forwarding for Docker), `start.bat`,
  `reset-password.sh` (DB-side bcrypt, local or `-m docker`), `dev.sh`.
- **CI**: `release.yml` builds multi-arch binaries + image and publishes releases; `demo.yml`
  deploys the mock UI to Vercel on each release.
- **Caveats**: `data/` is a browsable workspace (only `jwt.key` was moved out); PostgreSQL is a hard
  dependency; the MITM port must stay loopback-only (open proxy otherwise); schema applies at boot,
  so an older binary may face a newer schema.

## 8. Patterns worth adopting

1. **Two graphs + an anchor table** — global asset truth separate from per-task reasoning, joined by
   `exploration_anchors`; coverage, lineage and reuse fall out, and findings never pollute inventory.
2. **Event-driven planner with a persisted, shared todolist** — stateless planner sessions; chain
   continuity lives in DB state, so each wake dispatches only steps whose prerequisites exist.
3. **One emit point: persist activity, then broadcast lossily** — SSE resumes from `Last-Event-ID`
   and replays DB batches; UI liveness never trades against transcript completeness.
4. **Code owns behavior, DB owns prose** — idempotent seeds; the DB may only override descriptions/
   schemas/defaults and enable/disable.
5. **Provider decorator stack** — recorder, failover pool, rate limiter, health and usage ledger all
   compose around the small `llm.Provider` interface.
6. **Policy-as-data execution gate** — `allow|deny|ask` rules, seeded destructive defaults, an LLM
   fallback judge, explicit timeout action: a tunable, auditable boundary.
7. **Deferred, schema-withheld tool surface** — MCP tools are name-only until a visible skill
   unlocks them, keeping context small and capability grants explicit.
8. **Content-addressed evidence snapshots** — hashing bodies/heads at finding time decouples
   evidence from disposable traffic and its GC.
9. **Supervisor + exit-code self-update** — keep the shell dumb; SHA-256, smoke test, swap and
   boot-count rollback live in Go behind one sentinel code (75).
10. **Guarded lifecycle transitions + typed DTO boundary** — lifecycle CAS, delete barriers,
    operation admissions and per-intent contexts make pause/delete/queue/timeout race-safe, while
    `server/dto.go` prevents the internal schema from leaking.

## 9. Traps and weaknesses

1. **God packages, no service layer.** `server` (30.8k LOC) mixes routing, DTOs, engine, manager,
   scheduler, notifier and archive; `db` (22.1k) mixes SQL, invariants and prompt-support queries.
   There is no seam to extract a subsystem without dragging a large dependency web.
2. **Single-process, in-memory coordination.** Engine maps, broadcaster, `chatBusy`, trigger queues,
   log sink and the 32-connection pool assume one instance; no HA/leader election, and queued work is
   lost on restart (only DB watermarks remain). Scaling out needs a redesign.
3. **Auth is a stub for a multi-operator product.** Hard-coded `ARTEX`, no roles, no per-user audit
   identity, no API tokens; `?token=` puts JWTs in URLs/logs; `/api/*` CORS is `*`. The Basic gate
   protects the UI but is not an identity system.
4. **Migrations are a re-executed DDL script** — no versioning, no down path, no backup before
   destructive `DO $$` constraint rewrites; an older binary can meet a newer schema, and rollback is
   coupled to binary swaps rather than DB state.
5. **Evidence is corruption-proof, not operator-proof.** SHA-256 addressing detects bit rot, but
   there are no signatures, trusted timestamps or external anchoring, and the binding rows are
   mutable; plus the intercept judge puts an LLM (Chinese-only prompt strings) in the safety path,
   where `fail_action=allow` fails open.

## 10. Migration effort if reimplemented in another Go codebase

`S` ≈ days–1 week, `M` ≈ 1–3 weeks, `L` ≈ 1–3 months for an engineer who knows the domain.

| ARTEX module | Effort | Why / what dominates |
|---|---|---|
| `config` | S | 190 LOC; env/config precedence + `go run` base-dir quirks |
| `cmd/artex` | S | Boot order + exit-code update protocol |
| `db` | L | 62 tables, 22k LOC of SQL/invariants; the 1.6k-line schema alone |
| `server` (HTTP/Manager/Engine/DTO) | L | 30.8k LOC, ~300 routes, lifecycle races, queueing, SSE replay, archive |
| `agent` (roles, prompts, tools) | L | 8k LOC + prompt engineering and tool semantics; cores depend on norma |
| `intercept` (+judge, static analysis) | L | 3.4k LOC rule matching, approval lifecycle, shell/Python reasoning |
| `traffic` (MITM, index, GC) | L | Proxy integration, file layout, SQLite index, crash-safe deletion |
| `evidence` | M | 419 LOC but correctness-critical hashing/length checks, export staging |
| `report` | S | Pure MD/CSV rendering |
| `enrich` | M | DNS/HTTP worker pool + asset write-back conventions |
| `guard` | S | Thin hook/audit layer once `intercept` exists |
| `llmpool` | M | Ordering, health, window filtering; small but concurrency-sensitive |
| `llmrec` | S | One decorator + two tables |
| `notify` | M | Six channel adapters, signing, rendering, filters, redaction |
| `selfupdate` | M | Release parsing, proxy, ZIP, SHA-256, staged swap/rollback on 3 OSes |
| `sidequestion` | M | Context budgeting, harness isolation; LLM-behaviour sensitive |
| `mcphttp` | M | Two MCP transports + JSON-RPC/SSE edge cases |
| `skills` (runtime + UI) | M | Simple format, but upload safety, visibility, ledger and editor add up |
| `web` | L | 67k LOC, 30 routes, custom graph/transcript/traffic UIs — the largest single port |
| `Docker/scripts/CI` | S | Dockerfile, compose, install/update/start scripts, two workflows |

**Suggested porting order**: `config` → `db` schema/stores → `notify`/`report`/`evidence`/`enrich`
→ `intercept` + `guard` → `traffic` → `agent` (against the target runtime) → `server`
engine/manager → routes/DTO → `web`. Best reading order in the source: `README.md`
§系统技术架构 → `db/schema.sql` + `db/constants.go` → `server/engine.go` → `agent/{planner,worker,
tools,tools_insert}.go` → `server/{manager,server}.go` → `server/broadcast.go` +
`streamActivity` → `intercept/` + `traffic/` + `evidence/` → `web/src/lib/{api,types}.ts`.
