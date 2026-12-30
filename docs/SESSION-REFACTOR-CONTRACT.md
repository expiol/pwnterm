# Session / Engagement Refactor Contract (v3.12)

This is the implementation contract for the Task/Engagement → Conversation/Session → Run → Turn refactor.

## Concepts

- **Engagement** = existing `platform.Task` / `PWN-N`. Sole authorization and evidence boundary (scope, RoE, target gate, findings, evidence, report, budget, plugins).
- **Conversation** = durable chat session. ID prefix `ses_`. Belongs to at most one engagement at a time; an engagement can have many conversations. Conversation task binding is immutable once set.
- **Run** = one durable execution segment. Belongs to exactly one conversation and one engagement (`runs.session_id`, `runs.task_id`). `RunEvent` remains the transcript source.
- **Turn** = one user prompt within a run; derived from `RunEvent.user_message` (no new table required in this phase).
- **Runtime** = execution node (`local` daemon CLI, remote drone, relay). Not a task or conversation.

## Platform contract

### Conversation

```go
type Conversation struct {
    ID        string     `json:"id"`
    Title     string     `json:"title"`
    TaskID    string     `json:"taskId,omitempty"`
    RuntimeID string     `json:"runtimeId,omitempty"`
    CreatedAt time.Time  `json:"createdAt"`
    UpdatedAt time.Time  `json:"updatedAt"`
    ArchivedAt *time.Time `json:"archivedAt,omitempty"`
}
```

Table `conversations`:
- `id TEXT PRIMARY KEY`
- `title TEXT NOT NULL DEFAULT ''`
- `task_id TEXT NOT NULL DEFAULT ''`
- `runtime_id TEXT NOT NULL DEFAULT ''`
- `created_at INTEGER NOT NULL`
- `updated_at INTEGER NOT NULL`
- `archived_at INTEGER NOT NULL DEFAULT 0`

### Run additions

- `runs.session_id TEXT NOT NULL DEFAULT ''`
- `runs.runtime_id TEXT NOT NULL DEFAULT ''`
- `Run.SessionID string json:"sessionId,omitempty"`
- `Run.RuntimeID string json:"runtimeId,omitempty"`

### Store methods

```go
CreateConversation(ctx, Conversation) (Conversation, error)
GetConversation(ctx, id string) (Conversation, error)
ListConversations(ctx, taskID string, limit int) ([]Conversation, error)
UpdateConversationTitle(ctx, id, title string) (Conversation, error)
BindConversationToTask(ctx, conversationID, taskID, runtimeID string) (Conversation, error)
LatestConversationForTask(ctx, taskID string) (Conversation, error)
ListRunsForConversation(ctx, conversationID string, limit int) ([]Run, error)
```

Rules:
- `CreateConversation` generates `ses_...` if ID empty, trims title; if TaskID non-empty and task's `session_id` empty, set it as active pointer.
- `BindConversationToTask` only binds a conversation whose `task_id` is empty (or already equals target); it never steals a conversation already bound to another task. It sets `tasks.session_id` to the conversation.
- `SetTaskSession` keeps its existing one-task-per-session semantics for compatibility but new code should use conversations.
- Migration/backfill:
  - Add columns safely (guard duplicate column).
  - For every existing run with `session_id=''`, create a legacy conversation `ses_legacy_<runID>` (title from first user_message or run model/kind), set `run.session_id` and `run.runtime_id=''`, `conversation.task_id=run.task_id`.
  - Do not rewrite evidence rows; old evidence provenance remains as-is.
- `TaskForSession` compatibility: if no task has `session_id=sessionID`, fall back to a conversation row's `task_id`. Do not use it as the primary authorization path.

## Daemon API contract

All authenticated with existing `withAuth`.

- `GET /api/v1/conversations?task_id=&limit=` → `{ "items": []Conversation }`
- `POST /api/v1/conversations` body `{title?, taskId?, runtimeId?}` → `Conversation` (201)
- `GET /api/v1/conversations/{id}` → `Conversation`
- `PATCH /api/v1/conversations/{id}` body `{title?}` → `Conversation`
- `GET /api/v1/conversations/{id}/runs?limit=` → `{ "items": []Run }`
- `GET /api/v1/runs?task_id=&session_id=&status=&limit=` → `{ "items": []Run }`
- `GET /api/v1/runs/{id}/transcript` → `{ "run": Run, "transcript": []LiveTurnEntry }`

Live snapshot additions:
- `CLISnapshot.ConversationID`, `CLISnapshot.ConversationTitle` (in addition to existing `RunID`, `ActiveTaskID`, `ActiveIssueKey`).
- `/api/v1/cli/prompt` accepts optional `conversationId`; if present and different from current, switch conversation before submitting.
- Optional `POST /api/v1/cli/conversation` body `{conversationId}` to switch the active conversation for a runtime.

## CLI contract

- `App.sessionID` is the durable conversation ID (`ses_...` for new sessions; explicit `Config.SessionID` still honored).
- `--session <id>`: open an existing conversation; `--continue`: open latest conversation for the bound engagement (or latest globally); `--resume`: still resumes a run.
- Default: if no `--session`, create a new conversation when the first prompt/run starts. `-p` one-shot creates a new conversation by default unless `--session` is given.
- `--task` binds/opens: if current conversation is bound to another engagement, keep it and open the target engagement's latest conversation or create a new one. No silent context destruction.
- CLI commands: `/sessions` (list/pick), `/session open|new|rename`, `/new`, `/engagement` (alias `/task`), `/resume`, `/runs`.
- Banner/prompt: show `engagement`, `session`, `run`; update after switch. Unbound shows `unscoped, no RoE`, never `scope auto`.
- `/task use` must not unconditionally reset the engine; follow bindTask semantics.
- TUI/REPL/print/headless must finalize runs consistently.
- `--fork`: new conversation under target engagement seeded with current message surface; old conversation remains. `--session-continuous` maps to a deprecation warning + fork semantics.

## Web contract

- Terminology: Live CLI → 运行控制台 / Run Console; Fleet → 运行节点 / Runtimes; Board remains Engagement/Task; background job no longer called task in user copy.
- Composer no longer contains the task select. Page-level binding bar shows `Engagement PWN-N`, `Session title/ID`, `Current Run`.
- `更换任务` opens a searchable modal; switching confirms that the current run ends and explains context behavior; no silent reset.
- Session selector lists conversations for the engagement; New / Open / Rename; run history panel lists runs and opens transcript.
- "Run on CLI" → "派发运行": explicit runtime selection, shows status/assignee side effects, returns runId.
- Issue drawer CLI tab → "运行" tab with task runs; no second composer or explicit destination.
- Fleet local node → 本机控制台; remote nodes → 运行控制台; stateless drone does not show a fake Live CLI.
- URL deep links for runtime/engagement/session/run where feasible.

## Verification

- Go unit tests for store migration, conversation binding, run session fields, transcript by conversation, API handlers.
- CLI E2E for `--session`, `--continue`, `/sessions`, `/new`, task switch preserving old conversation, `/task use` no-reset.
- Web tests/typecheck/build; ego-browser live UX check on the self-hosted server.
- Live free-gateway validation: create conversation, send prompt, verify transcript/history after refresh and daemon restart.
