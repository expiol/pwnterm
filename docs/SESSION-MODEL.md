# Engagement / Session / Run Model

Since v3.12.0 PwnTerm separates four concepts that used to be mixed together:

```text
Engagement (Task / PWN-N)       authorization, scope, RoE, evidence, findings, report, budget
  └── Session (Conversation)    durable chat; title + history; one engagement at a time
        └── Run                 one durable execution segment; RunEvent log
              └── Turn          one user prompt + agent response
```

- **Engagement** is the only authorization and evidence boundary. Scope, RoE,
  target gate, approvals, evidence, findings and reports always belong to it.
- **Session** is a durable conversation. An engagement can have many sessions;
  a session is bound to one engagement at a time. A new session starts empty.
- **Run** is the execution record. `runs.session_id` and `runs.runtime_id` bind
  it to its session/runtime; `runs.task_id` remains the authorization snapshot.
- **Turn** is derived from `RunEvent.user_message` boundaries. The existing
  model-round counters (`MaxTurns`, `NumTurns`) are a separate concept.

## Why switching engagement no longer destroys the chat

Before v3.12.0, `Task` was doing double duty as authorization container and
conversation selector. Switching task closed the current run and reset the
engine by default, while the Web transcript stayed on screen.

Now:

1. The current session is preserved when switching engagement.
2. PwnTerm opens the target engagement's latest session, or creates a new
   session bound to it.
3. The previous run is closed, and only a real session switch rebuilds the
   engine from the target session's RunEvent surface.
4. The previous session and all its runs remain available under Sessions and
   Run history.

Cross-engagement context continuation is explicit: `--fork` (or
`/session fork`) creates a **new** session under the target engagement seeded
with the current message surface; the old session stays under its original
engagement. `--session-continuous` is deprecated and maps to fork semantics.

## CLI

```text
/sessions                         list sessions for the current engagement
/session open ses_7f3a            open a session (and its engagement)
/session new [title]              new session in the current engagement
/session rename <id> <title>      rename
/session fork                     new session under another engagement, seeded
/new                              alias for /session new
/engagement                       engagement selector / scope / report
/engagement use PWN-2 [--new|--fork]
/resume [run-id|last]             resume a run (not a session)
/runs                             runs in the current session
/task ...                         compatibility alias for /engagement
```

Startup flags:

```bash
pwnterm --task PWN-2              # open PWN-2's latest session (or new)
pwnterm --session ses_7f3a        # open a specific session
pwnterm --continue                # open the latest session
pwnterm --fork --task PWN-2       # fork current context into a new session
pwnterm --resume run_9c1e         # resume a specific run
```

Banner/prompt show engagement, session and run. Unbound sessions display
`unscoped, no RoE`, not `scope auto`. TUI/REPL/print/headless turns all
finalize their run; interactive `/resume` folds RunEvent history.

## Web Run Console

- Sidebar: **Issues**, **Run Console** (formerly Live CLI), **Runtimes**
  (formerly Fleet), **Browser**, **HTTP traffic**, etc.
- Run Console has a page-level context bar:
  - Engagement (`PWN-N · title`, or `No engagement bound`)
  - Session (title + `ses_...`, Sessions, New)
  - Current Run (runId, status, Interrupt)
- The composer has no task selector. It shows the destination:
  `Instruct PWN-46 (type @ to target a runtime)…`; prompts carry the bound
  engagement and current session.
- **Change engagement** opens a searchable grouped modal and asks for
  confirmation; it explains that the current run ends, the old session is
  kept, and the target engagement's latest session (or a new one) opens.
- **Sessions** lists conversations for the engagement with Open / New / Rename.
- **Run history** lists durable runs and opens the transcript for a run.
- **Runs** tab in the issue drawer shows the engagement's runs and can dispatch
  a run through an explicit runtime picker.
- Deep links: `?view=cli&runtime=...&task=...&session=...&run=...`.

## Migration

- New tables/columns: `conversations`, `runs.session_id`, `runs.runtime_id`.
- Every legacy run without a session gets a `ses_legacy_<runID>` conversation;
  the title comes from the first user message (or model/kind fallback).
- Evidence rows are not rewritten; existing provenance stays intact.
- Orphaned `running` runs with no active lease are reconciled as `interrupted`
  at daemon startup.

## Remaining work

- Rename the internal `Task` type to Engagement in code/API in a later,
  compatibility-preserving pass.
- Session-level advisory leases for concurrent writers.
- Richer run-history filtering by runtime and model.
- Optional prompt/agent-role management remains out of scope for this model.
