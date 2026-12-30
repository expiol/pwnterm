# Unified CLI / Web Transcript

Since v3.11.2 the terminal CLI, `pwnterm --resume`, and the `/remote` Live CLI
share one durable source of truth: the `RunEvent` log.

Since v3.12.0 those runs are grouped by durable Conversations (Sessions); see
[SESSION-MODEL.md](SESSION-MODEL.md) for the Engagement → Session → Run model,
CLI/Web navigation and migration.

## Source of truth

For each run, the engine writes:

- `Run` row in `~/.pwnterm/platform.db` (`runs`)
- append-only, hash-chained events in
  `~/.pwnterm/engagements/<IssueKey>/sessions/run_<runID>.events.jsonl`
- checkpoints in `run_<runID>.checkpoints.jsonl`

Relevant event types: `run_started`, `user_message`, `assistant_message`
(including thinking blocks), `tool_call`, `tool_result`, `compaction_*`,
`refusal`, `run_finished`.

## Display projection

`daemon.ProjectRunTranscript(events, opts)` maps `RunEvent` to the existing
`LiveTurnEntry` stream:

| RunEvent | LiveTurnEntry |
| --- | --- |
| `user_message` | `user` |
| `assistant_message` thinking block | `thinking` |
| `assistant_message` text blocks | `assistant` |
| `tool_call` | `tool` (pending) |
| `tool_result` | updates the same `tool` entry |
| `compaction_end` | `system` notice |
| `refusal` | `system` notice |

Entries carry stable IDs (`<runID>:seq:<n>:<kind>` or `<runID>:tool:<toolUseID>`)
plus `runId` and `seq`. Tool output is truncated for display, matching the live
preview. The projection is read-only and never changes verification or run
state.

`LiveTurnEntry` is therefore a view, not a second persistent format. `LiveTranscriptBuffer`
remains a bounded in-memory tail for live deltas; when the daemon starts, it is
restored from recent main runs' `RunEvent` logs.

## Web behavior

- While the daemon is alive, live deltas continue through the in-memory buffer.
- On page refresh, `/api/v1/board` returns the current snapshot; if the buffer was
  recreated after a restart, it is hydrated from recent `RunEvent` history.
- A completed tool call is shown from the durable log; partial token deltas are
  intentionally not persisted.

## CLI behavior

- `pwnterm --resume` continues to use `FoldSurface` for model-visible recovery
  (compaction and surface ops remain authoritative for resume).
- `pwnterm runs show <run-id>` renders the same display projection as the Web
  Live CLI, with `--json` for structured output.

## Headless Live CLI lifecycle

`runHeadlessRemoteTurn` now:

1. ensures a durable run;
2. streams events to the live buffer while the engine runs;
3. captures the structured `ResultMessage`;
4. finalizes the run (`run_finished` + status update);
5. releases the lease and clears the active run so the next prompt gets a new run.

This fixes the previous case where a Live CLI conversation could leave
`runs.status=running` forever.

## Live verification

On the self-hosted server, after restarting with v3.11.2, the local Live CLI
snapshot rebuilt 16 transcript entries from PWN-46's `RunEvent` log (including
the earlier configuration questions), and `pwnterm runs show
run_fe701e130c05` rendered the same transcript. A new headless prompt produced a
separate durable run that finalized as `partial` instead of staying `running`.
