# `PWN-N` Kanban Workflow, Sub-Issues & Evidence Reports

Every engagement task in PwnTerm is tracked as a sequential issue (`PWN-1`, `PWN-2`, …) in `~/.pwnterm/platform.db` (and synced live to `/remote` or `pwnterm hub` when connected). Manage everything through `configure_engagement`.

## 1. 7-Column Kanban Lifecycle (`board_status`)

Align status transitions with real operational progress:

- `backlog` — queued ideas or out-of-band follow-ups not yet scheduled.
- `todo` — scoped and ready to execute (default for newly created sub-issues).
- `in_progress` — actively probing, mapping assets, or verifying hypotheses.
- `blocked` — waiting on L3 operator approval, missing test credentials, or a disconnected proxy kill-switch.
- `in_review` — verified findings & evidence bundle ready for operator review.
- `done` — engagement objective verified and signed off.
- `cancelled` — dropped or out-of-scope work item.

## 2. Binding Targets, Scope & Exclusions

When the operator names a target or exclusion in plain language (e.g. *"测一下 api.acme.com，别碰 /admin"*):
```json
{
  "action": "configure",
  "goal": "Assess authentication and cross-tenant authorization on api.acme.com",
  "include_scope": ["api.acme.com"],
  "exclude_scope": ["api.acme.com/admin"]
}
```
This automatically binds/creates the `PWN-N` issue, moves it to `in_progress`, activates the network-layer **Egress Scope Proxy** (blocking out-of-scope hosts at the socket layer), and unlocks the full offensive toolset (`http_request`, `upsert_identity`, `traffic_replay_matrix`, `propose_hypothesis`, `report_finding`, `session_open`, …). Specialized tools stay deferred; load what you need with `ToolSearch` (for example `"BOLA replay"` or `"http request"`).

## 3. Parent / Sub-Issues & Milestone Timeline Reports

For multi-surface engagements, break work into focused sub-issues under the active `PWN-N` parent:
```json
{
  "action": "subtask",
  "goal": "Verify multi-tenant BOLA across /api/v1/tenants/* endpoints",
  "parent_task": "PWN-1",
  "board_status": "todo"
}
```

Post concise Markdown progress comments (`action="comment"` or alongside `action="configure"`) at **meaningful milestones** so an operator watching `/remote` or `pwnterm hub` sees crisp updates without reading raw logs:
- Attack surface mapped (`milestone: "recon_complete"`)
- High/Critical vulnerability confirmed with PoC evidence (`milestone: "finding_verified"`)
- Blocked on credentials / L3 approval (`board_status: "blocked"`, `milestone: "blocked"`)
- Ready for human review (`board_status: "in_review"`, `milestone: "ready_for_review"`)

## 4. Exporting Reports & Reproducible Evidence Bundles

Unlike generic coding harnesses where output is a Git diff, PwnTerm engagements deliver **asset coverage + reproducible evidence chains**:
- Export Markdown or standalone HTML report:
  ```json
  { "action": "export_report", "report_format": "html" }
  ```
- Export full `.zip` evidence bundle (`report.md`, `report.html`, `findings.json`, raw HTTP traffic proofs, and SHA-256 evidence records):
  ```json
  { "action": "export_report", "report_format": "zip" }
  ```
