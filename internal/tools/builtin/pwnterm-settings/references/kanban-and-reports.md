# `PWN-N` Kanban Workflow, Sub-Issues & Evidence Reports

Every engagement task is tracked as a sequential issue (`PWN-1`, `PWN-2`, …) in `~/.pwnterm/platform.db` and synced live to `/remote` or `pwnterm hub` when a runtime is connected. Manage tasks, scope, comments and reports through `configure_engagement`.

## 1. 7-Column Kanban Lifecycle (`board_status`)

`board_status` accepts `backlog` | `todo` | `in_progress` | `in_review` | `blocked` | `done` | `cancelled`:

- `backlog` — queued ideas or out-of-band follow-ups not yet scheduled.
- `todo` — scoped and ready to execute (default for newly created sub-issues).
- `in_progress` — actively probing, mapping assets, or verifying hypotheses (default for a newly created engagement).
- `blocked` — waiting on L3 operator approval, missing test credentials, or a locked proxy kill-switch.
- `in_review` — verified findings and evidence are ready for operator review.
- `done` — engagement objective verified and signed off.
- `cancelled` — dropped or out-of-scope work item.

## 2. Actions Reference

`action` accepts `start_or_update` (default when omitted) | `replace_scope` | `new` | `subtask` | `comment` | `switch` | `list` | `report` | `pause` | `resume` | `stop`.

Where an action accepts `task_id`, it accepts a `PWN-N` key or task ID.

### Start, Update or Re-Scope an Engagement

When the operator names a target, objective, exclusion, or budget in plain language (e.g. *"测一下 api.acme.com，别碰 /admin"*):

```json
{
  "action": "start_or_update",
  "goal": "Assess authentication and cross-tenant authorization on api.acme.com",
  "name": "acme-api-bola",
  "category": "api",
  "priority": 2,
  "include_scope": ["api.acme.com"],
  "exclude_scope": ["api.acme.com/admin"],
  "allowed_ports": [443],
  "clear_allowed_ports": false,
  "allow_private_ips": false,
  "max_rps": 5,
  "waf_error_ratio": 0.65,
  "max_total_turns": 100,
  "max_branch_turns": 20,
  "max_stagnant_turns": 8,
  "max_parallel_workers": 3,
  "max_cost_usd": 10,
  "max_cost_cny": 70,
  "max_tokens": 500000,
  "max_llm_turns": 120,
  "max_intent_tokens": 80000,
  "max_intent_turns": 15,
  "max_intent_cost_usd": 2,
  "max_intent_cost_cny": 14,
  "autonomous_goal": "Confirm cross-tenant BOLA and stop when covered",
  "workflow": "attack",
  "board_status": "in_progress",
  "default_proxy_profile": "default-cn",
  "allowed_proxy_profiles": ["default-cn", "burp"],
  "target_gate_enabled": true,
  "allowed_plugins": ["acme-playbook"],
  "comment": "Engagement initialized; scope and exclusions confirmed with the operator.",
  "milestone": "surface_mapped"
}
```

- If no task is bound (or `action="new"`), this creates and binds a new `PWN-N` issue. Otherwise it updates the active bound issue (only the fields provided are changed).
- `include_scope` / `exclude_scope` accept hosts, wildcard domains, URLs, IPs and CIDRs. Exclusions are merged into the task scope as `!`-prefixed boundaries and enforced at the network layer by the Egress Scope Proxy; an existing scoped task prompts the operator before a brand-new host is added to `include_scope`.
- `allowed_ports` (whitelist) and `clear_allowed_ports` (remove the whitelist), `max_rps` (per-host rate limit), `waf_error_ratio` (403/429/503 ratio that triggers WAF cooldown) and `allow_private_ips` (allow target domains resolving to RFC1918/loopback; enabling it on an existing scoped task prompts for confirmation) are enforced by the Egress Scope Proxy.
- `max_total_turns`, `max_branch_turns`, `max_stagnant_turns`, `max_parallel_workers` and `max_cost_usd` / `max_cost_cny` set optional task budgets; `max_cost_cny` is the native DeepSeek currency cap and `max_cost_usd` remains the compatibility USD cap. `max_tokens` / `max_llm_turns` set ARTEX-style task-wide token and LLM-turn budgets shared across planner, challenger and workers; `max_intent_tokens` / `max_intent_turns` / `max_intent_cost_usd` / `max_intent_cost_cny` cap each intent/worker. Zero or absent means unlimited (no hidden default cap). `autonomous_goal` sets the persistent stop-hook objective (or `"clear"` to stop unattended continuation).
- `workflow` accepts `attack` | `recon` | `audit` | `analysis` | `report`.
- `default_proxy_profile` / `allowed_proxy_profiles` bind operator-defined named egress proxy profiles to the task (v3.2; ids configured under `proxyProfiles` in `~/.pwnterm/config.json`). The default profile is automatically authorized for its task; single-execution/session/run overrides may select only the default or an allowlisted id. Changing either field always requires explicit interactive operator confirmation — `--yes` / AutoApprove / bypassPermissions cannot widen the allowlist. Set `default_proxy_profile` to `""` and `allowed_proxy_profiles` to `[]` to clear. Only valid with `start_or_update`, `new` or `replace_scope`.
- `target_gate_enabled` (default `true`) gates NEWLY DISCOVERED target hosts behind operator approval: a host that was already known or is explicitly named in the include scope (including URL/path-qualified entries) is auto-approved, while a new subdomain matched only by a wildcard (`*.acme.com`) or CIDR starts `pending`. A host with no target record and no explicit host entry is denied as `unregistered` at the egress gateway until approved. Approving a target never widens scope or RoE. Only the operator can decide (`pwnterm target list --task PWN-1`, `pwnterm target approve|deny PWN-1 <host>`, or `/targets`, `/target approve|deny`); there is no agent-callable approval tool. Disabling the gate via `target_gate_enabled=false` requires explicit interactive-only operator confirmation (`--yes`/bypass cannot); only valid with `start_or_update`, `new` or `replace_scope`. The gate is host-level (not per-URL/per-port).
- `allowed_plugins` is the operator-only v3.3 plugin task allowlist: installed plugin ids that this task may load (playbooks as `plugin:<id>`, plugin MCP tools as `mcp__<id>__<tool>`, C2 broker tools). Every change requires explicit live interactive operator confirmation — `--yes` / AutoApprove / bypassPermissions cannot widen it and the model can only select ids already listed. `[]` clears it. Plugins must also be globally enabled and permitted by the plugin lockfile's `allowedTasks`; the operator maintains grants with `pwnterm plugin task allow|deny` or `/plugin task allow|deny`, and installs/enables plugins only via the operator CLI (`pwnterm plugin install|enable`). Only valid with `start_or_update`, `new` or `replace_scope`.

Use `replace_scope` to replace the whole include/exclude list instead of merging entries:

```json
{
  "action": "replace_scope",
  "include_scope": ["api.acme.com", "*.acme.com"],
  "exclude_scope": ["api.acme.com/admin", "*/logout*"]
}
```

`replace_scope` applies to the currently bound issue; use `switch` with `task_id` first to target a different `PWN-N` issue.

Start a separate issue explicitly with `new`:

```json
{
  "action": "new",
  "goal": "Audit the staging admin console",
  "name": "staging-admin-audit",
  "include_scope": ["staging.acme.com"],
  "workflow": "audit"
}
```

### Switch, List, Pause, Resume, Stop

```json
{ "action": "switch", "task_id": "PWN-2" }
```

```json
{ "action": "list" }
```

```json
{ "action": "pause" }
```

```json
{ "action": "resume" }
```

```json
{ "action": "stop" }
```

- `switch` binds the session to an issue by `PWN-N` key or task ID (`task_id` is required).
- `list` lists saved engagement tasks with scope and rollup counts (read-only).
- `pause`, `resume` and `stop` act on the active task unless `task_id` is supplied.

### Parent / Sub-Issues

Break multi-surface engagements into focused sub-issues under the active `PWN-N` parent (or the explicit `parent_task`):

```json
{
  "action": "subtask",
  "goal": "Verify multi-tenant BOLA across /api/v1/tenants/* endpoints",
  "name": "acme-bola",
  "parent_task": "PWN-1",
  "board_status": "todo",
  "assignee_runtime": "rt_laptop",
  "include_scope": ["api.acme.com"],
  "comment": "Scope inherited from the parent engagement.",
  "milestone": "started"
}
```

Sub-issues default to `board_status: "todo"` and inherit the parent's scope when no `include_scope`/`exclude_scope` is provided. `assignee_runtime` optionally assigns the issue to a connected Runtime ID/name.

### Milestone Timeline Comments

Post concise Markdown progress updates with `action="comment"`, or alongside `start_or_update`/`subtask` by supplying `comment`:

```json
{
  "action": "comment",
  "task_id": "PWN-1",
  "comment": "Attack surface mapped: 12 assets, 3 auth endpoints. Proceeding to token replay.",
  "milestone": "surface_mapped",
  "board_status": "in_progress"
}
```

- `comment` is required for `action="comment"`; `board_status` is optional and updates the column at the same time.
- `milestone` is a free-form tag. Conventional values: `started` (default for a new engagement), `surface_mapped`, `hypothesis_verified`, `finding_confirmed`, `blocker`, `in_review`, `completed`.
- Comment kind is derived from the milestone: `blocker` → blocker; `in_review` / `completed` → deliverable; other non-empty milestones → milestone; no milestone → comment.
- Timeline comments and milestone updates are visible on the local `/remote` board and on `pwnterm hub`.

## 3. Generating Reports & Evidence Bundles

Reports deliver asset coverage plus reproducible evidence chains. Generate them through `configure_engagement` with `action="report"`, `report_format` (`markdown` | `html` | `bundle`, default `markdown`) and optional `report_template` (`standard` | `executive` | `technical`, default `standard`; markdown/html only):

```json
{ "action": "report", "report_format": "markdown", "report_template": "executive" }
```

```json
{ "action": "report", "report_format": "html" }
```

```json
{ "action": "report", "report_format": "bundle" }
```

- **`markdown` / `html`** render the persisted report from the task overview, risk summary, asset inventory and finding details (description, impact, reproduction, request/response, remediation, CVE/CVSS when recorded). The report is stored in the workspace, a `report_generated` notification is emitted, the task moves to `in_review` if it was in `todo`/`in_progress`, and a deliverable comment with milestone `in_review` is posted.
- **`report_template`** selects a preset when rendering `markdown`/`html`: `standard` (default) is the detailed report above; `executive` is a concise management view (scope, verified finding title/severity/CVSS, key impact/remediation, candidate count and limitations) that never renders raw requests/responses, reproduction steps, evidence bodies, traffic or identity secrets, and lists unverified candidates as a count only; `technical` is the standard report plus evidence-inventory, verification-ledger, coverage and attack-path evidence-index appendices. Unknown template names fail with a clear error naming the allowed values. `bundle` always embeds the standard report.
- **`bundle`** exports the self-verifying ZIP evidence bundle to the working directory. It does not generate a stored report or move the board column.
- Bundle export uses the active task (or binds `task_id` first when supplied).

### ZIP Evidence Bundle Contents

`bundle` (also `pwnterm report bundle` and the issue-drawer `.zip` button) writes a ZIP archive named from the task with a timestamp (or the path passed to `--out`) containing:

- `report.md`, `report.html` — rendered engagement report.
- `findings.csv`, `assets.csv` — spreadsheet-friendly CSVs (UTF-8 BOM).
- `findings.json`, `assets.json`, `traffic.json`, `evidence.json`, `identities.json`, `hypotheses.json`, `activity.json`, `task.json` — machine-readable records. **`identities.json` is redacted for export**: every non-empty header value and `cookiesRaw` is replaced with `<redacted>` while header names, `roleName`, `kind`, `id`, `source` and timestamps are preserved; the live workspace database is unchanged and exported identities are not replayable. Secret-like `note`/`source` fragments and free text in activity/task/session/hypothesis/attempt/cleanup/detection entries are best-effort redacted.
- `artifacts/index.json` and `artifacts/<sha256>.blob` — cold-stored raw artifact blobs (content-addressed).
- `manifest.json` — `schemaVersion` (`pwnterm.evidence-bundle/2`), `generatedAt`, `taskId`, `taskName`, `files` (path, sizeBytes, SHA-256), `trafficCount`, `evidenceCount`, `artifactCount`, `warnings`, `captureNote`, plus `identitiesRedacted` and a `redactionNote`.
- `sha256sums.txt` — standard checksum manifest for the archive members.
- `README.txt` — bundle layout and export-redaction policy (also listed in the manifest).

HTTP traffic is redacted at capture time (sensitive headers and URL credentials are masked) before it is stored, so both Hub sync and the local bundle carry the same redacted request/response records. Traffic bodies are stored as captured; egress capture is bounded while forwarding is streamed in full, and capture-truncated bodies carry explicit `X-Pwnterm-Capture-Truncated` headers (noted in `manifest.json`).

Export redaction is documented in the bundle `README.txt`/`manifest.json`: identities, credential-bearing traffic headers/URLs and best-effort credential-shaped free text are redacted, while finding request/response text, evidence content/blobs, traffic bodies and raw artifact blobs are preserved as captured proof and may still contain target secrets — review a bundle before external sharing.

### Where to Export

- **Agent tool**: `configure_engagement` with `action="report"`, `report_format` `markdown` | `html` | `bundle`, and optional `report_template` `standard` | `executive` | `technical`.
- **Slash command**: `/report markdown`, `/report html`, `/report zip` (also `bundle` / `evidence`), plus optional template: `/report markdown executive`, `/report html --template technical`. Markdown/HTML write `<task-id>-report.md` or `.html` (non-standard templates add `-<template>`); ZIP writes the bundle to the working directory.
- **CLI**:
  - `pwnterm report generate <task-id> [--format markdown|html] [--template standard|executive|technical] [--out <path>]`
  - `pwnterm report bundle <task-id> [--out <path>]`
  - `pwnterm report findings-csv <task-id> [--out <path>]`
- **Web workspace**: the issue drawer has a `.zip` download button that fetches `GET /api/v1/tasks/<issue-key-or-task-id>/report?format=bundle` from the authenticated workspace. `GET`/`POST /api/v1/tasks/<task>/report` with `format=markdown|html` (and optional `template=standard|executive|technical`) returns the report JSON, and `format=bundle|zip` returns the ZIP archive.
