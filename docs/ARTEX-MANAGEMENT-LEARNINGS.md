# ARTEX Management, Prompt and UX Learnings

This note records what PwnTerm learned from ARTEX's task management, prompt
system, exploration graph and operator UX, and what was deliberately not
copied. It is a design input, not a claim that PwnTerm should replicate ARTEX's
full agent platform.

## 1. What ARTEX does well

### Task management

- **Goal / constraint decomposition.** ARTEX treats a goal as a verifiable
  deliverable, not a reconnaissance or attack step, and records constraints
  separately. PwnTerm already has `Task.Goal`, `ScopePolicy`, `manage_criteria`
  and `EvaluateGoalGate`; the gap was operator visibility, not the gate.
- **Explicit planner / worker / reporter / retester roles.** The planner only
  dispatches intents; workers execute one intent and write back facts/findings;
  the reporter is triggered by `report_finding` and writes the finding report;
  the retester performs an independent replay. PwnTerm has planner/worker and
  operator-driven clean-room/retest primitives, but no automatic reporter or
  retester role yet.
- **Server-enforced discipline.** Duplicate in-flight intents are rejected by
  the server, goal completion requires evidence, and coverage is recorded as a
  structured ledger with frontier/waiver semantics. PwnTerm's strongest
  equivalent is the trusted verification ledger and `EvaluateGoalGate`; several
  prompt rules still rely on model compliance.
- **Structured negative results.** ARTEX attaches an `observation_scope` to
  negative facts (host/path/method/actor and untested dimensions). PwnTerm
  encodes the same idea in prompt rules, but not yet as a queryable field.
- **Planning wait and progress.** ARTEX records what a planner is waiting for
  and why, instead of silently emitting zero work.

### Prompt management

- ARTEX stores per-role prompt versions in the database, validates template
  variables, supports preview, diff and restore, and binds tools/triggers per
  role.
- In the running lab, all eight agent prompts were still at version 1 and only
  the reporter had a trigger. The structure is complete, but the operational
  benefit comes from **versioning, preview and rollback**, not from a large
  custom-agent builder.

### Exploration and coverage UX

- **Exploration graph:** left-to-right layered layout, cycle-safe layering and
  barycenter ordering, node-kind legend, relationship legend, minimap, node
  detail drawer, session deep link, finding lineage and digest folding.
- **Coverage graph:** company → root domain → subdomain → IP → service → app →
  endpoint tree with tested/untested states, folding and a detail sheet.
- **Polling discipline:** graph tabs compare a data signature before rebuilding
  the canvas, so polling does not interrupt drag or pan.

## 2. What PwnTerm already had

- 4-zone attack and network topology with attack paths, evidence packets,
  terminal recordings, relay/proxy/session hops, filters, search, keyboard
  navigation and a legend.
- Task-scoped World Graph, hypotheses with `depends_on`, evidence links,
  findings, verification truth, proof capsules, clean-room replay and finding
  retest.
- A strong goal gate: `goal_met` is already blocked by unmet criteria and
  unverified evidence.

## 3. What was implemented in this round

- **Task lifecycle prompt.** Added `LifecycleSection` and aligned planner,
  worker and sub-agent handoff rules: round acceptance, quantitative acceptance,
  scoped negative results, duplicate suppression, depth over coverage, serial
  dependency chains and measured report handoff. No defensive prompt or hidden
  turn/token cap was added.
- **Exploration projection API/CLI.** `GET /api/v1/exploration?task_id=...`,
  `GET /api/v1/tasks/<ref>/exploration` and `pwnterm task exploration <ref>`
  expose the read-only goal/intent/fact/finding/hint lineage.
- **Topology exploration lens.** The topology page now switches between the
  existing attack topology and an exploration graph with layered layout, search,
  kind filters, relation legend, spotlight, node/edge inspector, evidence
  packets and finding/asset references. The attack topology remains the default.
- **Task pulse.** The issue activity tab shows coverage, hypothesis/finding
  counts, pending approvals and jump links to the relevant tabs.
- **Exploration entry points.** The issue drawer and attack-tree tab can open
  the task's exploration graph directly.

## 4. What was deliberately not copied

- **Cross-task traffic memory reuse.** The controlled experiment showed ARTEX
  task 5 reusing task 4 traffic to verify a finding. PwnTerm keeps task-scoped
  projections and traffic ownership; any engagement-scoped reuse must be
  explicit and trust-labelled.
- **Full custom-agent / trigger builder.** PwnTerm's workflow tool filter,
  skills and fixed planner/challenger loop already cover the needed automation.
  A large trigger UI would increase maintenance and weaken the safety boundary.
- **Prompt editing of L0 safety, RoE, target gate or evidence authority.** If
  prompt overrides are added later, they should be role-level overlays with
  preview/diff/rollback; code-owned invariants must stay non-editable.
- **Digest/cold folding and minimap in this round.** Status filtering and
  finding lineage are cheaper first steps; digest folding needs a real
  generation/state model.
- **Reporter/retester automation in this round.** Existing clean-room replay,
  finding retest and verification authority should be reused; automatic roles
  need their own accounting and tool restrictions.

## 5. Next priorities

1. **Finding-level lineage.** Open the exploration lens focused on one finding
   and show only its ancestor path; add "hide falsified/stalled" filtering.
2. **Role prompt overlays with versioning.** Planner/worker/challenger overlays
   with preview, diff, restore and run-level version recording; never allow
   editing of L0 invariants.
3. **Planner duplicate suppression and readiness visibility.** Normalized
   duplicate checks for hypotheses, and UI for `depends_on` / ready / blocked
   state (the prompt already mentions `depends_on`; the UI and tool surface
   should align).
4. **Criteria and negative-result observability.** Expose criteria and goal-gate
   blockers in the task drawer; consider a structured `observation_scope` on
   negative conclusions.
5. **Wrap-up handoff.** A final write-back turn before a budget/turn stop, then
   a read-only reporter/retester role built on the existing verification and
   retest primitives.

## 6. Evidence

- ARTEX prompts: running lab PostgreSQL `agent_prompts` (planner, worker,
  reporter, retester, goals), and `/opt/artex/agent/*.go`.
- ARTEX UI: `web/src/components/exploration-graph.tsx`,
  `web/src/app/(main)/function/tasks/detail/_tabs/graph-tab.tsx`,
  `coverage-graph-tab.tsx`, `web/src/components/agent-editor.tsx`.
- PwnTerm implementation: `internal/prompt/lifecycle.go`,
  `internal/daemon/server.go`, `cmd/pwnterm/workspace_cmd.go`,
  `web-ui/src/views/ExplorationGraph.tsx`,
  `web-ui/src/views/TopologyView.tsx`, `web-ui/src/lib/exploration.ts`,
  `web-ui/src/lib/taskPulse.ts`.
