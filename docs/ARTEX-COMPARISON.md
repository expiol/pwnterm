# ARTEX vs PwnTerm: Architecture Comparison and Improvement Proposals

**Status:** research note. **Scope:** public ARTEX documentation, MITRE ATT&CK entry, and the local
PwnTerm checkout. This document is design input only. It contains no exploit or operational attack
instructions. This architecture note was written before the isolated lab experiment; ARTEX was
subsequently deployed only against a local lab for the measured comparison in
[ARTEX-LAB-COMPARISON.md](ARTEX-LAB-COMPARISON.md). No external security testing was performed.

**Sources**

- MITRE ATT&CK software entry S9069 (ARTEX): <https://attack.mitre.org/software/S9069/>
- Public ARTEX "how it works" page: <https://www.artex.sh/how-it-works>
- Public fork README (BaaRai/ARTEX, v0.3.x line): <https://github.com/BaaRai/ARTEX>
- Go package / architecture README mirror (RC-CHN/ARTEX v0.15.1): <https://pkg.go.dev/github.com/RC-CHN/ARTEX>
- Public PR notes on clean-room re-verification and proof replay (BaaRai fork): <https://github.com/BaaRai/ARTEX/pull/2354>

ARTEX's upstream source was removed in October 2026 and the ecosystem has since split into forks
with different feature sets. Statements below distinguish the architecture described publicly for
the original platform from features added by the BaaRai fork; fork features are labelled
**[fork]**. PwnTerm facts are taken from this checkout at the time of writing.

---

## 1. What ARTEX is, publicly

MITRE ATT&CK catalogues ARTEX as software **S9069**: an open-source, multi-agent "agentic offensive
framework" written in Go, with an embedded Next.js console and PostgreSQL storage. MITRE describes
it as a system that directs other agents to carry out independent functions according to their
assigned roles. Public reporting documents its abuse for intrusion activity; that abuse is out of
scope here and is **not** a design goal for PwnTerm. The relevant engineering ideas are
architectural: explicit role separation, a durable graph of what is known and what was tried,
evidence-bound findings, and braking mechanisms around autonomy.

## 2. ARTEX architecture at a glance

| Area | Publicly described behaviour | Design takeaway |
| --- | --- | --- |
| **Planner / worker multi-agent** | A **planner** is the sole intent generator. It reads the exploration graph and scope, dispatches 0..N *intents* (each tied to asset IDs) into a frontier. **Workers** claim one intent, run real tools, write assets/facts/findings back, then stop. A graph change wakes the planner again; `prove_goal` closes the task. Default 3 workers; optional multi-provider worker rotation. | Stateless agent sessions over durable shared state. Most planner wake-ups intentionally dispatch nothing. |
| **Durable attack chains** | The planner keeps a **todolist retained per task across wake-ups**: steps are recorded once and the next step is dispatched only when prerequisites are satisfied by facts. | Serial chains survive event-driven, stateless sessions. |
| **Worker process exchange** | Workers can search/list/read each other's execution traces (`search_all_worker_traces`, `list_worker_traces`, `get_worker_trace`), so observations that never became formal facts remain reusable. | Trace-level sharing complements the fact graph; workers stay confined to their claimed intent. |
| **Dual graphs** | **Asset graph** (shared across tasks, company-owned): `root_domain / subdomain / ip / service / app / endpoint`; parent-child relations and dedup keys are computed by the program; agents submit raw observations. **Exploration graph** (per task): `goal / intent / fact / finding / hint` nodes linked by `spawns / derived_from / yields / proves` edges. **Anchors** (`exploration_anchors(node_id, asset_id)`) bind intents/facts/findings to concrete assets and drive coverage. | Separate *what exists* from *what was tried and why*; join them with anchors. Agents do not own dedup. |
| **Evidence-bound findings** | A recording MITM proxy with a generated CA traces tool traffic; a browser extension captures authenticated sessions into the same store. Findings carry a proof-of-exploit level, verification status and note, and are `verified` only when a bound proof/response plus **verbatim evidence quotes** support the claim (gzip/deflate decoded before quote checks). Traffic snapshots are encrypted at rest. | Findings are assertions over captured artifacts, not model narrative. |
| **Retest loop** | A dedicated **retester** agent re-runs a finding under optional fixed version/conditions and records `Still reproducible / Fixed / Cannot confirm`; can move the finding to `Fixed`. Original evidence and reports are preserved. | Retesting is a first-class agent role with durable history. |
| **Approval gates** | Every tool call can pass intercept rules by `string`, `regex` or **argv prefix** (Bash, parsed simple-command prefix), then an LLM judge, then a human. Each approval records who decided: `human`, `rule`, `model`, `system` (fork adds `turbo`). Scope rows define the coverage denominator; a target gate can refuse unapproved destinations. | Layered policy with explicit decision provenance and fail-closed scope. |
| **Budgets** | Task-wide and per-intent token/turn budgets (`ARTEX_TASK_BUDGET_*`, `ARTEX_INTENT_BUDGET_*`). Near the limit the task enters forced wrap-up; a worker is not started if remaining budget cannot cover its estimated cost. Budgets are in memory in the original design. | Budgets constrain *starting* work and *finishing* work, not only hard-kill mid-run. |
| **Noise governor** | `quiet / balanced / aggressive` profiles pace target requests per host (rate, burst, in-flight, jitter, backoff on 429/503, short GET caching) and give agents low-and-slow flags. | Target etiquette is enforced by the runtime, not only requested in prompts. |
| **Untrusted output boundary** | Tool output is framed between nonce-tagged markers so models treat it as data; enabled by default. | Prompt-injection framing is a runtime default. |
| **Proof replay** | **[fork]** `report_finding` checks cited traffic against the claim for several finding classes; simple findings can be verified by re-sending recorded requests. A `clean-room` mode holds high/critical findings until a separate session, given the recorded exchange and **not** the claim, reproduces them. Runs are bounded; evidence changes invalidate the replay. | Independent, claim-blind re-verification is stronger than self-review. |

## 3. PwnTerm's existing equivalents

PwnTerm already implements much of the same surface, and in several places goes further on policy
and proof hygiene.

| ARTEX idea | PwnTerm equivalent | Where |
| --- | --- | --- |
| Shared target knowledge graph | **World Graph**: assets, identities, hypotheses, findings, evidence, criteria, traffic, artifacts, surfaced as the authoritative **Live Situation Board**; structured recon auto-ingested idempotently by distillers | `internal/platform/types.go`, `internal/platform/schema.go`, `internal/prompt/situation.go`, `internal/plugin/distiller.go`, `internal/tools/world_v2_tools.go` |
| Exploration graph / lineage | Hypotheses are a task-scoped attack/exploration tree (`parent_id`, `depends_on_json`); findings/evidence link via `evidence_links`; `graph_edges` and attack paths add relation semantics | `internal/platform/types.go` (`Hypothesis`, `EvidenceAnchor`, `GraphEdge`), `internal/platform/graph_evidence.go`, `internal/platform/schema.go` |
| Planner / worker multi-agent | Scheduler runs **planner**, **challenger** (adversarial check) and bounded parallel **worker** branches over a hypothesis DAG; dependency-gated dispatch; operator steering | `internal/orchestrator/scheduler.go` (`runTaskLoop`, `runPlannerPass`, `runChallengerPass`, `runBranchWorker`, `waitingBlockers`) |
| Durable chains | Persisted hypotheses + `DependsOn` prerequisite gating + run events/checkpoints; branch outcomes and stagnation tracked | `internal/orchestrator/scheduler.go`, `internal/orchestrator/run_recorder.go`, `internal/platform/runs_store.go` |
| Worker trace sharing | Task-scoped, bounded, redacted worker traces exposed by read-only `search_worker_traces` | `internal/platform/worker_traces.go` |
| Coverage ledger | `TaskCoverage` (tested/untested assets, ratio), endpoint × role coverage; comment explicitly mirrors ARTEX's untested-assets workflow | `internal/platform/coverage.go`, `internal/platform/topology_projection.go` |
| Evidence-bound findings | Content-addressed evidence with trust/redaction state; **server-side verification truth**: a finding is verified only by a trusted authority (`deterministic_rule` or `operator`); LLM verifier rows are advisory; contradictions handled per evidence item | `internal/platform/verification_truth.go`, `internal/platform/evidence_proof.go`, `internal/platform/graph_evidence.go` |
| Deterministic oracles | Built-in oracles incl. `bola-diff`, `unauth-exposure`, `auth-boundary`, `oast-callback`, `bfla-write`, `boolean-diff`, `timing-diff`; negative controls and receipts | `internal/verify/oracle.go`, `internal/verify/oracle_v2.go`, `internal/verify/types.go` |
| Adversarial review | Pure, no-network **Reviewer** that refutes or demands evidence; never upgrades a finding; deterministic and auditable | `internal/verify/reviewer.go` |
| Retest history | `AddRetest` records `still_vulnerable / fixed / inconclusive`, updates finding status and history in `retests.jsonl` | `internal/platform/finding_workflow.go` |
| RoE / scope gate | **Versioned RoE** with authorization, time windows, include/exclude, forbidden systems, max RPS, data handling; `allow / ask / deny` policy outcomes; `draft_proposal → active → superseded` lifecycle; kill switch | `internal/platform/roe.go`, `internal/platform/roe_technique.go`, `internal/egress/gateway.go` |
| Target approval gate | Task/host-scoped target approvals; newly discovered hosts gated; wildcard scope does **not** auto-approve; operator-only approvals; no agent-callable approval tool | `internal/platform/target_gate.go` |
| Approval freeze | Risky branch freezes only itself, emits an approval event, and frees the worker slot; `Approval` records risk level/reason and decider | `internal/orchestrator/scheduler.go` (`classifyToolRisk`, `ResolveApproval`), `internal/platform/types.go` (`Approval`) |
| Budgets | Task turn/parallel/branch/stagnation budgets plus per-run and task-level USD cost budgets in the engine | `internal/platform/types.go` (`TaskBudget`), `internal/query/engine.go`, `internal/orchestrator/scheduler.go` |
| Proof replay | **Proof Capsules** v1: redacted, deterministic, content-addressed request sequences + negative control; replay through a standalone scope/RoE egress gateway with PASS/FIXED/INCONCLUSIVE/SCOPE/INVALID outcomes; secrets injected at replay time, never stored | `internal/verify/capsule.go`, `internal/verify/replay.go`, `internal/cli/proof.go` |
| trace v2 | Privacy-preserving structured request/response trace with run-tree correlation (`RunID`, `ParentRunID`, role, hypothesis, prompt hash, cost) | `internal/query/trace.go` |
| WAF mutator | Built-in request mutator with `waf_bypass` transforms and target selection, alongside signing/encoding mutators | `internal/tools/request_mutator_tool.go` |
| Untrusted-output framing | Nonce-tagged `<untrusted_target_data>` fencing, control-token escaping and injection detection | `internal/sanitize/fence.go`, `internal/sanitize/injection_detect.go` |

PwnTerm's policy and proof layers are, in several respects, **ahead** of the public ARTEX design:
versioned RoE with explicit allow/ask/deny decisions and kill switch, a server-side verification
ledger that ignores model-authored promotion, deterministic oracles with negative controls,
redaction-safe portable proof capsules, and a pure adversarial reviewer. The proposals below
therefore aim to close *structural* gaps, not to rebuild what already exists.

## 4. Concrete capability gaps

1. **Target truth is task-scoped, not program/engagement-scoped.** ARTEX's asset graph is shared
   across tasks and company-owned, with parent-child containment and dedup keys computed by the
   program. PwnTerm's `Asset` rows carry a required `TaskID`; coverage, ingestion and topology are
   computed per task. A second task re-discovers and re-deduplicates the same estate.
2. **Exploration and target state share one store but lack an explicit typed lineage layer.**
   Hypotheses have `parent_id`/`depends_on`, and evidence links exist, but there is no first-class
   `goal / intent / fact / finding / hint` projection with `spawns / derived_from / yields / proves`
   edges, and no anchor table joining an exploration node to a canonical asset. Coverage is derived
   from traffic/findings rather than from "which intents tested this asset".
3. **Evidence binding is verified, but not quote-verified against captured traffic.** A finding is
   verified when supporting evidence is trusted-verified; the evidence row may carry inline
   request/response text. There is no check that a cited quote appears verbatim in the bound,
   decoded traffic, and no explicit proof-of-exploit level on findings.
4. **Replay is narrow and operator-driven.** Proof capsules cover only `bola-diff` and
   `unauth-exposure` v1, require an operator-supplied identities file, and replay is a CLI action.
   There is no claim-blind clean-room re-verification of high/critical findings by an independent
   session, and no automatic path from replay outcome to retest record.
5. **Retesting has history but no agent role.** `AddRetest` is a store operation; there is no
   dedicated retester role/tool that re-runs a finding, records the outcome, links it to the run
   tree, and promotes to `fixed` only on trusted evidence.
6. **Approval gates are coarse relative to ARTEX's per-call intercept rules.** PwnTerm gates target
   discovery at host level (documented as not per-URL/per-port) and freezes risky branches, but has
   no operator-configured per-tool-call rule engine with `string` / `regex` / argv-prefix matching
   and explicit decision provenance (`human` / `rule` / `model` / `system`).
7. **Budgets are turn- and USD-based, without a task-wide token budget or forced wrap-up.** There
   is no "don't start a worker whose estimated cost exceeds remaining budget" rule and no
   per-intent token/turn cap.
8. **Target noise control is policy, not a runtime governor.** RoE carries `MaxRPS` and
   `WAFErrorRatio`, and the egress gateway applies a rate interval, but there is no per-host burst,
   in-flight limit, jitter, adaptive backoff on 429/503, short GET cache, or per-host counter
   surfaced to the operator.
9. **Claim-vs-traffic checks are narrower than ARTEX's fork.** PwnTerm's Reviewer and oracles cover
   a defined set of classes; there is no general deterministic check that a finding's claim is
   contradicted by its cited traffic before it can be promoted.
10. **Planner todolist is implicit.** `DependsOn` + persisted hypotheses provide much of the
    behaviour, but there is no explicit ordered plan artifact whose steps are marked satisfied by
    facts and shown to the operator as a chain.

## 5. Prioritized improvement proposals

Priorities reflect leverage and risk: **P0** closes a structural gap with high value and contained
blast radius; **P1** strengthens assurance; **P2** is operational polish. Each proposal is
additive and must preserve the existing fail-closed scope/RoE path.

### P0-1. Engagement-scoped canonical asset graph with computed containment

- **Where:** `internal/platform/types.go` (`Asset`), `internal/platform/schema.go` (assets),
  `internal/tools/world_v2_tools.go`, `internal/platform/coverage.go`,
  `internal/platform/topology_projection.go`.
- **Change:** add an engagement/program-level canonical asset record keyed by computed identity
  (`root_domain`, `ip`, `service`, `app`, `endpoint`), with program-computed parent edges and a
  dedup key. Task assets keep a link to the canonical record (anchor), so per-task evidence and
  coverage remain intact while discovery is shared across tasks. Ingestion must remain idempotent
  and must not widen scope: canonicalization only merges observations, never authorization.
- **Acceptance:** two tasks targeting the same root domain produce one canonical subtree, each
  task's coverage denominator is unchanged, and a host discovered in task A still requires task B's
  own scope/RoE and target-gate approval before testing.

### P0-2. Explicit exploration projection and asset anchors

- **Where:** `internal/platform/types.go` (`Hypothesis`, `EvidenceAnchor`, `GraphEdge`),
  `internal/platform/schema.go`, `internal/platform/graph_evidence.go`, `internal/platform/coverage.go`.
- **Change:** add an additive exploration view with typed nodes (`goal`, `intent`, `fact`,
  `finding`, `hint`) and typed edges (`spawns`, `derived_from`, `yields`, `proves`), plus anchors
  from exploration nodes to canonical assets. Prefer a projection over existing hypotheses,
  findings, evidence and run events rather than a second write path; derive it so there is one
  source of truth. Use anchors to answer "which intents touched this asset and what did they yield".
- **Acceptance:** given a task with hypotheses and verified findings, the projection reproduces
  lineage deterministically, coverage can be computed from anchors, and no existing query needs to
  change its authority rules.

### P0-3. Quote-bound evidence and explicit proof level on findings

- **Where:** `internal/platform/verification_truth.go`, `internal/platform/evidence_proof.go`,
  `internal/platform/finding_workflow.go`, `internal/tools/verify_tools.go`,
  `internal/platform/graph_evidence.go`.
- **Change:** require verified findings to cite at least one verbatim excerpt that is present in
  the bound request/response (decode compressed bodies first). Store the excerpt hash and the
  binding target. Add a proof-of-exploit level to the finding read model, derived from trusted
  evidence only. Model-authored inline text and untrusted verification rows must never satisfy it.
- **Acceptance:** a finding whose quote does not appear in its bound traffic stays `candidate`;
  editing the evidence invalidates the binding; existing oracle-verified findings continue to pass.

### P1-1. Claim-blind clean-room re-verification

- **Where:** `internal/verify/capsule.go`, `internal/verify/replay.go`, `internal/verify/reviewer.go`,
  `internal/orchestrator/scheduler.go` (new verifier role), `internal/cli/proof.go`,
  `internal/platform/finding_workflow.go`.
- **Change:** add a verifier run kind that receives the recorded exchange and the claim under test
  in separated channels, re-executes the recorded sequence through the standalone egress gateway
  with bounded attempts, and records PASS/FIXED/INCONCLUSIVE as a retest linked to the run tree.
  Generalize capsule support beyond the two v1 oracles incrementally, one oracle at a time.
  Keep the current operator replay path as the lower-level primitive.
- **Acceptance:** high/critical findings can be held until a claim-blind replay agrees; every
  attempt is traceable to a run ID; scope/RoE denial still short-circuits before any send.

### P1-2. Per-call approval rule engine with decision provenance

- **Where:** `internal/orchestrator/scheduler.go` (`authorizeWorkerTool`, `classifyToolRisk`),
  `internal/platform/target_gate.go`, `internal/platform/roe.go`, tool permission path in
  `internal/tools`, `internal/hooks`.
- **Change:** add an operator-configured intercept rule set evaluated before tool execution:
  literal, regex and parsed argv-prefix rules. Record the deciding party (`human`, `rule`,
  `model`, `system`) on the existing `Approval` record. Deny-by-default on parse ambiguity, and
  never let a rule widen scope or bypass RoE. Extend target gating from host to URL/port only after
  this layer exists.
- **Acceptance:** a rule can hold a specific command shape while other branches continue; approval
  history shows the decider; disabling rules cannot disable scope/RoE checks.

### P1-3. Retester agent role

- **Where:** `internal/orchestrator/scheduler.go` (roles/worker builder),
  `internal/platform/finding_workflow.go`, `internal/tools/verify_tools.go`,
  `internal/orchestrator/run_recorder.go`.
- **Change:** add a retester role that runs a single finding's proof/retest procedure, records
  `still_vulnerable / fixed / inconclusive`, links the run to the finding, and promotes to `fixed`
  only when trusted evidence supports it. Reuse `AddRetest`; do not create a parallel history.
- **Acceptance:** retest runs are visible in the run tree, history is preserved, and no
  model-authored claim can flip a finding to `fixed`.

### P2-1. Task-wide token budget with forced wrap-up

- **Where:** `internal/platform/types.go` (`TaskBudget`), `internal/query/engine.go`
  (cost/turn budget), `internal/orchestrator/scheduler.go` (`runTaskLoop`),
  `internal/contextbudget/budget.go`.
- **Change:** add task token budget and per-intent token/turn caps alongside the existing USD and
  turn limits. Estimate worker cost from finished workers (or a conservative default), refuse to
  start a worker that cannot fit, and enter a wrap-up phase that only allows write-back. Persist
  the ledger so restarts do not silently reset spend.
- **Acceptance:** budget exhaustion yields a deterministic wrap-up state; no worker starts past
  the reserve; the situation board shows remaining budget.

### P2-2. Per-host egress noise governor

- **Where:** `internal/egress/gateway.go`, `internal/egress/profiles.go`, `internal/platform/roe.go`.
- **Change:** add an optional per-host governor (rate, burst, in-flight, jitter, backoff on
  429/503 with bounded retries, short GET cache) with counters exposed to the operator. RoE
  `MaxRPS` remains the hard ceiling; the governor may only be more conservative. It must not
  claim to be a security boundary, since raw scanner processes can bypass it.
- **Acceptance:** enabling a quiet profile reduces per-host request rate without changing scope
  decisions; counters are visible; disabling it restores current behaviour.

### P2-3. Broaden deterministic claim-vs-traffic checks

- **Where:** `internal/verify/reviewer.go`, `internal/verify/oracle_v2.go`,
  `internal/verify/types.go`, `internal/platform/verification_truth.go`.
- **Change:** add deterministic checkers for additional finding classes, one class per change,
  each with positive/negative fixtures. A checker may refute a claim or demand evidence; it must
  not promote a finding by itself. Keep the Reviewer pure and offline.
- **Acceptance:** new classes are covered by tests; existing authority rules are unchanged;
  refutations are durable and machine-readable.

## 6. Boundaries and non-goals

- Do not adopt ARTEX's autonomous exploitation posture or its "no human in the loop" defaults.
  PwnTerm's differentiators are versioned RoE, fail-closed scope and target gates, trusted
  verification authority, redaction-safe proof capsules, and operator-visible audit.
- Any new asset sharing or coverage logic must treat authorization as strictly task-scoped; sharing
  observations must never share permission.
- Proof replay, clean-room verification and retesting must continue to run through the standalone
  scope/RoE egress gateway and must never promote evidence from untrusted sources.

## 7. Suggested sequencing

1. **P0-1 + P0-3** (shared asset truth, quote-bound findings): highest structural/assurance value.
2. **P0-2** (exploration projection/anchors): unlocks intent-level coverage and lineage.
3. **P1-2 + P1-1** (per-call approvals, clean-room replay): largest assurance gaps vs the fork.
4. **P1-3, P2-1, P2-2, P2-3**: retester role, budget governance, noise governor, broader checks.
