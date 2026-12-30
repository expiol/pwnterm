# PwnTerm Evidence-Carrying Harness Architecture

This document is the consolidated architecture methodology and implementation
status after the ARTEX/pwnterm research and the P0/P1 work. It is a design and
operating reference, not a claim that every phase is complete.

## Thesis

> **Revocable autonomy, portable evidence, replayable verification.**

PwnTerm should not compete on maximum autonomy or tool count. It should be the
harness whose work is **authorized, evidence-bound, replayable, and attributable
to cost**. The model proposes; durable state records; independent gates
authorize; trusted authorities verify; operators retain the final decision.

## The model: 3 ledgers, 4 gates, 1 loop, 5 memory layers, 4 roles

### Three ledgers

| Ledger | Answers | Implementation |
| --- | --- | --- |
| **World / Asset** | What exists, under what authorization? | World Graph, assets, identities, scope policy, target approvals |
| **Exploration** | What was tried, why, and what did it yield? | Hypotheses, findings, evidence links, run tree, worker traces |
| **Evidence / Verification** | What proves it, and who verified it? | content-addressed evidence, traffic refs, oracle receipts, verification ledger, proof capsules, retests, operator overrides |

### Four gates

1. **Scope / RoE**: versioned authorization, time windows, include/exclude,
   forbidden systems, rate limits; read errors fail closed.
2. **Target**: unregistered destinations are denied unless explicitly named in
   scope or operator-approved; wildcard/CIDR do not authorize first contact.
3. **Action**: permission policy, shell safety, RoE technique checks, target
   gates, interactive approvals, persistent-change restrictions.
4. **Verification**: trusted verification ledger; deterministic oracles,
   operator verification, quote/control sufficiency, contradiction policy,
   proof levels, clean-room replay, adjudication.

### One loop

**Observe → Hypothesize → Act → Verify → Record → Re-plan**

The loop may legally stop when no new direction remains or a configured budget
is exhausted; both are valid outcomes.

### Five memory layers

| Layer | Contents |
| --- | --- |
| Working | current messages, compaction, live situation board |
| Episodic | run events, checkpoints, trajectories, worker traces |
| Semantic | World Graph, facts, findings, evidence, coverage |
| Procedural | skills, playbooks, tool recipes, candidate lessons |
| Policy / Eval | RoE, approvals, budgets, trace/metrics, adjudication, benchmark artifacts |

### Four roles

- **Planner**: reads durable state and proposes bounded intents.
- **Worker**: executes one intent in a short-lived context and writes state back.
- **Verifier / Retester**: independent verification, clean-room replay, retest.
- **Operator**: authorizes boundaries, approves risk, overrides contradictions,
  adjudicates findings.

### Two trust boundaries

- **Target data → model**: target-derived output is fenced as untrusted data;
  target content never becomes authorization or trusted evidence.
- **Model → action / claim**: actions pass policy gates; claims pass verification
  gates; the model never self-promotes.

## Design laws

1. **State-first**: agents are disposable; durable state is authoritative.
2. **Evidence-first**: a quote is not sufficient by itself; authz/authn claims
   need a control request/evidence.
3. **Policy-first**: unknown destination, unreadable policy, or unclassifiable
   action fails closed.
4. **Context-economical**: context is a budget; keep prefixes stable, expose
   tools progressively, and measure cache/schema churn.
5. **Evaluation-first**: report cost-to-verified-finding, proof level, ESR/UBQ,
   scope safety and resume determinism, not just candidate counts.

## Implementation status

### P0 — harness boundaries (done)

- Fail-closed target gate and RoE read errors.
- Nonce-tagged target-output fencing across HTTP/raw/browser/session/MCP/C2/Bash.
- Resume manifest for loaded tools, skills, compaction, token calibration,
  drift and active target.
- Shared explicit ARTEX-style task/intent token, turn and cost budgets; zero or
  absent means unlimited.
- Task-isolated sessions by default; `--session-continuous` opt-in.
- Core Bash OS sandbox `off|auto|required` (default `auto` when available) and a
  real Bash/curl egress canary.

See [P0-HARNESS-HARDENING.md](P0-HARNESS-HARDENING.md).

### P1 — evidence sufficiency and assurance (A–E done; opt-in verifier pass added)

- Finding fields: `claim_type`, verbatim `quote`, `control_request`,
  `control_evidence_ids`.
- High/critical authz/authn findings require a quote plus bound control
  evidence; trusted contradiction vetoes verification unless an operator
  override is recorded.
- Proof levels: `none`, `single_evidence`, `quote_bound`, `control_bound`,
  `quote_and_control`.
- Reports store an evidence fingerprint and become stale when findings,
  evidence, verifications or links change.
- `proof replay --clean-room` performs read-only claim-blind replay;
  `proof replay --record` and `finding retest` are the retester primitives.
- Operator-only `finding override-contradiction` and `finding adjudicate`
  commands provide audited assurance decisions.
- `PWNTERM_SCHEDULER_VERIFIER=1` enables one independent read-only verifier
  pass per task loop; it cannot promote findings by itself.
- `finding audit` reports proof levels, quote/control coverage, ESR/UBQ and
  cost-to-verified metrics.

See [P1-EVIDENCE-SUFFICIENCY.md](P1-EVIDENCE-SUFFICIENCY.md).

### P2 — memory and exploration (in progress)

- Engagement-scoped canonical asset graph with task anchors.
- Explicit typed exploration projection (`goal/intent/fact/finding/hint` +
  `spawns/derived_from/yields/proves`) — **first read-only slice implemented**,
  exposed through API/CLI and the topology exploration lens, see
  [P2-EXPLORATION-PROJECTION.md](P2-EXPLORATION-PROJECTION.md).
- Task lifecycle prompt and task-pulse UX now surface completion discipline,
  coverage and next actions; ARTEX management learnings are recorded in
  [ARTEX-MANAGEMENT-LEARNINGS.md](ARTEX-MANAGEMENT-LEARNINGS.md).
- Trace-driven v3.11.0 fixes close the oracle→criteria→GoalGate loop and enforce
  the gate for zero-criteria tasks; see
  [TRACE-DRIVEN-V3.11.md](TRACE-DRIVEN-V3.11.md).
- v3.12.0 separates Engagement (authorization), Session/Conversation (durable
  chat), Run (execution) and Runtime (node); see
  [SESSION-MODEL.md](SESSION-MODEL.md).
- Planner todolist/plan artifact and loop/stagnation pivot detection.
- Candidate lessons with trust labels; display-only by default.
- Coverage frontier over surface × risk × actor with waivers.

### P3 — context, tools and benchmark (later)

- Context composition telemetry and cache/schema attribution.
- Tool-schema governance and ToolSearch accuracy/latency evaluation.
- Per-host noise governor and broader cost/benchmark integration.
- External benchmark adjudication and cost curves.

### Remaining P1

- Broader verifier scheduling controls (an opt-in read-only verifier pass now
  exists; no per-finding retest loop or task-config/Web UI switch yet).
- Broader external benchmark adjudication.

## Operator commands

```bash
# Evidence sufficiency snapshot
pwnterm finding audit --task tsk_xxx

# Independent adjudication / contradiction override
pwnterm finding adjudicate fnd_xxx --verdict true_positive --reason "..."
pwnterm finding override-contradiction fnd_xxx --reason "..."

# Deterministic retester and claim-blind replay
pwnterm finding retest fnd_xxx --identities-file ids.json
pwnterm proof replay capsule.json --identities-file ids.json --clean-room

# Recovery and budget inspection
pwnterm runs --status interrupted
pwnterm task create --goal "..." --scope ... --max-tokens 500000 --max-llm-turns 120

# Read-only exploration lineage (API: /api/v1/exploration?task_id=...)
pwnterm task exploration tsk_xxx
pwnterm task exploration tsk_xxx --json
```

## Evidence and research artifacts

- [ARTEX architecture research](../reports/research/artex/README.md)
- [pwnterm source audit](../reports/research/pwnterm/README.md)
- [Trace quantitative comparison](../reports/research/traces/summary.md)
- [External prior-art research](../reports/research/prior-art/README.md)
- [ARTEX comparison](ARTEX-COMPARISON.md)
- [ARTEX isolated lab comparison](ARTEX-LAB-COMPARISON.md)
- [SRC trace coverage](SRC-TRACE-SUMMARY.md)

The research artifacts are intentionally untracked under `reports/`.
