# P0 Harness Hardening

This is the first implementation slice of the **Evidence-Carrying Harness**
architecture. It closes fail-open boundaries and execution-context gaps found
by the ARTEX/pwnterm trace and source audit. It is intentionally additive:
existing task, run and evidence authority rules remain the source of truth.

## 1. Fail-closed policy boundaries

- **Target gate**: an unregistered destination is denied unless the host is
  explicitly named in the task scope (including URL/path-qualified includes).
  Wildcard and CIDR entries do not authorize a first contact; those hosts must
  be approved by the operator. Egress returns `target_gate.unregistered` and
  never dials.
- **RoE read errors**: `GetActiveRoE` failures are denied in the CLI action
  precheck, the egress RoE resolver, `raw_http_request`, and the remote Fleet
  HTTP path. The previous "cannot read RoE, continue without enforcement"
  behavior is gone.
- Target-gate decisions still run after scope/RoE checks; approving a target
  never widens scope.

## 2. Nonce-tagged target-output fencing

- The engine wraps every model-facing target output in
  `<untrusted_target_data nonce="..." source="..." sha256="..."> ... </untrusted_target_data>`.
  `OnResult`, UI events and durable run events keep the raw output.
- The shared classifier in `internal/tools/target_output.go` covers HTTP, raw
  HTTP, browser, race/WS probes, mutator, OAST, session/listener, oracle,
  traffic/recon, MCP and C2 tools, plus `Bash`.
- Session, MCP and C2 tool-level fences use the same process nonce. Both the
  opening and closing fence tags are escaped inside untrusted content.
- The taint/injection guard uses the same target-facing classification (with
  the existing Bash network-output heuristic preserved).

## 3. Resume manifest

Safe-point checkpoints now carry a bounded `resume_manifest` in
`SummaryJSON` containing:

- tools loaded through ToolSearch;
- sticky/manual skill state;
- compaction count/last stats;
- learned token calibration;
- drift/loop state;
- active model target and last prompt hash.

`Continue` restores these fields before the next model call. The resume event
records `manifest_restored`, restored tools and missing tools. `ToolLoader`
supports `RestoreLoaded`/`ResetLoaded`. Legacy checkpoints without a manifest
continue with the previous behavior.

## 4. Shared explicit budget ledger

Task budgets now accept ARTEX-style fields:

```json
{
  "max_tokens": 500000,
  "max_llm_turns": 120,
  "max_cost_usd": 10,
  "max_cost_cny": 70,
  "max_intent_tokens": 80000,
  "max_intent_turns": 15,
  "max_intent_cost_usd": 2,
  "max_intent_cost_cny": 14
}
```

Zero or absent means unlimited; there is no hidden default cap. A task-loop
ledger folds planner/challenger/worker responses into shared tokens, LLM turns
and cost. Engines check the shared ledger before each model call; the
scheduler pauses for wrap-up when a configured task budget is reached. Per-run
token/turn/cost limits are also enforced. Operators can set the fields through
`configure_engagement` or `pwnterm task create --max-tokens ...`.

## 5. Task/session isolation

The default is **task-isolated**: switching tasks closes the previous run and
resets messages, session taint and ToolSearch-loaded tools, and starts a fresh
engine/cost accumulator. Operators who want the previous behavior can use:

```bash
pwnterm --session-continuous
# or
PWNTERM_SESSION_CONTINUOUS=1 pwnterm
```

## 6. Core Bash OS sandbox

The Bash tool supports `off`, `auto` and `required` (default `auto`):

```bash
pwnterm --bash-sandbox=required
PWNTERM_BASH_SANDBOX=auto pwnterm
```

When a backend is available (`sandbox-exec` on macOS, `bwrap` on Linux), Bash
runs with a read-only system tree, read-only user tool directories, writable
workspace/scratchpad, and `HOME`/`TMPDIR` pointed at the scratchpad. The
`AllowSubprocesses` sandbox flag permits normal CLI tools while filesystem
policy still applies. If the backend is unavailable, `auto` falls back to the
previous unsandboxed behavior; `required` fails closed.

## Known limits / next steps

- The sandbox shares the host network when enabled; egress scope is still
  enforced by the gateway/proxy, not by a per-run network namespace.
- The task budget ledger is per scheduler loop (in-memory), matching ARTEX's
  original in-memory budgets; restart persistence is a follow-up.
- The target gate is host-level (not per-URL/per-port).
- Evidence sufficiency (quote/control request, contradiction veto, independent
  verifier/retester, clean-room replay) is the next P1 slice.

## Verification

- `go test ./... -count=1` passes with the default `auto` Bash sandbox.
- `go test ./...` also passes with `PWNTERM_BASH_SANDBOX=auto` (all Bash calls
  sandboxed where the backend is available).
- Targeted tests cover target-gate default deny, RoE store-error fail-closed,
  nonce fence escaping, engine/service fencing, resume manifest restoration,
  shared budget ledger, Bash sandbox execution and a real Bash/curl egress
  canary (out-of-scope upstream hit count stays zero).
- The latest official release is `v3.13.0`
  (`sha256 764d682a87465cc4390c3ba18275a4995e3310959c67d8dbdf5d07b2db1e04a6`);
  the self-hosted evaluation server currently runs the post-v3.13 tracefix
  build from commit `71393bd` over the official v3.13.0 Web bundle until the
  next tagged release.
