# Trace-Driven Memory & Prompt Hardening (post-v3.13.0)

Second trace-driven pass, focused on memory/context management and prompt/tool
discipline after v3.13.0. Feature commits: `71393bd` (engagement memory,
strong ToolSearch, prompt rotation) and `3db4c63` (effective token estimate,
board bounds, durable-note projection). **Released as v3.14.0** (commit
`9caf210`): Release workflow `52986471766` green; GitHub release
`v3.14.0` (published `2026-12-31T15:14:45Z`), npm `pwnterm@3.14.0`, Homebrew
formula and all platform binaries published. Official assets:
linux-amd64 `sha256 7c5a1d3a34433836e5e0f96b86a617a5f43aa27e85fc2cc7f8c33527deea45f0`,
Web bundle `sha256 26c8131a45d6b6c60f7f45eb45655774bfea59eabef7d4bbcf2fc1ee2c311764`.
Both are deployed on the server; health reports `3.14.0`, TLS fingerprint is
unchanged and all three services are active.

## Real runs analysed

| Run | What it tested | Outcome |
| --- | --- | --- |
| `run_f4d08080c732` (PWN-40 selfbi) | v3.13 post-fix baseline | 42 turns, 19.3 min, final summary; WAF/file focus persisted |
| `run_6f3bb65d2a4a` (PWN-25 itsms) | bounded validation of candidate | 10 turns, 3.2 min, medium candidate `fnd_27122c2c8337`, final summary |
| `run_d1e48594c4a1` (PWN-23 workspace) | fresh-session baseline | 28 turns, 11.7 min, 2 candidates (`fnd_64ff812cc9ba`, `fnd_f793a9bfa6cb`), final summary |
| `run_3c9dc91e6c61` (PWN-25 same session) | cross-run session memory | 3 turns, 0 new probes, recalled candidate + 4 evidence IDs; over-reported task-wide evidence count as finding-bound proofs |
| `run_64f80dcdeb53` (PWN-23 new session) | round-two memory A/B | 12 turns, 4.4 min, recalled prior candidates/facts/evidence, 5 traffic detail reads, refined candidates, final summary |

### Memory A/B on workspace.seres.cn

Same engagement (PWN-23), new process and new conversation, relying on
Engagement Memory/Situation Board instead of an operator hand-written brief:

| Metric | Round-one fresh run | Memory A/B fresh run | Change |
| --- | ---: | ---: | ---: |
| Wall time | 702.0 s | 262.4 s | −62.6% |
| Turns / requests | 28 / 29 | 12 / 13 | fewer |
| Tool calls | 51 | 31 | −39.2% |
| HTTP probes | 22 (18 endpoints) | 17 (15 endpoints, 10 new) | focused continuation |
| Bash calls | 19 | 2 | reused prior knowledge |
| ToolSearch calls / tools / schema | 2 / 29 / 59.6 KB | 1 / 21 / 47.2 KB | less schema overhead |
| `traffic_search` detail reads | 0 | 5 | reread prior evidence instead of re-probing |
| Evidence / facts | 2 / 2 | 2 / 3 | refinements recorded |
| Prompt tokens | 1,089,904 | 563,240 | −48.3% |
| Output / reasoning tokens | 25,543 / 13,302 | 20,068 / 13,485 | output −21.4% |
| Cost USD | 0.0418 | 0.0394 | −5.6% (cache cold: 83.9%→65.9%) |

The A/B session opened by recalling both prior candidate findings and the
durable soft-200 fact, reread prior `trf_` evidence with `traffic_search`, and
then tested new mechanisms (JS-derived routes, permit-all endpoints, path
traversal, SSO `state`, CORS, infra short-circuit). It refined the candidates
(`state` hardcoded to `myapp`; CORS wildcard not exploitable with Bearer auth;
permit-all `tenant/get-id-by-name` returns null) instead of redoing bundle recon
or repeating the old endpoint list. 7/17 probes touched a previously probed
method+path (5 distinct endpoints), mostly as controls; 10 endpoints were new.

### Selfbi WAF-rotation A/B attempt (inconclusive)

`run_51a5c7a7a62d` (PWN-40, new conversation, 15-minute cap) loaded only 21
tools/47.2 KB schema (prior fresh run: 30 tools/65.7 KB) and started by
reviewing prior traffic via `traffic_search`; system prompt was 16,153 chars
(prior fresh run 25,705) because the pass prompt did not trigger an irrelevant
auto playbook. After two turns the free gateway returned
`context deadline exceeded` on the third request and the run was interrupted at
the 15-minute external limit. There is therefore no clean WAF-rotation A/B
result from this attempt; the gateway stall is external to the harness.

## What changed in round two

### Engagement memory (tail context, cache-safe)

- New `platform.BuildCoverageMemory` + `cli` renderer append an
  `# Engagement Memory` section to the volatile tail context:
  - **Last run handoff**: final visible assistant text (from durable
    `assistant_message` RunEvents, not empty `ResultMessage.Result`) from the
    most recent clean prior main run, labelled historical/not instructions.
  - **Durable facts**: latest NodeFact entries with title/detail, trust tier,
    node ID and evidence reference — facts now survive fresh sessions and are
    visible without calling a tool (previously they were persisted but invisible
    to the Situation Board).
  - **Prior runs / this run traffic ledger**: top method+host+path probes with
    counts, status distribution, latest traffic ID; query strings are not
    exposed. A repeat signal fires at ≥5 probes on one endpoint in the current
    run and advises recording a control/dead-end and pivoting unless a new
    mechanism is stated.
- Situations Board findings now include finding ID, status, bound evidence IDs
  and control evidence IDs; evidence lines include `finding=...` or
  `task-wide/unbound`; the evidence heading says task-wide explicitly. This
  addresses the memory run reporting task-wide evidence count as finding-bound
  proofs.

### Tool discovery and loading

- `ToolSearch.SearchAndLoad` no longer pads `max_results` with weakly related
  tools when strong name/alias matches exist; it keeps the legacy fallback only
  when no strong match exists. This cut the memory A/B to one `max_results=6`
  call, 21 tools and 47.2 KB schema vs 29 tools/59.6 KB in the prior fresh run.
- `descToolSearch` now lists `record_fact`, `record_retest`, `list_findings`,
  `memory_note`, `record_graph_edge`, `propose_hypothesis`,
  `update_hypothesis`, `list_hypotheses`, fixing discoverability gaps such as
  the `Unknown tool: list_findings` in the memory continuation run.
- Prompt now recommends ONE initial ToolSearch for 4–6 tools actually used
  (default max_results, no speculative 8), rather than multiple broad searches.
- `pwnterm-settings` no longer triggers on the bare word `proxy` (SSO proxy /
  `proxy.html` no longer auto-loads a 4.6 KB settings playbook); explicit
  phrases (`proxy profile`, `egress proxy`, `configure_runtime`, etc.) still
  trigger it.

### Prompt discipline

- WAF paragraph now rotates on **mechanism-family outcomes** (same
  path/parameter family/mechanism returning the same control class twice is
  recorded as a control/fact and the pass rotates to the next high-value
  class); only a named new mechanism reopens it. It no longer advertises
  `request_mutator`/Skill references that had 0 calls across v3.13 runs.
- Depth-vs-coverage now states that depth applies to confirmed/reachable
  entries; an endpoint consistently blocked by the same control across two
  mechanics is not a live route (resolves the internal conflict with bounded
  close-out).
- Evidence ledger wording now says World Graph facts/evidence are the durable
  ledger; TodoWrite is only for multi-step scheduling (it is process-local and
  never persisted). Hypothesis wording is conditional on those tools being
  loaded for multi-step work instead of dead text.

## Verification

### Additional v3.14.0 context hardening

- Token estimation now sets `OmitThinking` when DeepSeek history reasoning is
  stripped, so historical CoT is not counted in message estimates;
  calibration keys get a `|no-history-thinking` suffix to avoid mixing modes.
- Trace requests expose `thinking_chars`, `effective_message_chars`,
  `history_reasoning_omitted` and `runtime_tail_chars`; the eval analyzer
  reports them too.
- Situations Board truncates oversized goal/scope/dead-end/finding lines and
  caps total output at 6000 runes.
- Engagement Memory projects active durable `memory_note` entries
  (kind/importance/refs) as historical hints, not evidence.
- Live v3.14.0 smoke (`run_243afcc102fc`, workspace same-session read-only
  wrap-up): 1 turn, 21.7 s, zero new probes, final summary; trace records
  `thinking_chars=54,125`, `effective_message_chars=105,094` vs
  `message_chars=160,304`, `history_reasoning_omitted=true`,
  `runtime_tail_chars=5,772`. The fresh engine's first request used scale 1
  (estimated 38,820 vs provider 52,124) and calibrates on response; this is the
  expected first-turn calibration behavior for a new engine/session.

- `go test ./... -count=1`: pass (one pre-existing Bash background timeout test
  was flaky under load and passed on rerun/full rerun).
- `go vet ./...`: clean; `golangci-lint run ./cmd/... ./internal/...`: 0 issues.
- New tests: coverage memory grouping/prior-run-handoff/facts/task isolation,
  renderer binding/truncation, board finding/evidence binding, ToolSearch strong
  match selection, settings skill false-positive trigger.
- Deployed tracefix binary: commit `71393bd`, sha256
  `1947cf847475e9ddeb0152286bdb15d458869204dc4a4056a5c3d4f4c60aaa29`,
  version `3.13.0`; web bundle remains official v3.13.0
  (`66dea37f…30d7`); TLS fingerprint unchanged; three services active.
- Backup of the prior official 3.13.0 binary stored under
  `/root/.pwnterm/backups/`.

## Remaining work

- Durable cross-run handoff is currently derived at read time from the prior
  run's RunEvents; a dedicated compact `run_handoff` event/surface would make
  recovery cheaper and explicit after restart/compaction.
- Exact-duplicate GET gate + prior-failure signal consumption; current repeat
  signal is advisory and cross-run coverage only.
- Context-pressure notices (70%/85%) and compaction tests at the default 128k
  window.
- ToolSearch post-load usage accounting/unload hints; optional report/evidence
  tools currently load out of proportion to use.
- The selfbi WAF A/B needs a rerun when the gateway is responsive; the repeat
  signal and mechanism-family rotation prompt have not yet been proven on a WAF
  target, only the memory/ToolSearch path was proven on workspace.
