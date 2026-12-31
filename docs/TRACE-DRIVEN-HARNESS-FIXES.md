# Trace-Driven Harness Fixes (released in v3.13.0)

This pass started from real SRC runs on the self-hosted server using the free
`deepseek-flash` gateway (1M context, max turns unlimited). Two baseline runs and
two post-fix runs were compared from `TraceEvent` JSONL plus the durable
`RunEvent` transcript. Raw artifacts stayed out of git under `/tmp` and
`/root/pwnterm-runs/`.

Released as **v3.13.0** (commit `dbd09b5`): Release workflow `52874539421`
green; GitHub release, npm `pwnterm@3.13.0`, Homebrew formula and all platform
binaries published. Official assets deployed to the server: linux-amd64
sha256 `764d682a87465cc4390c3ba18275a4995e3310959c67d8dbdf5d07b2db1e04a6`,
Web bundle sha256
`66dea37fa97b6c16a046120ccbe94210473bb3d6e5accc62b85d69cb3f9330d7`;
health reports `3.13.0` with the same TLS fingerprint and all three services
active.

## Baseline evidence

| Run | Target | Outcome | Turns | Tool calls | Prompt tokens | Cache read | Output / reasoning | Cost (USD) | Tool-schema changes |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `run_4620209071fa` | selfbi.seres.cn:333 (PWN-40, fresh session) | 40 min external timeout, interrupted, no final summary | 44 | 84 | 5,016,379 | 4,272,384 (85.2%) | 158,527 / 147,173 (92.8%) | 0.2061 | 2 (turns 2, 4) |
| `run_9bde7fdc07a0` | itsms.seres.cn (PWN-25, fresh session) | 45 min timeout, interrupted, no final summary | 50 | 62 | 4,956,556 | 4,201,600 (84.8%) | 90,767 / 71,026 (78.3%) | 0.1693 | 3 (turns 2, 6, 17) |

What the traces showed:

- **No way to read captured traffic bodies.** `traffic_search` listed only
  `[trf_id] METHOD URL -> status (bytes, ms, src)`. In the selfbi baseline the
  agent spent its second `ToolSearch` on `traffic get detail body ...`, loaded
  5 tools that were never called, then re-sent 67 HTTP probes. 10/67 probe URLs
  exactly repeated the previous run; 50/67 method+path pairs had already been
  captured.
- **Bash HTTPS is not captured despite the old wording.** Egress CONNECT and
  SOCKS5 tunnels are scope-checked but not recorded (only plain-HTTP proxy
  requests are), yet the Bash description and situation board said subprocess
  traffic was recorded automatically. The itsms baseline used 39 Bash calls
  (18 with curl) and later had to switch to `http_request` for evidence.
- **Dynamic ToolSearch schemas thrashed the prompt cache.** Every mid-run tool
  load changes `tools_sha256`. Across 12 older SRC traces, 11 had schema changes;
  changed turns had median cache 36.3% vs 88.3% on stable turns. The selfbi
  baseline lost cache on turns 4–5 (0%) after its second load.
- **Historical reasoning dominated the prompt.** DeepSeek thinking blocks were
  replayed as `reasoning_content` on every later request. In the selfbi baseline
  2,483,407 prompt tokens (49.5%) were replayed reasoning; reasoning/output was
  92.8%. Turn 28 burned 8,192 output tokens on pure thinking (`max_tokens`, no
  tool call, 74.5 s), and the generic recovery prompt asked it to "continue
  where you left off", inviting more thinking.
- **No bounded close-out.** Turn 42 recorded two control evidence items and said
  "then finalize", but turns 43–44 issued four more probes; turn 45 was cut off
  at 40 minutes. The prompt defined successful completion around `goal_met` and
  had no "no-finding summary is valid completion" rule.
- **WAF guidance had no stop condition.** turns 21–30 were 17 HTTP calls on one
  `${...}` expression/WAF rule; the actual timebox and product notes lived in
  `pwnterm-tradecraft/references/waf-bypass.md`, which the model never loaded.
  `request_mutator` (with built-in `waf_bypass` transforms) was loaded on turn 3
  and never called.
- **Evidence was recorded late and repeatedly.** The selfbi baseline recorded 2
  evidence items only at turn 42; the post-fix run recorded 7 across the pass.
- **Smaller defects:** hidden `task_id` could override a bound task in
  `traffic_search`/replay matrix; `read_artifact_slice` did not check artifact
  task ownership; runtime errors printed the full CLI usage block twice;
  `analyze_trace.py` skipped turns with missing `cache_hit_rate` (full misses).

## Changes

### Tools and harness

- `traffic_search(traffic_id=..., part=both|request|response, offset=...,
  max_chars=...)` now returns one recorded exchange (metadata, headers,
  request/response bodies, blob-ref notes, exact next offset and evidence-bind
  hint). Bodies spilled to CAS blobs hydrate fully; `part=both` caps each side at
  20k chars to stay under the tool-output limit. The description now says only
  plain-HTTP proxy captures and native HTTP tools are recorded.
- `resolveBoundedTask` rejects a hidden `task_id` that differs from the bound
  engagement in traffic search, upsert-identity and replay-matrix. Replay matrix
  rejects baseline traffic from another task; `read_artifact_slice` rejects
  artifacts whose `TaskID` does not match the active engagement.
- Bash description, prompt tool discipline and the situation board now state the
  CONNECT/SOCKS capture boundary and point evidence-bearing probes at
  `http_request`/`raw_http_request`.
- ToolSearch now reports already-loaded strong matches (separately from new
  loads), and its aliases/description expose `waf_bypass` and traffic detail.
  The prompt tells the model to search by capability, pass `max_results` up to 8
  and batch related searches in one turn (one schema change instead of several).
  Expanding the attack resident set was evaluated and rejected: it would exceed
  the intentional compact-tool gates and only save an estimated few percent of
  cost.
- DeepSeek thinking endpoints no longer receive historical chain-of-thought by
  default. Historical assistant tool-call turns carry an empty
  `reasoning_content` protocol field; visible text/tool calls stay intact.
  `PWNTERM_REPLAY_HISTORY_REASONING=1` restores the old behavior for A/B tests.
- `max_tokens` recovery distinguishes reasoning-only truncation from a truncated
  visible answer: the former demands an immediate tool action or concise final
  answer instead of "continue where you left off".
- Runtime errors no longer dump Cobra usage/help; interrupted/failed runs still
  finalize durable runs and keep exit codes.
- `analyze_trace.py` treats a missing `cache_hit_rate` with zero cache reads as
  0%, records the missing field, and reports reasoning tokens/ratio.

### Prompt discipline

- WAF: keep bypass work authorized, add a timebox on rule reconstruction, point
  to `request_mutator`'s built-in transforms, and load
  `pwnterm-tradecraft/references/waf-bypass.md` via `Skill` for extended work; a
  bypass counts only when a high-value surface changes behavior.
- Lifecycle: bounded-pass close-out — a no-finding summary is valid completion;
  "final check"/"wrap up" is a commitment to deliver the summary next turn.
- Proof ledger: record decisive controls/proofs when they occur, use World Graph
  / TodoWrite as the ledger, and do not re-derive recorded facts.
- Batching: when 2–4 read-only checks are independently planned, issue them in
  the same turn; single-variable ablation applies within a differential.
- Skill: the auto-loaded playbook is a starting point, not the pass scope; call
  `Skill` for another playbook/reference when the filter or surface changes.
- Prompt footprint gates were consciously raised for these trace-driven rules
  (base 9000→10800; eval/recon system 11500→13500) while tool-count/schema gates
  stayed unchanged.

## Post-fix evidence

### Selfbi, same user prompt and task (PWN-40, fresh session)

Run `run_f4d08080c732`, session `ses_6adfd131383d`, binary sha
`9b38cb225ee58f64ec8ecc5330f831f0f943e25a2b94beede4033345798b33e3`:

| Metric | Baseline | Post-fix | Change |
| --- | ---: | ---: | ---: |
| Wall time | 2,398.8 s (external timeout) | 1,158.3 s | −51.7% |
| Turns / tool calls / HTTP calls | 44 / 84 / 67 | 42 / 89 / 65 | similar turns, more raw HTTP |
| Prompt tokens | 5,016,379 | 3,219,859 | −35.8% |
| Cache read | 4,272,384 (85.2%) | 2,856,960 (88.7%) | +3.5 pp |
| Output / reasoning tokens | 158,527 / 147,173 (92.8%) | 70,965 / 57,942 (81.6%) | −55.2% / −60.6% |
| Cost USD | 0.2061 | 0.0991 | −51.9% |
| Tool-schema changes | 2 | 1 | −1 |
| Evidence / fact records | 2 / 0 | 7 / 3 | earlier, more |
| Final user-facing summary | none (interrupted) | delivered (no high-impact finding) | completed pass |

Observed behavior: turn 1 issued two related ToolSearch calls in the same turn
(one schema change, 30 tools, 65.7 KB — larger than baseline's 25 tools/62.6 KB,
so tool-load footprint is still a tuning target); turn 2 used `traffic_search`
detail to re-read prior evidence; 63 of 65 HTTP probes used `raw_http_request`
(no Bash HTTPS probes); 7 `record_evidence` calls all referenced real
`traffic_id`s; the final summary listed tested surfaces, evidence IDs, dead ends
and next steps. Coverage was slightly narrower (18 vs 23 unique method+path
endpoints) and `/decision/file` still consumed 28/65 probes, so WAF focus did not
disappear — the timebox rule is not a substitute for a runtime duplicate-probe
guard.

### Itsms lead validation (PWN-25, fresh session)

Run `run_02e8a78e133e`, session `ses_c7224057e261`, 18 turns, 26 tool calls,
19 min, 1 schema change (baseline: 3), 1.10M prompt / 19.6k output / 15.2k
reasoning, cost $0.0538. It used `traffic_search` detail 3 times, native HTTP
for probes and local Bash only. It validated the Open Redirect reflection
(`state.access_url` → `refresh_info.url`) and OPTIONS pass-through, but the
gateway's `content_filter` stopped the run when it generated a `javascript:`
scheme variant; this is an external model-provider stop, not a harness crash,
and no final summary was produced. A safe follow-up pass avoids script schemes
and targets only method-override plus reserved-domain redirect proof.

### Itsms safe follow-up

Run `run_6f3bb65d2a4a`, session `ses_90f91012a61e`, completed in 192.5 s
(10 turns, 11 requests, 19 tool calls, 4 target HTTP probes) and delivered a
final summary; cost $0.0250, output 8,884 / reasoning 3,410 (38.4%), one
tool-schema change (turn 2), prompt cache 62.3% (cold short run). The bounded
pass stayed within its 4-probe target and did not trigger content filtering.

- It recorded 4 evidence items + 3 facts and one `report_finding` candidate:
  `fnd_27122c2c8337` (medium, **candidate/unverified**), reflected open
  redirect via `/corplink/agw/callback` `state.access_url` →
  `window.errorPageData.refresh_info.url` → click-to-refresh `location.href`
  sink, proven with reserved-domain `https://example.invalid/pwn-redirect`
  without following or contacting it; proof `evd_868f7f9a4b72`.
- Controls: XSS/script breakouts are HTML-escaped; `javascript:` is WAF-blocked;
  `/douc` `service` is not reflected into any redirect; `OPTIONS /api/v1/auth`
  with `X-HTTP-Method-Override: GET` is byte-identical to plain OPTIONS (override
  ignored), and `HEAD` is terminated by the gateway with the 309-byte OIDC JSON
  body. OPTIONS is therefore a preflight/path oracle, not a GET-auth bypass.
- This is a medium candidate requiring operator/deterministic verification; it
  is not reported as a confirmed vulnerability.

## Remaining work

- Runtime duplicate-probe ledger / prior-coverage brief: selfbi still repeated
  `/decision/file` and `ReportServer` variants; a tool-layer duplicate warning
  with an explicit "new mechanics" override would cut low-yield probes.
- ToolSearch initial-load tuning: the same-turn batching rule loaded 15 tools
  (including unused `tool_install`, `sync_recon`, `record_graph_edge`). Prefer a
  single core-tool query plus an explicit follow-up only when a capability is
  actually needed; keep the compact tool gates.
- Optional operator-visible wall-clock budget. No hidden max turns/token caps
  were added; the bounded close-out is prompt-level only.
- Provider content-filter handling for dual-use XSS payload generation:
  continue safe server-side redirect/auth validation without generating
  `javascript:`/`data:` schemes, or mark the run as provider-refused clearly in
  the final UX.
- Initial same-turn ToolSearch batching loaded up to 15 tools because the model
  issued two broad `max_results=8` queries; a later refinement should prefer a
  single core-tool query and only add tools when a capability is actually used.
