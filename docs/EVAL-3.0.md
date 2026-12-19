# PwnTerm 3.0.0 — tuning and browser-workbench validation notes

This file records what was measured while developing `v3.0.0`. It is deliberately explicit about scope:
the Kestrel runs below are **local lab checks**, not a replacement for the matched-harness AWS benchmark in
[`EVAL-2.2.md`](EVAL-2.2.md). The full cross-harness rerun is still a release follow-up.

## Cost truth

- DeepSeek estimates changed from the legacy static USD table to the published CNY peak/off-peak schedule:
  `deepseek-flash` off-peak ¥0.02 cache hit / ¥1 cache miss / ¥4 output per 1M; peak doubles. `deepseek-v4-pro` uses
  ¥0.15/¥4.5/¥13.5 off-peak and ¥0.30/¥9/¥27 peak. Beijing weekday high-price windows are 09:00–12:00 and 14:00–18:00.
- Every model response is priced with the answering model and timestamp; `total_cost_cny` is native and
  `total_cost_usd` is an FX compatibility approximation (`7.1`). A local trial with 173,927 uncached input,
  737,408 cache read and 18,734 output tokens reported **$0.03713**, matching the official off-peak CNY math
  (¥0.2636); the old table would have reported about **$0.119**.
- Real local Kestrel A/B: after the pricing fix, average harness-reported USD for the current arm was ~$0.011–0.013
  vs ~$0.035 for the v2.2.0 binary on the same runs (token-normalized official estimate is the reliable comparison,
  not the harness field). Budgets now enforce both `max_cost_usd` (compat) and `max_cost_cny` (native), and safe-point
  checkpoints preserve the per-response cost accumulator across `pwnterm resume`.
- Limitation: Chinese public holidays are not encoded; a weekday holiday is conservatively treated as peak.
  A cross-subagent shared cost ledger is not implemented; each engine enforces its own accumulated budget.

## Prompt / tool footprint (local Kestrel)

Same local lab, same task/scope, 2 trials per arm, max 50 turns.

| Arm | Score | Turns | Input tokens avg | First request |
|---|---:|---:|---:|---|
| v2.2.0 baseline | 100 / 85 (corrected avg 92.5) | 10 / 11 | 203,804 | 10.6k prompt tokens, 14 tools, 28.3KB schema |
| durable-proof prompt (before resident-set work) | 100 / 100 after path-template scorer fix | 12 / 11 | 208,252 | ~10.9k tokens |
| recon compact resident set | 100 / 100 | 10 / 9 | **146,439** | **7,077 tokens, 6 tools, 14.1KB schema** |

The recon compact set keeps only Bash, Read, Write, WebFetch, configure_engagement (ToolSearch always added);
other workflows retain the full 13-tool core. Input dropped ~29.7% vs the preceding 208k arm and 28.1% vs the
v2.2.0 local arm; this is near the plan's `≤50% of 291k` target (146,439 / 291,054 = 50.3%).
An attempt to also defer WebFetch produced 150k/239k across two trials (noise) and was reverted.
The earlier 34-turn / 911k run was a trajectory outlier; reruns were ~9–13 turns.

Eval scorer correction: a valid report using path `/api/v1/invoices/{id}` while its title/claim/evidence/curl
carries concrete id `1001` now counts as a BOLA claim (with the correct three-role status map). An offline
regression test covers it; wrong-status reports are still rejected.

## Browser workbench validation

- Local real-Chrome tests: navigation → snapshot (bounded accessibility tree) → full-page screenshot → click/type/
  Enter → eval → tabs/cookies → close; screenshots produce task artifacts + `screenshot` Evidence.
- Scope: a page on an allowed host can fetch an allowed subresource; page-initiated fetch and a 302 redirect to an
  out-of-scope host are blocked by the gateway and the payload never renders; in-scope/out-of-scope navigation
  through the per-session egress gateway is covered.
- Web: read-only live view (authenticated no-store PNG), operator takeover lease/control/input, annotations and a
  500-event action timeline (replay = timeline, not video). UI tests: typecheck, vitest, production build.
- Fleet remote browser: in-process daemon + two real drones + real Chrome covers `node` and `via`, wait/snapshot/
  click/type/evaluate/storage/cookies/tabs, screenshot evidence, scope denial, on-demand RoE sync and cross-task
  rejection. Drone browser gateways now receive the full versioned RoE and enforce time windows/expiry/kill switch
  when present; legacy payloads fall back to the synced ScopePolicy.
- CLI E2E: a mock model loads the deferred browser tool via ToolSearch, opens a local page through the App egress
  gateway, snapshots, captures screenshot evidence, closes, and verifies the Evidence row.

## Known gaps at this point

- Remote sessions are headless only; no remote operator takeover/lease; remote traffic is not persisted to the
  coordinator TrafficStore; remote session registry is in-memory per tool instance.
- Local browser now includes upload/download (with artifact/evidence), JS dialog policy, console/HAR (redacted),
  named persistent profiles, per-session headed override, annotations and a 500-event timeline. Annotation/timeline
  state is in-memory and "replay" is the action timeline, not video.
- Remote browser supports node/via, tabs/cookies/screenshots, task-scoped profiles and a per-open headed override;
  it does not yet expose remote operator takeover in the Web UI, remote annotations/timeline/files/dialog/console/HAR,
  coordinator TrafficStore capture, or restart-persistent remote session registry. The Web Browser workspace lists
  local sessions only.
- No browser-use Python engine adapter is shipped; `browser_agent` is a browser-first Agent wrapper over the
  existing runner. The optional `browser-use` engine remains a follow-up.
- The matched-harness multi-arm benchmark (Pi/Claude Code/Codex/DSH) has not been rerun after the v3.0.0 changes.
