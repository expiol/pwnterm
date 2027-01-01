# Content-Filter Closeout & Persistent WAF History (v3.17.0)

Fifth trace-driven pass, continuing on the official v3.16.3 server. Focus:
provider `content_filter` hard stops that left refused runs without any operator
handoff, and a full-site WAF punishment that outlived the 10-minute shared
pressure window by many hours.

## What was tested

### 1. PWN-25 content-filter reproduction wave (`cf-v3170`, v3.16.3)

Six concurrent PWN-25 runs reused prompts that had previously triggered
provider content filtering (itsms-03/04/05/06/07/08; 20-minute prompt boxes,
25-minute external timeouts).

- 6 finished: **1 refused (`run_ea5d7809230d`, itsms-06, 6 turns, 71.8 s,
  `content_filter`)**, 2 interrupted at the 1500 s external timeout
  (`run_fbef41bb94c5`, `run_4a608b869c64`), 3 success.
- The refusal again produced `subtype=refused`, `stop_reason=content_filter`,
  and an **empty `result`** — no final summary.
- The two interrupted runs were not ignored-timebox cases. Their cumulative
  provider response time was **1,419.0 s / 1,415.1 s out of 1,500 s**; one had a
  single 353 s first turn and several 60–310 s turns even with attempt_count=1
  and no retries. The model's thinking tracked 14m30s / 16m36s elapsed and
  intended to converge, but the final API call was canceled by the external
  timeout. Provider latency, not Run Clock absence, consumed the wall clock.

### 2. Pre-release dev-binary closeout test (`dev-cf-v3170`)

A v3.17.0 dev binary was run through the same six PWN-25 prompts (6 concurrent,
600 s external timeout) before tagging the release:

- 6 finished: **3 refused (`run_0d0026c8ca57`, `run_c792f1b3ffed`,
  `run_7546eca7827b`)**, 3 interrupted by the 600 s dev-test timeout.
- **All 3 refused runs produced a closeout summary** (result lengths 1,416 /
  2,019 / 2,152 chars), retained `subtype=refused` and
  `stop_reason=content_filter`, and did not continue probing.
- Example (`devcf-itsms-05-upload`, `run_c792f1b3ffed`, 6 turns, 62.4 s):
  trace shows 6 normal requests plus **one closeout request with
  `tools=none`/`tool_count=0`, message_count=1, system_chars=511,
  prompt_tokens=2,048, output_tokens=895**; usage/cost include the closeout.
  Result handoff named tested surfaces, `fnd_27122c2c8337`, evidence IDs
  (`evd_3be19841d775`, `evd_c2e24d6621a1`, …), dead ends and next steps.
  Run events: `refusal` (content_filter), `refusal_closeout`
  (replace_filtered_turn, strip_turn), `refusal_closeout_result`
  (`status=completed`, `summary_chars=2033`), and a closeout
  `assistant_message` for last-run handoff.

### 3. Long-lived WAF punishment

At 08:54 UTC — more than **8 hours** after the main v3.15.0 concurrency wave —
`https://workspace.seres.cn/` and `https://selfbi.seres.cn:333/decision/login`
still returned Tengine **HTTP 405 with `Punish-Loc: keepper`** and
`{"event_id":"405","error_msg":"not allowed"}`. Within the previous hour the
server had recorded zero new traffic on these tasks, so the existing 10-minute
`Shared Task WAF Pressure` window would have shown nothing; a fresh run would
start by probing an IP still under full-site punishment. PWN-25 root returned
normal Feilian OIDC 401 and lab-target 200, so the harness and network were
healthy.

## Changes in v3.17.0

### 1. Safe `content_filter` closeout

When a turn ends with provider `content_filter` and refusal recovery is
enabled, the engine now makes **at most one** additional model request:

- It is **tool-less** (`Tools=nil`) and uses a **fresh single user message**
  built only from the live Situation Board / Engagement Memory / WAF-pressure
  snapshot, not from the original attack transcript. The minimal system prompt
  explicitly forbids resuming testing, calling tools, or emitting exploit
  payloads/instructions; it asks for tested surfaces, recorded findings and
  evidence/fact IDs, dead ends/blockers, and next steps.
- The request is a normal traced, usage/cost-accounted closeout turn. The
  filtered assistant turn is replaced in the visible surface
  (`refusal_closeout` strip_turn) while raw events stay auditable; the closeout
  assistant message is appended and recorded so last-run handoff can use it.
- The final result keeps `subtype=refused` and the original
  `stop_reason=content_filter`, but its `result` carries the model handoff.
  If the workspace snapshot is empty, the closeout is filtered again, or the
  closeout call fails, the result carries a deterministic harness fallback
  notice instead of an empty string. No retry loop; one attempt only.
- Only the closeout is added; the provider's filtered turn is never resumed or
  replayed, and no safety filter is bypassed.

### 2. Persistent 24 h WAF punishment history

`TrafficPressureSummary` now includes 456 (custom edge/WAF block) alongside
403/405/429. A new `TrafficWAFHistory` query scans the latest root-path
responses over 24 h:

- If the most recent usable root response is still a WAF block (status
  403/405/429/456 or `Punish-Loc`/`keepper` headers) and no non-blocking root
  baseline followed, the live `Shared Task WAF Pressure` section renders even
  when the recent 10-minute window is completely quiet. It states the last
  root-block age and warns that a quiet window is not evidence that a full-site
  penalty lifted.
- A non-blocking root response (200/302/401/404 etc.) clears persistent state.
  5xx/unknown rows are inconclusive and skipped. Blocks older than 24 h are
  ignored.
- This is still advisory context (no hidden cap or hard block); it lets new
  runs avoid starting a sweep against a still-banned egress IP and guides them
  to wait/rotate egress or make at most one baseline check.

## Verification

- New tests: `content_filter` closeout fresh minimal tool-less request, no
  leaked original prompt/transcript, usage/cost/events, fallback on second
  filter without retry loop, skip on empty snapshot; persistent WAF history
  (8 h block persists, clean root clears, 25 h block ignored) and quiet-window
  rendering.
- Local gates: `go test ./... -count=1`, `go vet ./...`, `golangci-lint` 0
  issues; package race tests pass.
- Live pre-release closeout: 3/3 content-filter runs on the dev binary produced
  summaries (details above).
- Post-release validation on official v3.17.0 (persistent WAF and closeout):
  recorded below after deployment.

## Release and deployment (v3.17.0)

- Feature commit `16c6af2`; release commit/tag `8d3047f` (`v3.17.0`).
- Release workflow run `53118581876`: success — test, race, lint, Web UI gates,
  all platform binaries, GitHub release, npm and Homebrew formula.
- GitHub release <https://github.com/expiol/pwnterm/releases/tag/v3.17.0>
  published `2027-01-01T09:37:58Z`; npm `pwnterm@3.17.0`; Homebrew formula
  `3.17.0`.
- Official assets verified against `checksums.txt`:
  - `pwnterm-linux-amd64`: `7ba41e7b2f76dafddb560983caa03fa336355e288bad5f67b9cc7017c3ed4e1b`
  - `pwnterm-web-ui.tar.gz`: `f16be70cc28a3c1e219b7fbadb7bfc150a177dd6482321dc546af6a1fa0dc23e`
- Server deployment: pre-deploy DB backup
  `/root/.pwnterm/backups/platform-pre-v3.17.0-20270101-104135.db` and binary
  backup `pwnterm-v3.16.3-official-e421bfcc868e`; official binary installed,
  official Web bundle unpacked to `/root/.pwnterm/web/3.17.0` with matching
  `bundle-meta.json`, daemon restarted.
- Post-deploy health: `version=3.17.0`, `webBundleVersion=3.17.0`,
  `webBundleSha256=f16be70c…dc23e`, TLS fingerprint unchanged; daemon,
  safety-watchdog and artex-labnet active; npm/Homebrew `3.17.0`.

## Post-release validation (official v3.17.0)

### Persistent-WAF validation (post-v3170, 4 runs)

Four concurrent 5-minute runs (2 × PWN-23, 2 × PWN-40) were launched with
prompts asking the agent to respect the live WAF pressure/history signal.

- All 4 succeeded (3–5 turns; PWN-23 ws-2 26 s, PWN-40 sb-1/sb-2 31/33 s,
  PWN-23 ws-1 521 s because one provider call took 344 s).
- Turn-1 tail context already contained the persistent history:
  PWN-23 **6,808 chars** (previous baseline 5,827), PWN-40 **7,196 chars**
  (previous baseline 6,631).
- Each run sent **exactly one** root baseline request (`GET /` → 405, Tengine
  / `event_id=405` / Punish-Loc on PWN-23) and then stopped probing. Summaries
  explicitly cited “24h 内根路径无干净基线”, “连续第 4 轮惩罚复现
  (01:42Z / 01:51Z / 01:53Z / 09:42Z 全 405)”, “0 次路径扫描”, and recorded
  facts/evidence for the baseline. Shared pressure also exposed that concurrent
  runs were sharing the same punishment window.
- The egress IP remained blocked at 09:42 UTC, >8 h after the main wave; the
  new persistent history signal therefore did its job: quiet-window blindness
  is gone. Actual unblocking still requires waiting or rotating egress IP.

### Closeout validation and provider latency

The same post-deploy wave ran six PWN-25 prompts (8-minute prompt box, 600 s
external timeout). Four succeeded and two were interrupted at 600 s due to
provider latency (single calls 383.9 s and 244.4 s; no retries), **not**
content_filter; none triggered content_filter in this official batch. A
follow-up 4-run short PWN-25 wave (4-minute box, 300 s timeout) had 3 success
and 1 timeout at 300 s, again no content_filter.

- Therefore the post-deploy official v3.17.0 runs did **not** re-observe a
  content_filter event; the closeout code path was validated live on the
  pre-release v3.17.0 dev binary with 3/3 successful closeouts (above) plus
  unit tests, and the official release contains the same `query` code.
- Provider latency is now the dominant wall-clock failure mode: large single
  calls (244–384 s, attempt_count=1) consumed the external timeout before a
  summary could be emitted. The Run Clock was visible and the model tracked
  elapsed time, but it cannot pre-empt a slow in-flight API call. Future work:
  explicit operator timebox/deadline handling with an earlier wrap-up warning,
  provider latency SLO/timeout tuning, or fast fallback profile for closeout.

## Remaining work

- Content_filter still terminates the underlying turn; closeout supplies an
  operator handoff only. Official post-deploy waves did not re-trigger it, so
  continued live observation is needed; the fallback and filtered-again paths
  are unit-tested.
- Persistent WAF history is advisory and inferred from recorded traffic. The
  egress IP ban outlived the 10-minute window and all 8 h of retest; actual
  recovery needs operator egress-IP rotation or waiting, and no automatic
  cooldown lease exists.
- Provider latency spikes (up to 384 s in one attempt) can exceed external
  run timeouts; no retry occurred and no fallback profile was configured.
- When an external `timeout` sends SIGTERM during an in-flight call, the CLI can
  exit before writing a result/run_finished; one short-wave run
  (`run_4cf76ac40cd5`) was left `running` with an expiring lease and was marked
  `interrupted` manually after confirming no process remained. Signal-aware
  finalization/lease release is future work.
- PWN-23/PWN-40 real targets remain WAF-blocked from the 01:42Z punishment
  window; new real findings on those targets can only be collected after
  recovery. PWN-25 remains reachable behind Feilian OIDC 401.
