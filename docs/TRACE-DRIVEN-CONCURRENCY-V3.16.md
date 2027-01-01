# Concurrency Stress, Trace Analysis & Shared State (v3.16.0 → v3.16.3)

Fourth trace-driven pass: a large concurrent live wave on the official v3.15.0
server (no `--max-turns` and no token budget), full trace/events analysis, and
follow-up concurrency fixes. The feature release was **v3.16.0**; live
post-release validation caught a default-proxy-resolver condition that skipped
the HTTP duplicate preflight, then release-gate test expectations and race-test
flakiness blocked v3.16.1/v3.16.2. The published, deployed build is
**v3.16.3** (same product behavior as the v3.16.2 gate fix; test-only race
deadline stabilization).

## Experiment design

Server: 8 cores / 24 GB, official v3.15.0 binary, active gateway profile
`deepseek-flash` (model context window assumed 1,048,576 tokens). No token
budget or turn cap was set; each run had only an operator wall-clock timeout
(600–2400 s) and the prompt's own time box (5–30 min). **32 concurrent runs**
were launched in one wave (plus an 8-run pilot immediately before it):

- **24 real SRC runs**: 8 × PWN-23 workspace, 8 × PWN-25 itsms, 8 × PWN-40
  selfbi. Per target: 2 deep runs (30-minute prompt box) + 6 breadth runs
  (20-minute box), each assigned a distinct surface family (SSO/Feishu,
  gateway/API, assets/secrets, auth/session, upload/SSRF, ReportServer,
  migration/deployment, gap validation, etc.).
- **4 lab runs** (PWN-43 lab-target, flag retrieval) and **4 local smoke** runs
  (PWN-46, reply OK) to test write-heavy short runs and peak start concurrency.
- The first 8-run pilot contained 4 lab runs; pilot runs finished 6–7 turns in
  ~54–60 s each, all success at peak API concurrency 8 (latency median 7.3 s,
  p95 13.4 s, max 42.8 s). The pilot also exposed the duplicate-finding problem
  below: concurrent lab runs reported the same URL/root cause as three findings.

## Main wave results (v3.15.0 official binary)

- **32 finished**: 30 success (22 real SRC + 4 lab + 4 smoke) + 2 provider
  `content_filter` refusals (both PWN-25).
- Wave wall **1,503.7 s (25.1 min)**; peak run concurrency **32** and peak
  in-flight API concurrency **32**.
- **767 model requests**, **40,135,687 prompt tokens**, **33,099,520 cache read
  (82.5%)**, **974,972 output tokens**, **692,211 reasoning tokens (71.0% of
  output)**, **¥13.516** total cost.
- Latency across 767 responses: median **13.9 s**, p95 **42.9 s**, max
  **117.7 s**; 0 trace errors, 0 automatic retries/fallbacks, 0 SQLite
  `busy/locked` errors. Gateway stayed available at 32 concurrent runs; latency
  rose vs the 8-run pilot (median 7.3 s → 13.9 s, p95 13.4 s → 42.9 s) but
  stayed within client timeout.
- **734 target HTTP probes** (572 `http_request` + 162 `raw_http_request`),
  recorded as exactly 734 new traffic rows: PWN-23 303, PWN-25 157, PWN-40 265,
  PWN-43 9. Tool mix: ToolSearch 31, Bash 419, `traffic_search` 189,
  `record_evidence` 82, `record_fact` 67, `report_finding` 3.
- **3 real findings reported**: PWN-23 low `fnd_95c9dd5fb8ff` (unauthenticated
  img-proxy leaks object-storage bucket name/Ceph RGW backend); PWN-40 medium
  `fnd_52a325379b3b` (v10 migration/encryption management auth-filter coverage
  gap) and medium `fnd_ba62bc02d5a7` (migration wizard page discloses AES-128
  `decryptionKey` and websocket `shaSignature`). PWN-25 produced no new finding
  but deepened the callback candidate with a deterministic JSON oracle; lab
  pilot created duplicate findings for the same URL.
- **Context**: max prompt **145,978 tokens** (itsms-02 deep-auth), 2 runs
  >128k, 0 >200k, **0 compactions**; provider accepted prompts beyond 128k so
  the 1M-window assumption held for this gateway. Context-pressure/compaction
  thresholds remain untested at this scale.
- **Run Clock**: tail-length jumps of ~221 chars appeared around turns 6–12
  (5-minute boundary), and 24/32 runs explicitly referenced the clock/time box
  in their thinking. Deep runs converged at 18–25 min inside the 30-minute box;
  breadth runs at 12–19 min inside the 20-minute box. No hidden cap was added.

### WAF punishment under same-IP concurrency

Mass parallel probing triggered target-side WAF punishment for the shared
egress IP:

- PWN-23: 147 blockish responses (138 × 405, 9 × 403) of 303; **137 carried
  `Punish-Loc` headers**, 36 root-path requests were 405; block window
  00:48:36–01:08:10 UTC, nearly the whole wave. Multiple runs reported the
  whole site penalized (`keepper`) and spent the rest of their box on offline
  analysis/quiet waiting.
- PWN-40: 157 × 405 out of 265 responses (59%); source-IP-level 405 windows
  were reported by several runs, so later probes had little value.
- PWN-25: 43 × 405, 39 with `Punish-Loc`; still 64 × 401 (normal gateway auth).
- Each single run's memory/snapshot did not tell it that other runs had already
  pushed the shared IP into a punishment window. This is the motivation for
  the live shared WAF-pressure tail signal.

## Issues found and fixes in v3.16.0

### 1. Cross-run duplicate probes

Across the 734 new traffic rows, **231 were exact duplicates** of
`method+URL` already captured in the same wave; per target: PWN-23 112,
PWN-25 30, PWN-40 83, PWN-43 6. Top repeats included `GET /` 35×, PWN-23
auth/isLogin 14×, PWN-40 migration/status 15×, login 13×, system/info 12×,
callback variants, and identical getJsTicket URLs 8×. A bounded estimate found
**158 unauthenticated GET/HEAD repeats inside a 300 s window** that a preflight
could have reused (an upper bound; explicit-header/role/mutator shapes remain
excluded).

**Fix**: `http_request` and `raw_http_request` now run a conservative recent
duplicate preflight for unauth GET/HEAD with no caller headers, body, mutator,
proxy, redirect-following, raw-path or node/via. A hit returns the recorded
status/headers/body and existing `traffic_id` with an explicit
"no new request sent" note; `force_retest=true` sends a fresh request for state
changes/retests. Matching requires same task, method, exact URL, `unauth` role,
empty body, local non-proxy source within 5 minutes, and refuses URLs whose
values were redacted (so different secret/token values never collapse) and
408/429/5xx responses. Tests cover reuse, force retest, explicit-header bypass
and redacted-URL safety for both HTTP tools.

### 2. Duplicate findings and lost evidence on merge

Concurrent pilot lab runs created `fnd_9cedf00c8ca1` and `fnd_51bea4deb8c7`
alongside existing `fnd_3f96ee6dbab6` for the same `http://lab-target:8080/%66lag`
URL. `MergeFindings` existed internally but was not exposed to agents, and it
only moved the legacy `evidence.finding_id` column. Modern evidence binding
uses `evidence_links`, so merging would have hidden the duplicate while leaving
its proof attached to it. In the main wave, selfbi-02 explicitly reported that
`fnd_52a325379b3b` overlaps `fnd_d33625dc5e27`/`fnd_ba62bc02d5a7` and asked the
operator to merge.

**Fix**: `MergeFindings` reparents and deduplicates `evidence_links` rows and
refreshes affected evidence documents; new `merge_findings` tool exposes
same-task consolidation with guards (no cross-task, no fixed/false-positive,
no merging a confirmed finding into a candidate primary), and report_finding's
similar-finding hint now tells agents to load and call it. Tests cover link
migration, legacy evidence movement, guard rails and cross-task rejection.

### 3. Refusal terminal subtype overwritten by goal gate

Two PWN-25 runs (`run_a38599aa7da3` and `run_7c3338ea618a`) were stopped by
provider `content_filter` (CLI result `subtype=refused`, no final text). Because
`IsError` was false, `finalizeRunResult` applied the goal gate and persisted
`run_finished`/DB as `status=partial, subtype=partial`; the refusal reason was
lost from run history. The two failed runs had consumed 9 and 5 turns
respectively.

**Fix**: terminal non-error subtypes (`refused`, `blocked`, `needs_operator`,
`interrupted`) map to their run statuses before the goal gate, preserving
refusal analytics. Provider content-filter recovery is intentionally not
bypassed; no final summary is generated on a hard content-filter stop, and a
safe closeout summary remains future work.

### 4. Shared live WAF-pressure signal

**Fix**: every turn's tail context now computes a task-wide 10-minute traffic
pressure summary across all runs. When punishment headers or a root-path block
exist, or ≥8 recent responses are 403/405/429 with a ≥60% block ratio, the
model sees `# Shared Task WAF Pressure` with exact counts and guidance: repeated
403/405 on fresh paths are not new findings; prefer offline analysis/quiet
interval; use at most one baseline check; `force_retest` is not a way around
the signal. The section is absent for normal traffic and adds no hard cap or
cooldown block. Tests cover aggregation and rendering thresholds.

## Tool/error observations

- ToolSearch averaged ~1 call per run (31 across 32 runs), so repeated tool
  loading was not a bottleneck in the main wave; pilot lab runs that needed
  criteria/oracle tooling used 2–4 ToolSearch calls.
- `traffic_search` remained heavy in some long runs (ws-02 26, ws-01 22,
  selfbi-01 16) across 48–66 turns; guidance reduced but did not eliminate
  prior-traffic reads.
- Bash errors (18) were mostly expected safety guards (raw proxy flags,
  ~/.pwnterm access, inline network scripts) or model command mistakes
  (`sweep_t2.txt`, killed scripts). One record_fact literal mismatch, one
  record_evidence missing-argument error, and one hallucinated `TrafficDummy`
  call were model errors, not storage failures.
- `configure_runtime` calls were status/fleet/proxy reads only; the three
  `configure_engagement` calls wrote comments/board status, not scope changes.

## Post-release validation (v3.16.0 → v3.16.2)

### 14-run validation wave on official v3.16.0

A second wave (4 × PWN-23, 4 × PWN-25, 4 × PWN-40, 2 × PWN-43 lab; peak 14
concurrent) ran immediately after v3.16.0 deployment. The main wave's WAF
punishment was still active on the shared IP: PWN-23 recorded 12/12 and PWN-40
20/20 new responses as 405, and PWN-25 recorded 12 × 405 of 43 probes.

- 14 finished: 12 success + 2 PWN-25 `content_filter` refusals; **zero retries,
  trace errors, SQLite locks or compactions**. 322 model requests, 14.86M prompt
  tokens, 11.85M cache (79.7%), 351,791 output, 228,375 reasoning (64.9%), cost
  ¥9.31, **79 HTTP probes** (46 http + 33 raw), max prompt 100,533 tokens;
  latency median 11.0 s, p95 39.7 s, max 91.9 s.
- **Shared WAF-pressure signal worked live**: the tail grew by **599–601 chars**
  at turns 1–5 in 11 real runs once block storms appeared. Final summaries
  cited the shared statistics ("near 10 min 14/14 = 100% 403/405/429", "root
  path blocked", "per Board guidance") and runs stopped after at most one
  baseline check, switching to offline JS/traffic analysis. `val-ws-03` (2.8
  min, 8 probes, all 405) and `val-selfbi-08` (2.7 min, 4 probes, all 405)
  converged early vs main-wave runs that spent 12–19 min in the same penalty.
  Validation probes fell to 79 vs 734 in the main wave, but this is not a clean
  duplicate-gate comparison because the WAF ban also suppressed probing; the
  full ban persisted >49 min, so operator/egress-IP quiet windows remain
  necessary.
- **merge_findings live**: `val-lab-merge` called `list_findings` then
  `merge_findings(primary_finding_id=fnd_9cedf00c8ca1,
  duplicate_finding_ids=[fnd_51bea4deb8c7, fnd_3f96ee6dbab6])`. The duplicate
  rows remain as `status=duplicate` with `merged_into=fnd_9cedf00c8ca1` and
  zero links; all **18** modern `evidence_links` are on the confirmed primary.
- **Refusal subtype persistence live**: `val-itsms-04-corplink` (306 s, 15
  turns) and `val-itsms-08-gap-validate` (40 s, 5 turns) hit provider
  `content_filter`; CLI result, run_events `run_finished` and the DB run row
  all now record `refused/refused` instead of `partial/partial`. No final
  summary is produced on a hard content-filter stop.
- **Raw duplicate preflight worked on v3.16.0**: `val-lab-merge`'s second
  `raw_http_request GET /flag` returned `duplicate_suppressed: true`,
  `age_seconds=11`, reusing `trf_e3cc4acf5c14` with no new traffic row.

### HTTP gate bug and patch chain

The deterministic gate validation (4 concurrent lab runs, each sending
`/%66lag` GET twice plus one `force_retest=true`, then `/flag` as control) ran
on v3.16.0 before the patch. All four runs received new traffic IDs on **every**
request (12/12 `/%66lag` calls re-sent); HTTP preflight never fired. Cause: the
live CLI host installs a proxy-route resolver whose default/global route is
returned with `ok=true`; the code required `!haveProxyRoute`, so the gate was
skipped even though `proxyRoute.IsDefault()` was true. Unit tests had no
resolver installed, so the bug escaped. The raw HTTP path did not have that
condition, which is why raw reuse was observed live.

- v3.16.1 (`5af0067` / tag `d74f601`) removed the `!haveProxyRoute` requirement
  and added a default-proxy-resolver regression test. Its release workflow
  failed Test/Race gates on `TestProxyProfileNoOverrideKeepsGlobalRoute`: that
  test expected a second identical GET to hit proxy A again, which the now-live
  preflight correctly reused; no assets/npm/Homebrew were published.
- v3.16.2 (`1c79841` / release `1b60151`) updated that routing test to pass
  `force_retest=true` on its final identical GET. Test gate passed; the first
  Race attempt hit an unrelated flaky orchestrator timeout
  (`TestSchedulerAutomaticallyRunsChallenger...`), so the failed jobs were
  rerun; the rerun hit a second unrelated orchestrator timeout
  (`TestSchedulerPersistsDurablePlannerAndWorkerRunTreesAndTraceFile`). No
  assets/npm/Homebrew were published.
- v3.16.3 (`a4690f6` / release `9a629b0`) scales orchestrator test deadlines 3×
  under `-race` (test-only) and passed workflow `53111481487`; it is the
  published release containing the gate fix.
- A second 4-run gate validation was run against deployed v3.16.3 (below).

### Second gate validation on deployed v3.16.3

The same 4-run deterministic gate test was re-run after deploying v3.16.3:

- 4 concurrent lab runs, 16 HTTP tool calls total (per run: two
  `/%66lag` GETs without force, one `/%66lag` with `force_retest=true`, one
  `/flag` control). Runs finished success in 36–52 s.
- Only **6 new traffic rows** were created (5 × `/%66lag` + 1 × `/flag`), versus
  16 new rows for the same 16 calls on buggy v3.16.0. **10/16 calls hit the
  duplicate preflight** and reused recent traffic (including cross-run first
  GETs captured 0–2 s earlier); all **4 `force_retest=true` calls** sent fresh
  requests and produced distinct traffic IDs.
- This closes the v3.16.0 gate-validation failure: HTTP reuse now works with the
  live default-proxy resolver, while an explicit retest still reaches the
  target.

## Release and deployment

Release chain (v3.16.0 was the feature release; v3.16.3 is the published,
deployed build):

- **v3.16.0** — feature commit `d975851`, release commit/tag `c112008`;
  workflow `53069161105` success; GitHub release
  <https://github.com/expiol/pwnterm/releases/tag/v3.16.0> published
  `2027-01-01T01:40:16Z`; npm/Homebrew `3.16.0`; linux-amd64
  `773b0aec…0ed2f`, Web bundle `00c8df11…2597`; deployed to server, then
  superseded after live gate validation caught the default-proxy-resolver skip.
- **v3.16.1** — fix commit `5af0067`, release commit/tag `d74f601`; workflow
  `53072532597` failed Test/Race because the pre-existing proxy-routing test
  expected its final identical GET to be sent again. No GitHub release, npm,
  Homebrew or assets were published.
- **v3.16.2** — test fix commit `1c79841`, release commit/tag `1b60151`;
  workflow `53107165259` Test gate passed but Race attempts hit unrelated
  orchestrator test timeouts (`TestSchedulerAutomaticallyRunsChallenger…`,
  then `TestSchedulerPersistsDurablePlannerAndWorkerRunTreesAndTraceFile`);
  no assets published.
- **v3.16.3 (published)** — race-test stabilization commit `a4690f6`
  (scheduler test deadlines scale 3× under `-race`; product behavior unchanged
  from v3.16.2), release commit/tag `9a629b0`; workflow `53111481487` success —
  test, race, lint, Web UI gates, all platform binaries, GitHub release, npm
  and Homebrew formula.
  - GitHub release <https://github.com/expiol/pwnterm/releases/tag/v3.16.3>
    published `2027-01-01T08:26:36Z`; npm `pwnterm@3.16.3`; Homebrew formula
    `3.16.3`.
  - Official assets verified against `checksums.txt`:
    - `pwnterm-linux-amd64`: `e421bfcc868e3c8ab4b2af428dd938ad962d7cd9d7a62cad3a92cd5f44ce4f69`
    - `pwnterm-web-ui.tar.gz`: `a69968b5c4156790c06d93cdc1444baf8926d24914095dbb643fb39513010d8f`
  - Server deployment: pre-deploy DB backup
    `/root/.pwnterm/backups/platform-pre-v3.16.3-20270101-093242.db` and binary
    backup `pwnterm-v3.16.0-official-773b0aec9a01`; official binary installed,
    official Web bundle unpacked to `/root/.pwnterm/web/3.16.3` with matching
    `bundle-meta.json`, daemon restarted.
  - Post-deploy health: `version=3.16.3`, `webBundleVersion=3.16.3`,
    `webBundleSha256=a69968b5…10d8f`, TLS fingerprint unchanged; daemon,
    safety-watchdog and artex-labnet active; npm/Homebrew verified `3.16.3`.

## Remaining work

- Provider `content_filter` hard stops still end a run without a model final
  summary (4 itsms runs across main+validation waves); only refusal
  classification persistence was fixed. A safe, neutral closeout summary (not
  bypassing the filter) is future work.
- Shared WAF-pressure is advisory only: no cross-run cooldown lease, egress IP
  rotation, or operator queue. The main-wave penalty persisted >49 min and
  dominated validation coverage; operator/egress quiet windows are still
  required.
- Duplicate preflight covers only unauth GET/HEAD with no explicit headers,
  body, mutator, proxy override, redirect-following, raw path or node/via, 5 min
  TTL. Simultaneous first GETs across runs can still race through; an in-flight
  claim registry is a possible future improvement.
- Duplicate findings still require the agent to act on the report hint and call
  `merge_findings`; no automatic semantic dedupe. Candidate findings still need
  operator/authorized verification: PWN-23 `fnd_64ff812cc9ba`,
  `fnd_f793a9bfa6cb`, `fnd_95c9dd5fb8ff`; PWN-25 `fnd_27122c2c8337`;
  PWN-40 `fnd_d33625dc5e27`, `fnd_52a325379b3b`, `fnd_ba62bc02d5a7`.
- DeepSeek's 1M context window meant no compaction occurred at the observed
  peak (145,978 tokens main / 100,533 validation); 70%/85% context-pressure and
  compaction paths remain unexercised in live concurrency.
- `traffic_search` volume stayed high in some long runs (ws-02 26, ws-01 22,
  val-ws-04 38, val-ws-08 57) even without a cap; more live-shared probe
  coverage may reduce redundant memory replay.
