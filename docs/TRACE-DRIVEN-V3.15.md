# Trace-Driven Live Verification & Run Clock (v3.15.0)

Third trace-driven pass: live runs on the official v3.14.0 server, detailed
analysis of the new effective-context trace fields, and follow-up optimizations
released as **v3.15.0** (tag `bf0d60d`).

## Live runs analysed (official v3.14.0 binary)

### Workspace PWN-23, fresh memory-reliant session (`run_e28080800d27`)

- 13 requests / 12 turns, wall 783.9 s (13.1 min), final summary delivered.
- 1 ToolSearch; 21 tools / 47.2 KB schema; 21 / 59.6 KB prior baseline.
- Tools: 16 `traffic_search` (15 prior-body reviews plus one list), 9
  `http_request`, 7 `Bash`, 2 `record_fact`; no new finding/evidence.
- Memory worked: both existing candidates and facts were recalled; all 9 HTTP
  probes were previously untested JS-derived routes, only 1/9 overlapped prior
  method+path; it refined the Feishu JSAPI signature as reproducible for
  arbitrary `url` (rotating signature/nonce, no ticket leak) and kept the open
  redirect candidate limited by out-of-scope IAM.
- Trace calibration worked: prompt estimate vs provider actual was near-exact
  after turn 1 (`token_scale` 1.000→1.159 across the run), effective message
  chars excluded historical thinking (`omitted_reasoning_requests=13`),
  runtime tail was 5,729 chars, last effective message chars 71,832.
- Problem found: 16 `traffic_search` calls = the model drained prior traffic
  records one by one; wall time rose to 13.1 min vs 4.4 min in the earlier
  memory A/B (which did 5 detail reads). The Engagement Memory guidance now
  explicitly says not to drain every prior record and to probe earlier.

### Selfbi PWN-40, new surface / WAF-rotation session (`run_d8cd05aa0876`)

- 9 turns, 10 requests, interrupted by the 15-minute external timeout with no
  final summary.
- 1 ToolSearch, 21 tools/47.2 KB; tools: 4 `traffic_search`, 11 local `Bash`
  analyses, 2 target HTTP probes (`/socket.io/?EIO=3&transport=polling` and
  `/decision/v10/deployment/check`).
- Positive: it did **not** re-enter the old `/decision/file`/`ReportServer` WAF
  loop; it pivoted to login/encryption/WebSocket/deployment surfaces and used
  the prior scratchpad/JS artifacts (local grep) instead of re-downloading.
- Blocker: one API turn took 419 s (gateway latency spike; free gateway also
  ran concurrently with workspace), consuming most of the pass. The model had
  no wall-clock visibility despite the operator saying 12–15 minutes, so it
  could not adapt its remaining analysis to the external window.
- Trace: last effective message chars 67,631; runtime tail 5,815 chars;
  omitted reasoning requests 9; token_scale 1.0→1.116; cache 48% (short cold
  run).

### v3.14.0 read-only smoke (`run_243afcc102fc`)

- 1 turn, 21.7 s, zero new probes, final summary.
- Trace fields: `message_chars=160,304`, `thinking_chars=54,125`,
  `effective_message_chars=105,094`, `history_reasoning_omitted=true`,
  `runtime_tail_chars=5,772`; confirmed the estimator/trace changes.

### v3.15.0 bounded live validation (official deployed binary, `run_df5be8d063a5`)

Single-task run on PWN-40 (selfbi, new conversation
`ses_7bb4843196e6`) with an operator 12-minute time box and a 15-minute
external timeout, run after the v3.15.0 deployment.

- 26 requests / 26 responses, 25 turns, 487.1 s wall (8.1 min), API duration
  338.1 s; headless result `success`, final summary delivered.
- Prompt 1,196,814 tokens, cache read 954,752 (79.8%), output 23,994,
  reasoning 16,143 (67.3% of output); cost $0.05030 / ¥0.357.
- Tools: ToolSearch 1; 21 tools / 47,195-byte schema from turn 2; Bash 10;
  `http_request` 36 + `raw_http_request` 2 = 38 target HTTP probes (35 unique
  method+path); `traffic_search` **1** (one prior response read);
  `record_evidence` 2; `report_finding` 1; `record_fact` 1. No old
  `/decision/file`/`ReportServer` WAF loop; the single `/decision/file` read
  fetched the new `migration.min.js` asset.
- Run Clock verified live: `runtime_tail_chars` stayed 5,825 through turn 18,
  was 5,831 at turn 19 (the board changed), then jumped to 6,052 at turn 20
  after the 5-minute boundary and reached 6,232 by turn 26. In its thinking
  the model explicitly tracked "~6 min elapsed of 12", "~7m18s elapsed. Wrap
  up now", and "~10 min wrap-up. We're at ~8 min. Time to write compact
  summary", then delivered the summary at 8.1 min. The 12-minute prompt window
  was respected without any harness cap.
- Outcome: WAF rotation held (new login/encryption, WebSocket, v10
  deployment/migration and socket.io surfaces) and produced one **low**
  candidate `fnd_d33625dc5e27` (unauthenticated FineBI v10 migration/deployment
  management information exposure), linked via `evidence_links` to
  `evd_fbf68ddcc904`, `evd_a36c4a7ea40c`, `evd_9163dcd392e9` and
  `evd_6dd953de22a9`; one run fact `nod_d01c36e685fd`. Two hung probes
  (`migration/schemas`, `entries/all`) hit the client timeout; the model
  recorded the dead end and did not replay them.
- Last request: `message_chars=235,189`, `thinking_chars=62,429`,
  `effective_message_chars=171,002`, `runtime_tail_chars=6,232`,
  `token_scale=1.182`, `history_reasoning_omitted=true`.
- Observation left for follow-up: the model passed both supporting and
  control traffic IDs (`trf_b7f1040cbb08` token-required HTML,
  `trf_fcdd3f668c13` 302) in `evidence_ids`; `report_finding` auto-created two
  `finding_proof` rows whose claim is the impact sentence. The candidate
  remains unverified/low, and the model itself questioned the auto-bound
  evidence in its thinking. Future work: guide control traffic into
  `control_evidence_ids` and/or use a neutral claim for auto-materialized
  traffic evidence. Also, the persisted `runs.status` is `partial` while the
  headless result is `success` (pre-existing persistence semantics, not
  introduced by v3.15).

## Changes released in v3.15.0

- **Visible run clock**: after 5 minutes of elapsed engine time, tail context
  includes `[RUN CLOCK: XmYYs elapsed — no harness deadline or turn cap is
  imposed; honor any operator-stated time box, avoid draining prior traffic
  histories, and close out concisely once the highest-value surfaces are
  covered.]` It adds no hidden turn/token cap; it is a wall-clock awareness
  signal in the same volatile tail as the situation board.
- **Bounded prior-traffic review guidance** in Engagement Memory: use the
  summary for prior coverage; open `traffic_search(traffic_id=...)` only for
  finding/evidence-linked IDs or a specific unresolved lead; start new probes
  earlier; pivot when an endpoint repeats.
- Unit tests for the clock threshold/text and coverage guidance.

## Verification

- `go test ./... -count=1`: pass; `go vet ./...`: clean;
  `golangci-lint run ./cmd/... ./internal/...`: 0 issues.
- Web UI gate (Release workflow): typecheck, 169 tests, build pass.
- `pwnterm-eval` non-live on the v3.15.0 binary: 29 passed, 3 deselected.
- v3.14 live trace evidence: effective reasoning omission and token
  calibration verified on real requests; memory inheritance verified with
  candidate/evidence/fact recall and 9 new endpoints; WAF rotation verified in
  direction (no old WAF endpoint loop) though the selfbi run was cut off by
  gateway latency.

### Release and deployment (v3.15.0)

- Feature commit `162ecf9`; release commit/tag `bf0d60d` (`v3.15.0`).
- Release workflow run `53002267302`: success — version validation, test,
  race, lint and Web UI gates, all platform binaries, GitHub release, npm and
  Homebrew formula.
- GitHub release <https://github.com/expiol/pwnterm/releases/tag/v3.15.0>
  published `2026-12-31T16:59:59Z`; npm `pwnterm@3.15.0`; Homebrew formula
  `3.15.0`.
- Official assets verified against `checksums.txt`:
  - `pwnterm-linux-amd64`: `07e9b2e52221f3c00c5d77ba087e3be50456cbf92af21d6d0c2c544a58584b39`
  - `pwnterm-web-ui.tar.gz`: `1613ebb138da94c32544de89f153dd6b797603f89d637561bcfd42a96a5abee2`
- Server deployment: pre-deploy DB backup
  `/root/.pwnterm/backups/platform-pre-v3.15.0-20261231-180316.db` and binary
  backup `pwnterm-v3.14.0-official-7c5a1d3a3443`; official binary installed,
  official Web bundle unpacked to `/root/.pwnterm/web/3.15.0` with matching
  `bundle-meta.json`, daemon restarted.
- Post-deploy health: `version=3.15.0`, `webBundleVersion=3.15.0`,
  `webBundleSha256=1613ebb1…abee2`, TLS fingerprint
  `1d4ad4e8…69294` unchanged; `pwnterm-daemon`, `pwnterm-safety-watchdog` and
  `pwnterm-artex-labnet` active; `running runs=0`; PWN-23/PWN-25 candidates
  preserved.
- Official v3.15.0 read-only smoke on the deployed binary
  (`run_f73adba1d2f8`, PWN-23 session `ses_e394df5f218d`): 1 turn, 18.1 s,
  zero new probes, final summary; trace `message_chars=121,320`,
  `thinking_chars=51,667`, `effective_message_chars=68,748`,
  `runtime_tail_chars=5,680`, `history_reasoning_omitted=true`.
- Official v3.15.0 bounded live validation (`run_df5be8d063a5`, PWN-40 new
  conversation): 25 turns, 8.1 min, final summary; 38 HTTP probes, 1 prior
  traffic read, new low candidate `fnd_d33625dc5e27`; Run Clock visible from
  the 5-minute boundary and explicitly used for wrap-up.

## Remaining work

- Exact-duplicate GET pre-flight gate + consuming `PriorFailCount`.
- Explicit durable `run_handoff` event/surface (read-time handoff already
  works but re-derives from events each run).
- Context-pressure notices (70%/85%) and default-128k compaction tests.
- ToolSearch post-load usage accounting/unload hints.
- Separate supporting vs control traffic in `report_finding`: auto-created
  evidence from `trf_` refs currently uses the finding impact as claim even
  for control/302 responses; guide or enforce `control_evidence_ids`, and
  reconcile persisted `runs.status=partial` with headless `success`.
- Avoid concurrent long SRC runs on the shared free gateway when wall-clock
  bounded; document operator guidance for provider latency spikes.
- Candidate findings require operator/authorized verification:
  workspace `fnd_64ff812cc9ba` / `fnd_f793a9bfa6cb`, itsms
  `fnd_27122c2c8337` (all medium, candidate).
