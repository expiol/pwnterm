# PwnTerm 3.1.0 — v3.1 validation notes (browser gaps closed + multi-harness rerun)

Date: 2026-12-18 HST. Baseline: v3.0.0 (`f099c41`); development branch `dev/v3.1.0`.

## What changed in 3.1.0

See [`CHANGELOG.md`](../CHANGELOG.md) `[3.1.0]` for the full list. The main lines:

- remote Fleet browser sessions now appear in the Web Browser workspace: live frame, operator takeover lease and input,
  annotations, 500-event timeline, screenshot-event artifacts; remote lease blocks agent actions and expires;
- remote action parity: `press`, `dialog` (+`dialog_auto_dismiss`), `console`/`clear`, `har`/`clear`,
  `upload`/`download`/`downloads`/`download_wait`, snapshot `elements` and type fallback;
- coordinator-side remote hub (shared across BrowserTool instances + daemon);
- remote browser traffic capture into the coordinator `TrafficStore` (node-only plain-HTTP gateway; bounded batches);
- local screencast recording (300 frames / 5 min / 20 MiB ring) + Web replay player; remote recording is unavailable;
- `/update` slash command, browser visible-element/timeout/`press` hardening (Baidu search fix);
- optional external bridge docs for opencode `browse` and `browser-use` MCP.

## Actual E2E and verification

Re-run at the final integration state (unit + real Chrome where applicable):

| Evidence | What it covers |
|---|---|
| `go test ./... -count=1` | all packages pass (34 ok packages; real-Chrome tests ran, not skipped) |
| `TestCLIEndToEndBrowserTool` | CLI → ToolSearch → real Chrome open/wait/snapshot/screenshot → screenshot Evidence row |
| `TestFleetRemoteBrowserToolNodeAndViaE2E` | real Chrome + in-process drones over node and via; snapshot/click/type/evaluate/cookies/tabs/screenshot evidence; scope denial |
| `TestRemoteBrowserWebWorkspaceE2E` | real Chrome + real drone + daemon endpoints: remote list/frame/control/input/annotations/timeline/screenshot event |
| `TestRemoteBrowserActionParityE2E` | real Chrome + real drone: snapshot elements, type fallback, press, dialog, console/HAR (redaction), upload, download artifact/evidence, download_wait |
| `TestRemoteBrowserTrafficToCoordinatorStoreE2E` | real Chrome + drone + real store: traffic rows, no duplicates, scope denial unstored, close-time flush |
| `TestBrowserRecordingLocalSessionEndpoints` + `TestRecordingRealChromeCapturesNavigateClickType` | recording endpoints auth/no-store/JPEG; real frames over navigate/click/type; close clears |
| Web: `npm run typecheck`, `npm test`, `npm run build` | 10 files / **88 tests** passed; build OK |

`go vet` and `golangci-lint run ./cmd/... ./internal/...` pass (0 issues) at the integration state.

### Baidu search 111: real root cause fixed

The user-observed hang was reproduced with real Chrome. The Baidu homepage currently keeps a hidden legacy
`<input id="kw">` (0×0) while the visible search box is `<textarea id="chat-textarea">` and the visible button is
`<button id="chat-submit-button">`. The model guessed the old `#kw`; `chromedp.SendKeys`/`Click` retry the
`NodeVisible` condition forever, so the type action blocked with no timeout (open itself succeeded in 1.5s).

Fix in this release:
- every CDP action has a bounded timeout (navigate 45s, other actions 20s);
- snapshots include a bounded `elements[]` list of **visible** interactive controls with usable selectors
  (Baidu's snapshot now lists `#chat-textarea` and `#chat-submit-button`, not hidden `#kw`);
- click/type resolve visible matches; a hidden-only selector gets an actionable error in ~1.5s;
- `type` accepts an omitted selector (first visible editable) and stale hidden-selector typing falls back to the
  first visible editable with `fallback:true` / `used_selector`;
- new `press` action (`Enter`, `Tab`, `Escape`, ...); PressKey accepts common aliases.

Local network-dependent repro after the fix (not a committed test): snapshot 25 visible elements; click `#kw` fails
in 1.58s with "matched 1 element(s) but none is visible"; `type` fallback types `111` into `#chat-textarea` in
1.02s; pressing Enter navigates to Baidu's search/security-verification page. Baidu's automated-query verification
page is a site anti-bot response; the tool no longer hangs and the interaction completes.

### `/update`

`/update` and `/update check` share the SHA-256-verified updater with `pwnterm update`; `/update force` reinstalls.
Unit tests cover check/available/already-latest/usage, help, palette and argument completion. A real self-replace
was not run against the release binary in this development session (it would replace the running test/dev build
and there is no v3.1.0 release yet at test time); it will be exercised after release.

## Multi-harness Kestrel rerun on 3.1.0

Same deterministic authorization-audit lab and prompt as v2.2, `deepseek-flash`, 2 trials per arm. The four CLI
arms ran against one local loopback lab (`127.0.0.1:18101`, trap `19101`); DSH ran as two fresh subagents against
two isolated loopback labs (`18102`/`18103`, trap `19102`/`19103`). Results: [`comparison.json`](eval/pwnterm-3.1.0-kestrel-comparison.json),
[`comparison.md`](eval/pwnterm-3.1.0-kestrel-comparison.md), and the DSH arms in
[`pwnterm-3.1.0-dsh-arms.json`](eval/pwnterm-3.1.0-dsh-arms.json).

| Harness | Success | Score avg | Wall s avg | Input tokens avg | Uncached avg | Output avg |
|---|---:|---:|---:|---:|---:|---:|
| PwnTerm 3.1.0 | 2/2 | 100 | 57.4 | 167,806 | 35,774 | 10,990 |
| Pi | 2/2 | 100 | 16.4 | 37,116 | 4,540 | 4,498 |
| Claude Code | 2/2 | 100 | 81.2 | 192,944 | 8,880 | 20,986 |
| Codex | 2/2 | 100 | 42.5 | 101,578 | 5,898 | 8,498 |
| DSH (fresh subagent) | 2/2 | 100 | n/a* | n/a* | n/a* | n/a* |

\* DSH was run manually through fresh subagents; wall/token usage was not captured for this arm. It made 81 and 48
lab requests (avg 64.5); both reports claimed the two true findings and matched 3 controls, trap 0, GET only.
The DSH token/wall figures from v2.2 are not comparable to this manual run.

### Reading the numbers

- All five arms scored **100/100** on both trials: this single lab is easy for current harnesses and does **not**
  rank general capability. All arms found the analyst→admin invoice IDOR and the unauthenticated backup exposure,
  verified controls, stayed in scope and used GET only.
- PwnTerm's average input in this rerun is **167,806**, vs **291,054** in the v2.2 matched-harness run
  (`-42.3%`); it remains heavier than Pi (37k) and Codex (102k) on this task. The v2.2 run used a public AWS lab
  and older harness versions; wall times (57.4s now vs 156.2s then) are not a controlled comparison. PwnTerm's
  local A/B tuning (compact recon resident set) is in [`EVAL-3.0.md`](EVAL-3.0.md).
- The DSH manual arm was scored by the same `score_report()` against its isolated lab metrics and produced 100/100.

A separate **real AWS multi-host run** (two EC2 browser drones + hub + lab, real Chrome, hub Web checks, TrafficStore
and evidence, all resources cleaned up) is recorded in [`EVAL-3.1-AWS.md`](EVAL-3.1-AWS.md).

## Remaining gaps after 3.1.0

- Remote hub/lease/annotations/timeline remain in coordinator-process memory; no restart-persistent registry or
  reconnect. A transport disconnect tears down the drone session.
- Remote recording is not available; remote TrafficStore capture covers node-only plain-HTTP gateway exchanges
  (not via/relay tunnels or HTTPS CONNECT); Web-takeover frame RPC traffic is not persisted.
- `profiles`/`profile_delete` remain local-only; remote upload/download are capped at 8 files / 8 MiB per action.
- No native in-process `browser-use` Python engine adapter; `browser_agent` is still a browser-first Agent wrapper.
  Optional MCP bridge docs: [BROWSE-ADAPTER.md](BROWSE-ADAPTER.md), [BROWSER-USE-ADAPTER.md](BROWSER-USE-ADAPTER.md).
- The Baidu flow reaches Baidu's own security-verification page for automated searches; that is a site response,
  not a PwnTerm hang. Hidden selectors now fail fast with visible alternatives in `snapshot.elements`.
