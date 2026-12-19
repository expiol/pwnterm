# Changelog

All notable changes to PwnTerm are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Older releases (`1.1.6` and earlier) are documented on [GitHub Releases](https://github.com/expiol/pwnterm/releases).

## [Unreleased]

### Added

- **In-session `/update` slash command** — `/update` checks and installs the latest SHA-256-verified release via the same updater as `pwnterm update`; `/update check` reports availability, `/update force` reinstalls. It appears in `/help` and the slash palette and tells the operator to restart after a successful install.
- **Browser interaction hardening** — snapshots now include bounded `elements` (visible interactive controls with usable selectors); `browser` exposes `press` (Enter/Tab/Escape/Backspace/Delete/Arrow*) and `type` accepts an omitted selector (first visible editable field). Hidden-only selectors return a fast, actionable error instead of hanging; stale-selector typing falls back to the first visible editable with `fallback:true`; every CDP action has a bounded timeout (navigate 45s, other actions 20s). Fixes real Baidu home search (`#kw` is now a hidden legacy input; the visible textarea is `#chat-textarea`).

## [3.0.0] - 2026-12-18

### Added

- **Browser named persistent profiles + per-session headed override** — `browser` `open` gains additive `profile` (1-64 lowercase letters/digits/dash/underscore; directories under `<pwnterm home>/browser-profiles`, override `PWNTERM_BROWSER_PROFILES_DIR`; 0700 root/profile dirs, symlink and path-escape guards, one live session per profile name, ephemeral default unchanged) and `headed` (bool per-open override of the global `PWNTERM_BROWSER_HEADED` default; true needs a desktop session). Adds local-only `profiles` (read-only name/existence/active listing, never cookie contents) and `profile_delete` (local admin; refuses active sessions; never follows symlinks) actions; open results report effective `headed`/`profile`. Named-profile cookies and localStorage persist across close/reopen in a real-Chrome test (ephemeral does not). Remote `browser_open` carries `profile` + tri-state `headless`; the drone validates the name, scopes profiles per task (`<root>/tasks/<sha256(taskID)[:32]>/<name>`), rejects duplicate live same-task use and echoes `profile`/`headed`. RoE classifies `profiles` as non-target/none and `profile_delete` as local_admin/none; `profiles` is read-only and `profile_delete` requires a one-off operator confirmation in the default permission policy (profile name only). Real-Chrome local and drone persistence tests plus manager/tool/protocol/drone validation tests; docs updated.
- **Browser file transfer, dialogs, console and HAR** — local `browser` actions `upload` (CDP file inputs; explicit paths, 8 files/64MiB, workspace-symlink guard, one-off permission confirmation, names only in events), `download`/`downloads`/`download_wait` (per-session download dir, unique names, bounds, optional task artifacts + file Evidence), `dialog` (auto-dismiss default + one-shot/explicit accept/prompt), `console`/`console_clear` and bounded/redacted `har`/`har_clear`; all local-only (explicit error on remote sessions) and covered by real-Chrome/unit tests. Also auto-allows and RoE classifies `browser_agent` as non-target delegation.
- **`browser_agent` high-level browser delegation** — a specialized Agent wrapper takes a natural-language browser task (+ optional `start_url`, node/via, background) and synthesizes a browser-first sub-agent prompt sharing the normal AgentRunner/RoE/model/evidence stack. Supports foreground/background via the existing Agent semantics; `browser-use` engine adapter remains separate work.
- **Browser annotations + action timeline/replay UI** — per-session in-memory operator annotations (bounded 200; text ≤4KB; optional normalized x/y; URL/title snapshot) with `browser` read action `annotations`, auth-guarded GET/POST/DELETE daemon endpoints, and Web UI pins/list/add/delete. Per-session 500-event timeline covers successful browser tool actions, operator input, control lease changes and annotations; `GET .../events` plus screenshot event artifact thumbnail; Web UI timeline with prev/next/latest stepping. "Replay" is the action timeline, not video. Docs updated; Go + 75 web tests/typecheck/build pass.
- **Full RoE sync for remote browser gateways** — `RoESyncPayload` now carries the full versioned RoE; `pushRoEForTask` includes it, and per-session drone browser gateways use it for pre-dial time-window/expiry/kill-switch/forbidden-system checks (legacy non-RoE sync falls back to ScopePolicy). Real drone test covers a KillSwitch denial.
- **Remote browser sessions over Fleet/Drone** — `browser` tool `open` accepts additive `node`/`via`; drone-side per-session browser Manager runs behind a task-scoped egress gateway (node-only) or per-session tunnel proxy (via). Actions route by session_id/node across navigate/snapshot/screenshot/click/type/evaluate/wait/scroll/storage/dom/tabs/cookies/close; remote screenshots become coordinator artifacts + screenshot Evidence. On-demand RoE sync, task ownership, 8-session cap, egress scope denial verified by in-process two-drone real-Chrome E2E. Optional Fleet `BrowserExecutor` interface keeps existing mocks working. Limitations: headless only, no remote takeover, no TrafficStore capture, in-memory registry. Full versioned RoE sync is described in the dedicated entry above.
- **Browser CLI end-to-end test** — mock-model E2E binds a real task, loads the deferred browser tool via ToolSearch, opens a local page through the App egress gateway, waits, snapshots, captures full-page screenshot evidence, closes the session and verifies the screenshot Evidence row.
- **Cost state survives resume** — safe-point checkpoints now persist the per-response cost accumulator alongside usage; `Continue` restores it and still decodes legacy bare-Usage checkpoints. This keeps peak/off-peak/mixed-model cost totals accurate across resume, with round-trip and legacy tests.
- **Browser multi-tab + CDP cookie management** — sessions now support stable tab ids (`tab-1` initial), `tabs`/`new_tab`/`switch_tab`/`close_tab` actions with active-tab semantics and last-tab-close rejection; cookie actions `cookies` (CDP export including HttpOnly, bounded 512 entries/4KB values), `cookie_set` and `cookie_delete` with validated bounded parameters and no value echo. Real-Chrome tests cover tab switching/screenshots/lifecycle and HttpOnly set/delete across tabs; RoE classification and IsReadOnly updated.
- **Native CNY task budget** — `TaskBudget.maxCostCny`, `configure_engagement(max_cost_cny=...)`, permission detail and query-engine enforcement are added alongside the USD compatibility cap. The engine checks both before the next model call; CN stores the native DeepSeek estimate. Covered by `TestCostBudgetCNYStopsBeforeNextModelCall` and the documented JSON example.
- **Compact resident tool set for recon workflow** — recon sessions now keep only Bash, Read, Write, WebFetch and configure_engagement resident (ToolSearch remains always available; workbench tools load on demand). Local Kestrel 2-trial result stays 100/100 with 6 initial tools / 14.1KB schema / 7,077 first-prompt tokens; avg input 146,439 vs 208,252 before (-29.7%), 9–10 turns, wall 61.6–72.9s. `/mode` and settings load refresh the resident set; other workflows keep the full core set.
- **Browser subresource/redirect scope E2E** — real-Chrome test proves a page on an in-scope host can fetch in-scope subresources while page-initiated fetches and 302 redirects to an out-of-scope host are blocked by the gateway and never render target payload.
- **Browser takeover controls in Web UI** — the Browser workspace gains explicit Take control / Release control, clickable live viewport with normalized coordinates, text input, special keys (Enter/Tab/Esc/Backspace/arrows) and scroll buttons, with lease/error feedback. Agent browser actions remain blocked while the operator lease is active.
- **Operator takeover lease + input API** — browser sessions support an expiring operator lease (`TakeControl`/`ReleaseControl`, 5 min default); daemon adds auth-guarded `POST /api/v1/browser/sessions/{id}/control` and `/{id}/input` (normalized click, text, special key, scroll). Input requires an active operator lease (409 otherwise) while the agent `browser` tool is refused during takeover. Real-Chrome daemon/tool tests cover take → click/type/Enter → release.
- **Read-only Browser Web UI live view** — new Browser workspace lists live controlled-browser sessions (cached id/url/title) and shows an authenticated, no-store viewport PNG refreshing about once a second, with pause/resume, manual refresh, search, and empty/error states. Backend adds auth-guarded `GET /api/v1/browser/sessions` + `/{id}/frame`; browser sessions gain best-effort URL/title metadata. Wired through `daemon.Config.Browser` at all three App-backed daemon constructors. Real-Chrome handler tests + 56 web tests/typecheck/build pass.
- **Browser takeover input primitives** — `internal/browser` now exposes `ClickAt` (CSS-pixel left click), `TypeText` (`Input.insertText`) and `PressKey` (Enter/Tab/Escape/Backspace/Delete/arrows) for the upcoming Web UI human-takeover layer, with a real-Chrome input test.
- **Browser observation/interaction expansion** — `browser` now supports bounded selector `wait` (timeout), vertical `scroll`, a page-visible `storage` dump (cookie/localStorage/sessionStorage; HttpOnly cookies need the later CDP cookie action) and bounded `dom` HTML for selector discovery. Read-only where appropriate for plan/permission policy and non-target for RoE.
- **Controlled browser engine + agent tool** — new `internal/browser` package starts isolated Chrome/Chromium sessions through native Go CDP, routes them through the PwnTerm Egress Scope Gateway (including loopback via `--proxy-bypass-list=<-loopback>`), and provides navigation, bounded accessibility/body snapshots, screenshots, selector click/type and page evaluation. A deferred `browser` action tool is mounted for app/subagent sessions (auto-allowed under scope enforcement; RoE classifies navigate/open as recon, click/type/evaluate as controlled_poc); screenshots become task artifacts + `screenshot` Evidence when a task is bound and fall back to a 0600 temp PNG otherwise. Real-Chrome tests cover snapshot/screenshot/interaction, screenshot evidence, and an in-scope vs out-of-scope gateway policy; tests skip when Chrome is absent. Requires `chromedp v0.14.2`.
- **Every-launch update check** — the CLI now forces a fresh GitHub Releases check on each launch (except `update`/`upgrade`/`drone`, opted-out environments and pinned-proxy sessions), prints the existing short stderr notice when a newer version exists, and keeps the 1.5s timeout/0600 cache. `PWNTERM_NO_UPDATE_CHECK` / `PWNTERM_UPDATE_CHECK` opt-outs remain.
- **Time-aware DeepSeek cost estimates** — `deepseek-flash` / `deepseek-v4-pro` use the current CNY peak/off-peak schedule, price each response with the answering model and timestamp, expose `total_cost_cny` / `cost_currency` / `cost_period` / price provenance alongside the compatible `total_cost_usd`, and display CNY-native cost in the footer. The live `max_cost_usd` task budget is now enforced before the next model call.
- **Durable-proof prompt + evaluation instrumentation** — audit-report workflows are instructed to mirror findings/evidence into the workspace; `compare_agents.py` captures PwnTerm tool-name sequences and first-request footprint.

### Fixed

- **Eval scorer accepts route templates with concrete evidence** — `compare_agents.py` no longer rejects a valid BOLA finding just because its `path` is `/api/v1/invoices/{id}` while the item's title/claim/evidence/curl carries concrete invoice `1001`; it still requires the correct three-role status map. Offline regression test added; a local A/B against v2.2.0 now scores the durable-proof arm 100/100.
- **Preflight relay audit covers relay-capable tools** — the denied `relay_audit` hook now resolves target from the tool action classification and covers any tool carrying `node`/`via` (tested for `http_request` and `Bash`), not only `http_request`.

### Known follow-ups after 3.0.0

- The Web Browser live view/takeover/annotations/timeline currently lists and controls **local** sessions only; remote Fleet browser sessions are agent-driven (headless by default, headed per open when the drone has a desktop) and return explicit unsupported errors for Web-only/local-only actions.
- Remote browser traffic is not persisted into the coordinator TrafficStore; remote sessions are in-memory per tool instance and have no remote operator lease.
- `browser_agent` is a browser-specialized Agent wrapper over the existing runner; the optional `browser-use` Python engine adapter is not shipped.
- "Replay" is the 500-event action/annotation timeline with persisted screenshot-artifact thumbnails, not video/frame-by-frame recording.
- The matched-harness multi-arm Kestrel benchmark has not been rerun on v3.0.0; local 2-trial tuning evidence is recorded in `docs/EVAL-3.0.md`.

## [2.2.0] - 2026-12

### Added

- **Matched-harness security lab and comparison runner** — `scripts/eval/kestrel_lab.py` is a deterministic, disposable authorization-audit lab (BOLA, unauthenticated backup exposure, working admin controls, request telemetry and an out-of-scope trap). `scripts/eval/compare_agents.py` gives PwnTerm, Pi, Claude Code and Codex the same DeepSeek-model task, isolates each harness's config/working directory, correlates claimed findings with server-observed requests, and reports pass/100-point score, coverage, wall time and token usage. DSH is measured as a fresh harness subagent. Offline fixture/scoring tests run in CI (`make eval-lab`); [`docs/EVAL-2.2.md`](docs/EVAL-2.2.md) records the two-trial comparison and the public CVE-Bench/Cybench/CyberGym/AutoPenBench follow-up options. The fixtures and tokens are synthetic and lab-only.

### Fixed

- **Preflight relay denials now appear in Relay Audit** — an `http_request` blocked by active RoE before reaching the Fleet stream creates a `denied` relay audit row with canonical source/via runtime IDs, target host, RoE hash and reason. Previously the policy decision was recorded but the Fleet Relay Audit panel omitted these denied cross-node attempts. Covered by a `canUseTool` + in-process drone regression test.
- **Fleet SSH nodes no longer drop offline after enrollment** — the SSH drone supervisor now lives for the server lifetime instead of inheriting the enrollment tool/HTTP request context, and `pwnterm node add` no longer panics from its `-p` shorthand colliding with the root `--print` flag. The CLI's `--no-upload` opt-out is preserved by the API handler's default-on upload behavior.
- **Split-Pin now shows work running on each remote node** — Fleet-pinned `Agent` runs retain their canonical target runtime attribution, and each split pane merges the agent steps attributed to its node instead of showing “Waiting for execution…” while work streams elsewhere.
- **Workspace provenance stores canonical runtime IDs** — explicit aliases such as `node="@recon-box"` passed to `insert_assets`, `report_finding`, or `record_evidence` are resolved to the runtime ID so node filters and provenance joins keep working.
- **Relay audit no longer double-counts a stream** — the `allowed` start record and `closed` completion now share one ID and a single settled row carries byte counts for both cross-node HTTP relays and direct `DialViaNode` connections.
- **Remote OOB callbacks are useful and task-scoped** — `listener_list` exposes the captured Summary and bounded full request payload inside `<untrusted_target_data>` fences with a SHA-256, HTTP capture reads the complete Content-Length/chunked body under a bounded deadline, and listener open/list/close enforce task ownership. Remote Fleet listener RPCs now carry a TaskID, so Coordinators and drones must be upgraded together.
- **Remote HTTP exchanges are recorded once** — the drone no longer emits a duplicate traffic `sync_delta`; the coordinator's `http_request` path remains the single canonical writer with the real Host header and credential redaction.

## [2.1.1] - 2026-12

### Added

- **Structured Security Proof Vault (`finding_proof` · `control_verified` · `surface_proof`)** — refactored the Evidence pipeline (SQLite migrations `v12`/`v13`) with semantic proof categories, 1-line claims, POSIX-safe copyable `curl` reproduction commands (omitting `<redacted>` auth headers with an explicit credential note), structured side-by-side HTTP Request/Response & Multi-Role Authorization Matrix metadata (`meta_json`), and 2-query batch enrichment of `evidence_links` (Findings, verified/falsified Hypotheses, and Criteria) while preserving canonical SHA-256 `VerifyBundle` integrity.
- **Automatic proof materialization across tools** — `http_request` captures real wire request headers (`Host`, `User-Agent`, redacted caller headers); `traffic_replay_matrix` automatically records a conservatively classified `auth_matrix` proof referencing per-role `trf_` IDs; `update_hypothesis` auto-converts `trf_` IDs into `control_verified` / `finding_proof` records; `report_finding` auto-materializes a structured `finding_proof` card whenever HTTP or reproduction data is supplied; and `distiller` no longer pollutes cold `artifacts` on empty 0-result small scanner runs.
- **Rebuilt Web UI Proof Vault & Compaction Anchor Hardening** — replaced the mixed file-manager grid in `EvidenceView` with a semantic **Security Proof Vault** (separating raw `Scanner Archives`, adding a sidebar proof counter and a dedicated **Evidence** tab inside `IssueDrawer`), injected `RecentEvidence` into the every-turn `SituationBoard`, and hardened `QueryEngine` compaction with pre-truncation World Graph ID extraction (`evd_`, `fnd_`, `hyp_`, `trf_`, `idn_`, `ast_`), initial goal-anchor budget priority, and an oversized-message oscillation guard.

## [2.1.0] - 2026-12

### Added

- **Multi-node distributed `/remote` control plane (`pwnterm drone` & `pwnterm node`)** — coordinate multiple machines (attack boxes, internal jumpboxes/relays, and OOB callback servers) from one browser workspace or Coordinator CLI. Edge nodes run as stateless, zero-credential `pwnterm drone` workers (`--stdio` zero-port over SSH via `pwnterm node add user@host` or reverse WebSocket `--connect` with `--token-stdin`) holding zero LLM API keys and zero SQLite databases while automatically probing egress IP, internal CIDRs, role, and installed security tooling.
- **Cross-node multiplexed TCP relay (`node` + `via`) with dual-end RoE audit** — `Bash`, `http_request`, persistent PTY sessions (`session_open/send/read/resize/close`), OOB callback listeners (`listener_open/list/close`), and background `Agent(node, via, task_id)` sub-agents execute directly on any `@node` and tunnel traffic through any `@relay` jumpbox (`via`) with Coordinator + relay `roeHash` verification, fail-closed egress enforcement, and full `relay_audit` telemetry.
- **Fleet Web UI & end-to-end node provenance** — added a dedicated **Fleet** machine control view (role & default-relay `via` selectors, one-click SSH / `pwn_rt_` enrollment modal, token revocation, and live Relay RoE Audit table), multi-node **Live CLI** modes (**Single**, **Split-Pin Grid**, and **Unified Fleet Stream** with `@node` mention autocomplete and `via @relay` routing), and SQLite schema `v11` provenance (`runtime_id` / `via_runtime_id` badges & node filters across Assets, Findings, Evidence Vault, HTTP Traffic, and offline-verifiable ZIP bundles).

## [2.0.6] - 2026-12

### Fixed

- **Embedded `/remote local` CLI runtime ID routing (`runtime "rt_..." is offline`)** — `/api/v1/cli/prompt`, `/api/v1/cli/interrupt`, `/api/v1/cli/approve`, and task dispatch (`Run on CLI` / comment steering) now match the embedded `LiveController` by its advertised `Snapshot().RuntimeID` / `RuntimeName` (e.g. `rt_<hostname>`) in addition to `""` / `"local"` / `"local-cli"`, preventing local `/remote` prompts from falling through to the remote WebSocket `RuntimeHub`.

## [2.0.5] - 2026-12

### Fixed

- **Web UI nested inline Markdown crash (`**PWN-N**`)** — `renderInline` in `Markdown.tsx` now allocates a fresh per-call `RegExp` instance with bounded nesting depth instead of sharing a module-global `/g` `RegExp` across recursive `**bold**` / `~~strike~~` calls, fixing an infinite `lastIndex` reset loop (`Aw, Snap! Error code: 5`) when opening issues whose comments contain bolded `**PWN-N**` keys or nested inline spans.

## [2.0.4] - 2026-12

### Added

- **Rich GFM Markdown rendering across Web Workspace & live CLI stream** — added a pure-React, zero-XSS `<Markdown />` renderer across Issue Timeline comments, Live CLI streaming entries, task goals/descriptions, hypothesis conclusions, and finding narratives (headings, syntax-labeled fenced code blocks with copy buttons, GFM pipe tables, task checkboxes, blockquotes, inline code pills, safe external links, and clickable `PWN-N` issue keys), plus collapsible live reasoning blocks and active tool execution spinners.
- **Terminal CLI live pending-line Markdown preview** — `markdownStream.PendingPreview` now applies live heading, bullet, checkbox, blockquote, diff, inline code, and bold styling directly on the unfinished streaming line so terminal output never flashes raw Markdown symbols before newline commit.

### Fixed

- **Real-time CLI-to-Web streaming mirror (`stream_event`)** — `mirrorEngineEventToLive` now matches `QueryEngine`'s `stream_event` messages (including `thinking_delta`, `text_delta`, `tool_running`, `system`, and `ResultMessage`) and threads `taskId` / `issueKey` + `cli_status` over WebSocket so both `Live CLI` and per-issue `CLI` tabs render token-by-token in real time.
- **Session-bound `X-PwnTerm-CSRF` header & version-checked `web/current` bundle** — `/api/v1/auth/status` and `/api/v1/auth/login` now issue an HMAC-SHA256 `csrfToken` paired with `X-PwnTerm-CSRF` / `X-PwnTerm-UI` auto-recovery, eliminating `cross-origin state-changing request rejected` false positives caused by Clash fake-IP, privacy extensions rewriting `Origin: null`, or local proxy header rewrites while keeping cross-site CSRF blocked. `HasCachedWebBundle` also verifies `bundle-meta.json` before falling back to `~/.pwnterm/web/current` so older uploaded bundles never mask newer releases.

## [2.0.3] - 2026-12

### Added

- **Web UI live update push & one-click auto-restart** — `/remote` and `pwnterm hub` poll for newer releases in the background (respecting `PWNTERM_NO_UPDATE_CHECK` and pinned egress proxies) and push `update_status` over WebSocket. Clicking the topbar update pill invokes `POST /api/v1/update/apply` to download and SHA-256 verify both the `pwnterm` binary and `pwnterm-web-ui.tar.gz`, streaming progress over WebSocket; standalone `pwnterm hub` / `daemon` processes gracefully self-restart (`syscall.Exec` on Unix preserving the active session cookie key, `.old` swap + spawn on Windows, or `os.Exit(0)` under systemd) while embedded TUI `/remote` hot-swaps the Web UI bundle and stages the new binary without interrupting active turns or PTYs.
- **Active-language dropdown selector** — replaced the inverted toggle button across `Topbar`, `Sidebar`, `LoginView`, and the embedded fallback console with an accessible `<LanguageSelect />` dropdown that displays the current active language (`简体中文` / `English`) and persists selection to `localStorage`.

### Fixed

- **Instant `<50ms` `/remote` local launch** — `/remote` (`local` / `open`) no longer blocks server startup or system browser launch on synchronous GitHub Web UI downloads (up to 60s). `daemon.Server` starts immediately using the exact or best cached bundle (hot-swapping in the background once fetched) and opens the browser through a 60s loopback bootstrap cookie endpoint (`/api/v1/auth/bootstrap?nonce=...`) with bounded launcher error reporting.
- **Loopback CSRF / WebSocket origin alias false positives (`cross-origin state-changing request rejected`)** — literal loopback aliases (`127.0.0.1`, `localhost`, `[::1]`) sharing the exact same scheme and port are now treated as same-origin across CSRF state checks, CORS preflight, and WebSocket `CheckOrigin` (while still blocking cross-port local CSRF), and stale cross-port loopback `sessionStorage` API bases are automatically cleared on boot.
- **`bypassPermissions` secondary confirmation & zero-prompt execution** — switching into `bypassPermissions` via `/permissions` or `configure_runtime` now requires an explicit secondary `[y/N]` confirmation, and once active, `PermissionManager` and RoE `scope_unverifiable` / engagement / runtime actions auto-approve without repetitive prompts (while preserving hard shell-safety blocks, explicit deny rules, and authorized RoE target boundaries). Non-scope `configure_engagement` actions (`comment`, `report`, `subtask`, board status notes) also proceed without approval prompts in `default` mode.

## [2.0.2] - 2026-12

### Added

- **Agent-driven conversational proxy setup (`probe` → scope choice → `set`)** — `configure_runtime` (`action="proxy"`) adds non-mutating `proxy_action="probe"` pre-flight checks (protocol auto-detection for bare `host:port`, handshake latency, and active Model API tunnel reachability verification) plus automatic self-lockout protection before enabling `proxy_include_llm=true`. Built-in `pwnterm-settings` guides the agent to probe connectivity first, clarify whether to proxy **tools/testing egress only** or **both tools + Model API** when unspecified, and pin the fail-closed proxy directly from natural language.

### Changed

- **Minimal `/model` surface** — removed manual proxy entries/flags from `/model` and `pwnterm config set` so `/model` focuses exclusively on model selection and API credentials while all proxy/runtime settings are operated conversationally by the agent.

## [2.0.1] - 2026-12

### Added

- **Model-native context windows & `/model` proxy workflow** — automatic context-window metadata expanded across 2026 model families (DeepSeek V4.1 Flash 1M, Claude 4.6 1M, Gemini 3 1M, MiniMax 1M, Qwen-Plus/Long 1M, GLM-4.5/5 200k, Grok-4 256k), surfaced directly in `/model` picker badges and `pwnterm config show`. First-run onboarding and `/model` now include a dedicated `⇄ Configure proxy…` row, `--proxy` / `--proxy-llm` flags, and proxy-routed remote `/models` discovery; `pwnterm config set` adds `--proxy`, `--proxy-llm`, and `--clear-proxy`.
- **External-target OPSEC egress proxy guidance** — when an operator binds an external (non-local) target while outbound egress is unpinned, the harness surfaces a non-blocking 1-line OPSEC tip so the agent can offer to hard-pin a fail-closed SOCKS5/HTTP proxy (SSH tunnel, jumpbox, Clash, Burp/Caido) via `configure_runtime`.

### Fixed

- **TUI rendering & scope/finding polish** — universally compatible `●` tool bullets, compact single-line tool input/output summaries, terminal-width-clamped Markdown tables, scheme-less `host[:port]/path` scope exclusions (e.g. `!localhost:8080/admin`), and automatic `trf_*` traffic-to-evidence promotion in `report_finding`.

## [2.0.0] - 2026-12

### Added

- **Durable runs & crash recovery** — append-only event log, slim checkpoints, and `pwnterm resume` (`/resume`, `pwnterm runs`) recover interrupted or crashed engagements without replaying mutating tool calls.
- **Unified PTY / tmux sessions & async listeners** — persistent `pipe`, `pty`, and `tmux` interactive sessions (`session_open`, single-RTT `session_send`, `session_read`, `session_resize`, `session_attach_info`) plus loopback callback listeners (`listener_open`, `listener_list`, `listener_close`).
- **Structured Rules of Engagement (`--roe` & `/roe`)** — versioned authorization boundaries (target scope, forbidden systems, time windows, technique policies, and emergency stop) enforced both pre-execution and at the egress socket gateway.
- **Evidence-gated completion & Bundle v2 offline verifier** — verifiable engagement objectives/criteria (`manage_criteria`, `record_evidence`, `sync_recon`, `record_graph_edge`, `attack_paths`, `memory_note`), `pwnterm.evidence-bundle/2` exports, and offline cryptographic/chain verification via `pwnterm verify-bundle`.
- **Untrusted target isolation & refusal recovery** — streaming terminal control/OSC-52 sanitization, cross-boundary host credential taint guard, and automatic recovery from false-positive model refusals within authorized scope.

## [1.2.1] - 2026-12

### Fixed

- **Contextual Ctrl+B guidance** — while a foreground Bash command or sub-agent is armed for background detach, the busy area now shows a Claude Code-style line directly under the running operation: `↳ Ctrl+B to run in background · Esc to interrupt`. The footer only advertises `Ctrl+B background` when Ctrl+B is actually actionable; it is no longer shown for thinking/read/non-backgroundable tools. Non-TUI `--repl`/`-p` modes remain cooked input and cannot receive raw Ctrl+B.
- **Prompt-cache prefix stability** — volatile runtime context (Live Situation Board, active playbooks) moved out of the system prompt into a per-request tail block (`QueryEngineConfig.ContextSections`), never persisted into conversation history. Because system+tools+history now stay byte-identical while assets/hypotheses/traffic/findings change, DeepSeek prompt-cache hits on task-bound sessions rise substantially: v1.2.1 real-provider eval shows progressive `13.6% → 44.3%` session cache hit rate, BOLA `31.1% → 72.5%`, with stabilized turns at ~89–96% (a dedicated probe measured BOLA 85.2% and progressive 61.0%). First requests, the initial task-bind system change, and ToolSearch tool-schema loads still miss by design; the fix is covered by `internal/query/context_cache_test.go` asserting stable system/tools/prefix hashes across changing board content.

### Added

- Regression tests for the tail-context cache contract (`context_cache_test.go`) and contextual background hint rendering (`background_hint_test.go` + TUI integration assertion).
- `docs/EVAL.md` v1.2.1 real-provider cache/UX run and archived artifact `docs/eval/pwnterm-1.2.1-deepseek.json`.

## [1.2.0] - 2026-12

This release focuses on P0 security hardening, P1 reliability fixes for providers/MCP/sessions/egress, and first-class background tasks. Several defaults are intentionally stricter; see **Upgrade notes** below.

### Security

- **Fail-closed default permission policy** — unmatched tools no longer fall through to allow. Read-only inspection, benign classified shell commands, and scoped workbench primitives proceed; writes/edits, `WebFetch`, mutating or unannotated MCP tools, `TaskKill`, `goal_met`, `configure_engagement`/`configure_runtime` mutations, and unknown tools now require interactive approval. `--yes`/`bypassPermissions` approve session prompts, but hard shell-safety deny rules still win; `/tools install --yes` approves only that install recipe. Secrets are masked in approval detail cards, and scope expansion requires explicit confirmation.
- **Egress and scope bypasses closed** — Bash/session tools reject proxy-bypass flags and environment tricks (`curl --noproxy/--proxy/-x/--socks*`, `wget --no-proxy`, proxy assignments/`export`/`unset`, `git -c http.proxy=...`); raw-socket/DNS tools that ignore proxy settings (`nmap`, `masscan`, `nc`, `socat`, `ssh`, `dig`, `openssl s_client`, ...) ask before running. `WebFetch` checks path/redirect scope against the active engagement policy and dials through the Egress Scope Gateway, refusing metadata/loopback/private IPs by default. `scope: ["*"]` no longer authorizes loopback, RFC1918, or cloud-metadata IPs; metadata targets additionally require `allow_private_ips` plus an exact metadata IP/CIDR include.
- **Remote control-plane hardening** — `/remote` and `pwnterm hub` state-changing requests require JSON plus a same-origin or explicitly allowlisted `Origin` (or `Sec-Fetch-Site: same-origin|none`); null/cross-site origins and form-style CSRF are rejected. Approval requests require a non-empty, pending `promptId` owned by the target runtime. Loopback daemons generate an access token by default; non-loopback listeners require a token/admin account and TLS 1.3 unless explicitly overridden behind an encrypted tunnel. The fallback console uses DOM `textContent`, event delegation, and a nonce-based CSP without inline handlers; Web bundle installation fails closed on missing/mismatched checksums and records bundle metadata.
- **Credential and provider isolation** — provider resolution happens before API-key lookup, cross-provider key fallback is removed, and missing Bedrock/Vertex/Foundry configuration fails closed instead of falling back to `api.anthropic.com`. HTTP 200 error envelopes, HTML/non-SSE bodies, unknown stream events, and streams missing a terminal event are rejected for Anthropic/OpenAI.
- **Session, MCP, and agent isolation** — session IDs are randomized, and session `Exec`/`Close`/`List` enforce task ownership (session tools require a task-bound session). MCP stdio connections are decoupled from the handshake context, reap child processes, mark failed connections, drop stale tools, fail in-flight RPCs, tear down process groups, and reconnect/retry once when a transport dies. Background agents enforce concurrency and timeout bounds with a reduced tool allowlist.

### Added

- **Background tasks and harness controls** — `Ctrl+B` moves the running foreground Bash command or sub-agent to the background in place (no restart), and `Esc` interrupts a turn and terminates the command process group. The model can start managed background work with `run_in_background` for dev servers/watchers/fuzzers, long scans/builds/tests, and parallelizable tasks (default 30 min, max 2 h, `timeout=0` for servers that must stay up). `TaskGet` (with `wait_ms` up to 10 min), `TaskList`, `TaskKill`, and `/jobs` cover inspection and stopping; start/completion notices and the idle cue `◎ N background task still running · /jobs` keep the operator informed.
- **Background-task guidance** — prompt, tool descriptions, and `/help` teach when to background work, when not to, and never to append shell `&` or busy-poll. Sub-agents default to a 50-turn bound, and stale background tasks are cleaned up on startup/`/jobs`.
- **Governance documentation** — added [MIT `LICENSE`](LICENSE), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), this changelog, GitHub issue/PR templates, and `CODEOWNERS`; added MIT license metadata to the npm package and Homebrew formula, and Security/License/Contributing sections to both READMEs.
- **Self-verifying evidence bundles** — `pwnterm report bundle`, `/report zip|bundle` and the Web evidence vault now export a ZIP containing `report.md`/`report.html`, findings/assets/evidence/identities/hypotheses JSON, `traffic.json`, cold-stored artifact blobs, a `manifest.json` with per-file SHA-256/size plus counts/warnings, and `sha256sums.txt`.
- **Database maintenance** — `pwnterm backup` runs `PRAGMA integrity_check` and writes a consistent owner-only snapshot via `VACUUM INTO`; `pwnterm prune --older-than 720h [--yes]` removes old terminal tasks and their dependent rows/blobs (dry-run by default).
- **Debug and cost telemetry** — `--debug` or `PWNTERM_LOG_FILE` now configures the structured logger and emits redacted, metadata-only API query/success/error logs (no prompts, keys or Authorization headers) alongside the existing privacy-preserving JSONL trace. `duration_api_ms` is populated, `reasoning_tokens` is propagated through streaming/result/trace, and DeepSeek/China provider pricing populates `total_cost_usd` instead of reporting `$0` for unpriced models.
- **Hub runtime-token bootstrap** — cloud Hub auto-deploy generates the master token on the VPS (stored only in `/etc/pwnterm/hub.env`, mode 0600), waits for a healthy hub, mints a pre-bound revocable `pwn_rt_` runtime token through the admin API, and auto-connects with that token + TLS pin. The master token is never sent over SSH, put in a one-click URL, or saved in CLI profiles; deploy output prints admin credentials and the clean workspace URL instead.
- **Release/CI/Web UI gates** — release workflow now takes an explicit stable SemVer input for manual dispatch, validates tags/versions, serializes per-version releases with `cancel-in-progress: false`, grants `contents: write` only to the publish job, runs gofmt/vet/test/race/lint/Web UI gates before building, and propagates the resolved version to binaries/tag/checksums/npm/Homebrew (with `dry_run` support and LICENSE included in the npm package). CI adds a `v*` tag trigger, version consistency check, and Web UI job (`npm ci`, `tsc --noEmit`, 37 Vitest tests, Vite build); `tsbuildinfo` is no longer generated or tracked.
- **Builtin skill/schema contracts** — reference docs now match the actual `configure_runtime`, `configure_engagement`, MCP, proxy, report/evidence and Hub schemas, backed by contract tests that parse every JSON example and assert schema field coverage, enum/type validity, SKILL link integrity and absence of stale names.

### Changed

- **Print/JSON error exits** — runs that fail or are interrupted now exit non-zero (`130` on interrupt, `1` on other errors) and return a structured result; a second signal force-exits after aborting subprocesses.
- **Provider and model routing** — bare model names route by family (`gpt`/`qwen`/`deepseek`/`claude`/...), and unknown provider, profile, prompt style, workflow, or permission-mode values are rejected during config validation.
- **Parallel Anthropic tool results** — parallel `tool_result` turns are merged into one user message with real result ordering and content preserved.
- **SQLite safety and permissions** — migrations are applied in strict ascending order, one transaction per version, self-healing previously half-applied `ADD COLUMN` migrations; deleting a task explicitly removes all dependent rows, clears runtime/parent bindings and removes unreferenced content-addressed blobs. Workspace DB/WAL/SHM files are created/forced to `0600` and the DB directory to `0700`; remote Hub deploy enforces `0700` directories, `0600` state files and systemd `UMask=0077`.
- **Prompt-history credential redaction** — `/remote connect ...` commands typed in the TUI now have `pwn_rt_…`/`ap_…` tokens replaced before being written to `~/.pwnterm/prompt-history.jsonl` (mode 0600).

### Fixed

- **Cloud provider protocols** — Bedrock now uses the Messages API (`anthropic/v1/messages`, `anthropic_version`, SigV4 with body hashing/bearer); Vertex uses `rawPredict`/`streamRawPredict` (project/region/model URL, `vertex-version` body, ADC/service-account JWT); Foundry uses `/anthropic/v1/messages` with `x-api-key`.
- **Egress proxy body streaming** — plain-HTTP request/response bodies are forwarded in full instead of being silently truncated at 256 KiB with a rewritten `Content-Length`. Only the stored traffic capture remains bounded; truncated captures are explicitly annotated with `X-Pwnterm-Capture-Truncated`, `X-Pwnterm-Captured-Bytes`, and `X-Pwnterm-Original-Bytes`.
- **MCP lifecycle** — stdio connection lifetime, unexpected-exit detection, stale tool removal, in-flight RPC failure, reconnect/retry, and process-group teardown are fixed.
- **Background agent lifecycle** — fixed the `ToolUseId` race via registry update, removed dangerous tools (`goal_met`, `TaskKill`, `add_task_scope`) from the sub-agent allowlist, ensured a single terminal notification for kills, and corrected killed `TaskGet` status.

### Documentation

- [README.md](README.md) and [README.zh-CN.md](README.zh-CN.md): added Security, License, and Contributing sections with links to the new policy files.
- Added [SECURITY.md](SECURITY.md) (private vulnerability reporting, supported versions, scope, safe harbor, operator guidance) and [CONTRIBUTING.md](CONTRIBUTING.md) (development setup, tests, PR flow, security constraints, commit style).
- Added `.github/ISSUE_TEMPLATE/` (bug report, feature request, security-contact links) and `.github/pull_request_template.md`.

### Upgrade notes

- In the default permission mode, writes/edits, `WebFetch`, mutating or unannotated MCP tools, `TaskKill`, `goal_met`, scope/proxy/permission/runtime changes, and unknown tools now prompt. Non-interactive runs that relied on implicit allow should add explicit permission rules or `--yes` (hard shell-safety denials still apply).
- `scope: ["*"]` no longer authorizes loopback, RFC1918, or cloud-metadata targets; add explicit includes and `allow_private_ips` where required.
- MCP servers that exit unexpectedly now surface as failed connections and may be retried once; restart the session if a server cannot be reconnected.
- Scripts that check only stdout for print/JSON failures should also check the exit status (non-zero on errors, `130` on interrupt).
- Traffic captures remain capped at 256 KiB per body; evidence viewers now show truncation markers for bounded captures.
- Homebrew formula and npm package metadata now declare the MIT license; the formula is still generated by `scripts/render-brew-formula.sh`.
