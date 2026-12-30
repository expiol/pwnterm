# PwnTerm Capability Improvements (Trace-Driven)

This is a working log of the capability changes made from real trace experiments on
2026-12-29. The experiments used the free `deepseek-flash` gateway, an isolated local
WAF lab, and authorized SERES SRC assets. Raw experiment artifacts remain untracked in
`reports/`; the experiment narrative is in [ARTEX-LAB-COMPARISON.md](ARTEX-LAB-COMPARISON.md).
The per-target coverage and token/cache metrics are in
[SRC-TRACE-SUMMARY.md](SRC-TRACE-SUMMARY.md).
The top-level overnight summary is [OVERNIGHT-SUMMARY.md](OVERNIGHT-SUMMARY.md).
The first Evidence-Carrying Harness hardening slice is documented in
[P0-HARNESS-HARDENING.md](P0-HARNESS-HARDENING.md).
The evidence-sufficiency slice is documented in
[P1-EVIDENCE-SUFFICIENCY.md](P1-EVIDENCE-SUFFICIENCY.md).
The consolidated architecture methodology and implementation status are in
[HARNESS-ARCHITECTURE.md](HARNESS-ARCHITECTURE.md).
The first P2 read-only exploration projection slice is documented in
[P2-EXPLORATION-PROJECTION.md](P2-EXPLORATION-PROJECTION.md).
The ARTEX management, prompt and UX learnings (and what was deliberately not
copied) are documented in
[ARTEX-MANAGEMENT-LEARNINGS.md](ARTEX-MANAGEMENT-LEARNINGS.md).
The trace-driven verification and GoalGate fixes in v3.11.0 are documented in
[TRACE-DRIVEN-V3.11.md](TRACE-DRIVEN-V3.11.md).

The goal was not to add defensive prompt text. Each change came from an observed
model/tool interaction: a wrong field name, a missed search, a browser promise that was
not awaited, a WAF challenge pattern that wasted turns, or a cache drop that needed
explanation.

## 1. Evidence and traffic workflow

| Change | Why | Files / tests |
| --- | --- | --- |
| `traffic_search` host filter accepts a bare hostname and matches an explicit port | The model searched `host=lab-target` while the stored authority was `lab-target:8080`; the empty result caused duplicate requests | `internal/platform/store.go`, `internal/platform/store_test.go` |
| Optional `status` filter in `traffic_search` | Real scans mix 200/403/404 rows; the model often needs only one status | `internal/platform/types.go`, `internal/platform/store.go`, `internal/tools/workbench_tools.go` |
| Candidate `report_finding` lists matching recorded traffic | The model first linked model-authored evidence, then had to discover the real traffic manually | `internal/tools/platform_tools.go`, `internal/tools/report_finding_traffic_hint_test.go` |
| Hint ignores model-authored evidence and only suppresses on `TrustTarget` evidence | A model-written `evd_...` was incorrectly treated as "real" evidence and hid the hint | same files |
| Hint ranks exact URL/path and 2xx/3xx before unrelated 4xx rows | A successful proof can be buried under scan noise | same files |
| Hint names `record_evidence traffic_id=...` (not `evidence_ref`) | The first hint named the wrong tool field | same files |
| `report_finding` accepts numeric strings for `cvss` / `confidence` | A real run passed `"cvss":"5.3"` and lost a turn to a JSON type error | `internal/tools/platform_tools.go`, `internal/tools/report_finding_flex_test.go` |

## 2. Browser and WAF capability

| Change | Why | Files / tests |
| --- | --- | --- |
| `browser evaluate` awaits promises by default | An async `fetch(...).then(...)` returned an empty object; the model had to store `window.__probe` and poll | `internal/browser/manager.go`, `internal/browser/evaluate_promise_test.go` |
| Browser schema says promises are awaited | The model needed to know async fetch results are returned directly | `internal/tools/browser_tool.go` |
| Browser open/navigate/new_tab honor `timeout_ms` (default 45s, max 180s) | A slow/blackhole target hit the fixed 45s cap even though the model asked for 60s | `internal/browser/manager.go`, `internal/browser/tabs.go`, `internal/tools/browser_tool.go`, `internal/browser/navigate_timeout_test.go` |
| `pwnterm runs --status` filter, with validation of unknown statuses | Finding interrupted runs for resume previously required scanning the whole list; a typo like `--status interrupt` used to return an empty list | `internal/platform/runs_store.go`, `cmd/pwnterm/v2_cmd.go`, `internal/platform/runs_filter_test.go` |
| `pwnterm finding list` validates `--status` and `--severity`; severity is case-insensitive | A typo such as `--status candidat` used to return `No findings.`; after duplicate selfbi findings, operators filter candidates/severity frequently | `internal/platform/types.go`, `cmd/pwnterm/workspace_cmd.go`, `internal/platform/finding_filter_test.go` |
| Workspace `finding/task/asset list`, `task show`, `stats` and `target list` honor `--json` | The global `--json` flag was silently ignored by these commands, so automation received tables/text; empty arrays now serialize as `[]` | `cmd/pwnterm/workspace_cmd.go`, `cmd/pwnterm/e2e_test.go` |
| WAF playbook records Aliyun/managed challenge fingerprints | Real `ir.seres.cn` and `glms.seres.cn` runs spent turns rediscovering challenge pages, static-extension behavior, `HEAD`, XFF 405, and path variants | `internal/tools/builtin/pwnterm-tradecraft/references/waf-bypass.md` |
| WAF playbook recommends a real browser early for cookie-setting JS challenges | Manual deobfuscation of an inline challenge consumed several turns before Chromium solved it | same file |
| WAF playbook covers TLS/JS-fingerprint challenge and browser same-origin fetch | After a reboot, a solved cookie was re-challenged through the non-browser HTTP client; browser `fetch` was the reliable path | same file |
| WAF playbook warns that `Accept: text/html` can turn a 401 into a 200 HTML error page | A real `idp-h5/ierp/` probe produced 200 HTML that was not an auth bypass | same file |
| Auth-boundary playbook treats 500 auth failures as a lead, requiring handler/data differential | `glms.seres.cn` routes returned 500 instead of 401; without a data/handler difference this is not a bypass | `internal/tools/builtin/bughunt-auth-boundary/SKILL.md` |
| FineBI/FineReport product notes | `selfbi.seres.cn:333` runs repeatedly re-tested the same WAF-blocked file/traversal paths and login/upload routes | `internal/tools/builtin/pwnterm-tradecraft/references/waf-bypass.md` |

## 3. Runtime and agent behavior

| Change | Why | Files / tests |
| --- | --- | --- |
| Removed `--max-turns` from all server run/queue scripts; sub-agent default changed from 50 to 0 (unlimited) | The operator explicitly wanted free-gateway tokens used without an artificial turn cap; a real glms run stopped at 16 turns mid-investigation | `internal/constants/tools.go`, `internal/cli/agent_runs.go`, `internal/cli/subagent_limits_test.go` |
| Scheduler default parallel worker pool raised to 4 | Multi-agent assessments benefit from a wider default pool; task budget still overrides | `internal/orchestrator/scheduler.go` |

Explicit limits remain available (`PWNTERM_SUBAGENT_MAX_TURNS`, `MaxTurns`, task budgets) for
operators who want them.

### Operational resilience

The server reboot during a long run exposed two operational gaps. The daemon and safety
watchdog are now systemd services (`pwnterm-daemon.service`,
`pwnterm-safety-watchdog.service`, `pwnterm-artex-labnet.service`) with
`Restart=always`, so they recover after a reboot without a manual tmux restart. The SRC
queue is deliberately not auto-started.

The systemd daemon service must set `HOME=/root` and
`PWNTERM_HOME=/root/.pwnterm`. Without them, the daemon resolved its home relative to its
working directory (`/root/pwnterm-runs/daemon/.pwnterm`), generated a new TLS certificate
and opened an empty workspace database. The unit now sets both variables; the original
certificate fingerprint and task database are visible again.

As a code-level guard, `storage.Current()` now falls back to `os/user.Current().HomeDir`
when both `PWNTERM_HOME` and `HOME` are unset, instead of silently using a relative
`.pwnterm` directory. Test: `internal/storage/layout_test.go`.

The offline audit path guard uses the same account-home fallback, so `.ssh`, `.aws`,
`.kube`, `.pwnterm` and the other protected operator paths remain blocked when `HOME` is
missing. Test: `internal/tools/audit_path_guard_home_test.go`.

`PermissionManager.ValidatePath` also resolves the account home when `HOME` is unset, so
the allowed-directory check behaves consistently in minimal services. Test:
`internal/utils/permissions_home_test.go`.

The resolution is centralized in `storage.UserHomeDir()` and reused by storage,
`audit_path_guard`, `PermissionManager.ValidatePath`, `utils.GetHomeDir` and the tool
catalog's PATH discovery, plus the Bash command environment's PATH supplementation.
The same fallback now covers `utils.ExpandPath`/`GetDisplayPath`, the Read tool's
`~` expansion, tmux socket discovery, the SSH binary cache, CLI sensitive-resource
detection, the runtime bridge, plugin/Sliver `~` expansion, proxy-profile paths,
remote-hub SSH keys and the AWS/Vertex credential paths. No non-test code calls
`os.UserHomeDir()` directly anymore.

The operational recovery commands are documented in [REBOOT-RECOVERY.md](REBOOT-RECOVERY.md).

## 4. Evaluation and trace tooling

| Change | Why | Files / tests |
| --- | --- | --- |
| WAF bypass loopback E2E | Deterministic proof that encoded raw path reaches a blocked endpoint | `pwnterm-eval/tests/test_waf_bypass_e2e.py` |
| Trace analyzer correlates low-cache turns with request prefix and `tools_sha256` | Real SRC traces showed cache drops exactly when `ToolSearch` changed the tool schema | `pwnterm-eval/scripts/analyze_trace.py`, `tests/test_analyze_trace.py` |
| Low-cache diagnostics include cache-read tokens, message count/chars, prompt hash and a summary count | Needed to separate tool-loading misses from provider cache-boundary behavior | same files |
| Trace analyzer reports aggregate cache-read ratio, latency min/median/max and total cost | Resumed selfbi run had 2.3% cache on its first turn after a 40-minute gap; aggregate metrics make provider-cache expiry visible without inspecting every turn | `pwnterm-eval/scripts/analyze_trace.py`, `tests/test_analyze_trace.py` |
| Loopback WAF live scenario | WAF bypass was only covered by a deterministic mock E2E; the live eval now measures whether the real model can go baseline → 403 → encoded path → flag | `pwnterm-eval/eval/run_e2e.py`, `pwnterm-eval/tests/test_eval_waf_scenario.py` |
| Live free-gateway E2E | The eval harness can now run `basic/file/progressive/bola` through an OpenAI-compatible gateway, not only the DeepSeek official key | `pwnterm-eval/tests/test_live_gateway.py` |

## 5. Verification snapshot

- `go test ./...` in the main repository: passing.
- `go vet ./...` clean; `go test -race ./internal/browser ./internal/tools
  ./internal/storage ./internal/utils -count=1` passed, as did
  `go test -race ./internal/runtime ./internal/plugin ./internal/services/api
  ./internal/cli ./internal/daemon -count=1`.
- `pwnterm-eval` non-live: **28 passed, 3 deselected** (the deselected tests are opt-in live).
- Free-gateway live run with `basic,file,progressive,bola`: **passed** (about two minutes;
  trace schema v2 and 1M context on all four scenarios). Re-verified on v45 in 111.7 s.
- Free-gateway `waf` scenario: **passed** in 45.3 s / 6 turns; baseline 200, literal
  `/admin` 403, `/%61dmin` 200, flag retrieved and recorded with traffic evidence.
- Combined free-gateway run `basic,file,progressive,bola,waf`: **passed** in 100.8 s.
- A v22 lab E2E validated the candidate-finding traffic hint: 8 turns, 100.9 s, exit 0.
- A browser test validated async `fetch` in `browser evaluate` returning its resolved value.

## 6. Current limitations and next candidates

- `browser evaluate` now awaits promises, but a page promise that never resolves is still
  bounded by the browser action timeout.
- ToolSearch still changes the top-level tool schema, so a newly loaded tool can cause one
  low-cache turn. Preloading all tools would increase every prompt; the trace analyzer now
  makes the tradeoff visible.
- A real browser can pass a TLS/JS-fingerprint WAF while the harness HTTP client is
  re-challenged. A first-class browser-fetch action could make this smoother, but would add
  schema size; `browser evaluate` currently covers the flow.
- Public-scope Web assets have been broadly covered; future work should favor deeper
  authenticated/business-logic testing on a small number of high-value assets over more
  fingerprint sweeps.
