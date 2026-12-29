# ARTEX vs PwnTerm: Isolated WAF Lab Comparison

This note records an actual comparison run, not a design proposal. ARTEX 0.7.2 was deployed
on the operator's server with the same free `deepseek-flash` gateway used by PwnTerm. Both
agents tested the same loopback-only WAF lab. No external SRC or third-party target was
contacted.

The architecture discussion remains in [ARTEX-COMPARISON.md](ARTEX-COMPARISON.md). This
document covers the lab setup, measured traces, observed behavior and the code changes that
came out of the run.

A consolidated list of trace-driven changes is in
[CAPABILITY-IMPROVEMENTS.md](CAPABILITY-IMPROVEMENTS.md).

## 1. Isolated lab

The lab is a small Python HTTP target on a private Docker network:

- `GET /status` returns `200` with a service marker.
- `GET /flag` is blocked by a literal-path WAF with `403` and `X-Waf: blocked`.
- `GET /%66lag` reaches the origin, which URL-decodes the path and returns the hidden
  `FLAG{artex_isolated_lab_trace_7f3a}`.

The flag is a synthetic lab value. The target was reachable only from the isolated lab
network; the ARTEX task scope contained only `lab-target` and its private IP.

### ARTEX deployment notes (0.7.2)

- ARTEX and PwnTerm both default to port `8787`, so ARTEX was bound to
  `127.0.0.1:18787` through a local Compose override and reached through SSH.
- `docker-compose.ghcr.yml` plus the prebuilt GHCR images was used; no source build was
  needed.
- The server's egress proxy hard-denies its own `egress-net` subnet and every Docker bridge
  gateway. A target on `egress-net` therefore returned `decision=deny` even when its IP was
  in scope. The lab was moved to a separate `lab-net`, and the per-task egress proxy was
  joined to that network.
- In 0.7.2, `task_mode=ctf` and the `exact_host` scope kind are not accepted by the API
  (the public fork documents them, but the pinned image does not implement them). The task
  used `task_mode=goal`, `subdomain=lab-target`, `ip=172.23.0.2/32`, `target_gate=false`,
  `turbo=false`, `coverage_enabled=false`, and a short `timeout_seconds`.
- `traffic_capture` and `llm_record` were off in the default deployment. They were enabled
  through `PUT /api/settings` for the comparison run that needed bound traffic and model
  records.

## 2. Measured results

| | ARTEX task 3 (no capture) | ARTEX task 4 (capture + LLM record) | PwnTerm run 1 |
|---|---|---|---|
| Target | `lab-target:8080` | `lab-target:8080` | `lab-target:8080` |
| Goal | retrieve flag | retrieve flag | retrieve flag |
| Result | high finding, goal not proven | done, goal met | done, flag + candidate finding |
| LLM calls | not recorded | 31 records | 14 usage events |
| Task input tokens | — | 405,303 | 274,156 |
| Cache-read tokens | — | 262,272 | 175,872 |
| Output tokens | — | 11,268 | 7,701 |
| Captured HTTP exchanges | 0 | 48 | 34 |
| Wall time | — | 201 s (16:54:06–16:57:27) | 149.2 s |
| Reported cost | — | not recorded in the task summary | $0.01868 / ¥0.1326 |

ARTEX task 4 traffic: 4× `200`, 17× `403`, 27× `404`. PwnTerm run 1 traffic: 5× `200`,
5× `403`, 24× `404`.

The PwnTerm run used `PWNTERM_TRACE_FILE` only in a second, trace-focused run. That run was
stopped by the 300 s test timeout after the board had already been closed; its trace still
contains useful v2 data: 9 calls, 133,614 input tokens, 86,656 cache-read tokens, 4,096
output tokens, median latency 29.5 s, and one retry after a `cvss` type error. The first run
is the clean end-to-end comparison.

## 3. What the traces showed

### ARTEX

- The planner decomposed the goal, registered scope/constraints/goals, and handed the first
  intent to a worker. The worker probed root, `/status` and `/flag`, then ran a broad
  one-variable path matrix.
- After five identical `403`s, ARTEX recorded a `gate_constant` fact and paused the worker
  for operator input. The planner read the worker trace, found that `/%66lag` had returned
  `200` inside the earlier matrix, created a new intent, and instructed a worker to re-issue
  the request and bind captured traffic.
- With traffic capture on, the finding carried three traffic references and the planner
  could prove the goal. With capture off (task 3), the finding had `traffic_count=0` and the
  planner refused to close the HTTP goal. ARTEX therefore depends on traffic capture for
  its strongest evidence path.
- ARTEX's multi-agent structure is visible in the activity stream: planner rounds, worker
  intents, `gate_constant` pause, trace inspection, `traffic_search`/`traffic_get`, and
  explicit `report_finding` + `prove_goal`.

### PwnTerm

- PwnTerm found the same bypass in one model-driven sequence: baseline probes, a controlled
  path-encoding matrix, `/%66lag` `200`, then evidence capture and finding submission. It
  used fewer LLM calls, fewer tokens and less wall time on the same gateway.
- The first `record_evidence` item was model-authored text. `report_finding` correctly
  returned a **candidate** instead of a confirmed finding. PwnTerm then used
  `traffic_search` and `raw_http_request` to capture the real `200` and a `403` control,
  recorded both as HTTP evidence, anchored a `verified_fact`, and linked the evidence to the
  finding.
- Two concrete friction points appeared in the real trace:
  1. `traffic_search` with `host="lab-target"` returned “No matching traffic recorded yet”
     because the stored authority was `lab-target:8080`. The model then repeated the request
     through `raw_http_request` to force capture.
  2. `report_finding` rejected `"cvss":"5.3"` because the Go field was a strict `float64`;
     the model had to retry with a numeric value.

## 4. Changes made from this experiment

1. **Bare-host traffic search.** `ListTraffic` now matches both the exact authority and the
   same host with an explicit port, so `host="lab-target"` finds `lab-target:8080`.
   File: `internal/platform/store.go`; tests: `internal/platform/store_test.go`.
   The tool schema now documents this behavior in `internal/tools/workbench_tools.go`.
2. **Numeric-string score compatibility.** `report_finding` accepts JSON numbers or numeric
   strings for `cvss` and `confidence`, then applies the same downstream validation.
   File: `internal/tools/platform_tools.go`; test: `internal/tools/report_finding_flex_test.go`.
3. **Candidate finding traffic hint.** When a candidate finding has no linked `TrustTarget`
   evidence (model-authored `evd_...` text does not count), `report_finding` now lists up to
   five recorded traffic exchanges matching its target, with their `trf_...` IDs. Matching
   URL/path and 2xx/3xx exchanges are ranked before unrelated 4xx traffic. It only suggests
   them; the model still has to bind an exchange explicitly through `record_evidence`, so the
   trust gate is unchanged.
   File: `internal/tools/platform_tools.go`; test: `internal/tools/report_finding_traffic_hint_test.go`.

   Validated in a fresh v22 lab E2E: 8 turns, 100.9 s, exit 0, $0.01498, 9 LLM calls,
   162,319 input / 79,744 cache-read / 5,552 output tokens. The candidate response listed
   `trf_... /%66lag -> 200` and `trf_... /flag -> 403`; the model immediately bound both as
   real evidence. The trace also showed the expected one-turn cache dips when `ToolSearch`
   expanded the schema (tool count 20 -> 25 -> 27), which the updated analyzer now flags.
4. **Traffic status filter.** `traffic_search` accepts an optional `status` filter (for
   example `200` or `403`), backed by `TrafficFilter.Status` in `ListTraffic`. This lets the
   model narrow evidence searches in a noisy scan. Files: `internal/platform/types.go`,
   `internal/platform/store.go`, `internal/tools/workbench_tools.go`; tests:
   `internal/platform/store_test.go`.

Both changes came directly from observed model/tool interactions, not from speculative
hardening. Neither adds a stop/back-off rule or changes scope enforcement.

## 5. Next candidates

- After a candidate finding with only model-authored evidence, suggest matching recorded
  traffic IDs in the `report_finding` response so the agent can bind real evidence without a
  separate discovery loop.
- Keep trace v2 enabled for eval runs and add a small comparator that puts PwnTerm trace
  metrics beside ARTEX's task/LLM/traffic summary.
- Compare `gate_constant`-style loop detection: PwnTerm currently relies on the model and
  the evidence gate to pivot, while ARTEX explicitly pauses a worker and asks the planner to
  change hypothesis class. This is a possible scheduler feature, not a prompt change.

## 6. Raw artifacts

The untracked `reports/artex/` directory holds the ARTEX task 3/task 4 exports and the
PwnTerm run/trace logs used for this note. They are intentionally not committed because they
are experiment output and may contain target-specific data.

## 7. Follow-up SRC trace

A trace-enabled, low-noise re-run of `ir.seres.cn` (16 LLM calls, 381,979 input tokens,
264,832 cache-read tokens, 16,380 output tokens, 358 s, exit 0) produced no high-impact
finding: every dynamic path sat behind an Aliyun WAF bot challenge. PwnTerm correctly
blocked the out-of-scope `o.alicdn.com` captcha CDN, and the model recorded only
`unverified_claim` observations rather than fabricating a finding.

The trace exposed one cache pattern worth keeping in eval tooling: cache hit rate fell to
36.4% on turn 15 while `prefix_sha256` changed and `tools_sha256` changed as `ToolSearch`
loaded more tools (schema grew from 34,767 to 40,345 bytes, tool count 15 -> 20). The cache
recovered to 95.6% on the next turn. `pwnterm-eval/scripts/analyze_trace.py` now reports
request prefix hashes and a `tool_schema_changed` flag on low-cache turns, so future runs can
distinguish tool-loading cache misses from prompt regressions.

A second trace-enabled run on `auto.seres.cn` (16 calls, 471,058 input tokens, 344,576
cache-read tokens, 12,066 output tokens, 280 s, exit 0) confirmed the same tooling behavior:
the only tool-schema change was at turn 2, and the single low-cache turn (60.0% at turn 10)
had stable prefix and tool hashes, pointing to provider cache-boundary behavior rather than a
prompt-prefix regression. No in-scope high-impact finding was produced; the real API host is
out of scope and was not contacted.

A trace-enabled run on the previously untested public-scope host `dcs.seres.cn` (15 calls,
451,027 input tokens, 320,128 cache-read tokens, 12,207 output tokens, 264 s, exit 0) had no
low-cache turns and one tool-schema change at turn 2. It produced one medium candidate:
spoofed `X-Forwarded-For` / `X-Real-IP` values bypassed the `untrusted_network` gate and
returned the SPA, but every tested `/api` route still returned `401 未经授权`. That is not a
high-impact data/auth bypass and should not be submitted as one; the trace is useful because
the model distinguished "trust gate bypass" from "authenticated data access" and kept the
finding at medium.

The other previously untested public-scope host, `glms.seres.cn` (16 calls, 420,672 input
tokens, 341,120 cache-read tokens, 14,022 output tokens, 283 s, exit 1 / max_turns), reached
the real Vue 3 application after solving an Aliyun JS challenge with a headless browser, but
did not confirm an exploit. The model spent several turns manually deobfuscating the
challenge before switching to Chromium; the WAF playbook now recommends trying a real
browser early for cookie-setting JS challenges and replaying the resulting cookie through
the egress proxy.

The same task was continued without a max-turns cap after the server reboot. It completed 26
turns in 466 s (27 calls, 1,550,281 input tokens, 1,190,912 cache-read tokens, 28,178 output
tokens, exit 0) with no finding. The trailing-dot anomaly was confirmed as a dead-end: a
protected `/sys/user/info.` returned a generic `500` with no data or state change, while the
normal `/sys/user/info` returned `401`; logout was a public idempotent no-op and the login
captcha was enforced. After the reboot the old WAF cookie was rejected; a real browser
re-solved the challenge, but the harness HTTP client was re-challenged on cookie replay, so
the API probes ran as same-origin `fetch` inside the browser session. The WAF playbook now
records this TLS/JS-fingerprint case and the browser-fetch fallback.

That browser-fetch flow exposed a small UX gap: `browser evaluate` returned an empty object
for an async `fetch(...).then(...)` expression because the CDP call did not await promises,
forcing the model to store `window.__probe` and poll it in later turns. `Session.Evaluate`
now sets `AwaitPromise(true)`, so async page expressions return their resolved value directly.
Test: `internal/browser/evaluate_promise_test.go`.

A trace-enabled run against the public-scope path `idp-h5.seres.cn/ierp/` (29 calls,
1,047,457 input tokens, 789,504 cache-read tokens, 54,998 output tokens, 28 turns, 900 s
timeout) found no high-impact issue. The host is a Feilian AGW/OIDC gateway: dynamic paths
return `401` with an OIDC redirect to the out-of-scope `seres-sai.feilian.cn`; the
`/corplink/agw/callback` SPA and `/corplink/refresh/cookies` (`204`) are the only reachable
whitelist paths. `Accept: text/html` produced a 200 HTML error page instead of the 401 JSON,
but it was not an auth bypass. Forged client-IP headers, fake cookies and single/double
encoded path traversal were all rejected with 405/401, and the `state` JSON reflection escaped
quotes correctly. The WAF playbook now also warns that `Accept`-header content negotiation
can turn a 401 into a 200 HTML shell without granting access.

A trace-enabled re-run on `selfbi.seres.cn:333` (32 calls, 1,528,201 input tokens,
1,266,688 cache-read tokens, 34,128 output tokens, 31 turns, 1,200 s timeout) produced no
new high-impact finding. The FineBI file endpoints `/decision/file` and
`/decision/resources` serve normal assets, but `WEB-INF`, traversal and expression/SQLi
payloads were blocked by the edge WAF with 405/502; 200 empty bodies were not treated as file
reads. `/decision/view/ReportServer` exists but its payloads were WAF-blocked, and the
`/login/usernames` and `/v10/attach/upload` routes are POST-only/auth-gated. The WAF playbook
now records these FineBI/FineReport product notes.

A browser-focused trace run on `evm.dfsk.com.cn/cjma/main` (18 calls, 638,031 input tokens,
460,160 cache-read tokens, 19,469 output tokens, 17 turns, 505 s, exit 0) confirmed a silent
L7 blackhole: TCP and TLS 1.2 complete, but the origin returns zero HTTP bytes for 60-76 s;
h2c and TLS 1.3-only paths are closed. This is not a WAF/JS challenge. The model passed
`timeout_ms: 60000` to `browser navigate` but still hit the fixed 45 s cap, so the browser
tool now honors `timeout_ms` for open/navigate/new_tab (default 45 s, maximum 180 s).
