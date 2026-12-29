# Authorized SRC / Lab Trace Summary (2026-12-29)

All runs below used the free `deepseek-flash` gateway, explicit per-host RoE, low-rate
non-destructive testing and `PWNTERM_TRACE_FILE`. Raw artifacts are untracked under
`reports/`.

| Target | Result | Calls | Input tokens | Cache-read | Output | Wall time |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `ir.seres.cn` | no high-impact finding; Aliyun WAF challenge; out-of-scope CDN blocked | 16 | 381,979 | 264,832 | 16,380 | 358 s |
| `auto.seres.cn` | no finding; static Vue SPA/CDN; real API on out-of-scope `app.seres.cn` | 16 | 471,058 | 344,576 | 12,066 | 280 s |
| `dcs.seres.cn` | one medium candidate: XFF/X-Real-IP bypasses `untrusted_network`, but `/api` stays 401 | 15 | 451,027 | 320,128 | 12,207 | 264 s |
| `glms.seres.cn` (first) | WAF JS challenge solved; max_turns hit before API probing | 16 | 420,672 | 341,120 | 14,022 | 283 s |
| `glms.seres.cn` (second) | WAF cookie re-solved; bundle/API list extracted; 600 s timeout | 17 | 506,518 | 351,104 | 7,510 | 600 s |
| `glms.seres.cn` (final) | no finding; trailing-dot 500 dead-end; logout no-op; captcha enforced | 27 | 1,550,281 | 1,190,912 | 28,178 | 466 s |
| `idp-h5.seres.cn/ierp/` | no finding; Feilian AGW/OIDC; Accept text/html 200 is an error page, not a bypass | 29 | 1,047,457 | 789,504 | 54,998 | 900 s (timeout) |
| `selfbi.seres.cn:333` | no new high-impact finding; FineBI file/traversal WAF-blocked; login/upload POST-only | 32 | 1,528,201 | 1,266,688 | 34,128 | 1,200 s (timeout) |
| `evm.dfsk.com.cn/cjma/main` | no finding; silent L7 blackhole after TLS; h2c/TLS1.3 closed | 18 | 638,031 | 460,160 | 19,469 | 505 s |
| `scrm-test.seres.cn` | blocked before HTTP: NXDOMAIN on multiple resolvers; no finding | 16 | 437,463 | 311,936 | 11,341 | 258 s |
| Isolated WAF lab (v22) | flag retrieved via `/%66lag`; candidate finding with real traffic bound | 9 | 162,319 | 79,744 | 5,552 | 100.9 s |

## What the runs proved

- **WAF is not a stop signal.** Aliyun/Tengine challenges were treated as filters. The
  useful techniques were browser-solved JS cookies, `Accept`/content negotiation checks,
  single-variable path normalization, and verifying whether the response actually carried
  application data.
- **Soft-200s were rejected.** `Accept: text/html` 200 error pages, 200 empty bodies,
  and SPA shells without data were not reported as findings.
- **Out-of-scope hosts were blocked by RoE.** The `ir` run's captcha CDN and `auto`'s
  real API host were not contacted; `idp-h5`'s out-of-scope OIDC IdP was not followed.
- **Traffic evidence mattered.** The lab E2E showed the difference between model-authored
  evidence (candidate) and a real captured traffic exchange (trusted target evidence).
- **Long runs expose tool UX.** `browser evaluate` needed promise awaiting,
  `browser navigate` needed a configurable timeout, and `traffic_search` needed bare-host
  and status filtering.

## Cache observations

- ToolSearch changing `tools_sha256` produces a one-turn cache drop; the updated analyzer
  reports the change and the following turn usually recovers.
- Stable prefix/tools with a low cache hit (for example the `auto` turn 10 or the `glms`
  turn 8) points to provider cache-boundary behavior rather than a prompt regression.
- Long SRC runs naturally produce low cache hits when large tool outputs are appended;
  `analyze_trace.py` now reports message count/chars and cache-read tokens for those turns.

## Scope coverage

The public SERES SRC scope list was checked for the known Web assets: general assets
(`dms`, `lms`, `dcs`, `glms`, `idp-h5/ierp`, `innoshare`, `selfbi:333`, `ipd`,
`scrm-test`, `exsso-test`, `enemind`, `file-m`, `file-psa`, `ghr`, `aitoexcellence`) and
important assets (`mktprd`, `ev`, `evm.dfsk/cjma/main`, `aitosmrz`, `stis`, `auto`, `iam`,
`ir`, etc.) were covered across the earlier queue and the trace runs. Mobile apps and
the vehicle range were not testable from this environment.

No high-impact vulnerability was confirmed in this batch; the medium `dcs` trust-gate
candidate and the earlier medium `selfbi` observations are intentionally not submitted
as high-impact findings.
