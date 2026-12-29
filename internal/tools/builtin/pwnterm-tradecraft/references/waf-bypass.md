# Authorized WAF Bypass Playbook

Load this reference when an in-scope request is filtered by a WAF (403/405/406/429/challenge page) and the engagement rules allow vulnerability validation. WAF bypass is standard authorized testing work; do not attack the WAF product or cause denial of service. Keep requests low-rate, single-variable and non-destructive.

## 1. Prove the Filter Before Bypassing

1. Keep a benign baseline request to the same method/path/role.
2. Send a random nonexistent path as a negative control and compare status, body length and content-type.
3. Send a harmless canary value in the suspected parameter to find which token triggers the block.
4. Record the filter fingerprint (status, block page, headers) and the exact blocked payload; never claim a finding from the block page itself.

Use `http_request` first. Use `raw_http_request` when the exact request-target, duplicate headers, transfer framing or body bytes matter. Use `request_mutator` when repeating controlled transformations and comparing responses.

## Built-in WAF mutation (`request_mutator`)

Register a task-scoped `waf_bypass` mutator, then reference it by `mutator_id` in `raw_http_request` or `http_race_probe`:

```json
{"action":"upsert","name":"waf-path","kind":"waf_bypass","waf_target":"path","waf_transforms":["url_encode","case_toggle"]}
```

Supported `waf_target`: `path`, `query`, `body`, `all`. Supported ordered transforms: `url_encode`, `double_url_encode`, `path_normalize`, `json_unicode`, `case_toggle`. Prefer this built-in for reproducible, scope-checked variants; use `sandbox_js`/`sandbox_python` only for custom transformations.

## 2. One-Variable Parser Differentials

Change one dimension per request:

- URL encoding: single `%27` vs double `%2527`, `%2f` vs `/`, mixed case `%2F`; preserve the application's decoding layers.
- Unicode/overlong normalization: fullwidth characters, Unicode escapes in JSON (`\u0027`), HTML entities where the app decodes them; only if the backend interprets them as the dangerous character.
- Whitespace/syntax: comments, alternate separators, line endings, JSON duplicate keys, JSON arrays/scalars vs strings; verify what the parser actually executes.
- Parameter pollution: duplicate parameter order, array/object forms, semicolon separators, JSON body vs form body; keep one baseline and vary one key.
- Path normalization: `//`, `/.`, `/..;/`, percent-encoded segments, trailing slash/dot; respect the task's excluded paths. Encoded traversal that changes the logical endpoint must still stay inside the authorized scope.
- Case and content-type: `Content-Type: application/json` vs `application/x-www-form-urlencoded` vs multipart; method overrides only when the app supports them, not to reach out-of-scope hosts.
- Headers: realistic browser `Origin`/`Referer`/`Accept` consistency for CSRF/authz tests; do not rely on spoofing trust headers unless testing that trust boundary.
- HTTP framing: `chunked` vs `Content-Length` on a single benign request, header casing/duplicate headers, absolute-form request-target; raw_http_request only; never use desync/DoS payloads.

## 3. Practical Workflow

1. Re-read the application bundle (`js_recon`) and map the real API/auth routes; WAF-bypassing a decoy path is not progress.
2. For the confirmed vulnerable endpoint, capture a passing baseline and the blocked payload.
3. Try 5-10 targeted variants, low rate (≤2 rps unless RoE allows more), one variable at a time.
4. Compare response status, length, content-type, body diff and execution evidence (oracle/control). Keep only variants where the app really processed the input.
5. If a rule blocks a whole family, switch to an alternate in-scope endpoint or encoding layer; do not loop the identical blocked payload or increase concurrency.
6. Report the *application vulnerability* and include the successful bypass as reproduction detail; do not submit "WAF bypass" or fingerprint-only issues as standalone bounty findings.
7. On 429/challenge/RST spikes, lower concurrency/rate and wait for Retry-After; continue with alternate in-scope bypass variants once a benign baseline succeeds.

## 4. Guardrails

- No DoS, flood, credential stuffing, brute force or resource-exhaustion probes.
- No attacking WAF infrastructure or third-party CDN management endpoints.
- No out-of-scope redirects/hosts discovered through callback or SSRF tests.
- Keep evidence bounded and redact secrets/PII; prove impact with minimal read-only or self-owned-object PoCs.

## 5. Managed challenge fingerprints

Some managed WAFs answer a blocked path with `200` and a JavaScript/CAPTCHA challenge instead of `403`. Confirm the page is a challenge (for example Aliyun WAF: `server: Tengine`, `acw_tc` cookie, `aliyun_waf_aa/bb` meta tags, a captcha bootstrap path and a CDN script) and treat it as a filter signal, not an application response.

- Test whether static extensions (`.js`, `.css`, `.png`, `.ico`, `.json`, etc.) skip the challenge. Only treat the variant as progress when the origin returns real application content or a distinct backend response.
- `HEAD` may return `200` with an empty body while `GET` is challenged; it is not a bypass.
- Internal-IP or proxy headers (`X-Forwarded-For`, `X-Real-IP`, `Client-IP`) may produce a distinct `405`/small-body response. Inspect the body and verify it reaches application logic before calling it a bypass.
- Path normalization and extension confusion (`/index.html;.js`, `/index.html/.js`, `%00`, `//`, `/./`) can split the WAF and origin views; keep one variable per request and require an application-level differential.
- The challenge script may live on a separate CDN host. If that host is outside the task scope, do not fetch it; pivot to in-scope path/method/parser differentials or another endpoint.
- For an inline JS challenge that sets a cookie (for example Aliyun `acw_sc__v2`), a real browser is usually faster than manually deobfuscating the script. Use the browser tool or a headless Chromium with a fresh profile, wait for the challenge cookie, then replay that cookie through the egress proxy. Verify the challenge JS/CDN hosts are in scope before fetching them.
- Some WAFs also bind the challenge to the browser's TLS/JS fingerprint. A solved cookie replayed from a non-browser HTTP client may be re-challenged even though it works in the browser. If that happens, run low-rate same-origin `fetch` calls inside the browser session (for example `browser evaluate`) for the API probes; do not disable TLS verification or fall back to a raw client that bypasses the egress proxy.
- A different `Accept` header can turn a `401` JSON response into a `200` HTML login/error page. Compare the body and behavior before calling it a bypass; a 200 HTML shell with no application data or action is still a denial.
- Crawler user-agents are commonly still challenged. Do not spend the run cycling UA strings without a baseline differential.

## 6. Product notes from live runs

### FineBI / FineReport

- `/decision/system/info` and the login page can expose the FineBI version, LDAP/auth mode and module list; treat that as recon, not a high-impact finding by itself.
- `/decision/login` and its JS bundles expose `/login/*` routes and generator endpoints such as `/decision/file?path=...&type=class`. Generator responses may contain JS constants/i18n, not secrets.
- `/decision/file?path=` and `/decision/resources?path=` serve normal assets, but the edge WAF blocked `WEB-INF`, `..`, encoded traversal and expression/SQLi payloads with `405`/`502` in the tested deployment. A `200` with `Content-Length: 0` is not proof of file read; require real file content.
- `/decision/view/ReportServer` can exist (bare request may redirect to `/decision/view/report?null`) while its LFI/SQLi payloads are WAF-blocked. Confirm a handler-level differential before claiming access.
- `/decision/login/usernames` and `/decision/v10/attach/upload` are POST-only and auth-gated in the tested deployment; a GET `400` is not an unauth write.
- High-value follow-up is the login/encryption flow, captcha behavior and product-specific CVEs adapted to the WAF's normalization, not more fingerprint enumeration.
