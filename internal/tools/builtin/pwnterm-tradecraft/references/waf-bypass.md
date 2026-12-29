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
