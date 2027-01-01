---
name: bughunt-open-redirect
description: Open redirect & URL reflection sinks.
triggers: open redirect, open-redirect, 开放重定向, 开放跳转, 任意跳转, 任意url跳转, 任意 url 跳转, url 跳转, url跳转, 外链跳转, 跳转漏洞, 重定向漏洞, url 重定向, url重定向, url 反射, url反射, url reflection, redirect_uri, redirect uri, redirect_url, redirect url, redirect bypass, redirect 参数, redirect参数, oauth redirect, oauth callback, oauth state, oauth 回调, oauth 跳转, oidc, openid connect, single sign-on, single sign on, sso callback, sso 回调, sso redirect, sso 跳转, sso proxy, sso login, sso 登录, 单点登录回调, 单点登录跳转, state 参数, state参数, state parameter, state param, refresh_info, refresh_url, refresh 页面跳转, refresh页面跳转, 刷新页面跳转, refresh 跳转, refresh redirect, refresh page redirect, meta refresh, meta-refresh, returnurl, return_url, return url, return_to, returnto, next parameter, next param, next 参数, next参数, next url, next_url, next redirect, next 跳转, navigation sink
priority: 13
license: MIT
version: 1.0.0
provenance: original PwnTerm playbook; not copied from third-party skill packs
---

# Open redirect — URL reflection & navigation sinks playbook

Original PwnTerm playbook, MIT-licensed, v1.0.0. Use only inside an authorized engagement with recorded scope and RoE. Covers client-controlled URLs that end up as navigation targets in Location headers, meta refresh, HTML/JS/JSON error pages and SSO/OIDC state — automatic 3xx/JS navigation and click-to-refresh/link injection alike. Server-side URL fetch is SSRF; cross-tenant object access is BOLA.

Trace lesson (itsms): a plaintext marker sent through callback/state parameters returned the same 200 error page every time and was nearly reported as "no reflection". The real sink was an unsigned Base64-JSON `state` whose `access_url` field became `refresh_info.url` in `window.errorPageData`; re-encoding the same structure with an attacker URL and comparing benign/no-parameter controls exposed it. One earlier attempt had already built the Base64 payload but was cut off by time pressure before sending it. Decode structured state before judging reflection, and run the decisive structured probe before wide sweeps eat the budget.

## Trigger signals
- Operator asks for open redirect / 开放重定向, arbitrary redirect/跳转, redirect_uri/OAuth/OIDC/SSO callback or state handling, returnUrl/next/refresh sink testing, or URL reflection.
- Observed: login/logout/SSO/OAuth/OIDC callbacks, error/refresh/proxy pages; params `state`, `redirect_uri`, `returnUrl`, `next`, `code`, `access_url`, `url`, `target`, `continue`; values that look Base64/Base64URL/URL-encoded/JSON/JWT-like; JS/JSON config fields such as `refresh_info.url`, `window.location`, `meta http-equiv=refresh`.
- Trace lesson above: a constant 200 error page or soft-200 shell after a plaintext marker is not a negative result; structured or unsigned state can decode server/client-side and reappear in a navigation field.
- Not the right playbook for generic redirect middleware/HTTP-client follow-redirect refactors, Next.js callback routes, React state, webhook callback URL signature work, or plain server-side URL fetching unless navigation-target testing is requested.

## Preconditions
- Confirm exact host/path/params are in scope/RoE. Keep third-party IdP/attacker hosts out of bounds: do not send probes to them or follow redirects to them; use a reserved-domain marker (`https://attacker.invalid/r-<nonce>`) or approved canary host as the attacker URL string, plus a same-host benign control.
- Register identities (`upsert_identity`) for unauth/authenticated roles; note whether the callback is auth-exempt. Keep `http_request` `follow_redirects` false (default) so the raw 3xx Location stays visible; `raw_http_request` helps with unusual headers/cookies and `traffic_search` reads captured bodies/bundles.
- Prepare offline decode/encode helpers (local Bash/Python is fine) for Base64/Base64URL/URL/JSON/JWT-like/nested encodings; generate a unique per-test nonce and keep the payload structure otherwise identical.
- Map the consumer of the reflected value early: inline script, JS bundle, meta tag or server Location. That tells you whether you are proving automatic navigation or a clickable refresh/link sink.
- Time budget: decode + three-sample control first; broad encoding/sink sweeps after the decisive differential is recorded.

## Steps
1. Map navigation surfaces: login/logout/SSO/OAuth/OIDC callbacks, error/refresh/proxy pages, redirect endpoints and their params from JS bundles, OpenAPI, `traffic_search`, `js_recon`, `sync_recon`; list candidate sinks (Location, meta refresh, `window.location`/`location.href`/`replace`/`assign`, `refresh_info.url`, iframe src, form action, anchor/button href/onclick).
2. Baseline and decode: record the untouched request/response with `http_request` (`trf_...`); decode every structured value (`state`, `redirect_uri`, `returnUrl`, `next`, `code`, cookies) through Base64/Base64URL/URL/JSON/JWT-like and nested layers; note URL-like fields (`access_url`, `url`, `redirect`, `next`, `return`, `target`, `host`, `origin`) and how the page consumes them.
3. Three-sample control: (a) parameter absent or original untouched value, (b) benign control — original value or same-structure payload with an in-scope/same-host URL, (c) attacker payload — same structure and field order with only the target field set to the cross-origin marker URL, re-encoded with the same codec. Compare raw Location/meta/body/JSON sink values; add an unknown-param or wrong-field sample if useful.
4. Explore encodings and locations one variable at a time: query, path, JSON/form body, header and cookie inputs; Base64/Base64URL (padded/unpadded), URL-encoded, double-encoded, JSON string/unicode escapes, JWT-like segments, nested Base64, hex; schemes `https://`, protocol-relative `//host`, backslash/userinfo variants, relative/`../` paths, custom app schemes, `javascript:` and `data:` as strings in the target response; include GET/POST and method-override/HEAD variants where the route behaves differently.
5. Classify the sink and its trigger: automatic 3xx `Location`; `meta http-equiv="refresh"`; JS that runs on load (`window.location`, `replace`, `assign`, setTimeout); JSON/config embedded in HTML (`window.errorPageData.refresh_info.url`) consumed by a script; clickable anchor/button/onclick refresh; iframe src/form action/return link. Read the inline script or bundle statically to see whether navigation is automatic or requires a click; use the browser on the in-scope page only when it adds evidence, and record the user-interaction requirement.
6. Prove the relationship and bypasses: attacker sink value tracks the attacker payload and differs from both controls (not static/cache/soft-200); marker host is cross-origin; then test allowlist/validation edges — host suffix (`trusted.example.attacker.invalid`), userinfo (`https://trusted.example@attacker.invalid/`), protocol-relative, backslash, percent/unicode/double encoding, mixed-case scheme, path normalization, redirect chains.
7. Check identity/flow dimensions: replay as `unauth` and available roles with `traffic_replay_matrix`; note whether the callback is auth-exempt and whether the sink appears before or after auth/code exchange; test whether `state` is signed/verified, whether attacker `redirect_uri`/`returnUrl`/`next` survives validation, and whether `code`/tokens can leak to the attacker origin. Fill in the Role matrix.
8. Record the candidate early: bind the three samples with `record_evidence traffic_id=trf_...` (capture with `raw_http_request` when needed), then `report_finding` with evidence, quote/control details and honest automatic-vs-click classification. If the deterministic `open-redirect` oracle is available, try it on the recorded finding (`url`=attack URL, `control_url`=benign same scheme/host/path URL or omit to strip query/fragment, `marker`=attacker-controlled target string — cross-origin URL preferred, also accepts same-host/relative/javascript:/data:/protocol-relative markers, `finding_id`, any HTTP method with optional body) to attempt candidate→confirmed — it observes target responses only and never dials the marker.
9. Keep going after the first result: test other sinks/params/encodings and chain impact (credential/token/code exfiltration, OAuth/OIDC account takeover, phishing under the trusted origin, markup injection to XSS, redirect chains into server-side behavior) with control comparisons; if the oracle is unavailable or returns insufficient, continue with deterministic non-oracle evidence (raw differential replays, script consumer analysis, operator review) and keep the finding candidate with the exact unverified gap stated.

## Request / payload patterns (minimal, non-destructive)
- Base64 JSON state (itsms pattern): baseline `state=eyJhY2Nlc3NfdXJsIjoiaHR0cHM6Ly90YXJnZXQuZXhhbXBsZS5jb206NDQzIn0=` decodes to `{"access_url":"https://target.example.com:443"}`; craft `{"access_url":"https://attacker.invalid/r-<nonce>"}`, re-encode with Base64 and Base64URL (with/without padding), send `GET /callback?code=test&state=<payload>` with the same other fields.
- Structured params: `redirect_uri`, `returnUrl`, `return_url`, `next`, `continue`, `redirect`, `url`, `target`, `access_url`, `refresh_info.url`, `callback`; try raw, URL-encoded, Base64/Base64URL, JSON-wrapped, JWT-like, and nested (Base64 inside JSON inside Base64).
- Sink examples: `Location: https://attacker.invalid/r-<nonce>`; `<meta http-equiv="refresh" content="0;url=https://attacker.invalid/r-<nonce>">`; `window.location.href = ...`; `{"refresh_info":{"url":"https://attacker.invalid/r-<nonce>"}}`; `<a href=...>`/onclick refresh; `<iframe src=...>`; `<form action=...>`.
- Validation-bypass candidates: `https://trusted.example.attacker.invalid/`, `https://trusted.example@attacker.invalid/`, `//attacker.invalid/r`, `/\attacker.invalid/r`, `https:%2f%2fattacker.invalid/r`, `/%2f%2fattacker.invalid`, `javascript:...`, `data:text/html,...`, relative `../..//attacker.invalid`.
- Body/header/cookie variants: JSON `{"returnUrl":"https://attacker.invalid/r-<nonce>"}`, form `returnUrl=...`, `Referer`/`X-Forwarded-Host`/`X-Original-URL`/host-override headers, `return_to` cookie; vary one at a time. Custom app schemes (`intent://`, `myapp://`, observed `active_info` handlers), `mailto:` and `file:` are follow-on impact strings, not cross-origin HTTP proof.
- Oracle attempt (when available): `run_oracle {"oracle":"open-redirect","url":"https://target.example/callback?code=test&state=<attack>","control_url":"https://target.example/callback?code=test&state=<benign>","marker":"https://attacker.invalid/r-<nonce>","finding_id":"fnd_...","method":"GET"}`; record the finding URL as the endpoint path so the oracle URL matches (query may vary).

## Negative control
- Three samples side by side: no parameter, benign original/same-structure URL, attacker URL. The sink value stays fixed or same-origin for the first two and changes only for the attacker payload; a unique nonce per test rules out cache/static content.
- Extra controls: unknown parameter name, malformed/unsigned state, unrelated endpoint that does not consume the value, and a random nonexistent path. A marker in a response that never changes the sink is not a positive; a constant 200 error page/soft-200 shell is compared by body/hash and sink field, not status alone.
- Rule out caching/CDN by unique query/nonce and checking `Vary`/`Cache-Control`; rule out WAF block pages and normal fixed IdP/login redirects.
- For clickable sinks, compare the rendered href/onclick and the script consumer; a value only escaped into plain text is a different finding class than one assigned to `location.href`.

## Common false positives
- Plain body echo outside navigation context (error message, debug JSON, search echo) — reflection is not a navigation sink unless a consumer uses it as a target.
- Static soft-200 error page or SPA shell: identical body/length in no-param and attacker samples; the raw marker may appear in a cache or unrelated field.
- Server-side allowlist that rewrites to same-origin/relative path, or a client-side route guard that strips the host before navigation; inspect the effective sink after normalization.
- Encoded/HTML-escaped value inside plain text: could be an XSS/encoding issue, but not an open redirect; check whether the page or script decodes and assigns it.
- Fixed IdP authorize/login redirect or normal `redirect_uri` echo in an OAuth authorize URL — only the target's own target-selection handling counts; the external IdP is out of scope.
- Post-auth-only sink: an unauth error page may reflect state that is never used for navigation after a successful login; map the victim flow and prerequisites.
- 3xx to the same host/login/same-origin path is normal; the cross-origin host needs to be attacker-controlled.
- WAF 405/block page or timeout is not evidence that the app rejected the payload; record it as a blocker and try a benign HTTPS marker or another route.
- Clickable refresh/link injection without automatic navigation: real unsafe URL reflection but not an automatic redirect; severity/interaction must say so.

## Evidence required
- Real `trf_...`/`evd_...` IDs for no-param, benign and attacker samples; exact request path/param/method/role; decoded structure and re-encoded payload; unique marker/nonce.
- Minimal response excerpt showing the sink location (Location header name, meta tag, JSON path such as `window.errorPageData.refresh_info.url`, HTML/JS anchor) and the consumer script/onclick snippet proving automatic vs click-triggered navigation.
- Negative control and soft-200/static/cache rule-out; attacker-controlled marker (cross-origin host preferred for open redirect; same-host/relative/javascript/data markers still prove the sink is input-driven — state the exploitability boundary); benign control stays same-origin/expected.
- Role matrix: role × endpoint/param → status, sink value and whether auth-exempt; note signed/unsigned state and any post-auth gate.
- Impact chain: automatic 3xx/meta/JS vs click path, user interaction, token/code/PII exposure, phishing/account-takeover prerequisites; redacted secrets/cookies/tokens.

## Mapping
- CWE-601 URL Redirection to Untrusted Site (Open Redirect); CWE-20 Improper Input Validation; CWE-116 Improper Encoding or Escaping of Output; CWE-79 Improper Neutralization of Input During Web Page Generation (XSS) when markup/script breaks out of the sink; CWE-345 Insufficient Verification of Data Authenticity when unsigned OAuth/OIDC state controls a redirect.
- OWASP Top 10 2021 A01 Broken Access Control, A03 Injection for markup/script breakout, A05 Security Misconfiguration for redirect allowlists, A07 Identification and Authentication Failures when the SSO/OAuth flow is weakened; OWASP API Security Top 10 2023 API2 Broken Authentication and API8 Security Misconfiguration; OWASP WSTG client-side URL redirect / unvalidated redirects testing.
- MITRE ATT&CK: T1190 Exploit Public-Facing Application; T1204.001 User Execution: Malicious Link; T1566.002 Phishing: Spearphishing Link; T1078 Valid Accounts when the sink needs an authenticated session.
- Bugcrowd VRT: Unvalidated Redirects and Forwards > Open Redirect > GET-Based (P4), POST-Based/Header-Based/Flash-Based (P5); chained OAuth/OIDC token or code theft / account takeover maps to Server Security Misconfiguration > OAuth Misconfiguration > Account Takeover (P2). Confirm the current VRT.
- CVSS 3.1: click-only URL reflection/open redirect `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N` (or `S:C` when the target origin's trust delivers external content); automatic 3xx/meta/JS navigation, token/code leak or account takeover raises C/I/S accordingly; score proven capability and user interaction, not the label.

## Reporting
- `report_finding`: title (`Open redirect: <param/state field> in <endpoint> controls <sink> to <attacker origin>`), severity, target/url (endpoint path), category, confidence, description (encoded structure, unsigned/validated state, sink consumer), impact, reproduction (no-param → benign → attacker samples with `trf_...`/`evd_...`, decoded payload and raw sink), remediation (server-side allowlist of relative paths/known hosts, validate after decoding and redirects, sign/bind OAuth state/nonce, reject external `access_url`/`returnUrl`/`redirect_uri`, render navigation targets server-controlled, defense-in-depth for clickable sinks), cvss_vector, evidence_ids, claim_type (`misconfig`; `injection` if markup/script executes), verbatim `quote` from the bound sink excerpt, `control_request`/`control_evidence_ids` for the benign/no-param samples, and `counterevidence` for soft-200/static/allowlist rule-outs.
- Record candidate first; try the `open-redirect` oracle when available to attempt confirmed. If it is unavailable, unsupported or returns insufficient, keep the candidate and state the exact gap; continue with deterministic differential evidence, consumer-code analysis or operator review and deepen exploitability/impact chains instead of stopping at the first reflection.
- Distinguish automatic navigation from clickable refresh/link injection everywhere; state verified vs candidate and list untested sinks/encodings/roles.

## Hard rules
- Stay inside authorized scope/RoE; low-noise, non-destructive probes; GET/HEAD first and use POST/body/header variants only when the sink needs them; keep the rate low and prefer one-variable differentials over brute force.
- Do not send probes to or follow redirects into third-party IdP/attacker hosts; use reserved-domain/canary markers and observe only the target's responses. Do not exfiltrate real tokens/PII to test hosts.
- Never fabricate statuses, responses, payload results, oracle verdicts or evidence IDs; redact tokens, cookies, PII and secrets and cite `trf_...`/`evd_...` IDs.
- Preserve the key experiments when time is tight: decode + structured three-sample control + candidate/evidence record before broad sweeps; a WAF block or time box is a reason to record a blocker, not to conclude "no reflection".

## Triage & evidence-hygiene gate (apply before any report_finding)
Answer all seven; any "no" keeps the finding as candidate or drops it:
1. Asset — is the exact host, path and parameter in recorded scope and inside RoE exclusions/rate limits?
2. Role — which recorded identity role and tenant sent the request, and which role should have been allowed or denied?
3. Claim — what exact boundary is crossed (object owner, admin-only function, unauthenticated file, server-side fetch)?
4. Observed diff — which real `trf_...` traffic/evidence ID shows protected data or a privileged action actually crossing the boundary, compared with the baseline?
5. Negative control — which control rules out soft-200, cache, public-by-design, own-object, stale/own token or missing auth?
6. Repro — would a second replay of the same recorded requests reproduce the diff (GET/HEAD/OPTIONS only; writes need approval and a disposable object)?
7. Scope & hygiene — is it in scope, non-destructive, minimal proof, with secrets/PII/cookies/tokens redacted and status honest (verified only with deterministic oracle/operator confirmation; never fabricated IDs, statuses or responses)?
Hygiene: cite traffic/evidence IDs instead of pasting raw cookies, Authorization headers, tokens, passwords or PII; keep raw data in the store; stop and record the stop on out-of-scope; on WAF/rate-limit, keep the rate low and try authorized one-variable WAF-aware bypass (waf-bypass.md) before recording a dead-end.
