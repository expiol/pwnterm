---
name: bughunt-ssrf
description: SSRF URL-fetch & internal reach.
triggers: ssrf, server-side request forgery, server side request forgery, 服务端请求伪造, 服务器端请求伪造, url fetch, url preview, url 抓取, 抓取 url, 远程图片, 云元数据, 169.254.169.254, metadata endpoint, 内网探测, 内网请求, 任意 url 请求, 任意url请求, fetch url
priority: 11
license: MIT
version: 1.0.0
provenance: original PwnTerm playbook; not copied from third-party skill packs
---

# SSRF — server-side URL fetch playbook

Original PwnTerm playbook, MIT-licensed, v1.0.0. Use only inside an authorized engagement with recorded scope and RoE. Covers server-side URL fetches, not client-side navigation or open redirects (report those separately).

## Trigger signals
- Operator asks for SSRF / server-side request forgery, internal service reachability, URL-fetch testing or cloud-metadata checks.
- Observed URL-like inputs: `url`, `uri`, `link`, `image_url`, `avatar`, `feed`, `webhook`, `callback`, `redirect`, `next`, `proxy`, `fetch`, `import`, `preview`, `screenshot`, `pdf`, `openapi` import.
- Observed server-side fetch behavior: webhook delivery, URL previews, image/PDF/screenshot renderers, feed readers, remote importers.
- Do not activate on ordinary reverse-proxy/redirect routing questions without a server-side fetch sink.

## Preconditions
- Confirm target and any callback/listener host are in recorded scope/RoE; keep to GET/HEAD, minimal probes.
- Register the acting identity with `upsert_identity`; note whether the sink is unauthenticated or needs a low-privilege role.
- Prepare an in-scope OOB listener/canary (`listener_open` or your own authorized callback service) and prove it is reachable independently before relying on "no hit" as evidence.
- Agree on the proof level with the operator: response diff vs OOB hit vs internal canary. Do not retrieve or use real cloud credentials. Stop at reachability proof and redact any token encountered.

## Steps
1. Map URL-fetch sinks from OpenAPI, JS bundles, `traffic_search` (e.g. `url=`), `sync_recon` and forms: importers, previews, webhooks, avatar/image fetch, PDF/screenshot generation, RSS/feed, URL proxy.
2. Baseline: supply a benign in-scope URL (e.g. the app's own public asset) and record the response, timing and `trf_...` traffic ID.
3. Negative control: supply a malformed URL or an in-scope listener URL that should not be fetched; confirm no OOB hit. Prove the listener reachable independently so a missing hit is meaningful.
4. Test one internal target at a time: `http://127.0.0.1/`, `http://localhost:<port>/`, `http://[::1]/`, an in-scope internal host. Use only ports with a reason; no range scanning. Compare response/diff and OOB hits.
5. Metadata/canary: use only a known test metadata endpoint or controlled internal canary to confirm server-side fetch. Do not exfiltrate real credentials; redact any token and stop at proof of reachability.
6. If needed, test redirect and encoding bypass variants one at a time: controlled 302 to an internal URL; `http://2130706433/`, `http://0x7f000001/`, `http://[::ffff:127.0.0.1]/`. Keep the count small and document each attempt.
7. Check protocol handlers (`file://`, `gopher://`, `dict://`, `ftp://`) only where relevant and approved; do not pivot beyond scope or attack internal services.
8. Record the role × sink matrix, evidence IDs, negative controls; run the triage gate before `report_finding`.

## Request / payload patterns (minimal, non-destructive)
- `{"url":"http://127.0.0.1:<in-scope-port>/"}`, `{"image_url":"http://<controlled-listener>/<unique-token>"}`.
- Query: `?url=http://...`, `?fetch=...`, `?callback=...`, `?webhook=...`, `?image=...`.
- Redirect: `http://<controlled-listener>/r?to=http://127.0.0.1/...` where the listener returns a 302.
- Encoding variants only in scope: decimal/hex/octal IPs, IPv6-mapped addresses.
- Protocol probes: read only a harmless canary file; no `gopher://` attacks on internal services, no `POST` to internal admin APIs without approval.

## Negative control
- A URL the app should reject (malformed scheme, or an in-scope listener token that was never requested) must not produce an OOB hit.
- The listener must be proven reachable independently; a missing OOB hit is not evidence without that.
- A benign URL must be fetched successfully, proving the sink works.
- OOB hits must come from the target server, not your own probe/browser/crawler — use unique per-test tokens and compare timestamps/source.
- For soft-200 previews, compare body/status for unique-token URLs; a generic 200 error page is not fetch proof.

## Common false positives
- The app echoes/normalizes the URL without fetching it; its own API 200 is not SSRF.
- DNS-only OOB or a URL-preview crawler is weak/low impact — label it separately.
- The hit comes from your browser, a bot or a third-party crawler, not the target server.
- The URL is fetched client-side (browser JS), not server-side.
- An allowlist blocks the fetch but the app still returns 200 with error text.
- An app redirect to the URL is open redirect, not SSRF.
- By-design internal fetch (app calls its own API) without a boundary violation.

## Evidence required
- Real `trf_...` traffic IDs (and `evd_...` evidence IDs if recorded) for baseline, positive and negative control; OOB listener evidence IDs/logs with unique token, timestamp and source.
- Exact request with parameter location and role alias, redacted.
- For internal reachability: response status/body diff vs control, or an OOB hit proving server-side fetch — never just "the app returned 200".
- Minimal proof (metadata banner/header or agreed canary); no full credentials; redact tokens.
- Role matrix: which role can reach the sink; whether unauthenticated.
- Explicit list of targets/ports/protocols not tested.

## Mapping
- CWE-918 Server-Side Request Forgery (SSRF).
- OWASP Top 10 2021 A10 Server-Side Request Forgery (SSRF); OWASP API Security Top 10 2023 API7 SSRF, API8 Security Misconfiguration for metadata exposure.
- MITRE ATT&CK: T1190 Exploit Public-Facing Application; T1552.005 Cloud Instance Metadata API; T1046 Network Service Discovery.
- Bugcrowd VRT: Server Security Misconfiguration > Server-Side Request Forgery (SSRF) > Internal Secrets Exposure (P2), Internal Data Exposure (P3), Internal Port Service Scan (P3), Internal Port Scan Only (P4), External - Low impact (P5). Confirm the current VRT.
- CVSS 3.1: external-only callback is low; internal data/metadata exposure raises C/I and may change scope (`S:C`). Score actual reachability and impact.

## Reporting
- `report_finding`: title (`SSRF: <param> in <endpoint> lets <role> make the server fetch <internal target>`), severity, target/url, category, confidence, description, impact, reproduction with `trf_...`/listener evidence IDs, minimal redacted request/response, remediation (destination allowlist and scheme allowlist, block link-local/metadata IPs and validate after redirects/DNS resolution, disable unused schemes, egress allowlist, timeouts/size limits, auth on sinks), cvss, evidence_ids.
- State verified vs candidate; distinguish external-only from internal impact; list targets not tested.

## Hard rules
- Stay inside recorded scope/RoE; no brute force, internal port scanning, enumeration or out-of-scope pivots; GET-first, minimal probes.
- No destructive internal requests, no `gopher://`/`file://` abuse beyond a harmless canary, no retrieval or use of real cloud credentials or sensitive internal data.
- On WAF/rate-limit, keep the rate low and try authorized one-variable WAF-aware bypass (waf-bypass.md); never fabricate OOB hits, statuses, content or evidence IDs.
- Redact tokens, cookies, PII and secrets; reference evidence IDs instead.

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
