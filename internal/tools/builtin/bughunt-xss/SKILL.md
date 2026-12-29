---
name: bughunt-xss
description: Reflected/stored/DOM XSS.
triggers: xss, cross-site scripting, cross site scripting, 跨站脚本, 跨站脚本攻击, reflected xss, stored xss, dom xss, 反射型 xss, 存储型 xss, html injection, html 注入, script injection, content injection
priority: 9
license: MIT
version: 1.0.0
provenance: original PwnTerm playbook; not copied from third-party skill packs
---

# Cross-Site Scripting (XSS) — Original PwnTerm playbook

Original PwnTerm playbook, MIT-licensed, v1.0.0. Use only inside an authorized engagement with recorded scope and RoE. Applies to reflected, stored and DOM-based XSS in web pages, API-rendered HTML, rich text and client-side sinks. Use harmless marker payloads and another identity/context to prove execution; never target real users or steal cookies.

## Trigger signals
- Operator asks for XSS, cross-site scripting, reflected/stored/DOM XSS or HTML injection.
- Operator asks for XSS / cross-site scripting / reflected, stored or DOM XSS / HTML injection.
- User-controlled input is rendered in HTML, attribute, script, URL or DOM sink contexts, or a stored field is shown to another identity.
- A rich-text/markdown/profile field accepts markup and is viewed by a different role; a DOM source feeds a client-side sink.
- A plain page with no user-controlled rendering path is not enough to activate the playbook.

## Preconditions
Confirm the page, input and execution context are in recorded scope; use a seeded test account/record and another test identity to view stored content.\n- Prefer headless browser evidence or an operator-approved browser session; do not use real user sessions or production PII.\n- Check CSP, output encoding and content-type expectations; record the baseline rendering first.\n- Do not test destructive script actions or credential theft.

## Steps
1. Find reflection/storage sinks from HTML forms, query parameters, JSON fields rendered into HTML, markdown/rich-text, profile bios, comments and DOM sinks (`innerHTML`, `document.write`, `eval`, URL/hash readers).
2. Record a benign unique marker (for example `xss-marker-<random>`) in the input and locate its rendered context: raw HTML, attribute, quoted/unquoted attribute, script block, URL, CSS or text.
3. Use a minimal harmless payload for that exact context (for example `<b id=xss-marker>marker</b>` for HTML; an attribute-breaking marker for attributes) and check whether it is interpreted vs escaped.
4. For stored XSS, submit with the allowed test identity and view as a second test role; use a screenshot/snapshot or bounded DOM check and record the traffic/evidence IDs for submission and viewing.
5. For DOM XSS, trace untrusted sources (`location`, `hash`, `postMessage`, `document.referrer`) to sinks using the browser snapshot/console; do not rely only on server HTML.
6. Run a negative control with an encoded/benign variant in the same context; confirm the payload is not merely reflected but actually executes or is rendered as active markup.
7. Check adjacent contexts (different parameter, JSON response rendered by SPA, rich-text preview) and list untested variants. On WAF/block signals, keep the rate low and try authorized one-variable WAF-aware bypass (waf-bypass.md). Run the triage gate before `report_finding`.
8. Keep the finding candidate unless a deterministic oracle or operator verification confirms execution; never paste a real victim cookie or PII.

## Request / payload patterns (minimal, non-destructive)
- Benign marker: `xss-marker-<random>`; if it appears unchanged, inspect the exact context before choosing a payload.
- HTML context: `<b id="xss-marker-<random>">marker</b>`; attribute-breaking marker only for the observed attribute; URL context uses an encoded harmless probe first.
- Stored path: submit the marker via the allowed test identity, then load the page as a second test identity and compare before/after snapshots.
- DOM path: `#<marker>`, `?q=<marker>` and a benign `postMessage` probe; inspect the sink in the browser console/DOM, not just response HTML.
- Keep payloads minimal and non-destructive; no cookie theft, no real-user data, no external callbacks unless the operator explicitly authorises an in-scope canary.
- Use the browser `snapshot`, `console` and bounded DOM output as evidence, plus `trf_...` traffic IDs for submission and viewing.

## Negative control
- An encoded reflection (`&lt;b&gt;`, escaped quotes, JSON string-escaped HTML) is not XSS; verify the exact context and rendering.
- A marker in a text/plain response, CSRF-safe static page, or a client-side transformation that does not reach an executable sink is not XSS.
- A soft-200 SPA that returns the same shell for every path is not proof; compare the rendered DOM and console.
- A payload that only executes in the tester's own browser with self-supplied input (self-XSS) is not a cross-user vulnerability; demonstrate the stored/second-identity path or label it clearly.
- CSP blocking execution, Trusted Types, sanitizer stripping or framework auto-escaping are controls; record them rather than calling a bypass.
- Rule out stale cached HTML and browser extension/session interference by repeating with a clean test identity.

## Common false positives
- Escaped or encoded output that appears as text; inspect DOM, not raw HTML.
- JSON/API field returned but never rendered into a browser context; mark as informational, not XSS.
- Self-XSS in a profile field only visible to the same user without a second identity.
- `<script>` stripped but a harmless `<b>` marker renders; a formatting tag is not script execution.
- Content-Type `text/plain`, download responses, or non-HTML templates.
- CSP report-only or WAF blocking; a blocked attempt is not a finding.

## Evidence required
- Real `trf_...` traffic IDs or `evd_...` evidence IDs for the submission, the rendering/viewing step and the negative control; never fabricate IDs.
- Screenshot/snapshot or bounded DOM fragment showing the marker executed in the target page, plus the exact context (HTML/attribute/script/URL).
- Role matrix: submitter, viewer, and alternative/unauth identity expectations; stored XSS needs the second-identity view.
- Payload, encoding, CSP/security headers and browser console/snapshot evidence; mark candidate until an oracle/operator confirms execution.
- Redact cookies, tokens, PII and any unrelated page content.

## Mapping
- CWE-79 (Improper Neutralization of Input During Web Page Generation, XSS); secondary CWE-80, CWE-83, CWE-87.
- OWASP Top 10 2021 A03 Injection; OWASP WSTG CLIENT / XSS tests.
- MITRE ATT&CK: T1059.007 Scripting (JavaScript); T1190 Exploit Public-Facing Application; T1078 where authenticated.
- Bugcrowd VRT: Cross-Site Scripting (XSS) > reflected/stored/DOM (confirm current VRT); CVSS 3.1 example: `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` for reflected; adjust for stored/privileged impact.
- CVSS 3.1: score actual execution/impact, not merely a reflected marker.

## Reporting
- `report_finding`: title (`Stored/Reflected/DOM XSS in <field> at <endpoint>`), severity, target/url, category, confidence, description (sink + context + why escaping is insufficient), impact, reproduction (numbered steps with `trf_...` ids and browser snapshot), request/response redacted snippets, remediation (context-aware output encoding, sanitizer allowlist, CSP/Trusted Types, HttpOnly/SameSite cookies, render-as-text where possible), cvss, evidence_ids.
- State verified vs candidate explicitly and list untested contexts; never include real victim cookies/PII.
- Include a minimal harmless proof; do not include weaponised payloads or cookie theft.

## Hard rules
- Stay inside recorded scope/RoE; no out-of-scope targets, no scanning, no brute force, no testing against real users or their sessions.
- GET/HEAD/OPTIONS first; stored submissions only with a disposable test record/identity and operator approval; no destructive script actions.
- Never fabricate status codes, evidence IDs, responses or roles; evidence must be reproducible from stored traffic/browser snapshots.
- Redact secrets/PII/cookies/tokens; on WAF/rate-limit keep the rate low and try authorized one-variable WAF-aware bypass (waf-bypass.md) before recording a dead-end.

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
