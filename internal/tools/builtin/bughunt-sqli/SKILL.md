---
name: bughunt-sqli
description: SQLi boolean/time/error.
triggers: sqli, sql injection, sql 注入, sql注入, blind sql, blind sql injection, time-based sql, time based sql, boolean-based sql, error-based sql, union select, sql 注入测试, sql注入漏洞, sqli bypass
priority: 10
license: MIT
version: 1.0.0
provenance: original PwnTerm playbook; not copied from third-party skill packs
---

# SQL Injection — Original PwnTerm playbook

Original PwnTerm playbook, MIT-licensed, v1.0.0. Use only inside an authorized engagement with recorded scope and RoE. Applies to query parameters, JSON fields, sort/order/filter arguments, headers and any server-side SQL sink. Prefer boolean/time differential proofs over data extraction; never dump real user data.

## Trigger signals
- Operator asks for SQL injection, SQLi, blind/time-based/error-based SQL testing.
- Operator asks for SQLi / SQL injection / blind/time-based/error-based SQL testing.
- Observed user-controlled input reaches a query-like parameter: `q=`, `id=`, `sort=`, `filter=`, `where=`, JSON `{"search":...}`, or a header used by a backend query.
- The response changes with boolean, timing or structured error differences; a normal page alone is not evidence.
- Do not activate for a generic web review with no query-like input or SQL intent.

## Preconditions
Confirm the exact parameter and HTTP method are in scope; prefer a GET/read-only endpoint and a seeded test record.\n- Check `exclude_scope`, RoE rate limits and WAF/block signals before probing.\n- Register a baseline identity with `upsert_identity` if the route needs auth; do not paste raw tokens into notes.\n- Record the baseline response shape, length, status and timing. Avoid production datasets and do not attempt writes or file writes through SQL.

## Steps
1. Map candidate sinks from OpenAPI, JS bundles, `traffic_search` and `sync_recon`: query/body parameters, `sort`/`order`/`filter`, numeric IDs and headers used by server-side queries.
2. Send one clean baseline request and save the `trf_...` id, status, length, body shape and response time. Repeat to measure normal timing variance.
3. Probe with read-only boolean pairs (`1=1` vs `1=2`, or `' AND 1=1--` vs `' AND 1=2--` only where the quote context is known). Compare status, length, JSON shape and stable fields, not just 200.
4. Use a bounded time-based check only if boolean signals are inconclusive: compare baseline and a known delay (for example 2s) across repeated runs; allow for server jitter and verify with a second equivalent expression.
5. Try one error-based diagnostic only to confirm DBMS family (syntax error strings vs generic 500). Do not use `UNION SELECT` to extract real rows unless the operator explicitly asks and data is synthetic; never use `INTO OUTFILE`, stacked writes or destructive statements.
6. Vary one dimension at a time: parameter position, quote/context, numeric vs string, URL encoding and case. On 429/WAF/block signals, keep the rate low, try authorized one-variable WAF-aware bypass (waf-bypass.md), then record the dead-end only if the bypass variants fail.
7. Save the minimal positive and negative traffic/evidence; if confirming with an oracle, bind the exact finding URL and evidence. Run the triage gate before `report_finding`.
8. Mark candidate unless a deterministic oracle or operator verification confirms the finding; state which probes were inconclusive.

## Request / payload patterns (minimal, non-destructive)
- Boolean baseline/compare: `q=widget` vs `q=widget' OR '1'='1` vs `q=widget' OR '1'='2` (only with the observed quote context).
- Numeric context: `id=1001` vs `id=1001 AND 1=1` vs `id=1001 AND 1=2` (bounded; no extraction).
- Order/sort: `sort=name` vs `sort=name,(SELECT 1)` only after a safe baseline proves the parameter is SQL-backed; prefer boolean/time pair.
- Time-based control: baseline vs an expression causing a fixed 2s delay; repeat once to rule out latency noise.
- Error fingerprint: one malformed quote to distinguish DBMS family from a generic 500, then stop. Avoid `UNION`, stacked queries, file writes and data dumps.
- Keep request bodies minimal and synthetic; use only seeded test rows and never real user data.

## Negative control
- A soft-200 SPA or catch-all API returning the same shell for every input is not SQLi: compare canonical body hashes and stable fields.
- `1=1` and `1=2` must differ in a stable, repeatable way; timing alone must exceed measured baseline jitter on repeated runs and a second equivalent payload.
- A generic 500 or WAF block page is not evidence; check whether an equivalent benign input also errors.
- Rule out caching, retries and load-balancer timing: use a unique harmless query value and compare repeated baselines.
- If the parameter is not actually used by a SQL query (client-side filter, search suggestion index, static cache), stop and mark the hypothesis as an unverified candidate.

## Common false positives
- Soft-200 SPA / catch-all responses that always return the same HTML or JSON shell.
- Reflection or client-side filtering only; no server-side query difference.
- Error pages caused by malformed input or missing auth rather than SQL evaluation.
- Time differences from network jitter, cold starts, retries or rate limiting; measure a control first.
- Parameter appears in the URL but is ignored by the backend.
- WAF/block responses that look like errors; not proof of an injectable sink.

## Evidence required
- Real `trf_...` traffic IDs (or `evd_...` evidence IDs) for the baseline, the positive pair and the negative control; never invent IDs or responses.
- Exact parameter, request line, status, length, stable field diff and repeated timing values; include the minimal payload only.
- Role matrix: record which identity role(s) sent baseline/positive/negative requests (and the expected auth level); unauth vs authenticated rows must be labelled.
- DBMS-family hint and probe count; list probes not run and any WAF/rate-limit backoff and bypass attempts.
- If using an oracle, bind the verified URL and receipt; otherwise the finding stays candidate.

## Mapping
- CWE-89 (SQL Injection); secondary CWE-20 (Improper Input Validation), CWE-564 (SQL Injection: Hibernate).
- OWASP Top 10 2021 A03 Injection; OWASP WSTG INPVAL / SQL injection tests.
- MITRE ATT&CK: T1190 Exploit Public-Facing Application; T1078 Valid Accounts where authenticated.
- Bugcrowd VRT: Injection > SQL Injection (confirm the current VRT); CVSS 3.1 example for a read-only boolean leak: `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`; adjust for actual read/write impact.
- CVSS 3.1: score the proven impact only; do not assume data exfiltration from a boolean-only signal.

## Reporting
- `report_finding`: title (`SQL injection in <parameter> at <endpoint> (blind/boolean/error-based)`), severity, target/url, category, confidence, description (sink + observed differential), impact, reproduction (minimal baseline and payload steps with `trf_...` ids), request/response redacted snippets, remediation (parameterized queries/prepared statements, allowlist sort/filter, least-privilege DB user, no verbose SQL errors), cvss, evidence_ids.
- State verified vs candidate explicitly, list probes not run and negative controls; never paste raw secrets, full row dumps or PII.
- Include only the minimum data needed to prove the query difference; prefer boolean/timing evidence over row extraction.

## Hard rules
- Stay inside recorded scope/RoE; no out-of-scope targets, no scanning, no brute force or large payload dictionaries.
- GET/HEAD/OPTIONS first; do not write via SQL, do not run stacked queries, `INTO OUTFILE`, `DROP`/`SLEEP` bombs or data extraction beyond synthetic proof.
- Never fabricate status codes, evidence IDs, responses or roles; evidence must be reproducible from stored traffic.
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
