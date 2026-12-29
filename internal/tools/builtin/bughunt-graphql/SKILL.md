---
name: bughunt-graphql
description: GraphQL introspection & authz.
triggers: graphql, graph ql, graphql introspection, introspection query, graphql batching, graphql alias, graphql 注入, graphql 越权, graphql 查询, graphql api, gql
priority: 6
license: MIT
version: 1.0.0
provenance: original PwnTerm playbook; not copied from third-party skill packs
---

# GraphQL Authorization & Query Abuse — Original PwnTerm playbook

Original PwnTerm playbook, MIT-licensed, v1.0.0. Use only inside an authorized engagement with recorded scope and RoE. Applies to GraphQL endpoints, Apollo/Yoga/gqlgen services and BFF gateways. Focus on resolver-level authorization, batching/alias amplification, introspection exposure and bounded query-cost abuse; use read-only queries first.

## Trigger signals
- Operator asks for GraphQL testing, introspection, batching/alias abuse, GraphQL authorization or GraphQL injection.
- Operator asks for GraphQL / introspection / aliases or batching abuse / GraphQL authorization or injection.
- A `/graphql` (or `/api/graphql`) endpoint, GraphQL schema, Apollo client or `gql` query appears in traffic or JS.
- Resolver-level authorization, field-level exposure, multi-tenant objects or `node(id:)`/relay IDs are present.
- Generic REST-only review with no GraphQL signal should not activate this playbook.

## Preconditions
Confirm the `/graphql` endpoint, operation types and identities are in scope.\n- Use test accounts and seeded objects; do not enumerate all IDs or delete/mutate real data.\n- Capture a baseline query and response with `trf_...` id; record role/tenant expectations.\n- Agree a small query-cost/rate budget before batching or depth tests; on WAF/429 keep the rate low and try authorized one-variable WAF-aware bypass (waf-bypass.md).

## Steps
1. Send a minimal introspection query (or use an operator-provided schema) to map types, fields, arguments, mutations and auth hints; if introspection is disabled, use the schema/JS/OpenAPI and record that path.
2. Baseline: issue a small read-only query for your own object as role A and as role B/unauth; record status, errors, data shape, and the `trf_...` id.
3. Test field/resolver authorization: same query with a low-privilege token requesting admin-only fields, and with a second-tenant object id; compare returned fields/data rather than HTTP 200.
4. Test aliases/batching: one request with 2–5 aliases for the same low-impact field (not hundreds), and observe whether per-operation auth/rate limits are enforced; keep volume bounded.
5. Test query cost/depth with a small bounded nested query (e.g. depth 3–5) and one fragment/recursive attempt; stop before stress or denial-of-service territory.
6. Check GraphQL-specific access control: `node(id:)`, `viewer`, field-level vs type-level auth, mutation authorization, and whether errors leak stack traces or other tenants' data.
7. Check injection surfaces in arguments (search/filter/order) with read-only boolean/time pairs and GraphQL variable boundaries; avoid data dumps.
8. Run negative controls (invalid field, missing auth, wrong tenant, malformed query) and the triage gate; record untested mutations/batching limits. Mark candidate until oracle/operator confirms.

## Request / payload patterns (minimal, non-destructive)
- Minimal introspection: `{ __schema { queryType { name } } }` or a bounded type query; do not dump the full schema into the report.
- Alias probe: 2–5 aliases of your own read field in one request, e.g. `a: order(id: 1001) { id total } b: order(id: 1001) { id total }`; never hundreds.
- Field auth: `{ viewer { id email role } adminUsers { id email } }` with low-privilege and unauth tokens; compare data/errors, not only status.
- Cross-tenant: same `order(id: 1002)` or `node(id:)` with your test identity vs the owner baseline; use seeded IDs only.
- Cost: a depth-3/4 nested query using your own object; a single bounded recursive fragment; stop before stress.
- Injection: `search(term:"x\'")`, `filter`/`orderBy` boolean pairs, variables vs inline literals; read-only and minimal.
- Mutations only with operator approval on disposable test data; record the mutation name, variables and before/after state.

## Negative control
- HTTP 200 with `errors` and no protected data is not a finding; compare returned fields and data.
- A soft-200 GraphQL error envelope for every invalid query is a control; check a valid baseline first.
- Introspection enabled on a public schema is informational unless the schema exposes sensitive/admin-only fields; label accordingly.
- Alias/batching only proves amplification when a control query shows per-operation enforcement; a single 200 is not enough.
- A low-privilege role may legitimately read its own object; use another tenant/object for the positive.
- Rate-limit/WAF blocks are controls; repeat cleanly before claiming a bypass.

## Common false positives
- Introspection enabled but no sensitive fields or auth bypass; informational at most.
- HTTP 200 + errors treated as success; inspect `data` and protected fields.
- Field visible in schema but resolver returns null/forbidden for the token.
- Alias/batching test with hundreds of queries causing only noise; not a validated finding.
- GraphQL endpoint only proxies to a REST backend that already enforces authz; test the backend object too.
- Schema/type leakage that is public-by-design; do not call it sensitive exposure without data.
- Already-valid own-account query; no cross-role or cross-tenant boundary.

## Evidence required
- Real `trf_...` traffic IDs or `evd_...` evidence IDs for baseline, positive query and negative control; never fabricate IDs.
- Exact query/operation name and variables (redacted), status, `errors`, and the protected field/data diff.
- Role matrix: query role × object owner/tenant → expected vs observed; include unauth/admin expectations.
- Cost evidence: bounded alias/depth count, observed response/time and rate-limit controls; never run unbounded stress.
- Mark candidate until a deterministic oracle/operator confirms; list untested mutations, fields and batching limits.

## Mapping
- CWE-200 (Exposure of Sensitive Information); CWE-862 (Missing Authorization); CWE-863 (Incorrect Authorization); CWE-400 (Uncontrolled Resource Consumption) for cost/depth.
- OWASP API Security Top 10 2023 API1 BOLA / API3 BOPLA / API5 BFLA; OWASP GraphQL cheat sheet.
- MITRE ATT&CK: T1190 Exploit Public-Facing Application; T1078 Valid Accounts; T1499 Endpoint Denial of Service only for bounded cost proof.
- Bugcrowd VRT: Broken Access Control; Information Disclosure; GraphQL-specific issues where present (confirm current VRT). CVSS 3.1 example for cross-tenant read: `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`; adjust for field/impact.
- CVSS 3.1: score the proven impact, not introspection alone.

## Reporting
- `report_finding`: title (`GraphQL <field/type> bypasses <role/tenant> boundary` / `GraphQL alias amplification` / `GraphQL cost/depth`), severity, target/url, category, confidence, description (resolver/authz gap + exact query), impact, reproduction (bounded query and `trf_...` ids), request/response snippets (redacted), remediation (resolver-level authorization, field-level policy, query-cost/alias limits, disable/limit introspection if sensitive, tenancy checks on every node/edge, avoid error leakage), cvss, evidence_ids.
- State verified vs candidate explicitly; list untested mutations, introspection path and batching limits.
- Never include excessive query dumps or DoS payloads; keep the proof minimal.

## Hard rules
- Stay inside recorded scope/RoE; no out-of-scope targets, no scanning, no brute force and no unbounded query/depth stress.
- GET/HEAD/OPTIONS first where possible; GraphQL queries are read-only first; mutations only with operator approval on disposable data.
- Never fabricate status codes, evidence IDs, responses or roles; evidence must be reproducible from stored traffic.
- Redact secrets/PII/tokens; on WAF/rate-limit keep the rate low and try authorized one-variable WAF-aware bypass (waf-bypass.md) before recording a dead-end.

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
