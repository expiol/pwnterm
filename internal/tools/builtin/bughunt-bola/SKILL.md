---
name: bughunt-bola
description: BOLA/IDOR multi-role diff.
triggers: idor, bola, broken object level authorization, object level authorization, object-level authorization, insecure direct object reference, broken access control, access-control audit, access control audit, access-control review, access control review, access-control testing, access control testing, resource ownership, ownership field, 水平越权, 对象越权, 对象级授权, id 越权, id越权, 跨租户, 跨用户, 跨账号, cross-tenant, cross-user access, 别人的订单, 其他用户的订单, 权限审计, 访问控制审计
priority: 14
license: MIT
version: 1.0.0
provenance: original PwnTerm playbook; not copied from third-party skill packs
---

# BOLA / IDOR — object-level authorization playbook

Original PwnTerm playbook, MIT-licensed, v1.0.0. Use only inside an authorized engagement with recorded scope and RoE. Applies to REST, GraphQL, RPC and download/export routes.

## Trigger signals
- Operator asks for IDOR / BOLA / object-level authorization, horizontal privilege, cross-tenant or cross-user access testing.
- Observed object identifiers in path, query, body, JSON, GraphQL args or headers: numeric IDs, UUIDs, slugs, `owner_id`, `tenant_id`, `account_id`, `org_id`.
- Two identities with the same role but different owners/tenants are available, or one owner object plus an anonymous identity.
- Do not activate on a generic web/API assessment: a URL asset alone does not imply a BOLA boundary.

## Preconditions
- Confirm the target host and path are in recorded scope; check `exclude_scope` and RoE rate limits.
- Register identities with `upsert_identity` using symbolic role names (e.g. `user_a`, `user_b`, `unauth`); never paste raw tokens into notes or reports.
- Pick 2–4 in-scope object endpoints and write down the expected access matrix: owner allowed; other user/tenant denied; admin optional.
- Use seeded test objects or IDs the operator provided. Do not enumerate, guess or brute-force IDs.

## Steps
1. Map object routes and where the identifier lives (path, query, body, nested JSON, GraphQL input, headers) from OpenAPI, JS bundles, `traffic_search` and `sync_recon`.
2. Owner baseline: `http_request` the object as its owner; note status, length, stable key fields and the `trf_...` traffic ID.
3. Negative controls: request a random nonexistent object ID and a same-role object the actor may not see. Record both. If every ID returns the same successful shell, the control failed — stop and report only the control result.
4. Cross-identity replay: `traffic_replay_matrix` on the owner baseline with roles `[user_b]` and `[unauth]` (or replay the exact request with `user_b`'s identity). Compare status, length and JSON keys with the owner baseline.
5. Prove the boundary: the positive is owner object + `user_b` token returning protected data; the control is `user_b`'s own object or a nonexistent object. A 2xx alone is not proof — point at the protected field or state change.
6. Vary one dimension at a time: path ID, query ID, body `owner_id`/`tenant_id`, sub-object, batch list, export/download. Test `PUT`/`PATCH`/`DELETE` only on a disposable in-scope test object with operator approval, never on real user data.
7. Check adjacent routes (`/orders/{id}` vs `/orders/{id}/invoice`, list vs detail, GET vs PATCH) and record which variants were not tested.
8. Record the multi-role matrix and evidence, then run the triage gate before `report_finding`. Mark candidate unless a deterministic oracle or operator has verified it.

## Request / payload patterns (minimal, non-destructive)
- `GET /api/orders/<owner_object_id>` with `user_b` auth, compared with the owner baseline.
- Query: `?order_id=`, `?account=`, `?tenant=`, `?user_id=`, `?id=`; path: `/orders/<id>`, `/users/<id>/settings`, `/files/<id>/download`.
- Body (writes only with approval): `{"order_id":"<owner_id>"}`, `{"owner_id":"<owner_id>"}`, `{"tenant_id":"<other_tenant>"}`; batch `{"ids":["<owner_id>"]}`; nested `items[0].order_id`.
- GraphQL: `node(id:"<owner_id>")`, `order(id: ...)`, aliases/relay IDs.
- Header overrides such as `X-User-Id`, `X-Tenant-Id`, `X-Account-Id` are a separate hypothesis; test only if the app reads them.
- Use only in-scope seeded objects or operator-provided IDs; never another customer's real identifier from outside scope.

## Negative control
- A nonexistent object ID must be rejected (404/403) and must not return a generic success shell.
- A same-role non-owned object must be denied; if it is intentionally shared, read the ownership/tenant field and adjust the matrix.
- Missing/expired token returning 401/403 is a healthy auth control, not BOLA evidence; if missing auth exposes the object, record a separate missing-authentication finding.
- Rule out caching: repeat with a unique query string or `Cache-Control: no-cache` before claiming a per-user leak.

## Common false positives
- Soft-200 SPA or catch-all API returning the same shell/error for every ID.
- Public-by-design data, shared team objects, admin-by-design roles, or objects the actor owns via group membership.
- An ID that is a public slug/reference and not an authorization boundary.
- UI-only IDOR with no server-side data or state change; hidden buttons alone.
- 403/404 responses that differ only in length; an error message is not protected data.
- Token mix-up: the "other" token belongs to the same user/tenant — verify with `list_identities` or the operator.

## Evidence required
- Real `trf_...` traffic IDs or `evd_...` evidence IDs for the owner baseline, the cross-identity positive and the negative control(s). Never invent IDs or responses.
- Request line + role alias (redacted auth values), status, length, and the minimal protected field(s) that differ from the actor's own object.
- Role matrix: actor role × object owner → expected allow/deny vs observed (status + field).
- Ownership evidence from the response (`owner`/`tenant` field) or operator-provided mapping; do not assume from the ID alone.
- For a claimed write: only on a disposable object with approval, with before/after state and traffic IDs.

## Mapping
- CWE-639 (Authorization Bypass Through User-Controlled Key); secondary CWE-862 (Missing Authorization), CWE-863 (Incorrect Authorization).
- OWASP API Security Top 10 2023 API1 BOLA; OWASP Top 10 2021 A01 Broken Access Control.
- MITRE ATT&CK: T1190 Exploit Public-Facing Application; T1078 Valid Accounts.
- Bugcrowd VRT: Broken Access Control (BAC) > Insecure Direct Object References (IDOR) > view/modify sensitive information (priority varies with data sensitivity and iterable IDs; confirm the current VRT).
- CVSS 3.1: read-only cross-user data, e.g. `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` (6.5); write/destructive impact raises I/A. Score the actual impact, not the label.

## Reporting
- `report_finding`: title (`BOLA: <role> can read/modify <object> owned by <other role/tenant> via <endpoint>`), severity, target/url, category, confidence, description (root cause + boundary), impact, reproduction (numbered steps with `trf_...` IDs and role aliases), request/response minimal redacted snippets, remediation (server-side owner/tenant check on every object fetch, deny by default, 404 on mismatch, regression test), cvss, evidence_ids, plus `claim_type="authz"`, a verbatim `quote` from the bound object response, and `control_request` / `control_evidence_ids` for the baseline/other-role control. High/critical authz findings without bound control evidence remain candidates.
- State verified vs candidate explicitly, list untested variants/limitations, and never paste raw secrets or PII.

## Hard rules
- Stay inside recorded scope/RoE; no out-of-scope targets, no scanning, no brute force or ID enumeration at scale.
- GET/HEAD/OPTIONS first; writes only with approval and a disposable test object; on WAF/rate-limit keep the rate low and try authorized one-variable WAF-aware bypass (waf-bypass.md).
- Never fabricate status codes, evidence IDs, responses or roles; evidence must be reproducible from stored traffic.
- Redact tokens, cookies, PII and secrets; reference evidence IDs instead.
- If the negative control fails or the expected role matrix cannot be established, do not report a BOLA finding.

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
