---
name: bughunt-auth-boundary
description: Authorization & auth-bypass.
triggers: auth boundary, authentication boundary, authorization boundary, 认证边界, 权限边界, auth bypass, authentication bypass, authorization bypass, 认证绕过, 鉴权绕过, 权限绕过, 授权绕过, bfla, broken function level authorization, function level authorization, vertical privilege escalation, privilege escalation, 垂直越权, 提权, 管理员接口, 后台接口, 管理接口, 后台越权, 管理后台越权, 越权访问管理, 普通用户访问, 未授权访问, 匿名访问, 角色校验, 权限校验, 角色权限检查, 管理员权限检查, admin-only, admin only, admin endpoint, admin authorization, admin access control, role check, role-based access control bypass, rbac bypass, unauthenticated access, 越权, broken access control, access-control boundary, access control boundary, access-control audit, access control audit, authorization audit, permission claims, 权限审计, 访问控制审计
priority: 12
license: MIT
version: 1.0.0
provenance: original PwnTerm playbook; not copied from third-party skill packs
---

# Auth boundary — role & admin-only checks playbook

Original PwnTerm playbook, MIT-licensed, v1.0.0. Use only inside an authorized engagement with recorded scope and RoE. Covers function-level (role/admin-only) boundaries; object-level ownership is the BOLA playbook.

## Trigger signals
- Operator asks for auth boundary, authentication/authorization bypass, BFLA, admin-only or role checks, vertical privilege, unprotected admin/management endpoints, anonymous access.
- Observed: admin/management routes in JS, OpenAPI or traffic; `role`/`is_admin` fields; role claims in JWT/session; two roles available (admin vs low-privilege user).
- Do not activate on a generic "admin panel CSS/UI" or "authentication implementation" question unless authorization boundary testing is requested.

## Preconditions
- Confirm target paths are in recorded scope and RoE; use a test admin account if one exists — never a real production admin without approval.
- Register identities with `upsert_identity`: `admin` (or provided privileged role), `user_a` (low privilege), `unauth`. Store tokens there, not in notes.
- Establish the expected matrix from the spec/operator: admin allowed; `user_a` denied; `unauth` denied. Distinguish authentication (who you are) from authorization (what you may do).
- Pick the highest-value privileged functions first: user management, role changes, exports, settings, impersonation, audit/log access, feature flags, internal-only endpoints.

## Steps
1. Enumerate privileged functions from OpenAPI, JS bundles, `traffic_search`, `sync_recon` and `list_untested_assets`; note the expected role for each.
2. Baseline with the privileged identity: confirm the function works, capture status, length, JSON shape and the `trf_...` traffic ID.
3. Replay the exact request as `user_a` and `unauth` via `traffic_replay_matrix` (`roles: [user_a, unauth]`). Compare status, body and JSON keys with the admin baseline — not status alone.
4. Prove the boundary is actually crossed: `user_a` receives protected records or completes a privileged action. A 200 admin shell with no privileged data/action is not evidence.
5. Probe the enforcement mechanism with one minimal variant at a time: `GET` vs `POST`, path case/trailing slash, API version, `X-HTTP-Method-Override`, alternate content type, missing role claim. Body mass assignment (`{"role":"admin"}`, `{"is_admin":true}`) only with approval and on a disposable test account.
   - Compare auth-failure shapes across protected routes. A route that should return `401`/`403` but returns `500` (for example a generic "Request system error") can be a lead: it may have bypassed the token interceptor and failed later in the handler on missing user context. A generic `500` alone is not a bypass — it can also be a generic interceptor failure. Treat it as a lead, not a finding: replay with the exact frontend parameters and a minimal page size, require a distinct handler path or data differential, and confirm with an anonymous negative control.
6. Separate function-level from object-level failures: a 403 on `/admin/users` but a 200 on `/api/users/{id}` is BOLA, record it separately.
7. For a claimed role grant, try one controlled role change on a disposable test user with approval; never promote a real account. Capture before/after state and traffic IDs.
8. Record the role × endpoint matrix and evidence, then run the triage gate before `report_finding`.

## Request / payload patterns (minimal, non-destructive)
- Replay the admin request unchanged with `user_a` and `unauth` identities first — no payload mutation.
- Typical sinks: `GET /api/admin/users`, `POST /api/admin/users`, `PUT /api/admin/settings`, `/api/admin/export`, `/api/admin/roles`.
- Path variants (in scope only): `/admin`, `/Admin`, `/admin/`, `/api/v1/admin`, `/api/v2/admin`.
- Header/claim variants: strip `X-User-Role`; use an expired token; remove the role claim. Do not crack or brute-force JWT secrets.
- Method tricks: `GET` vs `POST`, `X-HTTP-Method-Override: POST`.
- Mass assignment (write, with approval, disposable account): `{"role":"admin"}`, `{"is_admin":true}`, `{"permissions":["*"]}`.

## Negative control
- `user_a` must still succeed on a non-privileged endpoint (e.g. own profile) — proving the token/role works and the denial is specific to the admin route.
- `unauth` must still succeed on a public endpoint; the admin route should return 401/403.
- If the admin route returns a 200 HTML shell to everyone, check whether admin data/actions are actually reachable; otherwise it is a soft-200 false positive.
- Confirm role separation: `user_a` must not already be an admin, team lead or delegated privileged user.

## Common false positives
- UI-only hiding: the menu item is hidden but the server correctly denies access.
- Soft 200: a generic "access denied" page or SPA shell returned with HTTP 200.
- Admin endpoint intentionally serves public data (feature flags, docs, status) to everyone.
- Object-level issue misread as role bypass: the route is not admin-only, or the user has a delegated permission.
- JWT role claim ignored server-side but no privileged data or action is exposed.
- Cache/edge returning a cached admin page; check `Vary`/`Cache-Control` and retry with a unique query.

## Evidence required
- `trf_...`/`evd_...` IDs for the admin baseline, the low-privilege replay and the anonymous replay.
- Role matrix: role × endpoint → expected vs observed status, body and action.
- The protected data or state change only the privileged role should get, with the minimal redacted excerpt.
- Negative control showing `user_a` works on a non-privileged endpoint (proves the identity is valid).
- Redacted tokens/cookies; symbolic roles; never raw admin credentials.

## Mapping
- CWE-862 (Missing Authorization); CWE-863 (Incorrect Authorization); CWE-306 (Missing Authentication for Critical Function); CWE-287 (Improper Authentication).
- OWASP API Security Top 10 2023 API5 BFLA; API2 Broken Authentication when the identity/token itself is the issue. OWASP Top 10 2021 A01 Broken Access Control and A07 Identification and Authentication Failures.
- MITRE ATT&CK: T1548 Abuse Elevation Control Mechanism; T1078 Valid Accounts; T1190 Exploit Public-Facing Application.
- Bugcrowd VRT: Broken Access Control (BAC) > Privilege Escalation; Broken Authentication and Session Management > Authentication Bypass (P1) when authentication itself is bypassed. Confirm the current VRT.
- CVSS 3.1: low-privilege user gaining full admin, e.g. `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` (8.8); read-only admin data has lower I. Score the actual capability.

## Reporting
- `report_finding`: title (`Auth boundary: <low-priv role> can call <admin-only endpoint/action>`), severity, target/url, category, confidence, description (missing/incorrect role check and where), impact, reproduction with `trf_...` IDs and role aliases, minimal redacted request/response, remediation (deny-by-default server-side middleware for admin routes, central role check, tests for role × route, no client-side-only checks, least privilege), cvss, evidence_ids, plus `claim_type="authz"`, a verbatim `quote` from the bound response, and `control_request` / `control_evidence_ids` for the low-priv or unauthenticated baseline. High/critical authz findings without bound control evidence remain candidates.
- State verified vs candidate, list untested admin routes, and never claim full coverage from a partial matrix.

## Hard rules
- Stay inside recorded scope/RoE; no out-of-scope targets, no credential/token/role brute force, no denial-of-service.
- GET/HEAD/OPTIONS first; writes (role grants, mass assignment, deletes) only with operator approval on disposable accounts; never test real admin accounts without approval.
- On WAF/rate-limit, keep the rate low and try authorized one-variable WAF-aware bypass (waf-bypass.md); never fabricate statuses, responses, roles or evidence IDs.
- Redact tokens, cookies, passwords, PII and secrets; reference evidence IDs instead.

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
