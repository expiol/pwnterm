---
name: bughunt-jwt
description: JWT alg=none & claim trust.
triggers: jwt, json web token, json web tokens, alg none, alg=none, jwt confusion, jwt algorithm confusion, jwk injection, jku injection, kid injection, jwt 绕过, jwt 弱密钥, jwt 伪造, token 伪造, token forgery
priority: 7
license: MIT
version: 1.0.0
provenance: original PwnTerm playbook; not copied from third-party skill packs
---

# JWT & Token Trust — Original PwnTerm playbook

Original PwnTerm playbook, MIT-licensed, v1.0.0. Use only inside an authorized engagement with recorded scope and RoE. Applies to JWT-bearing APIs, session tokens and token-derived authorization. Test signature/algorithm handling and claim trust with controlled tokens; never brute-force real secrets or take over another user.

## Trigger signals
- Operator asks for JWT, JSON Web Token, alg=none, algorithm confusion, kid/jku injection, weak JWT secret or token forgery.
- Operator asks for JWT / JSON Web Token / alg=none / algorithm confusion / kid/jku injection / token forgery.
- API or session uses a bearer JWT; roles, tenant, subject or expiry are enforced from token claims.
- A login/refresh endpoint issues tokens, or a gateway verifies `Authorization: Bearer ...`.
- A generic web review with no token/JWT signal is not enough to activate this playbook.

## Preconditions
Confirm the API, token type and test accounts are in scope; use only your own test identities and disposable accounts.\n- Capture one valid baseline token for each test role, but do not paste raw tokens into notes/reports.\n- Do not brute-force secrets at scale; a small operator-approved dictionary is allowed only if explicitly authorised. Never use a real customer token.\n- Check whether changes are test tokens you mint; do not alter another user's session.

## Steps
1. Record the token shape, header (alg, typ, kid, jku, x5u), claims (iss, aud, exp, nbf, sub, role, tenant), and the request/response baseline with `trf_...` id.
2. Test server verification with a controlled minted token: alter a claim without re-signing (role/tenant/sub), use an expired token, and a malformed signature; all must be rejected. Save the rejection as negative controls.
3. If in scope and safe, test `alg: none` and unsigned tokens for this server; do not assume a library default. Also test algorithm confusion (RS256 public key used as HS256 secret) only with a test key you control and the operator's approval.
4. Check key-selection inputs (`kid`, `jku`, `x5u`, `jwk`): use only a harmless test value or an in-scope controlled key URL; do not point to arbitrary external hosts.
5. Verify claim trust: can a low-privilege token change `role`/`tenant`/`sub` and access another object? If the signature is valid but authorization trusts a client-controlled claim, that is a separate authz finding.
6. Check expiry/revocation/replay: expired token after logout, token from a disabled test account, cross-audience token; record what the server accepts.
7. Negative control: valid baseline token, expired token, tampered token and missing token in the same request; compare the exact error/status and protected data. Run the triage gate before `report_finding`.
8. Format the evidence as a minimal request + decoded header/claim (redacted) + status/body; list unaffected algorithms/claims and any WAF/rate-limit backoff and bypass attempts.

## Request / payload patterns (minimal, non-destructive)
- Decode a captured test token (header/payload only; redact signature/secret) and record issuer/audience/expiry/role claims.
- Unsigned/`alg:none` variant of your own test token: `{"alg":"none","typ":"JWT"}` with the same claims, sent as Bearer on a read-only endpoint.
- Algorithm-confusion probe only with a test key you control: sign a test token with the server public key as HMAC secret; do not use production keys outside the approved scope.
- Tampered claim: change `role`/`tenant`/`sub` in your own token without re-signing; expired `exp`; wrong `aud`; a token from a disabled test account.
- `kid`/`jku`/`x5u` probes with a harmless value or an operator-provided in-scope test URL; never SSRF to arbitrary hosts from a key URL.
- Replay a captured token only on in-scope read endpoints; do not access another customer's data or elevate for destructive actions.

## Negative control
- The API must reject an expired token, a wrong audience and a tampered claim with 401/403; record these as healthy controls.
- A JWT that is decoded by the UI or client but the server still enforces a valid session/CSRF mechanism is not a bypass.
- A token rejected because of WAF/rate limiting is not a signature finding; repeat cleanly.
- A soft-200 SPA shell on every path is not protected data; verify a protected field with a valid baseline first.
- A token that can be modified only because the server does not check it at all is a missing-auth finding; label it precisely.
- Check signing key scope and current time (clock skew) before claiming expiry bypass.

## Common false positives
- The UI reads a claim but the server independently verifies the session; client-side role display is not authorization.
- Expired token accepted only due to a few-minute clock skew; confirm the configured leeway.
- `alg:none` accepted only by a local mock/dev server out of scope.
- Token signature valid but the finding is just a normal authenticated read of your own data.
- IdP/application correctly rejects tampered tokens; record as a control.
- A stolen token from a shared test account; that is not a JWT design flaw.

## Evidence required
- Real `trf_...` traffic IDs or `evd_...` evidence IDs for baseline, accepted forged/tampered token, and rejected negative control; never include a raw token.
- Decoded header/claims with signature and secrets redacted; exact claim changed, algorithm, status and protected data diff.
- Role matrix: token role, expected access, observed access, tenant/audience and expiry expectations.
- For weak-secret claims: only an operator-approved wordlist, count and result; no mass brute-force evidence.
- Mark candidate unless a deterministic oracle/operator confirms; list untested algorithms/claims.

## Mapping
- CWE-347 (Improper Verification of Cryptographic Signature); CWE-345 (Insufficient Verification of Data Authenticity); CWE-287 (Improper Authentication); CWE-613 (Insufficient Session Expiration).
- OWASP Top 10 2021 A07 Identification and Authentication Failures; OWASP JWT cheat-sheet tests.
- MITRE ATT&CK: T1550.001 Application Access Token; T1078 Valid Accounts; T1190 where a public endpoint is involved.
- Bugcrowd VRT: Broken Authentication and Session Management > JSON Web Token (JWT) issues (confirm current VRT). CVSS 3.1 example for token forgery/privilege escalation: `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`; adjust for actual privilege and tenant isolation.
- CVSS 3.1: distinguish signature bypass from weak secret or claim trust.

## Reporting
- `report_finding`: title (`JWT alg=none accepted` / `JWT algorithm confusion` / `JWT claim trust lets <role> change <claim>`), severity, target/url, category, confidence, description (verification gap + exact algorithm/claim), impact, reproduction (controlled token steps with `trf_...` ids and redacted claim diff), request/response snippets, remediation (enforce an allowlisted algorithm, verify signature before trusting claims, validate iss/aud/exp/nbf, reject unknown kid, rotate keys, revoke/denylist, never trust client-provided role/tenant), cvss, evidence_ids.
- State verified vs candidate explicitly and list untested algorithms/claims; never include a real token or secret.
- Do not include a working forged token for another real user; use your own test identity.

## Hard rules
- Stay inside recorded scope/RoE; no out-of-scope targets, no scanning, no brute force of real secrets, no takeover of real accounts.
- GET/HEAD/OPTIONS first; token-minting and key tests only on your own test accounts and operator-approved scope.
- Never fabricate status codes, evidence IDs, responses or roles; evidence must be reproducible from stored traffic.
- Redact secrets/PII/tokens/signatures; on WAF/rate-limit keep the rate low and try authorized one-variable WAF-aware bypass (waf-bypass.md) before recording a dead-end.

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
