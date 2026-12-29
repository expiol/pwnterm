---
name: bughunt-race
description: Race / TOCTOU concurrency.
triggers: race condition, race conditions, toctou, time of check, time-of-check, double spend, double-spend, double spending, coupon reuse, coupon abuse, concurrency bug, 并发竞态, 竞态条件, 条件竞争, 并发漏洞, 库存超卖, 重复兑换, 重复领取
priority: 5
license: MIT
version: 1.0.0
provenance: original PwnTerm playbook; not copied from third-party skill packs
---

# Race Conditions & TOCTOU — Original PwnTerm playbook

Original PwnTerm playbook, MIT-licensed, v1.0.0. Use only inside an authorized engagement with recorded scope and RoE. Applies to state-changing business operations (coupon redemption, transfer, withdrawal, inventory, trial/credits, approval workflows, file/upload windows). Race tests must be small, bounded and non-destructive: prove a state invariant violation, not high-volume load.

## Trigger signals
- Operator asks for race condition, TOCTOU, double-spend, coupon reuse, concurrent redemption or inventory oversell.
- Operator asks for race condition / TOCTOU / double-spend / coupon reuse / inventory oversell / concurrent redemption.
- A state-changing operation has a check-then-act step: balance/credit, coupon, withdrawal, bank transfer, approval, upload, stock, trial quota, vote/reaction.
- Multiple requests may run concurrently across workers, read replicas or async jobs.
- A read-only page or no state-changing endpoint is not enough to activate this playbook.

## Preconditions
Confirm the state-changing endpoint and a disposable test object/account/credits are in scope and approved for writes.\n- Agree a small concurrency budget (for example 2–5 simultaneous requests; never hundreds) and a stop rule with the operator.\n- Record the exact baseline state before/after; avoid real money, production credits or other users' data.\n- Check idempotency keys, CSRF, rate limits and whether the operation is reversible.

## Steps
1. Pick one state-changing operation with an expected invariant (one coupon per account, balance cannot go negative, inventory cannot go below zero, one approval per request). Baseline a single request and record before/after state and `trf_...` id.
2. Send the same request sequentially twice; is it idempotent or properly rejected? Record as a non-race control.
3. With operator approval and a disposable test account/object, send 2–5 near-simultaneous requests (same or distinct Idempotency-Key depending on the design) and capture every status, body and resulting state.
4. Check whether the invariant was violated (two credits for one coupon, negative balance, oversell, duplicate approval) and whether each response claimed success. Compare with sequential control.
5. Test TOCTOU windows around approval/read-modify-write or file/upload paths: use a benign marker, a small bounded set, and record the interleaving; stop if timing is inconclusive.
6. Try one relevant guard: same idempotency key vs no key, per-account vs per-IP limits, lock/transaction behaviour; do not try to bypass WAF with load.
7. Negative control: a single request, sequential repeats, an invalid/expired object and a second account; if all succeed normally or all fail, the race is not proven.
8. Run the triage gate before `report_finding`; mark candidate unless a deterministic oracle/operator confirms; list concurrency count, timings and untested endpoints.

## Request / payload patterns (minimal, non-destructive)
- Baseline one request (valid test coupon/order) and record before/after state.
- Sequential control: two identical requests one after another; check second rejection/idempotency.
- Bounded concurrency: 2–5 simultaneous identical requests on a disposable test object/account; use a script or repeated parallel `http_request` calls, not high-volume traffic.
- Idempotency-key variants: same key vs unique keys; per-account and per-IP limits; one small battery, approved by the operator.
- TOCTOU: change the approved/test object state between check and act where the workflow allows; use harmless fields and record the order.
- Record all response statuses (including 200/409/500), resulting balance/count/state and any duplicate success side effects.
- Stop immediately if the test impacts real credits/money or another user; do not scale the test.

## Negative control
- Sequential requests both properly rejected or idempotent → no race proof; record the control.
- A single request that succeeds for a valid object is expected behaviour, not a race.
- 409/429/500 under load alone is not a vulnerability; the invariant must be violated with a clear duplicate effect.
- Soft-200 SPA/catch-all API: verify state changes, not just status codes.
- Cache or delayed read-replica state can look like a race; re-read after a short settle and compare authoritative state.
- Concurrency counts/timing must be recorded; without a reproducible overlapping window, mark inconclusive candidate.

## Common false positives
- Two requests both returning 200 but one is idempotent/no-op; check resulting state.
- Load-testing 500 requests causing rate limits or 500s; not proof of TOCTOU.
- Single request repeated sequentially; no overlap.
- Retry/duplicate delivery by the client itself without a server invariant violation.
- Expected multi-use objects (public coupons, shared quota) whose policy allows reuse.
- Error responses or WAF blocks mistaken for a state violation.

## Evidence required
- Real `trf_...` traffic IDs or `evd_...` evidence IDs for baseline, sequential control, bounded concurrent requests and resulting state; never fabricate IDs.
- Request count, timing/window, concurrency method, statuses and the exact invariant violated (e.g. 2 redemptions of one coupon, balance −10, stock 0 with 2 sales).
- Role matrix: test account/role, object owner, expected one-per-account policy, and whether other identities were involved.
- Idempotency key/CSRF/token handling and before/after state snapshots; keep only synthetic test data.
- Mark candidate until a deterministic oracle/operator confirms; list untested rates/endpoints.

## Mapping
- CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization); CWE-367 (Time-of-check Time-of-use TOCTOU); CWE-841 (Improper Enforcement of Behavioral Workflow).
- OWASP Top 10 2021 A04 Insecure Design; OWASP WSTG BUSLOGIC / race condition tests.
- MITRE ATT&CK: T1190 Exploit Public-Facing Application; T1078 Valid Accounts; T1499 Endpoint Denial of Service only if a bounded cost proof is explicitly in scope.
- Bugcrowd VRT: Business Logic Errors / Race Conditions (confirm current VRT); CVSS 3.1 example for duplicate redemption: `AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N`; adjust for financial/impact.
- CVSS 3.1: score the invariant impact, not the simple fact that two requests ran in parallel.

## Reporting
- `report_finding`: title (`Race condition allows duplicate <coupon redemption/withdrawal> at <endpoint>`), severity, target/url, category, confidence, description (check-then-act gap, invariant, concurrency window), impact, reproduction (baseline + sequential control + bounded concurrent steps with `trf_...` ids and before/after state), request/response redacted snippets, remediation (atomic transaction/row lock/unique constraint/idempotency key, serialize per account/object, state transition guard, retry-safe design), cvss, evidence_ids.
- State verified vs candidate explicitly; list concurrency count, timings, untested endpoints and any inconclusive runs.
- Use only synthetic test data; never include real financial or other-user data.

## Hard rules
- Stay inside recorded scope/RoE; only a disposable test account/object with operator approval; no real money or other users' data.
- GET/HEAD/OPTIONS first; writes only in a small bounded race test (2–5 requests) with a stop rule; no high-volume DoS/load, no brute force.
- Never fabricate status codes, evidence IDs, responses or roles; evidence must be reproducible from stored traffic/state.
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
