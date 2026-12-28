# Realistic Test Personas, Identity Hygiene & Production Circuit Breakers

Load this reference before self-registering an account on a target web/mobile application, configuring multi-role BOLA/BFLA tests, probing login/reset/MFA flows, or testing state-changing business endpoints.

## 1. Natural Test Account Persona Rules (No `pentest1` / `hacker` Handles)

Self-registered accounts are visible to client admins, customer-support dashboards, CRM syncs, and fraud-detection pipelines. Obvious scanner names create false incident escalations and pollute client databases.

- **Strictly forbidden patterns** (never use in username, email local-part, full name, company/workspace name, bio, or order note):
  - `pentest`, `pentester`, `pentest1`, `pentest2`, `pt_user`
  - `hack`, `hacker`, `attacker`, `evil`, `malicious`, `pwn`, `redteam`, `bugbounty`
  - `sqli`, `xss`, `ssrf`, `idor`, `poc`, `payload`, `exploit`, `fuzz`, `scan`, `scanner`
  - `admin_test`, `root_test`, `sec_test`, `security`, `test111`, `test123456`, `aaa111`, `asdf`
- **Construct natural, locale-matched ordinary user profiles**:
  - **Chinese-language apps**: Realistic ordinary pinyin or Chinese display names + natural two-digit suffix, e.g. `lin.zhou84`, `chen_muyang`, `su.wanqing92`, workspace `晨光文创工作室` or `远航咨询`.
  - **English / global SaaS apps**: Common ordinary name combinations, e.g. `claire.bennett84`, `alex.mercer91`, `hannah.brooks`, workspace `Northwind Studio` or `Cedar Ridge Ops`.
  - **Email domain**: If the operator provided a designated test domain or catch-all mailbox in task instructions/RoE, always use that domain with a natural local-part (e.g. `claire.bennett@<authorized-test-domain>`). If no real email verification is required and self-registration is open in scope, use a benign non-routable RFC 2606 domain (`@example.com` / `@example.org`) — **never** use real third-party individuals' email addresses or typo-squatted real corporate domains that could send mail to strangers.
  - **Password hygiene**: Generate a strong random password (`>= 14` chars mixed case/digits/symbols) per engagement so a test account never becomes a weak-credential backdoor on the client's live app.

## 2. Immediate Identity Vaulting (`upsert_identity` & `identity_session`)

- **Cap registration volume**:
  - Register **`1` account** (`role_name="user_a"`) for general authenticated surface mapping and input validation.
  - Register at most **`2` accounts** (`role_name="user_a"`, `role_name="user_b"`) when verifying cross-user BOLA/IDOR or cross-tenant isolation (`tenant_a_member`, `tenant_b_member`).
  - Never mass-register accounts unless explicitly testing registration rate-limiting under operator approval (and cap even that to `3–5` requests).
- **Bind immediately, never echo secrets**:
  1. Right after registration/login (via `http_request` or browser), store credentials in `upsert_identity(role_name="user_a", headers={"Authorization": "Bearer ..."}, cookies_raw="...", note="self-registered ordinary user lin.zhou84@example.com")`, or extract directly without printing tokens via `identity_session(action="sync_from_browser", role_name="user_a")`.
  2. Configure automatic health check & refresh via `identity_session(action="configure_lifecycle", role_name="user_a", canary_url="https://<target>/api/me", renewal_recipe={...})` for short-lived JWTs.
  3. Immediately log the created account for post-engagement teardown:
     `memory_note(action="record_cleanup", cleanup_kind="account", target="lin.zhou84@example.com (uid=8492)", detail="Self-registered baseline test account bound to role user_a")`.
  4. Execute all subsequent probes using `http_request(..., role="user_a")` or `traffic_replay_matrix` with symbolic roles (`user_a`, `user_b`, `unauth`).

## 3. Self-Owned Object Sandbox Isolation

- **Create your own canary objects**: Have `user_a` and `user_b` create `1` benign test object each (e.g. a draft note, address entry, or saved filter titled `"Q3 Project Notes"` — never `"XSS TEST HACKED"`).
- **Test cross-boundary access exclusively between `user_a` and `user_b`**:
  - Verify `user_a` reading `user_b`'s object ID (read-only `GET` first!).
  - Verify write/delete authorization (`PUT`/`PATCH`/`DELETE`) **only** targeting `user_b`'s self-created test object, never pre-existing production IDs belonging to real customers.
- If sequential numeric IDs exist (`id=10452`), do **not** iterate `1..10000`; compare only `user_a`'s newly minted ID vs `user_b`'s newly minted ID (`id_flow_graph` / `traffic_replay_matrix`).

## 4. Authentication Lockout Protection

- Inspect login, password-reset, and MFA responses for lockout counters (`remainingAttempts`, `"locked after 5 failed attempts"`, CAPTCHA upgrade headers) before testing negative auth cases.
- **Zero unapproved brute-forcing**: Do not run dictionary brute-force or credential stuffing against login/SSO/VPN/SSH unless explicitly instructed by the operator.
- **Real account protection**: When verifying username enumeration or authentication logic against a known real account, send **at most 1–2 failed attempts** so legitimate customer or administrator accounts are never locked out.

## 5. High-Side-Effect & Metered Endpoint Circuit Breakers

Flag any endpoint that triggers external real-world actions or financial cost before probing:
- **SMS / Voice OTP & Email gateways** (`/send-code`, `/invite`, `/forgot-password`, `/contact-us`)
- **Customer-support tickets, Slack/Feishu/DingTalk/Webhook dispatchers, push notifications**
- **Live payment gateways, refunds, wallet transfers, physical order fulfillment / shipping**
- **Metered LLM / GenAI completions, OCR, video transcoding, or cloud resource provisioning**

**Rules on high-side-effect routes**:
- **Never** attach fuzzers (`ffuf`, `nuclei`, `request_mutator` loops) or automated crawlers to these routes.
- Validate logic with `1` controlled request against your own test account/sandbox resource.
- For race-condition checks (`bughunt-race`), test only non-financial or self-funded low-denomination coupon/credit endpoints in scope using a single bounded `http_race_probe` burst (`5–10` streams), never repeated loops.
