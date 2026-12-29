---
name: pwnterm-tradecraft
description: Engagement tradecraft & OPSEC: WAF-aware progressive recon, natural test personas, minimal proof (no DB dumps), and cleanup.
triggers: pwnterm-tradecraft, opsec, waf 绕过, 过 waf, 有 waf, waf bypass, waf block, waf 拦截, 限速策略, 被封 ip, 防封 ip, 不要拖库, 禁止拖库, 不拖库, 最小证明, minimal proof, 注册测试账号, 注册空账号, 测试账号命名, 仿真账号, 1-65535, 全端口扫描, 防锁号, account lockout, 清理清单, 痕迹清理, cleanup manifest, 实战规范
priority: 3
license: MIT
version: 1.0.0
provenance: original PwnTerm operational tradecraft skill
---

# PwnTerm Operational Tradecraft & OPSEC Guide

> Original PwnTerm operational tradecraft skill, MIT-licensed, v1.0.0.

Apply these field-tested red-team and penetration-testing discipline rules on every authorized engagement. While the 3-bullet `Tradecraft red-lines` in `# Engagement` keep core guardrails active on every turn, load this skill (and only the needed reference below) whenever you encounter WAF/CDN filtering, need to self-register test accounts, validate database/file/RCE impact safely, or record persistent target footprints for teardown.

## Progressive Loading Map (Load Only What You Need)

Call `Skill` with `skill_name: "pwnterm-tradecraft"` and `file` set to ONLY the relevant reference:

1. **`references/recon-and-waf.md`** — WAF/CDN/rate-limit passive sensing, 4-stage progressive port & surface discovery (why `1-65535` sweeps burn engagements), tool rate caps (`nmap`, `naabu`, `httpx`, `ffuf`, `nuclei`), `429`/`403`/RST/tarpit backoff, header/User-Agent hygiene, and single-script WAF token probe matrices.
1b. **`references/waf-bypass.md`** — Authorized WAF bypass playbook: benign baseline and negative control, one-variable parser differentials, URL/Unicode/JSON encoding variants, path and parameter normalization, HTTP method/Content-Type alternatives, raw HTTP framing, and request_mutator/raw_http_request workflow. Non-destructive and rate-limited.
2. **`references/identity-and-safety.md`** — Realistic locale-matched test account persona rules (banning `pentest*`/`hacker`/`test123`), immediate `upsert_identity` & `identity_session` binding, self-owned object sandbox isolation, account-lockout prevention, and high-side-effect endpoint circuit breakers (SMS, email, webhooks, payments, metered AI/cloud billing).
3. **`references/minimal-proof-and-cleanup.md`** — Minimal proof of impact templates ("不拖库原则" for SQLi/DB, arbitrary file read, cloud IAM/storage, RCE, plus the explicit CTF single-flag exception), differential validation controls against soft-200 WAF blocks, scope-drift fail-closed rules, and logging footprints via `memory_note(action="record_cleanup")`.

## 1. WAF, CDN & Progressive Surface Recon

- **Sense defenses before sending volume**: Start with 1–2 low-noise `GET` or `HEAD` requests via `http_request` using realistic browser headers. Inspect response headers, cookies, TLS certificates, and status codes for Cloudflare (`cf-ray`, `__cf_bm`), Akamai (`akamai-*`), AWS WAF (`x-amzn-waf-*`), Aliyun/Tencent/SafeLine WAF, ModSecurity, and `X-RateLimit-*` / `Retry-After`.
- **Four-stage progressive port & surface discovery** (never open with `-p 1-65535`):
  1. **Stage 0 (Zero-noise / passive)**: Extract hosts, ports, and routes from target URLs, DNS/CT records, `/robots.txt`, `sitemap.xml`, OpenAPI/Swagger specs (`sync_recon`), and frontend bundles (`js_recon`).
  2. **Stage 1 (Core service ports)**: Probe only high-probability service ports (`80, 443, 8080, 8443, 3000, 5000, 8000, 8888, 22`) at conservative rates (`1–10 rps`).
  3. **Stage 2 (Top 100–1000 ports)**: Expand to top ports with rate limits (`nmap -T2 --top-ports 1000` or `naabu -top-ports 1000 -rate 50`) only when Stage 1 leaves expected services unexplained.
  4. **Stage 3 (Full `1-65535`)**: Reserved strictly for internal/non-standard targets when Stages 0–2 miss an active service, no IP-ban/WAF block signal is present, and explicit task/operator scope justifies it.
- **Calibrate soft-200 & custom-404 baselines first**: Before running directory or API wordlists, request one non-existent random path (e.g. `/assets-check-9f3c2a`) to record status, length, and redirect fingerprint; use targeted small wordlists at `1–5 req/s` under WAF protection.
- **Immediate backoff & 3-strike pivot**: On sudden `429`, uniform `403`/CAPTCHA pages, TCP `RST`, or tarpit latency spikes, stop bulk traffic immediately, cut rate by 50–75%, and switch to a compact token-fingerprint check. If the same payload family fails 3 times against a filter, record a `dead_end` via `memory_note` or mark coverage blocked by WAF rather than blind-spraying.

## 2. Realistic Test Personas & Identity Hygiene

- **Never register giveaway scanner names**: Forbidden substrings in usernames, emails, display names, org names, or test comments include `pentest`, `sec`, `security`, `hack`, `hacker`, `attack`, `pwn`, `poc`, `sqli`, `xss`, `bugbounty`, `admin_test`, `root_test`, `test1`, `test2`, `test123`. These trip fraud/SOC keyword alerts and visibly pollute client databases.
- **Match target locale and domain naturally**: Generate ordinary, benign user profiles aligned with the application's language and industry (e.g. Chinese apps: `lin.zhou84`, `chen_muyang`; English SaaS: `claire.bennett`, `alex.mercer`) with strong unique passwords.
- **Minimal account count & immediate vaulting**: Register at most `1` baseline account (`user_a`), or `2` isolated accounts (`user_a`, `user_b`) for cross-user BOLA/IDOR checks. Immediately store cookies/JWTs via `upsert_identity` or `identity_session(action="sync_from_browser", role_name="user_a")` and reference only symbolic role aliases (`role="user_a"`) — never paste raw tokens or passwords into chat notes or findings.
- **Self-created object sandbox**: Perform `POST/PUT/PATCH/DELETE` mutations exclusively against records created by `user_a` or `user_b` themselves. Never modify, reset passwords on, or delete real customer/admin records.
- **Lockout & side-effect protection**: Never brute-force or password-spray login/reset/MFA endpoints without explicit authorization (cap probes on real accounts to 1–2 attempts). Treat SMS/email dispatch, webhooks, ticket creation, payment checkout, and metered LLM/cloud APIs as high-side-effect routes — never fuzz or replay them at volume.

## 3. Minimal Proof of Impact ("不拖库原则")

- **Default boundary: prove capability, never bulk-exfiltrate** (unless the operator explicitly orders deeper extraction, or the target is an explicit CTF challenge requiring a single `flag` string):
  - **SQLi / Database / NoSQL**: Prove execution with `version()`, `current_user`, `database()`, schema/table existence, or `COUNT(*)`. When row data is needed to prove impact, enforce `LIMIT 1` to `LIMIT 3` on non-sensitive columns (or your own `user_a` test row) and redact PII/hashes immediately. Never dump full tables, user directories, password tables, or financial records.
  - **Arbitrary File Read / Object Storage / Cloud Credentials**: Read benign system/version files (`/etc/hostname`, app version manifest, bounded directory listing) rather than exfiltrating archives or source trees. If secrets/AKSK appear incidentally, record only key names + masked prefix/suffix (`AKIA****7Q`) + read-only identity confirmation (e.g. `sts:GetCallerIdentity`).
  - **RCE / Command Execution**: Execute a single read-only command (`id`, `whoami`, `hostname`, `uname -a`). Never deploy persistent implants, alter system services, or pivot out of `include_scope`.

## 4. Verification Controls, Scope Fail-Closed & Cleanup Ledger

- **Differential positive vs control check**: Pair every boolean/authz/SSRF/injection probe with a matched baseline control under the same role and route (`1=1` vs `1=2`, `user_a` own object vs `user_b` object). Identical responses under a WAF or gateway soft-200 page are unverified, never findings.
- **Scope-drift fail-closed**: Stop immediately when OAuth/SSO redirects, CNAME chains, or webhook targets cross into third-party SaaS (Okta, Google, Feishu, WeChat) or shared cloud infrastructure outside `include_scope`.
- **Mandatory cleanup ledger (`/cleanup`)**: Every persistent footprint created on the target — self-registered accounts, uploaded test files, created test orders/posts, or temporary target files — must be logged via `memory_note(action="record_cleanup", cleanup_kind="account|file|record|...", target=..., detail=..., cleanup_cmd=...)` so `/cleanup` and exported `cleanup_manifest.json` give the client a complete teardown checklist.
