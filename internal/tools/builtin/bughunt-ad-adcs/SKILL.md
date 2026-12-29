---
name: bughunt-ad-adcs
description: ADCS certificate template & CA audit.
triggers: adcs, active directory certificate services, certificate template, certipy, esc1, esc2, esc3, esc4, esc6, esc7, esc8, enrolleesuppliessubject, web enrollment, 证书服务, 证书模板
priority: 18
license: MIT
version: 1.0.0
provenance: original PwnTerm playbook; not copied from third-party skill packs
---

# ADCS — enterprise PKI & certificate template audit playbook

Original PwnTerm playbook, MIT-licensed, v1.0.0. Use only inside an authorized directory assessment with recorded scope and RoE. Audits Enterprise Certificate Authorities, enrollment endpoints, and certificate template ACL/EKU posture.

## Trigger signals
- Operator asks to review Active Directory Certificate Services (ADCS), Enterprise CA flags, Certipy/BloodHound PKI exports, or ESC1–ESC8 misconfigurations.
- Collected BloodHound ZIP/JSON or Certipy JSON artifacts contain `Certificate Authorities`, `Certificate Templates`, or `certtemplates.json`.
- HTTP Web Enrollment (`/certsrv`) or CES/CEP endpoints are observed on in-scope PKI hosts.
- Do not activate on generic TLS leaf certificate expiration checks for public web servers.

## Preconditions
- Confirm domain controllers, PKI servers, and offline export files are inside recorded scope and RoE.
- Load `ad_triage` and `record_evidence` via `ToolSearch` when offline BloodHound or Certipy exports are available.
- Register directory test identities via `upsert_identity` using symbolic role aliases (e.g. `domain_user`, `pki_auditor`); never paste raw passwords or NTLM hashes into notes.
- Prefer offline export auditing first before issuing any live LDAP or HTTP enrollment checks.

## Steps
1. Run `ad_triage` against offline Certipy or BloodHound PKI exports to inventory enabled templates, enrollment rights, EKU OIDs, and CA flags.
2. Verify template publication: confirm a flagged template is actually published on at least one enabled Enterprise CA (unpublished templates cannot be enrolled).
3. Audit ESC1/ESC2/ESC3 conditions: check `EnrolleeSuppliesSubject`, Client Authentication / Any Purpose / Certificate Request Agent EKUs, `Authorized Signatures Required == 0`, and absence of manager approval for low-privilege groups.
4. Audit ESC4 template DACLs and ESC7 CA permissions: verify whether `Domain Users` or `Authenticated Users` hold `WriteDacl`, `WriteOwner`, `GenericAll`, `ManageCA`, or `ManageCertificates`.
5. Audit ESC6 (`EDITF_ATTRIBUTESUBJECTALTNAME2`) and ESC8 (`/certsrv` HTTP Web Enrollment without Extended Protection for Authentication); if HTTP probing is authorized, send a read-only `GET /certsrv/` baseline and record `trf_...`.
6. Run negative controls to rule out disabled templates, manager-gated issuance, or restricted issuance policies.
7. Anchor the exact JSON artifact slice or `evd_...` / `trf_...` evidence IDs, pass the triage gate, and record via `report_finding`.

## Request / payload patterns (minimal, non-destructive)
- Offline inspection: `ad_triage` with `{"path": "<workspace>/certipy_out.json"}` or `{"path": "<workspace>/bloodhound.zip"}` to evaluate ESC1–ESC8 deterministically without network noise.
- Read-only web enrollment check (when HTTP probing is in scope): `GET /certsrv/` to inspect `WWW-Authenticate` schemes (`NTLM` without HTTPS/EPA channel binding) versus `401/403` controls.
- Read-only LDAP inspection attributes: `msPKI-Certificate-Name-Flag`, `pKIExtendedKeyUsage`, `msPKI-Enrollment-Flag`, `msPKI-RA-Signature`, and `nTSecurityDescriptor`.
- Never modify CA registry flags (`EditFlags`), template DACLs, or request impersonation certificates against tier-0 production accounts without explicit written operator approval.

## Negative control
- An unpublished certificate template (not listed under any Enterprise CA's `certificateTemplates` attribute) is not enrollable; confirm publication before reporting ESC1–ESC3.
- Templates requiring `PEND_ALL_REQUESTS` (manager approval) or `msPKI-RA-Signature >= 1` block unilateral issuance and serve as negative controls.
- For `/certsrv/` HTTP checks, rule out soft-200 reverse-proxy login portals or HTTPS-redirecting fronts that never expose NTLM over cleartext HTTP.

## Common false positives
- Disabled or unpublished default templates (for example unlinked workstation templates) reported without checking CA publication lists.
- EnrolleeSuppliesSubject enabled on a template that lacks any Client Authentication, Smart Card Logon, PKINIT, or Any Purpose EKU and cannot authenticate to AD.
- Enrollment rights restricted solely to `Domain Admins` or `Enterprise Admins` (already tier-0 principals, so no privilege boundary is crossed).
- Soft-200 custom IIS error pages on `/certsrv` where Web Enrollment role service is not actually installed.

## Evidence required
- Real `evd_...` artifact evidence IDs (from Certipy/BloodHound JSON slices) or `trf_...` traffic IDs for `/certsrv` HTTP checks.
- Role matrix: directory principal/group × template/CA permission → expected tier-0 restriction vs observed enrollment or write right.
- Exact template name, hosting Enterprise CA name, flag values (`EnrolleeSuppliesSubject`, `RequiresManagerApproval`, `AuthorizedSignatures`), EKU list, and matching principal SID/group.

## Mapping
- CWE-295 (Improper Certificate Validation), CWE-269 (Improper Privilege Management), CWE-732 (Incorrect Permission Assignment for Critical Resource).
- MITRE ATT&CK: T1649 Steal or Forge Authentication Certificates; T1558 Steal or Forge Kerberos Tickets; T1078 Valid Accounts.
- Bugcrowd VRT: Server Security Misconfiguration > Misconfigured DNS / Certificates / Directory PKI Escalation (map severity to actual tier-0 domain impact).
- CVSS 3.1: low-privilege domain user to tier-0 domain authentication via ESC1/ESC4/ESC6, e.g. `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` (9.9); ESC8 relay prerequisite `CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N` (7.9).

## Reporting
- `report_finding`: title (`ADCS <ESC#>: <principal> can escalate via template/CA <target>`), severity, target, category (`adcs`), confidence, description, impact, reproduction (offline `ad_triage` / read-only steps referencing `evd_...` or `trf_...`), remediation (disable `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` and `EDITF_ATTRIBUTESUBJECTALTNAME2`, require manager approval, tighten template/CA DACLs, enforce HTTPS+EPA on Web Enrollment), `cvss_vector`, `counterevidence`, `assumptions`, and `evidence_ids`.

## Hard rules
- Stay strictly inside recorded scope and RoE; no brute force, no password spraying, and no unauthorized certificate minting against real tier-0 administrators.
- Offline and GET-first / GET/HEAD read-only inspection first; never mutate CA policy flags or template ACLs on target infrastructure.
- Never fabricate template attributes, SIDs, `evd_...` / `trf_...` IDs, or CA configurations.
- Redact private keys, PFX blobs, NTLM hashes, and Kerberos tickets; cite stored evidence IDs only.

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
