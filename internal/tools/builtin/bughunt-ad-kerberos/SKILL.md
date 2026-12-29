---
name: bughunt-ad-kerberos
description: AD Kerberos delegation & ACL audit.
triggers: kerberoast, kerberoasting, as-rep roast, asreproast, dontreqpreauth, unconstrained delegation, constrained delegation, rbcd, allowedtoact, bloodhound, keycredentiallink, shadow credentials, 域委派, 非约束委派, 约束委派
priority: 17
license: MIT
version: 1.0.0
provenance: original PwnTerm playbook; not copied from third-party skill packs
---

# AD Kerberos & Delegation — directory authentication & ACL playbook

Original PwnTerm playbook, MIT-licensed, v1.0.0. Use only inside an authorized Active Directory assessment with recorded scope and RoE. Covers Kerberos pre-authentication, SPN service account posture, delegation boundaries, and object ACL escalation paths.

## Trigger signals
- Operator asks to audit Kerberos delegation (unconstrained, constrained, RBCD), AS-REP pre-authentication gaps, SPN service accounts, Shadow Credentials (`KeyCredentialLink`), or BloodHound directory graphs.
- Offline BloodHound ZIP/JSON exports or Kerberos ticket/hash artifacts (`$krb5tgs$`, `$krb5asrep$`) are provided in the engagement workspace.
- Do not activate on generic web SSO or OAuth/OIDC login reviews that have no Active Directory Kerberos component.

## Preconditions
- Confirm target domain controllers, member servers, and offline directory exports fall inside recorded scope and RoE.
- Load `ad_triage`, `record_evidence`, and `attack_paths` via `ToolSearch` to inspect BloodHound exports and model multi-hop graph paths without noisy network scans.
- Register test domain accounts via `upsert_identity` using symbolic aliases; never echo cleartext credentials or full ticket blobs in chat or reports.

## Steps
1. Run `ad_triage` on collected BloodHound ZIP/JSON exports or ticket files to extract unconstrained delegation hosts, `TrustedToAuthForDelegation` principals, `AllowedToAct` RBCD edges, `dontreqpreauth` accounts, SPN user accounts, and `AddKeyCredentialLink` ACEs.
2. Verify account state: confirm both the acting principal and target principal are `enabled: true` and not protected by `Protected Users` or `Account is sensitive and cannot be delegated`.
3. Evaluate encryption posture on SPN / AS-REP findings: inspect whether RC4-HMAC (`etype 23`, mode `13100`/`18200`) is permitted versus AES-256 (`etype 18`, mode `19700`) and whether gMSA is used.
4. Trace multi-hop privilege boundaries in the workspace graph (`attack_paths`) to verify whether a delegation or ACL edge reaches a higher privilege tier rather than looping within the same tier.
5. Run negative controls: verify that Domain Controllers with default unconstrained delegation or disabled legacy service accounts are excluded from findings.
6. Bind the offline JSON slice or captured `evd_...` / `trf_...` evidence, complete the triage gate, and submit through `report_finding`.

## Request / payload patterns (minimal, non-destructive)
- Offline BloodHound / hash audit: `ad_triage` with `{"path": "<workspace>/bloodhound_export.zip"}` to classify `AD-DELEG-*`, `AD-KRB-*`, `AD-ACL-KEYCREDENTIALLINK`, and masked hashcat modes (`13100`, `18200`, `19600`, `19700`).
- Read-only LDAP attribute verification (when live LDAP is in scope): query `userAccountControl`, `msDS-AllowedToDelegateTo`, `msDS-AllowedToActOnBehalfOfOtherIdentity`, `servicePrincipalName`, and `msDS-SupportedEncryptionTypes`.
- Never write unauthorized `msDS-KeyCredentialLink` or `msDS-AllowedToActOnBehalfOfOtherIdentity` values onto production directory objects without explicit operator approval on a disposable lab object.

## Negative control
- Domain Controller computer accounts carry `TRUSTED_FOR_DELEGATION` by design; confirm `isdc: false` before reporting unconstrained delegation.
- Disabled accounts (`enabled: false`), `krbtgt`, and Managed Service Accounts (`gMSA` with automatic 120-byte password rotation) serve as negative controls for SPN exposure.
- Rule out soft-200 LDAP/web gateway health pages or unverified scanner banners that do not reflect actual AD attribute values.

## Common false positives
- Reporting `krbtgt` or computer `$` accounts as standard user SPN password-policy findings.
- Flagging constrained delegation where target SPNs belong only to an isolated low-privilege service with no tier-crossing impact and no protocol transition.
- Treating `AddKeyCredentialLink` as actionable when the domain functional level lacks PKINIT / NGC key-credential support on any Domain Controller.
- Disabled accounts (`UF_ACCOUNTDISABLE`) left over from decommissioned services.

## Evidence required
- Real `evd_...` evidence IDs (anchoring BloodHound JSON records or LDAP query artifacts) and any relevant `trf_...` IDs.
- Role matrix: source principal × target principal/SPN → expected tier isolation vs observed delegation or ACL control edge.
- Masked ticket/hash preview only (never raw full `$krb5tgs$` / `$krb5asrep$` strings or cleartext passwords in report prose).

## Mapping
- CWE-269 (Improper Privilege Management), CWE-287 (Improper Authentication), CWE-522 (Insufficiently Protected Credentials), CWE-732 (Incorrect Permission Assignment).
- MITRE ATT&CK: T1558.003 Kerberoasting; T1558.004 AS-REP Roasting; T1550.003 Pass the Ticket; T1098 Account Manipulation; T1078 Valid Accounts.
- Bugcrowd VRT: Broken Authentication and Session Management / Privilege Escalation (score according to verified tier crossing).
- CVSS 3.1: unconstrained delegation or tier-0 RBCD/KeyCredentialLink escalation `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` (9.9); weak RC4 user SPN exposure `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:L/A:N` (5.9).

## Reporting
- `report_finding`: title (`AD Kerberos/ACL: <principal> exposes <delegation/ACL/preauth risk> on <target>`), severity, target, category (`active-directory`), confidence, description, impact, reproduction (citing `evd_...` / `trf_...`), remediation (migrate service accounts to gMSA, enforce AES-only Kerberos, remove unconstrained delegation, clear unauthorized RBCD/KeyCredentialLink ACEs, place admins in Protected Users), `cvss_vector`, `counterevidence`, `assumptions`, and `evidence_ids`.

## Hard rules
- Stay inside recorded scope and RoE; no brute force, no password spraying, and no lockout-inducing authentication loops.
- Read-only / GET-first (`GET/HEAD`) and offline graph inspection first; never mutate AD attributes on production objects without explicit approval.
- Never fabricate SIDs, SPNs, `evd_...` / `trf_...` IDs, or cracked credentials.
- Redact hashes, tickets, and secrets in all prose and finding narratives.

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
