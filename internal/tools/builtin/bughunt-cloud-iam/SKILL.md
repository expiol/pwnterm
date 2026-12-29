---
name: bughunt-cloud-iam
description: Cloud IAM, K8s RBAC & tfstate audit.
triggers: iam:passrole, passrole, sts:assumerole, terraform.tfstate, tfstate, kubernetes rbac, clusterrolebinding, privileged pod, privileged container, hostpath docker.sock, k8s 提权, 云配置审计, 容器逃逸审计
priority: 16
license: MIT
version: 1.0.0
provenance: original PwnTerm playbook; not copied from third-party skill packs
---

# Cloud IAM, Kubernetes & IaC State — cloud boundary audit playbook

Original PwnTerm playbook, MIT-licensed, v1.0.0. Use only inside an authorized cloud, Kubernetes, or white-box IaC engagement with recorded scope and RoE. Audits AWS IAM privilege-escalation policies, Kubernetes pod/RBAC isolation, and Terraform state secret hygiene.

## Trigger signals
- Operator asks to audit AWS IAM policies (`iam:PassRole`, `sts:AssumeRole`, policy version escalation), Kubernetes manifests/RBAC (`privileged: true`, `ClusterRole`, runtime socket mounts), or Terraform `tfstate` files.
- Workspace or repository contains exported IAM JSON policies, K8s deployment/RBAC YAML/JSON manifests, or `.tfstate` artifacts.
- Do not activate on generic application deployment scripts when no cloud IAM, Kubernetes securityContext/RBAC, or IaC state audit is requested.

## Preconditions
- Confirm cloud account IDs, cluster namespaces, or local IaC directories are inside recorded scope and RoE.
- Load `cloud_audit` and `record_evidence` via `ToolSearch` for zero-network offline inspection of policies, manifests, and state files.
- Never inspect the operator's personal host credentials (`~/.aws/credentials`, `~/.kube/config`); audit only target engagement artifacts.

## Steps
1. Run `cloud_audit` on in-scope IAM JSON documents, Kubernetes YAML/JSON manifests, or `terraform.tfstate` files to surface high-risk rules (`IAM-*`, `K8S-*`, `TFSTATE-*`).
2. For AWS IAM policies, evaluate effective permissions: check whether `Allow` statements are constrained by explicit `Resource` ARNs, `Condition` blocks (`iam:PassedToService`, MFA, tag conditions), Service Control Policies (SCPs), or `PermissionsBoundary`.
3. For Kubernetes manifests, inspect pod isolation (`securityContext.privileged`, `hostPID`/`hostNetwork`/`hostIPC`, `CAP_SYS_ADMIN`, `hostPath` mounts to `/var/run/docker.sock` or `/run/containerd/containerd.sock`) and RBAC `ClusterRole`/`Role` bindings (`*` verbs or cluster-wide `secrets` read).
4. For Terraform state files, confirm whether flagged sensitive attributes hold live cleartext credentials/tokens (recording only masked previews) rather than placeholder references.
5. Run negative controls: check explicit `Deny` statements, admission-controller policies (Pod Security Admission `restricted`, Kyverno/OPA Gatekeeper), and RBAC `Subject` bindings before claiming exploitability.
6. Anchor exact file/evidence references (`evd_...` / `trf_...`), run the triage gate, and record via `report_finding`.

## Request / payload patterns (minimal, non-destructive)
- Offline static audit: `cloud_audit` with `{"path": "<workspace>/iac-bundle"}` to analyze IAM JSON, multi-doc K8s YAML, and `.tfstate` with automatic secret masking.
- Read-only Kubernetes API verification (when live cluster API is in scope): `GET /apis/rbac.authorization.k8s.io/v1/clusterroles` or `SelfSubjectRulesReview` without mutating workloads.
- Never spawn privileged breakout pods, attach admin policies, or overwrite IAM policy versions on live cloud accounts without explicit written operator approval.

## Negative control
- An IAM `Allow` statement paired with an explicit `Deny` statement, restrictive `PermissionsBoundary`, or `iam:PassedToService` condition targeting a non-privileged service role is a negative control.
- An unreferenced Kubernetes `ClusterRole` with no `ClusterRoleBinding` or `RoleBinding` grants zero active permissions.
- Rule out soft-200 cloud console login shells, mock dev fixtures (`example-dummy-token`), or read-only public S3 assets intended for static distribution.

## Common false positives
- Flagging node-critical CNI / CSI `kube-system` DaemonSets for `hostNetwork: true` without distinguishing tenant workload namespaces from control-plane system components.
- Reporting `iam:PassRole` when `Resource` is pinned to a single least-privilege logging role rather than `*` or an administrative role.
- Reporting `_arn`, `_id`, or `_name` metadata fields in `terraform.tfstate` as cleartext secrets.
- Assuming an unbound `Role` YAML template is active in production without verifying its `RoleBinding` subject.

## Evidence required
- Real `evd_...` artifact evidence IDs (or `trf_...` IDs for authorized read-only API queries) capturing the exact statement, manifest spec, or redacted state attribute path.
- Role matrix: IAM principal / K8s ServiceAccount × target resource/namespace → expected least-privilege boundary vs observed escalation path.
- Redacted secret previews (`first4...last4 (len=N)`) for any state credential disclosure; never store raw cloud keys in finding prose.

## Mapping
- CWE-250 (Execution with Unnecessary Privileges), CWE-269 (Improper Privilege Management), CWE-732 (Incorrect Permission Assignment), CWE-312 (Cleartext Storage of Sensitive Information).
- MITRE ATT&CK: T1078.004 Cloud Accounts; T1611 Escape to Host; T1552.001 Credentials In Files; T1098 Account Manipulation.
- Bugcrowd VRT: Server Security Misconfiguration > Cloud / Container / IAM Privilege Escalation and Sensitive Data Exposure.
- CVSS 3.1: privileged pod / runtime socket mount or IAM PassRole-to-admin escalation `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` (9.9); cleartext secret in accessible tfstate `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` (6.5).

## Reporting
- `report_finding`: title (`Cloud/K8s: <resource> permits <escalation or exposure> via <rule>`), severity, target, category (`cloud-iam`), confidence, description, impact, reproduction (offline `cloud_audit` steps + `evd_...` / `trf_...`), remediation (pin `iam:PassRole` resources + `iam:PassedToService`, enforce Pod Security `restricted`, drop `ALL` capabilities, encrypt remote tfstate backends and rotate exposed secrets), `cvss_vector`, `counterevidence`, `assumptions`, and `evidence_ids`.

## Hard rules
- Stay strictly within recorded scope and RoE; never brute force cloud credentials, enumerate unrelated accounts, or access personal host dotfiles.
- Offline and GET-first (`GET/HEAD`) read-only inspection only; never create pods, attach policies, or mutate cloud state without explicit approval.
- Never fabricate ARNs, cluster bindings, `evd_...` / `trf_...` IDs, or API responses.
- Redact access keys, session tokens, client secrets, and kubeconfig tokens everywhere.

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
