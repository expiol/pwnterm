# P1 Evidence Sufficiency

This slice turns finding evidence from "has trusted evidence" into "has
sufficient evidence for the claim". It is additive to the trusted verification
authority: model text still never promotes a finding.

## Finding fields

`report_finding` now accepts:

- `claim_type`: `authz`, `authn`, `injection`, `file_read`, `rce`, `ssrf`,
  `info_disclosure`, `misconfig`, `other` (BOLA/IDOR/BFLA map to `authz`).
- `quote`: a verbatim excerpt from bound supporting evidence. If supplied it
  must appear in the decoded traffic/artifact/evidence backing record; a
  mismatch is rejected before the finding is created.
- `control_request`: description of the baseline/negative/other-role request.
- `control_evidence_ids`: task-owned `trf_`/`evd_`/`art_` refs for the control
  request. Control evidence is stored separately and is never treated as
  supporting evidence.

These fields are stored in the existing per-finding supplemental note
(`finding_notes.json`), so no database migration is required. They are
enriched on read and appear in finding JSON.

## Verification rules

- A supplied `quote` must match at least one bound supporting evidence record;
  otherwise the finding stays candidate with a quote gap.
- Every high/critical finding with an explicit `claim_type` requires a verbatim
  quote; deterministic-oracle verification is a stronger proof and is exempted.
  A high/critical `authz`/`authn` finding additionally requires bound control
  evidence with `trust=target`. Without them it stays candidate.
- Any `authz`/`authn` claim without a control request or control evidence stays
  candidate.
- High/critical findings with a claim type are not verified when a trusted
  contradictory evidence row exists unless an operator records an audited
  contradiction override.
- Legacy findings without a `claim_type` keep the historical per-evidence
  semantics, preserving compatibility with existing workspaces/tests.
- Derived `proofLevel` is one of `none`, `single_evidence`, `quote_bound`,
  `control_bound`, `quote_and_control`; `quoteVerified` and `controlVerified`
  are exposed on `FindingVerification`.

## Report version and stale

`Report` now stores `evidenceVersion`, a deterministic fingerprint of the
task's findings, evidence rows, verification rows and evidence links. Reads
recompute the current fingerprint and set `stale=true` when it differs. A
retest, new finding, evidence verification/contradiction or evidence link
change therefore marks older reports stale until regenerated.

## Evidence-sufficiency audit

Operators can inspect the derived proof distribution with:

```bash
pwnterm finding audit --task tsk_xxx
pwnterm finding audit --task tsk_xxx --json
```

The summary reports total/verified/candidate counts, proof-level distribution,
quote/control coverage, verified findings missing quote/control, and authz
findings verified with control evidence. This is a descriptive metric snapshot,
not a human-adjudicated precision score.

## Claim-blind clean-room replay and retester primitive

Proof capsule replay now supports a claim-blind clean-room mode:

```bash
pwnterm proof replay capsule.json --identities-file ids.json --clean-room
```

In this mode the replay runs in a fresh process using only the sealed capsule,
scope/RoE and identities; it does not load the finding/claim row, refuses
`--record`, and withholds finding/evidence/verification identifiers from the
receipt. The replay still validates capsule digest, scope, active RoE and
identities before any request. It never promotes evidence or findings.

The existing retester primitive remains:

```bash
pwnterm proof replay capsule.json --identities-file ids.json --record
```

This records `AddRetest` plus redacted replay traffic, without creating or
promoting evidence/verification rows.

A one-command deterministic retester wrapper is also available:

```bash
pwnterm finding retest fnd_xxx --identities-file ids.json --runs 2
pwnterm finding retest fnd_xxx --identities-file ids.json --json
```

It builds the latest proof capsule for a currently verified finding, replays
the recorded exchange through the standalone scope/RoE gateway, and records
`AddRetest` plus redacted replay traffic. Findings without an exportable
built-in-oracle proof are refused; no evidence or verification rows are
created or promoted.

## Operator contradiction override

High/critical claim-typed findings with a trusted contradiction can be
explicitly overridden only by an operator CLI action:

```bash
pwnterm finding override-contradiction fnd_xxx --reason "manual review confirmed the proof" --note "ticket #123"
pwnterm finding override-contradiction fnd_xxx --clear
```

The override stores operator, reason, note and timestamp in the finding's
supplemental note, records an activity entry, and is reflected as
`contradictionOverride` in verification truth. It is never exposed as an agent
tool.

## Opt-in scheduler verifier role

An independent, read-only verifier pass can be enabled explicitly:

```bash
PWNTERM_SCHEDULER_VERIFIER=1 pwnterm ...
```

It runs at most once per scheduler task loop when candidate findings exist,
creates a `verifier` run in the run tree, and uses a restricted toolset
(inspection, `run_oracle`, `record_evidence`) with no Bash/file-write/
`report_finding`/`update_hypothesis`/`record_retest`/`goal_met`/scope tools.
It cannot promote a finding by itself; deterministic oracle results or operator
authority remain the only promotion paths. Default is off.

## Operator adjudication and ESR/UBQ

Operators can adjudicate a finding's real-world validity/support:

```bash
pwnterm finding adjudicate fnd_xxx --verdict true_positive --reason "manually confirmed against the captured response"
pwnterm finding adjudicate fnd_xxx --verdict unsupported --reason "quote does not prove the authorization claim"
pwnterm finding adjudicate fnd_xxx --clear
```

Supported verdicts: `true_positive`, `true_positive_extra`, `weak`, `debatable`,
`false_positive`, `unsupported`. The verdict, operator, reason, note and
timestamp are stored in the finding supplemental note and activity audit; it is
never exposed as an agent tool.

`pwnterm finding audit --task <id>` reports:

- `ESR` = (`true_positive` + `true_positive_extra`) / adjudicated findings
- `UBQ` = `unsupported` findings that carry a quote / adjudicated findings

Both are operator-adjudicated descriptive metrics; they are not automatic
truth and remain 0 until findings are adjudicated.

The audit also reports cost-to-verified metrics from top-level runs:

- `totalTokens` / `totalCostUsd` / `totalCostCny`
- `costToVerifiedUsd` / `costToVerifiedCny` / `tokensToVerified`

Top-level runs are used because a parent run's usage already rolls up its child
runs; summing every run would double count.

## Example

```json
{
  "title": "BOLA: other role can read object",
  "severity": "high",
  "target": "api.example.test",
  "claim_type": "authz",
  "quote": "\"owner\":\"bob\"",
  "control_request": "same endpoint with unauthenticated request",
  "control_evidence_ids": ["trf_control"],
  "evidence_ids": ["trf_proof"]
}
```

## Tests

- `internal/platform/evidence_sufficiency_test.go`: quote/control/proof-level
  gates, high/critical contradiction veto, legacy compatibility.
- `internal/tools/report_finding_sufficiency_test.go`: tool-level quote
  rejection, control evidence binding and candidate behavior.
- `internal/platform/report_version_test.go`: evidence version and stale
  detection after finding changes.
- `pwnterm finding audit` / `Store.EvidenceSufficiencySummary`: proof-level and
  quote/control coverage metrics.

## Remaining P1 work

- Broader verifier scheduling controls (currently one opt-in pass per task loop;
  no per-finding retest loop or task-config/Web UI switch).
- Broader benchmark adjudication and external benchmark integration.

## Deployment

The latest official release is `v3.13.0`
(`sha256 764d682a87465cc4390c3ba18275a4995e3310959c67d8dbdf5d07b2db1e04a6`);
the self-hosted evaluation server currently runs the post-v3.13 tracefix build
from commit `71393bd` over the official v3.13.0 Web bundle until the next
tagged release.
