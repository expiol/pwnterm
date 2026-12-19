---
name: playbook-authz-review
description: Reviewed authorization-boundary playbook for IDOR/BOLA and privilege transitions
triggers: idor, bola, authorization, authz, privilege escalation
priority: 5
---

# Authorization Review Playbook

Use this playbook only inside the engagement's authorized scope and Rules of Engagement.
It is a review checklist, not an authorization to test additional targets.

## Workflow

1. Map the identity model: register each available role (for example admin, tenant-a, tenant-b, anonymous) with `upsert_identity` and capture a baseline request per role.
2. Enumerate object references and tenant selectors from observed traffic (`traffic_search`) before sending any replay.
3. Use `traffic_replay_matrix` to compare status, length and JSON structure across identities for the same operation. Treat a differential only as a hypothesis until an oracle confirms it.
4. Check write-side boundary transitions: role changes, ownership transfer, invite/accept flows, bulk operations and export endpoints.
5. Keep every replay minimal and non-destructive; stop at the first boundary signal and record a reproducible finding with redacted evidence.
6. Never brute-force identifiers when a deterministic comparison is possible; respect WAF circuit-breaker signals.

## Evidence discipline

- Record the exact request/response pair and which identities differ.
- Link evidence to the finding; do not present unconfirmed candidates as verified findings.
- Save raw output as artifacts and keep the report redacted.

See `references/checklist.md` for the boundary checklist.
