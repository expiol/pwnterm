# P2 Exploration Projection

This is the first P2 slice: a deterministic, read-only exploration graph derived
from existing task data. It adds no schema migration and does not change the
verification authority.

## API

```go
projection, err := store.BuildExplorationProjection(ctx, taskRef)
```

HTTP (authenticated, read-only):

```bash
curl -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:8787/api/v1/exploration?task_id=PWN-1'
curl -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:8787/api/v1/tasks/PWN-1/exploration'
```

CLI:

```bash
pwnterm task exploration PWN-1
pwnterm task exploration PWN-1 --json
```

The Web topology page exposes the projection as an "Exploration graph" lens
beside the existing attack topology; the issue drawer and attack-tree tab link
to it directly.

Types live in `internal/platform/exploration_projection.go`:

- `ExplorationProjection`
- `ExplorationNode` (`goal`, `intent`, `fact`, `finding`, `hint`)
- `ExplorationEdge` (`spawns`, `derived_from`, `yields`, `proves`)
- `ExplorationAnchor` (node → asset)

## Mapping

| Source | Projection |
| --- | --- |
| task | `goal` node |
| hypothesis | `intent`; `parent_id` → `spawns`; `depends_on` → `derived_from`; `finding_id` → `yields` |
| evidence | `fact` node, status copied verbatim |
| finding | `finding` node, status copied verbatim; goal `yields` finding |
| evidence links | hypothesis links → intent `yields` fact; supports/reproduces → fact `proves` finding; contradicts → fact `derived_from` finding (original relation retained in edge payload) |
| `finding.evidence_ids` / `evidence.finding_id` | fallback fact `proves` finding only when no explicit contradicting link exists |
| graph edges | pass through only when both endpoints resolve inside this task |
| graph hints | only explicit `NodeHint` nodes become hint nodes |
| assets | node asset refs → anchors |

## Guarantees

- Read-only: no database writes; verification truth is not evaluated or
  promoted.
- Deterministic: no timestamps in the projection; nodes/edges/anchors sorted by
  stable keys.
- Task-isolated: cross-task parent, dependency, evidence, asset and graph-edge
  references are dropped.
- Contradicting evidence is never rendered as `proves`.

## Tests

`internal/platform/exploration_projection_test.go` covers:

- typed node/edge/anchor derivation and ordering;
- deterministic rebuild and read-only DB row counts;
- graph-edge passthrough, fact merging, hint nodes and unknown-relation drops;
- candidate/unverified/contradicted evidence does not promote a finding;
- cross-task data isolation.

## Limits / next

- Exposed through API, CLI and the topology exploration lens; not yet part of
  coverage calculations.
- Hint derivation is explicit-only; no automatic hint synthesis yet.
- List reads use existing Store limits (up to 500 per collection); no pagination.
- Projection is derived on demand, not persisted.
- Finding-level lineage focus and status filtering are implemented in the Web
  exploration lens.
