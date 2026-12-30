import { describe, expect, it } from "vitest";
import type { ExplorationAnchor, ExplorationEdge, ExplorationNode, ExplorationProjection } from "../types";
import {
  EXPLORATION_EXCLUDED_STATUSES,
  computeExplorationLayout,
  computeExplorationSpotlight,
  explorationEdgeId,
  explorationEvidenceRefs,
  explorationFindingNode,
  explorationIsExcludedStatus,
  explorationIssueKey,
  explorationLineage,
  explorationLayoutDirection,
  explorationNodeAssetRefs,
  explorationNodeSummary,
  explorationPayloadRows,
  explorationStatusTone,
  filterExploration,
  filterExplorationProjection,
  formatExplorationPayloadValue,
  normalizeExploration,
} from "./exploration";

function node(
  id: string,
  kind: string,
  title: string,
  extra: Partial<ExplorationNode> = {}
): ExplorationNode {
  return { id, kind, title, ...extra };
}

function edge(src: string, dst: string, relation: string): ExplorationEdge {
  return { src, dst, relation };
}

function projection(
  nodes: ExplorationNode[],
  edges: ExplorationEdge[] = [],
  anchors: ExplorationAnchor[] = [],
  issueKey?: string
): ExplorationProjection {
  const p: ExplorationProjection = {
    schemaVersion: "pwnterm.exploration-projection/1",
    taskId: "tsk_1",
    nodes,
    edges,
    anchors,
  };
  if (issueKey) p.issueKey = issueKey;
  return p;
}

describe("normalizeExploration", () => {
  it("normalizes a well-formed projection and drops malformed rows", () => {
    const raw = {
      schemaVersion: "pwnterm.exploration-projection/1",
      taskId: "tsk_1",
      issueKey: "PWN-1",
      nodes: [
        null,
        { id: "goal:1", kind: "GOAL", title: "  Goal  ", payload: { issueKey: "PWN-1" } },
        { id: "goal:1", kind: "goal", title: "duplicate" },
        {
          id: "intent:1",
          kind: "intent",
          title: "",
          assetRefs: ["asset_1", "asset_1", ""],
          evidenceRefs: ["ev_1", 42],
          payload: [],
        },
      ],
      edges: [
        { src: "goal:1", dst: "intent:1", relation: "SPAWNS" },
        { src: "goal:1", dst: "intent:1", relation: "spawns" },
        { src: "goal:1", dst: "missing", relation: "yields" },
        { src: "goal:1", dst: "goal:1", relation: "spawns" },
        { src: "goal:1", dst: "intent:1", relation: "" },
      ],
      anchors: [
        { nodeId: "intent:1", assetId: "asset_1", assetType: "url" },
        { nodeId: "intent:1", assetId: "asset_1", assetType: "url" },
        { nodeId: "missing", assetId: "asset_1", assetType: "url" },
        { nodeId: "intent:1", assetId: "", assetType: "url" },
      ],
    };

    const p = normalizeExploration(raw);
    expect(p.schemaVersion).toBe("pwnterm.exploration-projection/1");
    expect(p.taskId).toBe("tsk_1");
    expect(p.issueKey).toBe("PWN-1");
    expect(p.nodes.map((n) => n.id)).toEqual(["goal:1", "intent:1"]);
    expect(p.nodes[0]).toMatchObject({ kind: "goal", title: "Goal", payload: { issueKey: "PWN-1" } });
    expect(p.nodes[1].title).toBe("intent:1");
    expect(p.nodes[1].assetRefs).toEqual(["asset_1"]);
    expect(p.nodes[1].evidenceRefs).toEqual(["ev_1"]);
    expect(p.nodes[1].payload).toBeUndefined();
    expect(p.edges).toEqual([{ src: "goal:1", dst: "intent:1", relation: "spawns" }]);
    expect(p.anchors).toEqual([{ nodeId: "intent:1", assetId: "asset_1", assetType: "url" }]);
  });

  it("returns an empty, usable projection for null/unknown input", () => {
    expect(normalizeExploration(null)).toMatchObject({ nodes: [], edges: [], anchors: [] });
    expect(normalizeExploration("nope")).toMatchObject({ nodes: [], edges: [], anchors: [] });
    expect(normalizeExploration({ nodes: null, edges: null, anchors: null })).toMatchObject({
      nodes: [],
      edges: [],
      anchors: [],
    });
  });
});

describe("filterExploration", () => {
  const p = projection(
    [
      node("goal:1", "goal", "Map the API surface"),
      node("intent:1", "intent", "Check BOLA on orders", {
        payload: { domain: "api.acme.com" },
        evidenceRefs: ["ev_orders"],
      }),
      node("intent:2", "intent", "Inspect the admin panel", { payload: { targetValue: "admin.acme.com" } }),
      node("fact:1", "fact", "Orders endpoint exposes other users", {
        payload: { host: "api.acme.com", evidenceId: "ev_orders" },
      }),
      node("finding:1", "finding", "IDOR on /orders", { payload: { severity: "high" } }),
    ],
    [
      edge("goal:1", "intent:1", "spawns"),
      edge("goal:1", "intent:2", "spawns"),
      edge("intent:1", "fact:1", "yields"),
      edge("fact:1", "finding:1", "proves"),
    ],
    [{ nodeId: "intent:1", assetId: "asset_orders", assetType: "url" }],
    "PWN-1"
  );

  it("returns the same projection when there is no query or kind filter", () => {
    expect(filterExploration(p, "  ", "all")).toBe(p);
  });

  it("searches title, id, status, payload, refs and anchors", () => {
    expect(filterExploration(p, "bola", "all").nodes.map((n) => n.id)).toEqual(["intent:1"]);
    expect(filterExploration(p, "intent:2", "all").nodes.map((n) => n.id)).toEqual(["intent:2"]);
    expect(filterExploration(p, "high", "all").nodes.map((n) => n.id)).toEqual(["finding:1"]);
    expect(filterExploration(p, "ev_orders", "all").nodes.map((n) => n.id)).toEqual(["intent:1", "fact:1"]);
    expect(filterExploration(p, "asset_orders", "all").nodes.map((n) => n.id)).toEqual(["intent:1"]);
    expect(filterExploration(p, "api acme", "all").nodes.map((n) => n.id)).toEqual(["intent:1", "fact:1"]);
  });

  it("filters by kind and keeps only edges/anchors whose endpoints remain", () => {
    const onlyIntent = filterExploration(p, "", "intent");
    expect(onlyIntent.nodes.map((n) => n.id)).toEqual(["intent:1", "intent:2"]);
    expect(onlyIntent.edges).toEqual([]);
    expect(onlyIntent.anchors).toEqual([{ nodeId: "intent:1", assetId: "asset_orders", assetType: "url" }]);

    const onlyFinding = filterExploration(p, "", "finding");
    expect(onlyFinding.nodes.map((n) => n.id)).toEqual(["finding:1"]);
    expect(onlyFinding.edges).toEqual([]);
    expect(onlyFinding.anchors).toEqual([]);
  });

  it("returns an empty graph for a query with no matches", () => {
    const none = filterExploration(p, "no-such-node", "all");
    expect(none.nodes).toEqual([]);
    expect(none.edges).toEqual([]);
    expect(none.anchors).toEqual([]);
  });
});

describe("exploration status and lineage filters", () => {
  const p = projection(
    [
      node("goal:1", "goal", "Goal", { status: "in_progress" }),
      node("intent:1", "intent", "Intent 1", { status: "verified" }),
      node("intent:2", "intent", "Intent 2", { status: "falsified" }),
      node("intent:3", "intent", "Intent 3", { status: "stalled" }),
      node("fact:1", "fact", "Fact 1", { status: "verified" }),
      node("fact:2", "fact", "Fact 2", { status: "FALSE_POSITIVE" }),
      node("fact:3", "fact", "Fact 3", { status: "duplicate" }),
      node("finding:1", "finding", "Finding 1", { status: "confirmed" }),
      node("finding:2", "finding", "Finding 2", { status: "fixed" }),
      node("hint:1", "hint", "Hint 1", { status: "stalled" }),
    ],
    [
      edge("goal:1", "intent:1", "spawns"),
      edge("goal:1", "intent:2", "spawns"),
      edge("intent:1", "fact:1", "yields"),
      edge("intent:2", "fact:2", "yields"),
      edge("intent:1", "intent:3", "spawns"),
      edge("intent:3", "fact:3", "yields"),
      edge("fact:1", "finding:1", "proves"),
      edge("fact:3", "finding:2", "proves"),
      edge("fact:1", "hint:1", "yields"),
    ],
    [{ nodeId: "finding:2", assetId: "asset_1", assetType: "url" }]
  );

  it("recognizes the excluded statuses case-insensitively", () => {
    for (const status of ["falsified", "stalled", "false_positive", "duplicate", "fixed", " FALSE_POSITIVE "]) {
      expect(explorationIsExcludedStatus(status)).toBe(true);
    }
    for (const status of ["", undefined, "verified", "candidate", "confirmed", "in_progress"]) {
      expect(explorationIsExcludedStatus(status)).toBe(false);
    }
    expect(EXPLORATION_EXCLUDED_STATUSES).toEqual([
      "falsified",
      "stalled",
      "false_positive",
      "duplicate",
      "fixed",
    ]);
  });

  it("hides excluded branches and their edges without dangling links", () => {
    const active = filterExplorationProjection(p, { status: "active" });
    expect(active.nodes.map((n) => n.id)).toEqual(["goal:1", "intent:1", "fact:1", "finding:1"]);
    expect(active.edges.map(explorationEdgeId)).toEqual([
      "goal:1|spawns|intent:1",
      "intent:1|yields|fact:1",
      "fact:1|proves|finding:1",
    ]);
    const ids = new Set(active.nodes.map((n) => n.id));
    expect(active.edges.every((e) => ids.has(e.src) && ids.has(e.dst))).toBe(true);
    expect(active.anchors).toEqual([]);
    expect(active.nodes.some((n) => explorationIsExcludedStatus(n.status))).toBe(false);
  });

  it("computes the focus lineage (ancestors + descendants) and keeps only internal edges", () => {
    const lineage = explorationLineage(p, "finding:1");
    expect(lineage.active).toBe(true);
    expect(Array.from(lineage.nodeIds).sort()).toEqual(["fact:1", "finding:1", "goal:1", "intent:1"]);

    const only = filterExplorationProjection(p, { status: "lineage", focusNodeId: "finding:1" });
    expect(only.nodes.map((n) => n.id)).toEqual(["goal:1", "intent:1", "fact:1", "finding:1"]);
    expect(only.edges.map(explorationEdgeId)).toEqual([
      "goal:1|spawns|intent:1",
      "intent:1|yields|fact:1",
      "fact:1|proves|finding:1",
    ]);
    const ids = new Set(only.nodes.map((n) => n.id));
    expect(only.edges.every((e) => ids.has(e.src) && ids.has(e.dst))).toBe(true);

    // A fact's lineage includes its ancestors, the finding it proves and the hint it yielded,
    // but not its parent's other (sibling) branches.
    const fact = explorationLineage(p, "fact:1");
    expect(Array.from(fact.nodeIds).sort()).toEqual(["fact:1", "finding:1", "goal:1", "hint:1", "intent:1"]);
  });

  it("degrades safely when the focus node is missing or empty", () => {
    for (const focus of ["", "finding:missing", undefined]) {
      const lineage = explorationLineage(p, focus);
      expect(lineage.active).toBe(false);
      expect(lineage.nodeIds.size).toBe(0);
      const full = filterExplorationProjection(p, { status: "lineage", focusNodeId: focus });
      expect(full.nodes).toHaveLength(p.nodes.length);
      expect(full.edges).toHaveLength(p.edges.length);
    }
    // Other status filters still apply when the focus is missing.
    const active = filterExplorationProjection(p, { status: "active", focusNodeId: "finding:missing" });
    expect(active.nodes).toHaveLength(4);
  });

  it("composes status filtering with search and kind filters", () => {
    const searched = filterExplorationProjection(p, { status: "active", query: "fact", kind: "all" });
    expect(searched.nodes.map((n) => n.id)).toEqual(["fact:1"]);
    expect(searched.edges).toEqual([]);

    const kind = filterExplorationProjection(p, {
      status: "lineage",
      focusNodeId: "finding:1",
      kind: "intent",
    });
    expect(kind.nodes.map((n) => n.id)).toEqual(["intent:1"]);
    expect(kind.edges).toEqual([]);

    // "all" keeps the original projection reference when nothing else filters.
    expect(filterExplorationProjection(p, { status: "all" })).toBe(p);
  });
});

describe("computeExplorationLayout", () => {
  it("lays out goal -> intent -> fact -> finding left-to-right", () => {
    const p = projection(
      [
        node("goal:1", "goal", "Goal"),
        node("intent:1", "intent", "Intent"),
        node("fact:1", "fact", "Fact"),
        node("finding:1", "finding", "Finding"),
      ],
      [
        edge("goal:1", "intent:1", "spawns"),
        edge("intent:1", "fact:1", "yields"),
        edge("fact:1", "finding:1", "proves"),
        edge("goal:1", "finding:1", "yields"),
      ]
    );
    const layout = computeExplorationLayout(p);
    const byId = layout.nodeById;
    const goal = byId.get("goal:1")!;
    const intent = byId.get("intent:1")!;
    const fact = byId.get("fact:1")!;
    const finding = byId.get("finding:1")!;

    expect(layout.nodes).toHaveLength(4);
    expect(goal.column).toBe(0);
    expect(intent.column).toBe(1);
    expect(fact.column).toBe(2);
    expect(finding.column).toBe(3);
    expect(goal.x).toBeLessThan(intent.x);
    expect(intent.x).toBeLessThan(fact.x);
    expect(fact.x).toBeLessThan(finding.x);
    expect(layout.layers).toHaveLength(4);
    expect(layout.edges).toHaveLength(4);
    expect(layout.edges.every((item) => item.path.startsWith("M "))).toBe(true);
    expect(layout.edgeById.get(explorationEdgeId(edge("goal:1", "finding:1", "yields")))?.relation).toBe("yields");
    expect(layout.width).toBeGreaterThanOrEqual(760);
    expect(layout.height).toBeGreaterThanOrEqual(440);

    for (const box of layout.nodes) {
      expect(box.x).toBeGreaterThanOrEqual(0);
      expect(box.y).toBeGreaterThanOrEqual(0);
      expect(box.x + box.width).toBeLessThanOrEqual(layout.width);
      expect(box.y + box.height).toBeLessThanOrEqual(layout.height);
      expect(box.inPortX).toBe(box.x);
      expect(box.outPortX).toBe(box.x + box.width);
    }
  });

  it("is cycle-safe: nodes in an SCC share a layer and downstream nodes still advance", () => {
    const p = projection(
      [
        node("intent:a", "intent", "A"),
        node("intent:b", "intent", "B"),
        node("intent:c", "intent", "C"),
        node("fact:d", "fact", "D"),
      ],
      [
        edge("intent:a", "intent:b", "spawns"),
        edge("intent:b", "intent:c", "spawns"),
        edge("intent:c", "intent:a", "spawns"),
        edge("intent:c", "fact:d", "yields"),
      ]
    );
    const layout = computeExplorationLayout(p);
    const byId = layout.nodeById;
    expect(layout.nodes).toHaveLength(4);
    expect(byId.get("intent:a")!.column).toBe(byId.get("intent:b")!.column);
    expect(byId.get("intent:b")!.column).toBe(byId.get("intent:c")!.column);
    expect(byId.get("fact:d")!.column).toBe(byId.get("intent:c")!.column + 1);
    for (const box of layout.nodes) {
      expect(Number.isFinite(box.x)).toBe(true);
      expect(Number.isFinite(box.y)).toBe(true);
    }
    expect(layout.edges).toHaveLength(4);
  });

  it("places prerequisite intents to the left of dependents and marks derived_from as backward", () => {
    const p = projection(
      [
        node("goal:1", "goal", "Goal"),
        node("intent:parent", "intent", "Parent"),
        node("intent:child", "intent", "Child"),
      ],
      [
        edge("goal:1", "intent:parent", "spawns"),
        edge("intent:parent", "intent:child", "spawns"),
        edge("intent:child", "intent:parent", "derived_from"),
      ]
    );
    const layout = computeExplorationLayout(p);
    const parent = layout.nodeById.get("intent:parent")!;
    const child = layout.nodeById.get("intent:child")!;
    expect(parent.x).toBeLessThan(child.x);
    const derived = layout.edges.find((item) => item.edge.relation === "derived_from")!;
    expect(derived.backward).toBe(true);
    expect(derived.dashed).toBe(true);

    const nodes = new Map(p.nodes.map((n) => [n.id, n]));
    expect(explorationLayoutDirection(edge("intent:child", "intent:parent", "derived_from"), nodes)).toEqual({
      src: "intent:parent",
      dst: "intent:child",
      reversed: true,
    });
    expect(
      explorationLayoutDirection(
        edge("fact:1", "finding:1", "derived_from"),
        new Map([
          ["fact:1", node("fact:1", "fact", "Fact")],
          ["finding:1", node("finding:1", "finding", "Finding")],
        ])
      )
    ).toEqual({ src: "fact:1", dst: "finding:1", reversed: false });
  });

  it("barycenter ordering keeps children under their parent and is deterministic", () => {
    const p = projection(
      [
        node("goal:1", "goal", "Goal"),
        node("intent:a", "intent", "A parent"),
        node("intent:b", "intent", "B parent"),
        node("fact:z", "fact", "z-child of A"),
        node("fact:a", "fact", "a-child of B"),
      ],
      [
        edge("goal:1", "intent:a", "spawns"),
        edge("goal:1", "intent:b", "spawns"),
        edge("intent:a", "fact:z", "yields"),
        edge("intent:b", "fact:a", "yields"),
      ]
    );
    const first = computeExplorationLayout(p);
    const second = computeExplorationLayout(p);
    const intentOrder = first.nodes
      .filter((box) => box.column === 1)
      .sort((a, b) => a.y - b.y)
      .map((box) => box.node.id);
    const factOrder = first.nodes
      .filter((box) => box.column === 2)
      .sort((a, b) => a.y - b.y)
      .map((box) => box.node.id);
    expect(intentOrder).toEqual(["intent:a", "intent:b"]);
    // Initial title order would put fact:a first; barycenter pulls A's child up.
    expect(factOrder).toEqual(["fact:z", "fact:a"]);
    expect(first.nodes.map((box) => [box.node.id, box.x, box.y])).toEqual(
      second.nodes.map((box) => [box.node.id, box.x, box.y])
    );
  });

  it("handles disconnected nodes and unknown kinds/relations without crashing", () => {
    const p = normalizeExploration({
      taskId: "tsk_1",
      nodes: [
        { id: "hint:1", kind: "hint", title: "Loose hint" },
        { id: "goal:1", kind: "goal", title: "Goal" },
        { id: "mystery:1", kind: "mystery", title: "Mystery" },
      ],
      edges: [{ src: "goal:1", dst: "mystery:1", relation: "custom_relation" }],
    });
    const layout = computeExplorationLayout(p);
    expect(layout.nodes).toHaveLength(3);
    expect(layout.edges).toHaveLength(1);
    expect(layout.edges[0].relation).toBe("custom_relation");
    expect(layout.edges[0].dashed).toBe(false);
    expect(layout.layers).toHaveLength(2);
    expect(layout.layers[0].nodeIds).toContain("hint:1");
  });

  it("returns an empty canvas for an empty projection", () => {
    const layout = computeExplorationLayout(projection([]));
    expect(layout.nodes).toEqual([]);
    expect(layout.edges).toEqual([]);
    expect(layout.layers).toEqual([]);
    expect(layout.width).toBeGreaterThan(0);
    expect(layout.height).toBeGreaterThan(0);
  });
});

describe("computeExplorationSpotlight", () => {
  const p = projection(
    [
      node("goal:1", "goal", "Goal"),
      node("intent:1", "intent", "Intent 1"),
      node("intent:2", "intent", "Intent 2"),
      node("fact:1", "fact", "Fact 1"),
      node("finding:1", "finding", "Finding 1"),
    ],
    [
      edge("goal:1", "intent:1", "spawns"),
      edge("goal:1", "intent:2", "spawns"),
      edge("intent:1", "fact:1", "yields"),
      edge("fact:1", "finding:1", "proves"),
      edge("goal:1", "finding:1", "yields"),
    ]
  );

  it("highlights a node with its full ancestry, descendants and coherent edges", () => {
    const spot = computeExplorationSpotlight(p, { kind: "node", id: "intent:1" });
    expect(spot.active).toBe(true);
    expect(Array.from(spot.nodeIds).sort()).toEqual(["fact:1", "finding:1", "goal:1", "intent:1"]);
    expect(spot.edgeIds.has(explorationEdgeId(edge("goal:1", "intent:1", "spawns")))).toBe(true);
    expect(spot.edgeIds.has(explorationEdgeId(edge("intent:1", "fact:1", "yields")))).toBe(true);
    expect(spot.edgeIds.has(explorationEdgeId(edge("fact:1", "finding:1", "proves")))).toBe(true);
    // Both endpoints are highlighted, so the direct goal -> finding edge is coherent.
    expect(spot.edgeIds.has(explorationEdgeId(edge("goal:1", "finding:1", "yields")))).toBe(true);
    expect(spot.edgeIds.has(explorationEdgeId(edge("goal:1", "intent:2", "spawns")))).toBe(false);
    expect(spot.nodeIds.has("intent:2")).toBe(false);
  });

  it("highlights an edge, its endpoints and their causal surroundings", () => {
    const spot = computeExplorationSpotlight(p, {
      kind: "edge",
      id: explorationEdgeId(edge("fact:1", "finding:1", "proves")),
    });
    expect(spot.active).toBe(true);
    expect(Array.from(spot.nodeIds).sort()).toEqual(["fact:1", "finding:1", "goal:1", "intent:1"]);
    expect(spot.edgeIds.has(explorationEdgeId(edge("fact:1", "finding:1", "proves")))).toBe(true);
    expect(spot.edgeIds.has(explorationEdgeId(edge("goal:1", "intent:2", "spawns")))).toBe(false);
  });

  it("returns inactive for null or unknown selections and terminates on cycles", () => {
    expect(computeExplorationSpotlight(p, null).active).toBe(false);
    expect(computeExplorationSpotlight(p, { kind: "node", id: "missing" }).active).toBe(false);
    expect(computeExplorationSpotlight(p, { kind: "edge", id: "missing" }).active).toBe(false);

    const cyclic = projection(
      [node("a", "intent", "A"), node("b", "intent", "B"), node("c", "intent", "C")],
      [edge("a", "b", "spawns"), edge("b", "c", "spawns"), edge("c", "a", "derived_from")]
    );
    const spot = computeExplorationSpotlight(cyclic, { kind: "node", id: "a" });
    expect(spot.active).toBe(true);
    expect(Array.from(spot.nodeIds).sort()).toEqual(["a", "b", "c"]);
  });
});

describe("payload and node helpers", () => {
  it("formats payload values for the inspector", () => {
    expect(formatExplorationPayloadValue("  text  ")).toEqual({ value: "text", multiline: false });
    expect(formatExplorationPayloadValue("line1\nline2")).toEqual({ value: "line1\nline2", multiline: true });
    expect(formatExplorationPayloadValue("   ")).toBeNull();
    expect(formatExplorationPayloadValue(42)).toEqual({ value: "42", multiline: false });
    expect(formatExplorationPayloadValue(false)).toEqual({ value: "false", multiline: false });
    expect(formatExplorationPayloadValue(Number.NaN)).toBeNull();
    expect(formatExplorationPayloadValue(["a", " b ", ""])).toEqual({ value: "a, b", multiline: false });
    expect(formatExplorationPayloadValue([])).toBeNull();
    expect(formatExplorationPayloadValue({ a: 1 })).toMatchObject({ multiline: true });
    expect(formatExplorationPayloadValue({})).toBeNull();
    expect(formatExplorationPayloadValue(undefined)).toBeNull();
  });

  it("orders known payload fields first and skips empty values", () => {
    const rows = explorationPayloadRows({
      zeta: "z",
      issueKey: "PWN-1",
      findingId: "fnd_1",
      scope: ["a", "b"],
      graphPayload: { evidence_ref: "ev_1" },
      empty: "",
      nothing: null,
    });
    expect(rows.map((row) => row.key)).toEqual(["issueKey", "scope", "findingId", "graphPayload", "zeta"]);
    expect(rows[0]).toEqual({ key: "issueKey", value: "PWN-1", multiline: false });
    expect(rows[1]).toEqual({ key: "scope", value: "a, b", multiline: false });
    expect(rows[3].multiline).toBe(true);
    expect(explorationPayloadRows(undefined)).toEqual([]);
  });

  it("resolves issue key, asset refs, evidence refs and finding nodes", () => {
    const p = projection(
      [
        node("goal:1", "goal", "Goal", { payload: { issueKey: "PWN-9" } }),
        node("intent:1", "intent", "Intent", {
          assetRefs: ["asset_b", "asset_a"],
          evidenceRefs: ["ev_1"],
          payload: { evidenceId: "ev_2", findingId: "fnd_1" },
        }),
        node("finding:1", "finding", "Finding", { payload: { findingId: "fnd_1" } }),
      ],
      [],
      [
        { nodeId: "intent:1", assetId: "asset_a", assetType: "url" },
        { nodeId: "intent:1", assetId: "asset_c", assetType: "domain" },
      ]
    );
    expect(explorationIssueKey(p)).toBe("PWN-9");
    expect(explorationIssueKey({ ...p, issueKey: "PWN-1" })).toBe("PWN-1");
    expect(explorationIssueKey(projection([]), "PWN-FALLBACK")).toBe("PWN-FALLBACK");

    const intent = p.nodes[1];
    const refs = explorationNodeAssetRefs(intent, p.anchors);
    expect(refs.map((ref) => ref.assetId)).toEqual(["asset_b", "asset_a", "asset_c"]);
    expect(refs.find((ref) => ref.assetId === "asset_a")?.assetType).toBe("url");
    expect(refs.find((ref) => ref.assetId === "asset_b")?.assetType).toBeUndefined();
    expect(explorationEvidenceRefs(intent)).toEqual(["ev_1", "ev_2"]);
    expect(explorationFindingNode(p, "fnd_1")?.id).toBe("finding:1");
    expect(explorationFindingNode(p, "missing")).toBeUndefined();
  });

  it("derives compact card summaries and status tones", () => {
    expect(
      explorationNodeSummary(
        node("intent:1", "intent", "Intent", {
          payload: { domain: "api.acme.com" },
          assetRefs: ["a"],
          evidenceRefs: ["e1", "e2"],
        })
      )
    ).toEqual({ primary: "api.acme.com", assetCount: 1, evidenceCount: 2 });
    expect(explorationNodeSummary(node("fact:1", "fact", "Fact", { payload: { host: "api.acme.com" } }))).toEqual({
      primary: "api.acme.com",
      assetCount: 0,
      evidenceCount: 0,
    });
    expect(explorationStatusTone("verified")).toBe("ok");
    expect(explorationStatusTone("candidate")).toBe("warn");
    expect(explorationStatusTone("rejected")).toBe("bad");
    expect(explorationStatusTone("running")).toBe("info");
    expect(explorationStatusTone("merged")).toBe("neutral");
    expect(explorationStatusTone("")).toBe("neutral");
  });
});
