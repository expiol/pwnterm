import type {
  ExplorationAnchor,
  ExplorationEdge,
  ExplorationNode,
  ExplorationProjection,
} from "../types";

export const EXPLORATION_SCHEMA_VERSION = "pwnterm.exploration-projection/1";

export const EXPLORATION_KINDS = ["goal", "intent", "fact", "finding", "hint"] as const;
export type ExplorationKnownKind = (typeof EXPLORATION_KINDS)[number];

export const EXPLORATION_RELATIONS = ["spawns", "derived_from", "yields", "proves"] as const;
export type ExplorationKnownRelation = (typeof EXPLORATION_RELATIONS)[number];

export type ExplorationKindFilter = "all" | ExplorationKnownKind;

export const EXPLORATION_KIND_RANK: Record<string, number> = {
  goal: 0,
  intent: 1,
  fact: 2,
  finding: 3,
  hint: 4,
};

export const EXPLORATION_RELATION_RANK: Record<string, number> = {
  spawns: 0,
  derived_from: 1,
  yields: 2,
  proves: 3,
};

/** Card geometry shared by the layout engine and the CSS comments. */
export const EXPLORATION_NODE_WIDTH = 276;
export const EXPLORATION_NODE_HEIGHT = 100;

const COLUMN_WIDTH = 300;
const COLUMN_GAP = 112;
const NODE_GAP = 16;
const PAD_X = 36;
const PAD_TOP = 32;
const PAD_BOTTOM = 32;
const MIN_WIDTH = 760;
const MIN_HEIGHT = 440;

const MAX_BARYCENTER_PASSES = 4;

export interface ExplorationLayoutNode {
  node: ExplorationNode;
  x: number;
  y: number;
  width: number;
  height: number;
  /** Original longest-path layer (after cycle-safe SCC condensation). */
  layer: number;
  /** Compressed left-to-right column index. */
  column: number;
  /** Vertical index inside the column after barycenter ordering. */
  order: number;
  inPortX: number;
  inPortY: number;
  outPortX: number;
  outPortY: number;
}

export interface ExplorationLayoutEdge {
  id: string;
  edge: ExplorationEdge;
  path: string;
  labelX: number;
  labelY: number;
  relation: string;
  /** The arrow points right-to-left (for example intent derived_from prerequisite). */
  backward: boolean;
  sameColumn: boolean;
  dashed: boolean;
}

export interface ExplorationLayoutLayer {
  column: number;
  layer: number;
  nodeIds: string[];
}

export interface ExplorationLayout {
  width: number;
  height: number;
  nodes: ExplorationLayoutNode[];
  nodeById: Map<string, ExplorationLayoutNode>;
  edges: ExplorationLayoutEdge[];
  edgeById: Map<string, ExplorationLayoutEdge>;
  layers: ExplorationLayoutLayer[];
}

export type ExplorationSelection =
  | { kind: "node"; id: string }
  | { kind: "edge"; id: string }
  | null;

export interface ExplorationSpotlight {
  active: boolean;
  nodeIds: Set<string>;
  edgeIds: Set<string>;
}

export interface ExplorationAssetRef {
  assetId: string;
  assetType?: string;
}

export interface ExplorationPayloadRow {
  key: string;
  value: string;
  multiline: boolean;
}

export type ExplorationStatusTone = "ok" | "warn" | "bad" | "info" | "neutral";

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function text(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

function uniqueStrings(value: unknown): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of asArray(value)) {
    const s = text(item);
    if (!s || seen.has(s)) continue;
    seen.add(s);
    out.push(s);
  }
  return out;
}

function firstString(...values: unknown[]): string {
  for (const value of values) {
    const s = text(value);
    if (s) return s;
  }
  return "";
}

/**
 * Defensive normalization of GET /api/v1/tasks/{taskRef}/exploration.
 * Drops malformed rows, dangling edges/anchors, self-loops and duplicates so
 * the layout engine can assume a well-formed graph.
 */
export function normalizeExploration(raw: unknown): ExplorationProjection {
  const source = asRecord(raw) || {};
  const nodes: ExplorationNode[] = [];
  const nodeIds = new Set<string>();

  for (const item of asArray(source.nodes)) {
    const row = asRecord(item);
    if (!row) continue;
    const id = text(row.id);
    if (!id || nodeIds.has(id)) continue;
    nodeIds.add(id);

    const node: ExplorationNode = {
      id,
      kind: text(row.kind).toLowerCase() || "unknown",
      title: text(row.title) || id,
    };
    const status = text(row.status);
    if (status) node.status = status;
    const assetRefs = uniqueStrings(row.assetRefs);
    if (assetRefs.length) node.assetRefs = assetRefs;
    const evidenceRefs = uniqueStrings(row.evidenceRefs);
    if (evidenceRefs.length) node.evidenceRefs = evidenceRefs;
    const payload = asRecord(row.payload);
    if (payload && Object.keys(payload).length) node.payload = payload;
    nodes.push(node);
  }

  const edges: ExplorationEdge[] = [];
  const edgeKeys = new Set<string>();
  for (const item of asArray(source.edges)) {
    const row = asRecord(item);
    if (!row) continue;
    const src = text(row.src);
    const dst = text(row.dst);
    const relation = text(row.relation).toLowerCase();
    if (!src || !dst || !relation || src === dst || !nodeIds.has(src) || !nodeIds.has(dst)) continue;
    const key = `${src}|${relation}|${dst}`;
    if (edgeKeys.has(key)) continue;
    edgeKeys.add(key);
    const edge: ExplorationEdge = { src, dst, relation };
    const payload = asRecord(row.payload);
    if (payload && Object.keys(payload).length) edge.payload = payload;
    edges.push(edge);
  }

  const anchors: ExplorationAnchor[] = [];
  const anchorKeys = new Set<string>();
  for (const item of asArray(source.anchors)) {
    const row = asRecord(item);
    if (!row) continue;
    const nodeId = text(row.nodeId);
    const assetId = text(row.assetId);
    if (!nodeId || !assetId || !nodeIds.has(nodeId)) continue;
    const assetType = text(row.assetType) || "unknown";
    const key = `${nodeId}|${assetId}|${assetType}`;
    if (anchorKeys.has(key)) continue;
    anchorKeys.add(key);
    anchors.push({ nodeId, assetId, assetType });
  }

  const projection: ExplorationProjection = {
    schemaVersion: text(source.schemaVersion) || EXPLORATION_SCHEMA_VERSION,
    taskId: text(source.taskId),
    nodes,
    edges,
    anchors,
  };
  const issueKey = text(source.issueKey);
  if (issueKey) projection.issueKey = issueKey;
  return projection;
}

function payloadSearchText(payload: Record<string, unknown> | undefined): string {
  if (!payload) return "";
  try {
    return JSON.stringify(payload);
  } catch {
    return "";
  }
}

function matchesExplorationNode(node: ExplorationNode, terms: string[], anchors: ExplorationAnchor[]): boolean {
  if (terms.length === 0) return true;
  const haystack = [
    node.id,
    node.kind,
    node.title,
    node.status || "",
    payloadSearchText(node.payload),
    ...(node.assetRefs || []),
    ...(node.evidenceRefs || []),
    ...anchors.flatMap((a) => [a.assetId, a.assetType]),
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return terms.every((term) => haystack.includes(term));
}

/**
 * Filters the exploration graph by free text and node kind. Search covers the
 * node title/id/kind/status, its payload, asset/evidence refs and anchors.
 * Edges are kept only when both endpoints remain.
 */
export function filterExploration(
  projection: ExplorationProjection,
  rawQuery: string,
  kind: ExplorationKindFilter | string = "all"
): ExplorationProjection {
  const terms = rawQuery.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (terms.length === 0 && (!kind || kind === "all")) return projection;

  const anchorsByNode = new Map<string, ExplorationAnchor[]>();
  for (const anchor of projection.anchors) {
    const list = anchorsByNode.get(anchor.nodeId);
    if (list) list.push(anchor);
    else anchorsByNode.set(anchor.nodeId, [anchor]);
  }

  const nodes = projection.nodes.filter(
    (node) =>
      (!kind || kind === "all" || node.kind === kind) &&
      matchesExplorationNode(node, terms, anchorsByNode.get(node.id) || [])
  );
  const nodeIds = new Set(nodes.map((node) => node.id));
  return {
    ...projection,
    nodes,
    edges: projection.edges.filter((edge) => nodeIds.has(edge.src) && nodeIds.has(edge.dst)),
    anchors: projection.anchors.filter((anchor) => nodeIds.has(anchor.nodeId)),
  };
}

/** Node statuses that mark a branch as a resolved dead end or false lead. */
export const EXPLORATION_EXCLUDED_STATUSES = [
  "falsified",
  "stalled",
  "false_positive",
  "duplicate",
  "fixed",
] as const;

export type ExplorationExcludedStatus = (typeof EXPLORATION_EXCLUDED_STATUSES)[number];

/**
 * Lightweight exploration status filter:
 * - "all": no status filtering.
 * - "active": hide excluded branches (falsified / stalled / false_positive /
 *   duplicate / fixed) and every edge attached to them. Surviving ancestors and
 *   descendants stay, but no transitive shortcut edge is invented.
 * - "lineage": keep only the focus node plus its ancestors and descendants.
 *   Falls back to the full graph when the focus node is missing.
 */
export type ExplorationStatusFilter = "all" | "active" | "lineage";

export interface ExplorationFilterOptions {
  query?: string;
  kind?: ExplorationKindFilter | string;
  status?: ExplorationStatusFilter | string;
  /** Deep-link focus node (for example `finding:<id>`); required for "lineage". */
  focusNodeId?: string;
}

export interface ExplorationLineage {
  /** True only when the focus node exists in the projection. */
  active: boolean;
  focusNodeId: string;
  /** The focus node plus every ancestor and descendant. */
  nodeIds: Set<string>;
}

/** Case-insensitive check for the statuses hidden by the "active" filter. */
export function explorationIsExcludedStatus(status?: string): boolean {
  const value = (status || "").trim().toLowerCase();
  return (EXPLORATION_EXCLUDED_STATUSES as readonly string[]).includes(value);
}

function subsetExplorationProjection(
  projection: ExplorationProjection,
  nodeIds: Set<string>
): ExplorationProjection {
  return {
    ...projection,
    nodes: projection.nodes.filter((node) => nodeIds.has(node.id)),
    // Only edges whose two endpoints survive are kept, so no dangling links appear.
    edges: projection.edges.filter((edge) => nodeIds.has(edge.src) && nodeIds.has(edge.dst)),
    anchors: projection.anchors.filter((anchor) => nodeIds.has(anchor.nodeId)),
  };
}

/**
 * Focus node plus all of its ancestors and descendants. Directed edges define
 * ancestry (src -> dst means src precedes dst), matching the spotlight logic.
 * Returns an inactive, empty lineage when the focus is empty or unknown.
 */
export function explorationLineage(
  projection: ExplorationProjection,
  focusNodeId?: string
): ExplorationLineage {
  const focus = (focusNodeId || "").trim();
  const nodeIds = new Set<string>();
  if (!focus || !projection.nodes.some((node) => node.id === focus)) {
    return { active: false, focusNodeId: focus, nodeIds };
  }

  const incoming = new Map<string, string[]>();
  const outgoing = new Map<string, string[]>();
  for (const edge of projection.edges) {
    const inList = incoming.get(edge.dst);
    if (inList) inList.push(edge.src);
    else incoming.set(edge.dst, [edge.src]);
    const outList = outgoing.get(edge.src);
    if (outList) outList.push(edge.dst);
    else outgoing.set(edge.src, [edge.dst]);
  }

  const walk = (adjacency: Map<string, string[]>) => {
    const queue = [focus];
    const seen = new Set<string>([focus]);
    while (queue.length > 0) {
      const current = queue.shift()!;
      nodeIds.add(current);
      for (const next of adjacency.get(current) || []) {
        if (seen.has(next)) continue;
        seen.add(next);
        queue.push(next);
      }
    }
  };
  walk(incoming);
  walk(outgoing);
  return { active: true, focusNodeId: focus, nodeIds };
}

/**
 * Applies the exploration status filter, then free-text and node-kind filters.
 * The status filter is evaluated against the full projection, so searching or
 * narrowing kinds never changes which nodes count as ancestors/descendants.
 * An unknown lineage focus degrades safely to the full graph (still narrowed by
 * query/kind), and every stage keeps edges only when both endpoints survive.
 */
export function filterExplorationProjection(
  projection: ExplorationProjection,
  options: ExplorationFilterOptions = {}
): ExplorationProjection {
  const status = options.status || "all";
  let base = projection;
  if (status === "active") {
    const visible = new Set(
      projection.nodes.filter((node) => !explorationIsExcludedStatus(node.status)).map((node) => node.id)
    );
    base = subsetExplorationProjection(projection, visible);
  } else if (status === "lineage") {
    const lineage = explorationLineage(projection, options.focusNodeId);
    if (lineage.active) base = subsetExplorationProjection(projection, lineage.nodeIds);
  }
  return filterExploration(base, options.query || "", options.kind || "all");
}

/** Stable identity for an edge (the projection intentionally carries no edge id). */
export function explorationEdgeId(edge: ExplorationEdge): string {
  return `${edge.src}|${edge.relation}|${edge.dst}`;
}

/**
 * Layout direction for an edge. `intent -derived_from-> prerequisite intent`
 * is drawn from prerequisite to dependent so prerequisites sit to the left.
 * Every other relation keeps its recorded direction (fact -derived_from->
 * finding is a contradicting-evidence link, not a dependency).
 */
export function explorationLayoutDirection(
  edge: ExplorationEdge,
  nodeById: Map<string, ExplorationNode>
): { src: string; dst: string; reversed: boolean } {
  if (edge.relation === "derived_from") {
    const src = nodeById.get(edge.src);
    const dst = nodeById.get(edge.dst);
    if (src?.kind === "intent" && dst?.kind === "intent") {
      return { src: edge.dst, dst: edge.src, reversed: true };
    }
  }
  return { src: edge.src, dst: edge.dst, reversed: false };
}

function compareExplorationNodes(a: ExplorationNode, b: ExplorationNode): number {
  const ra = EXPLORATION_KIND_RANK[a.kind] ?? 99;
  const rb = EXPLORATION_KIND_RANK[b.kind] ?? 99;
  if (ra !== rb) return ra - rb;
  if (a.title !== b.title) return a.title < b.title ? -1 : 1;
  if (a.id !== b.id) return a.id < b.id ? -1 : 1;
  return 0;
}

/**
 * Iterative Tarjan SCC. Recursion would risk a stack overflow on adversarial
 * deep chains; the projection is server-provided but may still be large.
 */
function stronglyConnectedComponents(ids: string[], adjacency: Map<string, string[]>): string[][] {
  let nextIndex = 0;
  const index = new Map<string, number>();
  const low = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const components: string[][] = [];

  for (const start of ids) {
    if (index.has(start)) continue;
    const frames: Array<{ node: string; next: number }> = [{ node: start, next: 0 }];
    index.set(start, nextIndex);
    low.set(start, nextIndex);
    nextIndex += 1;
    stack.push(start);
    onStack.add(start);

    while (frames.length > 0) {
      const frame = frames[frames.length - 1];
      const neighbors = adjacency.get(frame.node) || [];
      if (frame.next < neighbors.length) {
        const child = neighbors[frame.next];
        frame.next += 1;
        if (!index.has(child)) {
          index.set(child, nextIndex);
          low.set(child, nextIndex);
          nextIndex += 1;
          stack.push(child);
          onStack.add(child);
          frames.push({ node: child, next: 0 });
        } else if (onStack.has(child)) {
          low.set(frame.node, Math.min(low.get(frame.node)!, index.get(child)!));
        }
        continue;
      }

      frames.pop();
      if (frames.length > 0) {
        const parent = frames[frames.length - 1].node;
        low.set(parent, Math.min(low.get(parent)!, low.get(frame.node)!));
      }
      if (low.get(frame.node) === index.get(frame.node)) {
        const component: string[] = [];
        while (stack.length > 0) {
          const member = stack.pop()!;
          onStack.delete(member);
          component.push(member);
          if (member === frame.node) break;
        }
        components.push(component);
      }
    }
  }
  return components;
}

/**
 * Longest-path layering on the SCC-condensed DAG. Every node in a cycle gets
 * the same layer, so arbitrary cycles (including derived_from back-edges) are
 * handled without unbounded relaxation.
 */
function computeExplorationLayers(
  orderedIds: string[],
  orientedAdjacency: Map<string, string[]>,
  nodeOrder: Map<string, number>
): Map<string, number> {
  const components = stronglyConnectedComponents(orderedIds, orientedAdjacency);
  const componentOf = new Map<string, number>();
  components.forEach((component, ci) => component.forEach((id) => componentOf.set(id, ci)));

  const componentMinOrder = components.map((component) =>
    component.reduce((min, id) => Math.min(min, nodeOrder.get(id) ?? 0), Number.POSITIVE_INFINITY)
  );
  const componentAdjacency: Array<Set<number>> = components.map(() => new Set<number>());
  const indegree = new Array<number>(components.length).fill(0);

  for (const [src, neighbors] of orientedAdjacency) {
    const cs = componentOf.get(src);
    if (cs == null) continue;
    for (const dst of neighbors) {
      const cd = componentOf.get(dst);
      if (cd == null || cd === cs) continue;
      if (!componentAdjacency[cs].has(cd)) {
        componentAdjacency[cs].add(cd);
        indegree[cd] += 1;
      }
    }
  }

  const componentLayer = new Array<number>(components.length).fill(0);
  const ready = components.map((_, ci) => ci).filter((ci) => indegree[ci] === 0);
  while (ready.length > 0) {
    ready.sort((a, b) => componentMinOrder[a] - componentMinOrder[b]);
    const current = ready.shift()!;
    const nextLayer = componentLayer[current] + 1;
    for (const next of componentAdjacency[current]) {
      if (nextLayer > componentLayer[next]) componentLayer[next] = nextLayer;
      indegree[next] -= 1;
      if (indegree[next] === 0) ready.push(next);
    }
  }

  const layerOf = new Map<string, number>();
  for (const id of orderedIds) {
    layerOf.set(id, componentLayer[componentOf.get(id) ?? 0] ?? 0);
  }
  return layerOf;
}

function orderExplorationColumns(
  orderedIds: string[],
  layerOf: Map<string, number>,
  validEdges: ExplorationEdge[]
): { columns: string[][]; columnOf: Map<string, number>; layerValues: number[] } {
  const layerValues = Array.from(new Set(orderedIds.map((id) => layerOf.get(id) ?? 0))).sort((a, b) => a - b);
  const columnByLayer = new Map(layerValues.map((layer, column) => [layer, column]));
  const columns: string[][] = layerValues.map(() => []);
  for (const id of orderedIds) columns[columnByLayer.get(layerOf.get(id) ?? 0) ?? 0].push(id);

  const columnOf = new Map<string, number>();
  columns.forEach((ids, column) => ids.forEach((id) => columnOf.set(id, column)));

  const neighbors = new Map<string, string[]>();
  for (const id of orderedIds) neighbors.set(id, []);
  for (const edge of validEdges) {
    neighbors.get(edge.src)?.push(edge.dst);
    neighbors.get(edge.dst)?.push(edge.src);
  }
  for (const list of neighbors.values()) list.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const position = new Map<string, number>();
  columns.forEach((ids) => ids.forEach((id, index) => position.set(id, index)));

  const sweep = (column: number, left: boolean) => {
    const ids = columns[column];
    if (!ids || ids.length === 0) return;
    const targetColumn = left ? column - 1 : column + 1;
    if (targetColumn < 0 || targetColumn >= columns.length) return;
    const scored = ids.map((id, index) => {
      let sum = 0;
      let count = 0;
      for (const neighbor of neighbors.get(id) || []) {
        if (columnOf.get(neighbor) !== targetColumn) continue;
        const neighborPosition = position.get(neighbor);
        if (neighborPosition == null) continue;
        sum += neighborPosition;
        count += 1;
      }
      return { id, score: count > 0 ? sum / count : index, index };
    });
    scored.sort((a, b) => a.score - b.score || a.index - b.index);
    columns[column] = scored.map((item) => item.id);
    columns[column].forEach((id, index) => position.set(id, index));
  };

  for (let pass = 0; pass < MAX_BARYCENTER_PASSES; pass += 1) {
    for (let column = 1; column < columns.length; column += 1) sweep(column, true);
    for (let column = columns.length - 2; column >= 0; column -= 1) sweep(column, false);
  }

  return { columns, columnOf, layerValues };
}

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

/**
 * Deterministic left-to-right exploration layout:
 *   1. Orient dependency edges so prerequisites precede dependents.
 *   2. Condense cycles with Tarjan SCC, then longest-path layer the DAG.
 *   3. Barycenter-order each column (4 forward/backward sweeps).
 *   4. Place fixed-size cards and Bezier edges (parallel edges fan out).
 */
export function computeExplorationLayout(projection: ExplorationProjection): ExplorationLayout {
  const nodeById = new Map<string, ExplorationNode>();
  for (const node of projection.nodes) if (!nodeById.has(node.id)) nodeById.set(node.id, node);
  const orderedNodes = projection.nodes
    .filter((node, index, list) => list.findIndex((n) => n.id === node.id) === index)
    .slice()
    .sort(compareExplorationNodes);
  const orderedIds = orderedNodes.map((node) => node.id);
  const nodeOrder = new Map(orderedIds.map((id, index) => [id, index]));

  const validEdges = projection.edges.filter(
    (edge) => edge.src !== edge.dst && nodeById.has(edge.src) && nodeById.has(edge.dst)
  );

  const orientedAdjacency = new Map<string, string[]>();
  for (const id of orderedIds) orientedAdjacency.set(id, []);
  for (const edge of validEdges) {
    const direction = explorationLayoutDirection(edge, nodeById);
    orientedAdjacency.get(direction.src)?.push(direction.dst);
  }
  for (const list of orientedAdjacency.values()) {
    list.sort((a, b) => (nodeOrder.get(a) ?? 0) - (nodeOrder.get(b) ?? 0));
  }

  const layerOf = computeExplorationLayers(orderedIds, orientedAdjacency, nodeOrder);
  const { columns, layerValues } = orderExplorationColumns(orderedIds, layerOf, validEdges);

  const columnHeights = columns.map((ids) =>
    ids.length > 0 ? ids.length * EXPLORATION_NODE_HEIGHT + (ids.length - 1) * NODE_GAP : 0
  );
  const maxColumnHeight = columnHeights.reduce((max, height) => Math.max(max, height), 0);
  const baseWidth = PAD_X * 2 + columns.length * COLUMN_WIDTH + Math.max(0, columns.length - 1) * COLUMN_GAP;
  const baseHeight = PAD_TOP + maxColumnHeight + PAD_BOTTOM;
  const width = Math.max(MIN_WIDTH, baseWidth);
  const height = Math.max(MIN_HEIGHT, baseHeight);
  const offsetX = (width - baseWidth) / 2;
  const offsetY = (height - baseHeight) / 2;

  const nodes: ExplorationLayoutNode[] = [];
  const boxById = new Map<string, ExplorationLayoutNode>();
  for (let column = 0; column < columns.length; column += 1) {
    const ids = columns[column];
    const columnHeight = columnHeights[column];
    const x = offsetX + PAD_X + column * (COLUMN_WIDTH + COLUMN_GAP) + (COLUMN_WIDTH - EXPLORATION_NODE_WIDTH) / 2;
    const startY = offsetY + PAD_TOP + (maxColumnHeight - columnHeight) / 2;
    ids.forEach((id, order) => {
      const node = nodeById.get(id);
      if (!node) return;
      const y = startY + order * (EXPLORATION_NODE_HEIGHT + NODE_GAP);
      const box: ExplorationLayoutNode = {
        node,
        x,
        y,
        width: EXPLORATION_NODE_WIDTH,
        height: EXPLORATION_NODE_HEIGHT,
        layer: layerOf.get(id) ?? 0,
        column,
        order,
        inPortX: x,
        inPortY: y + EXPLORATION_NODE_HEIGHT / 2,
        outPortX: x + EXPLORATION_NODE_WIDTH,
        outPortY: y + EXPLORATION_NODE_HEIGHT / 2,
      };
      nodes.push(box);
      boxById.set(id, box);
    });
  }

  const pairCounts = new Map<string, number>();
  const pairSeen = new Map<string, number>();
  for (const edge of validEdges) {
    const key = edge.src < edge.dst ? `${edge.src}|${edge.dst}` : `${edge.dst}|${edge.src}`;
    pairCounts.set(key, (pairCounts.get(key) || 0) + 1);
  }

  const edges: ExplorationLayoutEdge[] = [];
  const edgeById = new Map<string, ExplorationLayoutEdge>();
  for (const edge of validEdges) {
    const srcBox = boxById.get(edge.src);
    const dstBox = boxById.get(edge.dst);
    if (!srcBox || !dstBox) continue;

    const pairKey = edge.src < edge.dst ? `${edge.src}|${edge.dst}` : `${edge.dst}|${edge.src}`;
    const totalParallel = pairCounts.get(pairKey) || 1;
    const parallelIndex = pairSeen.get(pairKey) || 0;
    pairSeen.set(pairKey, parallelIndex + 1);
    const fan = (parallelIndex - (totalParallel - 1) / 2) * 18;

    let path = "";
    let rawLabelX = 0;
    let rawLabelY = 0;
    let backward = false;
    let sameColumn = false;

    if (Math.abs(srcBox.x - dstBox.x) < 0.5) {
      sameColumn = true;
      const sx = srcBox.outPortX;
      const sy = srcBox.outPortY + fan * 0.35;
      const dx = dstBox.outPortX;
      const dy = dstBox.outPortY + fan * 0.35;
      const bulge = 48 + Math.abs(dy - sy) * 0.12 + Math.abs(fan);
      const cx = Math.max(sx, dx) + bulge;
      path = `M ${sx} ${sy} C ${cx} ${sy}, ${cx} ${dy}, ${dx} ${dy}`;
      rawLabelX = cx - 4;
      rawLabelY = (sy + dy) / 2;
    } else if (srcBox.x < dstBox.x) {
      const sx = srcBox.outPortX;
      const sy = srcBox.outPortY + fan * 0.45;
      const dx = dstBox.inPortX;
      const dy = dstBox.inPortY + fan * 0.45;
      const span = Math.max(60, dx - sx);
      const c1x = sx + span * 0.45;
      const c2x = dx - span * 0.45;
      path = `M ${sx} ${sy} C ${c1x} ${sy + fan * 0.35}, ${c2x} ${dy + fan * 0.35}, ${dx} ${dy}`;
      rawLabelX = (sx + dx) / 2;
      rawLabelY = (sy + dy) / 2 + fan * 0.55;
    } else {
      backward = true;
      const sx = srcBox.inPortX;
      const sy = srcBox.inPortY + fan * 0.45;
      const dx = dstBox.outPortX;
      const dy = dstBox.outPortY + fan * 0.45;
      const span = Math.max(60, sx - dx);
      const c1x = sx - span * 0.45;
      const c2x = dx + span * 0.45;
      path = `M ${sx} ${sy} C ${c1x} ${sy + fan * 0.35}, ${c2x} ${dy + fan * 0.35}, ${dx} ${dy}`;
      rawLabelX = (sx + dx) / 2;
      rawLabelY = (sy + dy) / 2 + fan * 0.55;
    }

    const item: ExplorationLayoutEdge = {
      id: explorationEdgeId(edge),
      edge,
      path,
      labelX: clamp(rawLabelX, 48, width - 48),
      labelY: clamp(rawLabelY, 20, height - 20),
      relation: edge.relation,
      backward,
      sameColumn,
      dashed: edge.relation === "derived_from",
    };
    edges.push(item);
    edgeById.set(item.id, item);
  }

  return {
    width,
    height,
    nodes,
    nodeById: boxById,
    edges,
    edgeById,
    layers: columns.map((ids, column) => ({ column, layer: layerValues[column], nodeIds: ids })),
  };
}

/**
 * Highlights the selected node/edge plus its full causal ancestry and
 * descendants. Visited sets make cyclic graphs terminate.
 */
export function computeExplorationSpotlight(
  projection: ExplorationProjection,
  selection: ExplorationSelection
): ExplorationSpotlight {
  const nodeIds = new Set<string>();
  const edgeIds = new Set<string>();
  const inactive = (): ExplorationSpotlight => ({ active: false, nodeIds, edgeIds });
  if (!selection) return inactive();

  const incoming = new Map<string, ExplorationEdge[]>();
  const outgoing = new Map<string, ExplorationEdge[]>();
  for (const edge of projection.edges) {
    const inList = incoming.get(edge.dst);
    if (inList) inList.push(edge);
    else incoming.set(edge.dst, [edge]);
    const outList = outgoing.get(edge.src);
    if (outList) outList.push(edge);
    else outgoing.set(edge.src, [edge]);
  }

  const walkUpstream = (startId: string) => {
    const queue = [startId];
    const seen = new Set<string>([startId]);
    while (queue.length > 0) {
      const current = queue.shift()!;
      nodeIds.add(current);
      for (const edge of incoming.get(current) || []) {
        edgeIds.add(explorationEdgeId(edge));
        nodeIds.add(edge.src);
        if (!seen.has(edge.src)) {
          seen.add(edge.src);
          queue.push(edge.src);
        }
      }
    }
  };

  const walkDownstream = (startId: string) => {
    const queue = [startId];
    const seen = new Set<string>([startId]);
    while (queue.length > 0) {
      const current = queue.shift()!;
      nodeIds.add(current);
      for (const edge of outgoing.get(current) || []) {
        edgeIds.add(explorationEdgeId(edge));
        nodeIds.add(edge.dst);
        if (!seen.has(edge.dst)) {
          seen.add(edge.dst);
          queue.push(edge.dst);
        }
      }
    }
  };

  if (selection.kind === "node") {
    if (!projection.nodes.some((node) => node.id === selection.id)) return inactive();
    nodeIds.add(selection.id);
    walkUpstream(selection.id);
    walkDownstream(selection.id);
  } else {
    const edge = projection.edges.find((candidate) => explorationEdgeId(candidate) === selection.id);
    if (!edge) return inactive();
    nodeIds.add(edge.src);
    nodeIds.add(edge.dst);
    edgeIds.add(selection.id);
    walkUpstream(edge.src);
    walkDownstream(edge.dst);
  }

  // Keep every edge that connects two highlighted nodes so the subgraph is coherent.
  for (const edge of projection.edges) {
    if (nodeIds.has(edge.src) && nodeIds.has(edge.dst)) edgeIds.add(explorationEdgeId(edge));
  }
  return { active: nodeIds.size > 0, nodeIds, edgeIds };
}

const PAYLOAD_FIELD_ORDER = [
  "issueKey",
  "name",
  "boardStatus",
  "scope",
  "hypothesisId",
  "domain",
  "targetValue",
  "targetAssetId",
  "parentId",
  "dependsOn",
  "priority",
  "riskLevel",
  "attempts",
  "findingId",
  "conclusion",
  "evidenceId",
  "kind",
  "category",
  "trust",
  "sourceTool",
  "host",
  "severity",
  "confidence",
  "cve",
  "assetId",
  "mergedInto",
  "graphNodeId",
  "graphPayload",
  "linkRelations",
];

export const EXPLORATION_PAYLOAD_FIELD_ORDER = PAYLOAD_FIELD_ORDER;

/**
 * Formats one payload value for the inspector. Primitive arrays render as a
 * comma-separated list; nested objects/arrays render as pretty JSON.
 */
export function formatExplorationPayloadValue(value: unknown): { value: string; multiline: boolean } | null {
  if (value == null) return null;
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed ? { value: trimmed, multiline: trimmed.includes("\n") } : null;
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? { value: String(value), multiline: false } : null;
  }
  if (typeof value === "boolean") return { value: String(value), multiline: false };
  if (Array.isArray(value)) {
    if (value.length === 0) return null;
    const primitive = value.every(
      (item) => typeof item === "string" || typeof item === "number" || typeof item === "boolean"
    );
    if (primitive) {
      const parts = value
        .map((item) => (typeof item === "string" ? item.trim() : String(item)))
        .filter((item) => item !== "");
      return parts.length ? { value: parts.join(", "), multiline: false } : null;
    }
    try {
      return { value: JSON.stringify(value, null, 2), multiline: true };
    } catch {
      return null;
    }
  }
  if (typeof value === "object") {
    try {
      const formatted = JSON.stringify(value, null, 2);
      return formatted && formatted !== "{}" ? { value: formatted, multiline: true } : null;
    } catch {
      return null;
    }
  }
  return null;
}

/** Ordered, display-ready payload rows (known keys first, unknown keys sorted). */
export function explorationPayloadRows(payload?: Record<string, unknown>): ExplorationPayloadRow[] {
  if (!payload) return [];
  const rows: ExplorationPayloadRow[] = [];
  const seen = new Set<string>();
  const push = (key: string) => {
    if (seen.has(key)) return;
    seen.add(key);
    const formatted = formatExplorationPayloadValue(payload[key]);
    if (formatted) rows.push({ key, ...formatted });
  };
  for (const key of PAYLOAD_FIELD_ORDER) if (key in payload) push(key);
  for (const key of Object.keys(payload).sort()) push(key);
  return rows;
}

/** Issue key from the projection, falling back to the goal payload / caller. */
export function explorationIssueKey(projection: ExplorationProjection, fallback = ""): string {
  const direct = text(projection.issueKey);
  if (direct) return direct;
  const goal = projection.nodes.find((node) => node.kind === "goal");
  const fromPayload = text(goal?.payload?.issueKey);
  if (fromPayload) return fromPayload;
  return text(fallback);
}

/** Asset refs for a node, enriched with anchor asset types. */
export function explorationNodeAssetRefs(
  node: ExplorationNode,
  anchors: ExplorationAnchor[]
): ExplorationAssetRef[] {
  const typeByAsset = new Map<string, string>();
  for (const anchor of anchors) {
    if (anchor.nodeId === node.id && anchor.assetId) typeByAsset.set(anchor.assetId, anchor.assetType);
  }
  const ids = new Set<string>();
  for (const id of node.assetRefs || []) if (id) ids.add(id);
  for (const id of typeByAsset.keys()) ids.add(id);
  return Array.from(ids).map((assetId) => ({ assetId, assetType: typeByAsset.get(assetId) }));
}

/** Evidence refs for a node, with payload.evidenceId as a fallback. */
export function explorationEvidenceRefs(node: ExplorationNode): string[] {
  const ids = new Set<string>();
  for (const id of node.evidenceRefs || []) {
    const trimmed = id.trim();
    if (trimmed) ids.add(trimmed);
  }
  const payloadId = text(node.payload?.evidenceId);
  if (payloadId) ids.add(payloadId);
  return Array.from(ids);
}

/** Locate the finding node referenced by an intent/fact payload, if present. */
export function explorationFindingNode(
  projection: ExplorationProjection,
  findingId: string
): ExplorationNode | undefined {
  const id = findingId.trim();
  if (!id) return undefined;
  return projection.nodes.find(
    (node) => node.kind === "finding" && (text(node.payload?.findingId) === id || node.id === `finding:${id}`)
  );
}

/** Tone for a raw, backend-provided status pill. */
export function explorationStatusTone(status?: string): ExplorationStatusTone {
  const value = (status || "").trim().toLowerCase();
  if (!value) return "neutral";
  if (
    ["verified", "confirmed", "done", "completed", "success", "succeeded", "accepted", "supported", "proven", "resolved"].includes(
      value
    )
  ) {
    return "ok";
  }
  if (["rejected", "refuted", "contradicted", "failed", "error", "denied", "blocked", "cancelled"].includes(value)) {
    return "bad";
  }
  if (["candidate", "pending", "unverified", "open", "queued", "needs_review", "trialing", "attempting"].includes(value)) {
    return "warn";
  }
  if (["running", "in_progress", "active"].includes(value)) return "info";
  if (["merged", "archived", "skipped", "duplicate"].includes(value)) return "neutral";
  return "neutral";
}

/** Short, kind-aware subtitle for a node card. */
export function explorationNodeSummary(node: ExplorationNode): {
  primary: string;
  assetCount: number;
  evidenceCount: number;
} {
  const payload = node.payload || {};
  let primary = "";
  switch (node.kind) {
    case "goal":
      primary = firstString(payload.name, payload.issueKey);
      break;
    case "intent":
      primary = firstString(payload.domain, payload.targetValue);
      break;
    case "fact":
      primary = firstString(payload.host, payload.kind);
      break;
    case "finding":
      primary = firstString(payload.severity, payload.cve);
      break;
    case "hint":
      primary = firstString(payload.graphNodeId);
      break;
    default:
      break;
  }
  return {
    primary,
    assetCount: (node.assetRefs || []).length,
    evidenceCount: (node.evidenceRefs || []).length,
  };
}
