import type {
  AttackPath,
  TopologyEdge,
  TopologyGroup,
  TopologyNode,
  TopologySnapshot,
  TopologyZoneId,
} from "../types";
import type { T } from "./i18n";

export const CANONICAL_ZONE_IDS: TopologyZoneId[] = [
  "control_plane",
  "relays_and_proxies",
  "external_surface",
  "internal_subnets",
];

export interface ZoneVisualMeta {
  id: TopologyZoneId;
  order: number;
  title: (t: T) => string;
  subtitle: (t: T) => string;
  badgeTone: "accent" | "info" | "warn" | "bad";
}

export const ZONE_VISUAL_META: Record<string, ZoneVisualMeta> = {
  control_plane: {
    id: "control_plane",
    order: 0,
    title: (t) => t("攻击主脑与执行机", "Brain & Control Plane"),
    subtitle: (t) => t("Coordinator · 侦察机 · 验证节点", "Coordinator · Recon · Verifiers"),
    badgeTone: "accent",
  },
  relays_and_proxies: {
    id: "relays_and_proxies",
    order: 1,
    title: (t) => t("跳板机与代理监听", "Relays, Proxies & Tunnels"),
    subtitle: (t) => t("SSH 跳板 · 出口代理 · OAST 回调", "SSH Jumpboxes · Egress · Callbacks"),
    badgeTone: "info",
  },
  external_surface: {
    id: "external_surface",
    order: 2,
    title: (t) => t("外网目标暴露面", "External Target Surface"),
    subtitle: (t) => t("主域边界 · Web 服务 · API 路由聚合", "Root Domains · Web Services · APIs"),
    badgeTone: "warn",
  },
  internal_subnets: {
    id: "internal_subnets",
    order: 3,
    title: (t) => t("目标内网纵深网段", "Internal Subnets & Pivots"),
    subtitle: (t) => t("RFC1918 私网 CIDR · 内网服务与横向移动", "RFC1918 CIDRs · Internal Services"),
    badgeTone: "bad",
  },
};

export type TopologyFilterMode = "all" | "verified" | "high_risk" | "sessions";

/** TopologyView lens: the default 4-zone attack topology or the exploration lineage. */
export type TopologyLens = "attack" | "exploration";

export type TopologySelection =
  | { kind: "node"; id: string }
  | { kind: "edge"; id: string }
  | null;

export interface LayoutZoneColumn {
  id: TopologyZoneId;
  order: number;
  x: number;
  y: number;
  width: number;
  height: number;
  nodeCount: number;
}

export interface LayoutGroupBox {
  group: TopologyGroup;
  x: number;
  y: number;
  width: number;
  height: number;
  memberCount: number;
}

export interface LayoutNodeBox {
  node: TopologyNode;
  x: number;
  y: number;
  width: number;
  height: number;
  inPortX: number;
  inPortY: number;
  outPortX: number;
  outPortY: number;
}

export type EdgeStrokeTone = "verified" | "high" | "tunnel" | "relay" | "candidate" | "neutral";

export interface LayoutEdgePath {
  edge: TopologyEdge;
  path: string;
  labelX: number;
  labelY: number;
  badgeText: string;
  tone: EdgeStrokeTone;
  animated: boolean;
  dashed: boolean;
  isIntraZone: boolean;
}

export interface TopologyLayout {
  width: number;
  height: number;
  zones: LayoutZoneColumn[];
  groups: LayoutGroupBox[];
  nodes: LayoutNodeBox[];
  nodeById: Map<string, LayoutNodeBox>;
  edges: LayoutEdgePath[];
  edgeById: Map<string, LayoutEdgePath>;
}

export interface TopologySpotlight {
  active: boolean;
  nodeIds: Set<string>;
  edgeIds: Set<string>;
}

const KIND_RANK: Record<string, number> = {
  coordinator: 1,
  runtime: 2,
  relay: 3,
  proxy_profile: 4,
  listener: 5,
  oast: 6,
  session: 7,
  host: 8,
  service: 9,
  endpoint_group: 10,
  identity: 11,
  finding: 12,
};

const RISK_RANK: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  candidate: 4,
  info: 5,
  none: 6,
};

function zoneIndexOf(zone: string): number {
  const idx = CANONICAL_ZONE_IDS.indexOf(zone);
  return idx >= 0 ? idx : 2;
}

function compareNodes(a: TopologyNode, b: TopologyNode): number {
  const ra = KIND_RANK[a.kind] ?? 20;
  const rb = KIND_RANK[b.kind] ?? 20;
  if (ra !== rb) return ra - rb;
  if (!!a.verified !== !!b.verified) return a.verified ? -1 : 1;
  const sa = RISK_RANK[a.risk] ?? 6;
  const sb = RISK_RANK[b.risk] ?? 6;
  if (sa !== sb) return sa - sb;
  return (a.label || a.id).localeCompare(b.label || b.id);
}

// Card anatomy (see .topo-node in styles.css): 10px padding, an 18px kind row,
// a 19px label line, an optional 16px sub line and an optional 20px chip row.
function nodeHeightFor(n: TopologyNode): number {
  let h = 72;
  if (n.sublabel || n.ip || n.url) h += 17;
  const hasFooterChips =
    (n.identityRoles?.length || 0) > 0 ||
    (n.tech?.length || 0) > 0 ||
    (n.cidrs?.length || 0) > 0 ||
    (n.metrics?.endpointCount || 0) > 0 ||
    (n.metrics?.evidenceCount || 0) > 0 ||
    (n.metrics?.verifiedFindingCount || 0) > 0 ||
    (n.metrics?.candidateFindingCount || 0) > 0 ||
    (n.sessionIds?.length || 0) > 0;
  if (hasFooterChips) h += 25;
  return h;
}

function matchesNodeSearch(n: TopologyNode, q: string): boolean {
  if (!q) return true;
  const hay = [
    n.id,
    n.kind,
    n.label,
    n.sublabel,
    n.host,
    n.ip,
    n.port ? String(n.port) : "",
    n.url,
    n.severity,
    n.runtimeId,
    n.viaRuntimeId,
    n.proxyProfile,
    ...(n.cidrs || []),
    ...(n.tech || []),
    ...(n.identityRoles || []),
    ...(n.endpointSamples || []),
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return hay.includes(q);
}

/**
 * Filters a TopologySnapshot while preserving upstream/downstream bridge hops
 * so filtered views always show complete causal chains instead of floating islands.
 */
export function filterTopologySnapshot(
  snap: TopologySnapshot,
  mode: TopologyFilterMode,
  rawQuery: string
): TopologySnapshot {
  const q = rawQuery.trim().toLowerCase();
  if (mode === "all" && !q) return snap;

  const seedNodes = new Set<string>();
  const seedEdges = new Set<string>();

  for (const n of snap.nodes) {
    let keep = false;
    if (mode === "all") {
      keep = true;
    } else if (mode === "verified") {
      keep =
        !!n.verified ||
        (n.metrics?.verifiedFindingCount || 0) > 0 ||
        (n.evidenceIds?.length || 0) > 0;
    } else if (mode === "high_risk") {
      keep =
        n.risk === "critical" ||
        n.risk === "high" ||
        n.severity === "critical" ||
        n.severity === "high" ||
        (n.metrics?.verifiedFindingCount || 0) > 0;
    } else if (mode === "sessions") {
      keep =
        n.kind === "session" ||
        n.kind === "listener" ||
        n.kind === "relay" ||
        (n.sessionIds?.length || 0) > 0 ||
        (n.metrics?.activeSessionCount || 0) > 0;
    }
    if (keep && matchesNodeSearch(n, q)) {
      seedNodes.add(n.id);
    }
  }

  for (const e of snap.edges) {
    const edgeMatchesMode =
      (mode === "verified" && (e.verified || (e.evidenceIds?.length || 0) > 0)) ||
      (mode === "sessions" && (e.kind === "session_tunnel" || (e.sessionIds?.length || 0) > 0)) ||
      (mode === "high_risk" && (e.kind === "proves_finding" || e.kind === "attack_edge"));
    const edgeHay = [e.label, e.rel, e.kind, e.proxyProfile, e.transport, ...(e.identityRoles || [])]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    if (edgeMatchesMode && (!q || edgeHay.includes(q))) {
      seedEdges.add(e.id);
      seedNodes.add(e.src);
      seedNodes.add(e.dst);
    }
  }

  // Pull upstream provenance (up to 3 hops backward) so targets stay wired to Brain/Relays.
  const incomingByDst = new Map<string, TopologyEdge[]>();
  for (const e of snap.edges) {
    const list = incomingByDst.get(e.dst) || [];
    list.push(e);
    incomingByDst.set(e.dst, list);
  }
  const frontier = Array.from(seedNodes);
  const depthByNode = new Map<string, number>(frontier.map((id) => [id, 0]));
  while (frontier.length > 0) {
    const cur = frontier.shift()!;
    const d = depthByNode.get(cur) ?? 0;
    if (d >= 3) continue;
    for (const inc of incomingByDst.get(cur) || []) {
      if (mode === "verified" && !inc.verified && inc.kind !== "control_link" && inc.kind !== "relay_route") {
        continue;
      }
      seedEdges.add(inc.id);
      if (!seedNodes.has(inc.src)) {
        seedNodes.add(inc.src);
        depthByNode.set(inc.src, d + 1);
        frontier.push(inc.src);
      }
    }
  }

  const nodes = snap.nodes.filter((n) => seedNodes.has(n.id));
  const nodeSet = new Set(nodes.map((n) => n.id));
  const edges = snap.edges.filter(
    (e) => nodeSet.has(e.src) && nodeSet.has(e.dst) && (seedEdges.has(e.id) || mode === "all")
  );
  const groups = (snap.groups || [])
    .map((g) => ({
      ...g,
      memberIds: (g.memberIds || []).filter((id) => nodeSet.has(id)),
    }))
    .filter((g) => (g.memberIds?.length || 0) > 0);

  return {
    ...snap,
    nodes,
    edges,
    groups,
  };
}

const LOW_SIGNAL_RELS = new Set([
  "controls",
  "exposes",
  "endpoints",
  "probed",
  "proves_finding",
  "spawns_session",
  "tunnels_to",
  "via_relay",
  "relayed_to",
]);

function summarizeEdgeBadge(e: TopologyEdge): string {
  const parts: string[] = [];
  if (e.proxyProfile) parts.push(e.proxyProfile);
  else if (e.transport && e.transport !== "local") parts.push(e.transport);
  else if (e.rel && !LOW_SIGNAL_RELS.has(e.rel)) parts.push(e.rel);

  if (e.identityRoles && e.identityRoles.length > 0) {
    const roles =
      e.identityRoles.length <= 2
        ? e.identityRoles.join("+")
        : `${e.identityRoles[0]}+${e.identityRoles.length - 1}`;
    parts.push(roles);
  }
  const evCount = e.evidenceIds?.length || 0;
  if (evCount > 0) {
    parts.push(`${evCount} evd`);
  } else if (e.sessionIds && e.sessionIds.length > 0 && e.rel === "tunnels_to") {
    parts.push(".cast");
  }
  return parts.join(" · ");
}

function edgeToneOf(e: TopologyEdge, dstNode?: TopologyNode): EdgeStrokeTone {
  if (e.kind === "session_tunnel" || (e.sessionIds && e.sessionIds.length > 0)) return "tunnel";
  if (e.kind === "proves_finding" || e.kind === "attack_edge") {
    if (e.verified) {
      return dstNode?.severity === "critical" || dstNode?.severity === "high" ? "high" : "verified";
    }
    return "candidate";
  }
  if (e.kind === "relay_route" || e.kind === "advertises_cidr") return "relay";
  if (e.verified && (e.evidenceIds?.length || 0) > 0) return "verified";
  if (!e.verified && e.kind === "probed") return "candidate";
  return "neutral";
}

/**
 * Deterministic 4-column tactical layout engine:
 *  - Fixed zone columns (0..3) left-to-right;
 *  - Compound boundary boxes for root domains (Zone 2) and RFC1918 CIDRs (Zone 3);
 *  - Staggered cubic Bezier curves so parallel hops never collide visually.
 */
export function computeTopologyLayout(snap: TopologySnapshot): TopologyLayout {
  const OUTER_PAD_X = 28;
  const OUTER_PAD_Y = 24;
  const ZONE_HEADER_H = 64;
  const ZONE_WIDTH = 308;
  const ZONE_GAP = 100;
  const GROUP_PAD_X = 14;
  const GROUP_HEADER_H = 36;
  const GROUP_PAD_BOTTOM = 14;
  const GROUP_GAP_Y = 18;
  const NODE_GAP_Y = 12;

  const nodesByZone: TopologyNode[][] = [[], [], [], []];
  for (const n of snap.nodes) {
    nodesByZone[zoneIndexOf(n.zone)].push(n);
  }
  for (const bucket of nodesByZone) {
    bucket.sort(compareNodes);
  }

  const groupsByZone: TopologyGroup[][] = [[], [], [], []];
  const groupMap = new Map<string, TopologyGroup>();
  for (const g of snap.groups || []) {
    groupMap.set(g.id, g);
    groupsByZone[zoneIndexOf(g.zone)].push(g);
  }

  const nodeBoxes: LayoutNodeBox[] = [];
  const nodeById = new Map<string, LayoutNodeBox>();
  const groupBoxes: LayoutGroupBox[] = [];
  const zoneHeights = [0, 0, 0, 0];

  for (let z = 0; z < 4; z++) {
    const colX = OUTER_PAD_X + z * (ZONE_WIDTH + ZONE_GAP);
    let cursorY = OUTER_PAD_Y + ZONE_HEADER_H + 18;
    const zNodes = nodesByZone[z];
    const placedIds = new Set<string>();

    // 1. Place compound groups (Domain frames in External Surface, CIDR Subnet frames in Internal Subnets)
    for (const grp of groupsByZone[z]) {
      const members = zNodes.filter((n) => n.groupId === grp.id || (grp.memberIds || []).includes(n.id));
      if (members.length === 0) continue;

      const groupX = colX + 10;
      const groupW = ZONE_WIDTH - 20;
      const groupStartY = cursorY;
      cursorY += GROUP_HEADER_H;

      for (let idx = 0; idx < members.length; idx++) {
        const m = members[idx];
        placedIds.add(m.id);
        const nw = groupW - GROUP_PAD_X * 2;
        const nh = nodeHeightFor(m);
        const nx = groupX + GROUP_PAD_X;
        const ny = cursorY;
        const box: LayoutNodeBox = {
          node: m,
          x: nx,
          y: ny,
          width: nw,
          height: nh,
          inPortX: nx,
          inPortY: ny + nh / 2,
          outPortX: nx + nw,
          outPortY: ny + nh / 2,
        };
        nodeBoxes.push(box);
        nodeById.set(m.id, box);
        cursorY += nh + (idx < members.length - 1 ? NODE_GAP_Y : 0);
      }

      cursorY += GROUP_PAD_BOTTOM;
      groupBoxes.push({
        group: grp,
        x: groupX,
        y: groupStartY,
        width: groupW,
        height: cursorY - groupStartY,
        memberCount: members.length,
      });
      cursorY += GROUP_GAP_Y;
    }

    // 2. Place ungrouped nodes in this zone
    const ungrouped = zNodes.filter((n) => !placedIds.has(n.id));
    for (const n of ungrouped) {
      const nw = ZONE_WIDTH - 36;
      const nh = nodeHeightFor(n);
      const nx = colX + 18;
      const ny = cursorY;
      const box: LayoutNodeBox = {
        node: n,
        x: nx,
        y: ny,
        width: nw,
        height: nh,
        inPortX: nx,
        inPortY: ny + nh / 2,
        outPortX: nx + nw,
        outPortY: ny + nh / 2,
      };
      nodeBoxes.push(box);
      nodeById.set(n.id, box);
      cursorY += nh + NODE_GAP_Y;
    }

    zoneHeights[z] = Math.max(420, cursorY - OUTER_PAD_Y + 24);
  }

  const maxZoneHeight = Math.max(460, ...zoneHeights);
  const zones: LayoutZoneColumn[] = CANONICAL_ZONE_IDS.map((zid, z) => ({
    id: zid,
    order: z,
    x: OUTER_PAD_X + z * (ZONE_WIDTH + ZONE_GAP),
    y: OUTER_PAD_Y,
    width: ZONE_WIDTH,
    height: maxZoneHeight,
    nodeCount: nodesByZone[z].length,
  }));

  // Group parallel edges sharing identical (src, dst) so curves fan out cleanly.
  const pairCounts = new Map<string, number>();
  const pairIndex = new Map<string, number>();
  for (const e of snap.edges) {
    const key = e.src < e.dst ? `${e.src}::${e.dst}` : `${e.dst}::${e.src}`;
    pairCounts.set(key, (pairCounts.get(key) || 0) + 1);
  }

  const edgePaths: LayoutEdgePath[] = [];
  const edgeById = new Map<string, LayoutEdgePath>();

  for (const e of snap.edges) {
    const srcBox = nodeById.get(e.src);
    const dstBox = nodeById.get(e.dst);
    if (!srcBox || !dstBox) continue;

    const pairKey = e.src < e.dst ? `${e.src}::${e.dst}` : `${e.dst}::${e.src}`;
    const totalParallel = pairCounts.get(pairKey) || 1;
    const idx = pairIndex.get(pairKey) || 0;
    pairIndex.set(pairKey, idx + 1);
    const fanOffset = (idx - (totalParallel - 1) / 2) * 18;

    const sameZone = zoneIndexOf(srcBox.node.zone) === zoneIndexOf(dstBox.node.zone);
    let path = "";
    let labelX = 0;
    let labelY = 0;

    if (sameZone) {
      // Intra-zone right-hand tactical bracket arc (e.g. host -> endpoint_group / finding)
      const sx = srcBox.outPortX;
      const sy = srcBox.outPortY + fanOffset * 0.4;
      const dx = dstBox.outPortX;
      const dy = dstBox.outPortY + fanOffset * 0.4;
      const bulge = 34 + Math.min(32, Math.abs(dy - sy) * 0.14) + Math.abs(fanOffset);
      const cx = Math.max(sx, dx) + bulge;
      path = `M ${sx} ${sy} C ${cx} ${sy}, ${cx} ${dy}, ${dx} ${dy}`;
      labelX = cx - 4;
      labelY = (sy + dy) / 2;
    } else if (srcBox.x <= dstBox.x) {
      // Forward left-to-right cross-zone hop
      const sx = srcBox.outPortX;
      const sy = srcBox.outPortY + fanOffset * 0.5;
      const dx = dstBox.inPortX;
      const dy = dstBox.inPortY + fanOffset * 0.5;
      const span = Math.max(60, dx - sx);
      const c1x = sx + span * 0.44;
      const c2x = dx - span * 0.44;
      path = `M ${sx} ${sy} C ${c1x} ${sy + fanOffset}, ${c2x} ${dy + fanOffset}, ${dx} ${dy}`;
      labelX = (sx + dx) / 2;
      labelY = (sy + dy) / 2 + fanOffset * 0.75;
    } else {
      // Reverse callback / OAST / lateral return hop (right-to-left)
      const sx = srcBox.inPortX;
      const sy = srcBox.inPortY + fanOffset * 0.5;
      const dx = dstBox.outPortX;
      const dy = dstBox.outPortY + fanOffset * 0.5;
      const span = Math.max(60, sx - dx);
      const c1x = sx - span * 0.44;
      const c2x = dx + span * 0.44;
      path = `M ${sx} ${sy} C ${c1x} ${sy - 22 + fanOffset}, ${c2x} ${dy - 22 + fanOffset}, ${dx} ${dy}`;
      labelX = (sx + dx) / 2;
      labelY = (sy + dy) / 2 - 16 + fanOffset * 0.75;
    }

    const tone = edgeToneOf(e, dstBox.node);
    const animated =
      tone === "tunnel" ||
      (e.verified && (e.kind === "relay_route" || e.kind === "attack_edge" || e.kind === "proves_finding"));
    const dashed = !e.verified || e.kind === "advertises_cidr" || e.kind === "exposes_endpoints";

    const item: LayoutEdgePath = {
      edge: e,
      path,
      labelX,
      labelY,
      badgeText: summarizeEdgeBadge(e),
      tone,
      animated,
      dashed,
      isIntraZone: sameZone,
    };
    edgePaths.push(item);
    edgeById.set(e.id, item);
  }

  const totalWidth = OUTER_PAD_X * 2 + 4 * ZONE_WIDTH + 3 * ZONE_GAP + 36;
  const totalHeight = OUTER_PAD_Y * 2 + maxZoneHeight;

  return {
    width: totalWidth,
    height: totalHeight,
    zones,
    groups: groupBoxes,
    nodes: nodeBoxes,
    nodeById,
    edges: edgePaths,
    edgeById,
  };
}

/**
 * Computes the highlighted causal subgraph when an operator clicks a Node, an
 * Edge, or an AttackPath pill.
 */
export function computeTopologySpotlight(
  snap: TopologySnapshot,
  selection: TopologySelection,
  attackPathIndex: number | null
): TopologySpotlight {
  const nodeIds = new Set<string>();
  const edgeIds = new Set<string>();

  if (attackPathIndex != null && snap.attackPaths && snap.attackPaths[attackPathIndex]) {
    const ap: AttackPath = snap.attackPaths[attackPathIndex];
    const hopTerms = new Set<string>();
    for (const h of ap.hops || []) {
      if (h.src) hopTerms.add(h.src.toLowerCase());
      if (h.dst) hopTerms.add(h.dst.toLowerCase());
    }
    for (const n of snap.nodes) {
      const candidates = [n.id, n.label, n.host, n.ip, n.ip && n.port ? `${n.ip}:${n.port}` : ""]
        .filter(Boolean)
        .map((s) => s!.toLowerCase());
      if (candidates.some((c) => hopTerms.has(c) || hopTerms.has(c.replace(/^[a-z]+:/, "")))) {
        nodeIds.add(n.id);
      }
    }
    for (const e of snap.edges) {
      if (nodeIds.has(e.src) && nodeIds.has(e.dst)) {
        edgeIds.add(e.id);
      }
    }
    // Include upstream relays/runtimes reaching the path entry nodes
    for (const e of snap.edges) {
      if (nodeIds.has(e.dst) && (e.kind === "relay_route" || e.kind === "control_link" || e.kind === "probed")) {
        edgeIds.add(e.id);
        nodeIds.add(e.src);
      }
    }
    return { active: nodeIds.size > 0, nodeIds, edgeIds };
  }

  if (!selection) {
    return { active: false, nodeIds, edgeIds };
  }

  const incoming = new Map<string, TopologyEdge[]>();
  const outgoing = new Map<string, TopologyEdge[]>();
  for (const e of snap.edges) {
    const inc = incoming.get(e.dst) || [];
    inc.push(e);
    incoming.set(e.dst, inc);
    const out = outgoing.get(e.src) || [];
    out.push(e);
    outgoing.set(e.src, out);
  }

  const walkUpstream = (startId: string) => {
    const q = [startId];
    const seen = new Set<string>([startId]);
    while (q.length > 0) {
      const cur = q.shift()!;
      nodeIds.add(cur);
      for (const e of incoming.get(cur) || []) {
        edgeIds.add(e.id);
        nodeIds.add(e.src);
        if (!seen.has(e.src)) {
          seen.add(e.src);
          q.push(e.src);
        }
      }
    }
  };

  const walkDownstream = (startId: string) => {
    const q = [startId];
    const seen = new Set<string>([startId]);
    while (q.length > 0) {
      const cur = q.shift()!;
      nodeIds.add(cur);
      for (const e of outgoing.get(cur) || []) {
        edgeIds.add(e.id);
        nodeIds.add(e.dst);
        if (!seen.has(e.dst)) {
          seen.add(e.dst);
          q.push(e.dst);
        }
      }
    }
  };

  if (selection.kind === "node") {
    if (!snap.nodes.some((n) => n.id === selection.id)) {
      return { active: false, nodeIds, edgeIds };
    }
    nodeIds.add(selection.id);
    walkUpstream(selection.id);
    walkDownstream(selection.id);
  } else {
    const edge = snap.edges.find((e) => e.id === selection.id);
    if (!edge) {
      return { active: false, nodeIds, edgeIds };
    }
    edgeIds.add(edge.id);
    nodeIds.add(edge.src);
    nodeIds.add(edge.dst);
    walkUpstream(edge.src);
    walkDownstream(edge.dst);
  }

  return { active: nodeIds.size > 0, nodeIds, edgeIds };
}
