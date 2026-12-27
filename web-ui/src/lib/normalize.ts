import type {
  BoardResponse,
  GraphEvidenceDocument,
  Task,
  TaskDetailResponse,
  TopologySnapshot,
} from "../types";

// The hub can send `null` for a list that has no rows yet (an issue with
// assets but no comments, findings or hypotheses). The views read these as
// arrays, so every response is normalized here once, at the fetch boundary.
const list = <T,>(v: T[] | null | undefined): T[] => (Array.isArray(v) ? v : []);

export function normalizeTask(t: Task): Task {
  return { ...t, scope: list(t.scope), stats: t.stats ?? ({} as Task["stats"]) };
}

export function normalizeBoard(b: BoardResponse): BoardResponse {
  return {
    ...b,
    columns: list(b.columns),
    tasks: list(b.tasks).map(normalizeTask),
    runtimes: list(b.runtimes),
    cliSnapshots: list(b.cliSnapshots),
    pendingApprovals: list(b.pendingApprovals),
    runningTasks: list(b.runningTasks),
  };
}

export function normalizeDetail(d: TaskDetailResponse): TaskDetailResponse {
  return {
    ...d,
    task: normalizeTask(d.task),
    comments: list(d.comments),
    subTasks: list(d.subTasks).map(normalizeTask),
    hypotheses: list(d.hypotheses),
    approvals: list(d.approvals),
    findings: list(d.findings),
    evidence: list(d.evidence),
    artifacts: list(d.artifacts),
    assets: list(d.assets),
    traffic: list(d.traffic),
    identities: list(d.identities),
  };
}

export function normalizeTopology(s: TopologySnapshot): TopologySnapshot {
  return {
    ...s,
    zones: list(s.zones),
    groups: list(s.groups).map((g) => ({ ...g, memberIds: list(g.memberIds) })),
    nodes: list(s.nodes).map((n) => ({
      ...n,
      cidrs: list(n.cidrs),
      tech: list(n.tech),
      identityRoles: list(n.identityRoles),
      assetIds: list(n.assetIds),
      findingIds: list(n.findingIds),
      evidenceIds: list(n.evidenceIds),
      sessionIds: list(n.sessionIds),
      endpointSamples: list(n.endpointSamples),
      metrics: n.metrics ?? {},
    })),
    edges: list(s.edges).map((e) => ({
      ...e,
      identityRoles: list(e.identityRoles),
      evidenceIds: list(e.evidenceIds),
      sessionIds: list(e.sessionIds),
    })),
    attackPaths: list(s.attackPaths).map((p) => ({ ...p, hops: list(p.hops) })),
    summary: s.summary ?? {
      totalNodes: 0,
      totalEdges: 0,
      totalGroups: 0,
      externalHosts: 0,
      internalHosts: 0,
      rolledUpEndpoints: 0,
      activeRelays: 0,
      proxyProfiles: 0,
      activeSessions: 0,
      verifiedFindings: 0,
      candidateFindings: 0,
    },
  };
}

export function normalizeGraphEvidence(d: GraphEvidenceDocument): GraphEvidenceDocument {
  return {
    ...d,
    graph: {
      ...(d.graph || { fromRuntime: "local", relation: "observes" }),
      identityRoles: list(d.graph?.identityRoles),
    },
    links: list(d.links),
    verification: {
      truth: d.verification?.truth ?? { evidenceId: d.id, exists: true, verified: false },
      receipts: list(d.verification?.receipts),
    },
  };
}

// List endpoints answer `{ items }`, findings carry `evidence`/`artifacts`,
// and topology snapshots carry `zones`/`groups`/`nodes`/`edges`/`attackPaths`.
const LIST_KEYS = ["items", "evidence", "artifacts", "zones", "groups", "nodes", "edges", "attackPaths"];

export function normalizeLists<R>(r: R): R {
  if (!r || typeof r !== "object" || Array.isArray(r)) return r;
  const out: Record<string, unknown> = { ...(r as Record<string, unknown>) };
  for (const k of LIST_KEYS) if (k in out && out[k] == null) out[k] = [];
  return out as R;
}
