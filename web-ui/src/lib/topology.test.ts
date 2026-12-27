import { describe, expect, it } from "vitest";
import type { TopologySnapshot } from "../types";
import {
  computeTopologyLayout,
  computeTopologySpotlight,
  filterTopologySnapshot,
} from "./topology";

const SAMPLE_TOPOLOGY: TopologySnapshot = {
  schemaVersion: "pwnterm.topology/1",
  generatedAt: "2026-12-27T12:00:00Z",
  taskId: "tsk_1",
  issueKey: "PWN-1",
  taskName: "Enterprise Pivot Assessment",
  zones: [
    { id: "control_plane", label: "Control Plane", order: 0, nodeCount: 2 },
    { id: "relays_and_proxies", label: "Relays & Proxies", order: 1, nodeCount: 2 },
    { id: "external_surface", label: "External Surface", order: 2, nodeCount: 3 },
    { id: "internal_subnets", label: "Internal Subnets", order: 3, nodeCount: 2 },
  ],
  groups: [
    {
      id: "grp:domain:acme.com",
      zone: "external_surface",
      kind: "domain",
      label: "*.acme.com",
      domain: "acme.com",
      memberIds: ["hst:api.acme.com", "epg:api.acme.com", "fnd:fnd_bola"],
    },
    {
      id: "grp:cidr:10.24.0.0/24",
      zone: "internal_subnets",
      kind: "cidr",
      label: "10.24.0.0/24",
      cidr: "10.24.0.0/24",
      memberIds: ["svc:10.24.0.8:6379"],
    },
  ],
  nodes: [
    { id: "rt:local", zone: "control_plane", zoneOrder: 0, kind: "coordinator", label: "@local", risk: "none" },
    { id: "rt:recon1", zone: "control_plane", zoneOrder: 0, kind: "runtime", label: "@recon-1", risk: "none" },
    {
      id: "rt:jumpbox",
      zone: "relays_and_proxies",
      zoneOrder: 1,
      kind: "relay",
      label: "@dmz-jumpbox",
      cidrs: ["10.24.0.0/24"],
      risk: "none",
    },
    {
      id: "ses:ses_redis",
      zone: "relays_and_proxies",
      zoneOrder: 1,
      kind: "session",
      label: "redis-cli-tunnel",
      status: "running",
      sessionIds: ["ses_redis"],
      risk: "none",
    },
    {
      id: "hst:api.acme.com",
      zone: "external_surface",
      zoneOrder: 2,
      groupId: "grp:domain:acme.com",
      kind: "host",
      label: "api.acme.com",
      ip: "203.0.113.10",
      verified: true,
      risk: "critical",
      metrics: { endpointCount: 45, verifiedFindingCount: 1, evidenceCount: 1 },
    },
    {
      id: "epg:api.acme.com",
      zone: "external_surface",
      zoneOrder: 2,
      groupId: "grp:domain:acme.com",
      kind: "endpoint_group",
      label: "45 OpenAPI routes",
      risk: "none",
      metrics: { endpointCount: 45 },
      endpointSamples: ["GET /api/v1/invoices/{id}"],
    },
    {
      id: "fnd:fnd_bola",
      zone: "external_surface",
      zoneOrder: 2,
      groupId: "grp:domain:acme.com",
      kind: "finding",
      label: "Verified BOLA on /api/v1/invoices/1001",
      severity: "critical",
      verified: true,
      verificationLevel: "verified",
      risk: "critical",
      evidenceIds: ["evd_bola_1"],
    },
    {
      id: "svc:10.24.0.8:6379",
      zone: "internal_subnets",
      zoneOrder: 3,
      groupId: "grp:cidr:10.24.0.0/24",
      kind: "service",
      label: "10.24.0.8:6379",
      sublabel: "redis 7.2.4",
      ip: "10.24.0.8",
      port: 6379,
      verified: true,
      risk: "high",
      sessionIds: ["ses_redis"],
    },
  ],
  edges: [
    { id: "e1", src: "rt:local", dst: "rt:recon1", kind: "control_link", rel: "controls", verified: true },
    {
      id: "e2",
      src: "rt:recon1",
      dst: "hst:api.acme.com",
      kind: "probed",
      proxyProfile: "burp-egress",
      identityRoles: ["analyst"],
      trafficCount: 12,
      evidenceIds: ["evd_bola_1"],
      verified: true,
    },
    { id: "e3", src: "hst:api.acme.com", dst: "epg:api.acme.com", kind: "exposes_endpoints", verified: false },
    {
      id: "e4",
      src: "hst:api.acme.com",
      dst: "fnd:fnd_bola",
      kind: "proves_finding",
      evidenceIds: ["evd_bola_1"],
      verified: true,
    },
    { id: "e5", src: "rt:recon1", dst: "rt:jumpbox", kind: "relay_route", transport: "ssh-stdio", verified: true },
    { id: "e6", src: "rt:jumpbox", dst: "ses:ses_redis", kind: "session_tunnel", sessionIds: ["ses_redis"], verified: true },
    { id: "e7", src: "ses:ses_redis", dst: "svc:10.24.0.8:6379", kind: "session_tunnel", sessionIds: ["ses_redis"], verified: true },
    {
      id: "e8",
      src: "hst:api.acme.com",
      dst: "svc:10.24.0.8:6379",
      kind: "attack_edge",
      rel: "reaches",
      evidenceIds: ["evd_bola_1"],
      verified: true,
    },
  ],
  attackPaths: [
    {
      fullyVerified: true,
      evidenceGrade: "evidence_backed",
      minConfidence: 0.9,
      hops: [
        {
          id: 1,
          taskId: "tsk_1",
          src: "api.acme.com",
          dst: "10.24.0.8:6379",
          rel: "reaches",
          evidenceId: "evd_bola_1",
          confidence: 0.9,
          verified: true,
          createdAt: "2026-12-27T12:00:00Z",
        },
      ],
    },
  ],
  summary: {
    totalNodes: 8,
    totalEdges: 8,
    totalGroups: 2,
    externalHosts: 1,
    internalHosts: 1,
    rolledUpEndpoints: 45,
    activeRelays: 1,
    proxyProfiles: 1,
    activeSessions: 1,
    verifiedFindings: 1,
    candidateFindings: 0,
  },
};

describe("4-zone topology layout, filtering, and causal spotlight engine", () => {
  it("lays out 4 strict left-to-right zone columns, domain/CIDR compound frames, and non-empty Bezier paths", () => {
    const layout = computeTopologyLayout(SAMPLE_TOPOLOGY);
    expect(layout.zones).toHaveLength(4);
    for (let i = 1; i < layout.zones.length; i++) {
      expect(layout.zones[i].x).toBeGreaterThan(layout.zones[i - 1].x + layout.zones[i - 1].width);
    }
    expect(layout.groups).toHaveLength(2);
    expect(layout.nodes).toHaveLength(8);
    expect(layout.edges).toHaveLength(8);

    const hostBox = layout.nodeById.get("hst:api.acme.com")!;
    const redisBox = layout.nodeById.get("svc:10.24.0.8:6379")!;
    expect(redisBox.x).toBeGreaterThan(hostBox.x);

    const probedEdge = layout.edgeById.get("e2")!;
    expect(probedEdge.badgeText).toContain("burp-egress");
    expect(probedEdge.badgeText).toContain("analyst");
    expect(probedEdge.path.startsWith("M ")).toBe(true);
  });

  it("preserves upstream Brain & Relay bridge hops when filtering to live sessions", () => {
    const filtered = filterTopologySnapshot(SAMPLE_TOPOLOGY, "sessions", "redis");
    const ids = new Set(filtered.nodes.map((n) => n.id));
    expect(ids.has("svc:10.24.0.8:6379")).toBe(true);
    expect(ids.has("ses:ses_redis")).toBe(true);
    expect(ids.has("rt:jumpbox")).toBe(true);
    expect(ids.has("rt:recon1")).toBe(true);
  });

  it("computes upstream + downstream spotlight chain for node, edge, and attackPath selection", () => {
    const nodeSpot = computeTopologySpotlight(SAMPLE_TOPOLOGY, { kind: "node", id: "fnd:fnd_bola" }, null);
    expect(nodeSpot.active).toBe(true);
    expect(nodeSpot.nodeIds.has("fnd:fnd_bola")).toBe(true);
    expect(nodeSpot.nodeIds.has("hst:api.acme.com")).toBe(true);
    expect(nodeSpot.nodeIds.has("rt:recon1")).toBe(true);
    expect(nodeSpot.nodeIds.has("rt:local")).toBe(true);

    const pathSpot = computeTopologySpotlight(SAMPLE_TOPOLOGY, null, 0);
    expect(pathSpot.active).toBe(true);
    expect(pathSpot.nodeIds.has("hst:api.acme.com")).toBe(true);
    expect(pathSpot.nodeIds.has("svc:10.24.0.8:6379")).toBe(true);
    expect(pathSpot.edgeIds.has("e8")).toBe(true);

    // Filtered-out selection must not dim the remaining graph
    const missingSpot = computeTopologySpotlight(SAMPLE_TOPOLOGY, { kind: "node", id: "hst:filtered-out" }, null);
    expect(missingSpot.active).toBe(false);
  });
});
