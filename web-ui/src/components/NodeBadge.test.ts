import { describe, expect, it } from "vitest";
import type { BoardResponse } from "../types";
import { applyCliEvent } from "../lib/workspace";
import { normalizeNodeRole } from "./NodeBadge";

describe("Multi-node Fleet Web UI helpers", () => {
  it("normalizes node roles and aliases cleanly", () => {
    expect(normalizeNodeRole("jumpbox")).toBe("relay");
    expect(normalizeNodeRole("pivot")).toBe("relay");
    expect(normalizeNodeRole("scanner")).toBe("recon");
    expect(normalizeNodeRole("verifier")).toBe("verify");
    expect(normalizeNodeRole("callback")).toBe("oob");
    expect(normalizeNodeRole("coordinator")).toBe("brain");
  });

  it("isolates streaming CLI events per runtimeId instead of collapsing remote drones into snaps[0]", () => {
    const initial: BoardResponse = {
      columns: ["todo", "in_progress", "done"],
      tasks: [],
      dashboard: {
        tasks: 0,
        activeTasks: 0,
        completed: 0,
        assets: 0,
        findings: 0,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
        traffic: 0,
        pendingApprovals: 0,
      },
      egress: {
        listenAddr: "127.0.0.1:0",
        allowedRequests: 0,
        blockedRequests: 0,
        wafBlocks: 0,
        upstream: { enabled: false, locked: false },
      },
      runtimes: [
        {
          id: "rt_brain",
          name: "macbook",
          hostname: "mac.local",
          osArch: "darwin/arm64",
          version: "2.1.0",
          status: "online",
          role: "brain",
          lastSeenAt: "2026-12-18T00:00:00Z",
        },
        {
          id: "rt_recon1",
          name: "recon-vps",
          hostname: "vps-01",
          osArch: "linux/amd64",
          version: "2.1.0",
          status: "online",
          role: "recon",
          lastSeenAt: "2026-12-18T00:00:00Z",
        },
      ],
      cliSnapshots: [
        {
          runtimeId: "rt_brain",
          runtimeName: "macbook",
          hostname: "mac.local",
          osArch: "darwin/arm64",
          version: "2.1.0",
          cwd: "/work",
          model: "deepseek-flash",
          busy: false,
          transcript: [],
        },
      ],
      pendingApprovals: [],
      runningTasks: [],
    };

    const next = applyCliEvent(initial, {
      kind: "cli_delta",
      runtimeId: "rt_recon1",
      entryId: "ent_1",
      delta: "Scanning external subdomains...",
    });

    expect(next.cliSnapshots).toHaveLength(2);
    expect(next.cliSnapshots[0].transcript).toHaveLength(0);
    expect(next.cliSnapshots[1].runtimeId).toBe("rt_recon1");
    expect(next.cliSnapshots[1].runtimeName).toBe("recon-vps");
    expect(next.cliSnapshots[1].transcript?.[0].text).toBe("Scanning external subdomains...");
  });
});
