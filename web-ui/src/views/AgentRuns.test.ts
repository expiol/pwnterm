import { describe, expect, it } from "vitest";
import type { AgentRun, CLISnapshot, LiveTurnEntry } from "../types";
import { agentRunSteps, agentRunsByRuntime, splitPaneEntries } from "./AgentRuns";

function snapshot(runtimeId: string, transcript: LiveTurnEntry[] = [], agentRuns: AgentRun[] = []): CLISnapshot {
  return {
    runtimeId,
    runtimeName: runtimeId.replace(/^rt_/, ""),
    hostname: runtimeId,
    osArch: "linux/amd64",
    version: "2.1.1",
    cwd: "/tmp",
    model: "",
    busy: false,
    transcript,
    agentRuns,
  };
}

function entry(id: string, timestamp: string, agentRunId?: string): LiveTurnEntry {
  return {
    id,
    kind: agentRunId ? "tool" : "assistant",
    text: id,
    timestamp,
    ...(agentRunId ? { agentRunId, toolName: "Bash", toolInput: "printf probe" } : {}),
  };
}

function run(id: string, runtimeId: string): AgentRun {
  return {
    id,
    runtimeId,
    title: id,
    status: "running",
    startedAt: "2026-12-18T00:00:00Z",
    updatedAt: "2026-12-18T00:00:00Z",
  };
}

describe("Fleet Split-pin agent attribution", () => {
  const coordinator = snapshot(
    "rt_coordinator",
    [
      entry("parent-1", "2026-12-18T00:00:00Z"),
      entry("recon-step", "2026-12-18T00:01:00Z", "arun_recon"),
      entry("relay-step", "2026-12-18T00:02:00Z", "arun_relay"),
      entry("local-step", "2026-12-18T00:03:00Z", "arun_local"),
      entry("parent-2", "2026-12-18T00:04:00Z"),
    ],
    [
      run("arun_recon", "rt_recon"),
      run("arun_relay", "rt_relay"),
      run("arun_local", ""),
    ],
  );
  const recon = snapshot("rt_recon");
  const relay = snapshot("rt_relay");
  const snapshots = [coordinator, recon, relay];

  it("groups runs under their canonical target runtime, with local runs inheriting the owner", () => {
    const grouped = agentRunsByRuntime(snapshots);

    expect(grouped.get("rt_recon")?.map((r) => r.id)).toEqual(["arun_recon"]);
    expect(grouped.get("rt_relay")?.map((r) => r.id)).toEqual(["arun_relay"]);
    expect(grouped.get("rt_coordinator")?.map((r) => r.id)).toEqual(["arun_local"]);
  });

  it("places a target node's streamed agent steps in its Split pane, in time order", () => {
    const grouped = agentRunsByRuntime(snapshots);
    const reconEntries = splitPaneEntries(recon, snapshots, grouped);
    const relayEntries = splitPaneEntries(relay, snapshots, grouped);

    expect(reconEntries.map((e) => e.id)).toEqual(["recon-step"]);
    expect(reconEntries[0].agentRunId).toBe("arun_recon");
    expect(relayEntries.map((e) => e.id)).toEqual(["relay-step"]);
  });

  it("keeps the coordinator's own parent stream and local agent steps, without other nodes' steps", () => {
    const grouped = agentRunsByRuntime(snapshots);
    const entries = splitPaneEntries(coordinator, snapshots, grouped);

    expect(entries.map((e) => e.id)).toEqual(["parent-1", "local-step", "parent-2"]);
  });

  it("keeps per-run nested steps available to AgentRunList", () => {
    const entries = coordinator.transcript || [];

    expect(agentRunSteps(entries, "arun_recon").map((e) => e.id)).toEqual(["recon-step"]);
    expect(agentRunSteps(entries, "arun_recon", 0)).toEqual([]);
  });
});
