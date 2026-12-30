import { describe, expect, it } from "vitest";
import type { CLISnapshot, Conversation, LiveTurnEntry, Run, RuntimeNode, Task } from "../types";
import {
  conversationDisplayLabel,
  conversationTitle,
  filterConversations,
  filterTasks,
  groupTasksByStatus,
  groupTranscriptByRun,
  isLocalRuntime,
  isStatelessDrone,
  pickConversationForTask,
  resolveCurrentRun,
  resolveEngagementBinding,
  runStatusLabel,
  runStatusTone,
  shortRunId,
  sortConversations,
  sortRuns,
  taskLabel,
} from "./console";

const t = (zh: string, _en: string) => zh;

function task(id: string, issueKey: string, name: string, boardStatus: Task["boardStatus"] = "todo"): Task {
  return {
    id,
    issueNumber: Number(issueKey.replace(/\D/g, "")) || 1,
    issueKey,
    boardStatus,
    position: 0,
    name,
    goal: `${name} goal`,
    description: "",
    scope: [],
    status: "open",
    category: "",
    priority: 0,
    createdAt: "2026-12-30T00:00:00Z",
    updatedAt: "2026-12-30T00:00:00Z",
    stats: {
      assets: 0,
      findings: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
      turns: 0,
      tokens: 0,
      comments: 0,
      subTasks: 0,
      subTasksDone: 0,
    },
  };
}

function snapshot(patch: Partial<CLISnapshot> = {}): CLISnapshot {
  return {
    runtimeId: "local",
    runtimeName: "local-cli",
    hostname: "host",
    osArch: "darwin/arm64",
    version: "3.12.0",
    cwd: "/tmp",
    model: "model-x",
    busy: false,
    transcript: [],
    ...patch,
  };
}

function conversation(id: string, patch: Partial<Conversation> = {}): Conversation {
  return {
    id,
    title: "",
    taskId: "",
    runtimeId: "local",
    createdAt: "2026-12-30T00:00:00Z",
    updatedAt: "2026-12-30T00:00:00Z",
    ...patch,
  };
}

function run(id: string, patch: Partial<Run> = {}): Run {
  return {
    id,
    taskId: "tsk_1",
    sessionId: "ses_1",
    runtimeId: "local",
    kind: "main",
    status: "completed",
    modelId: "model-x",
    createdAt: "2026-12-30T00:00:00Z",
    updatedAt: "2026-12-30T00:01:00Z",
    ...patch,
  };
}

function entry(id: string, patch: Partial<LiveTurnEntry> = {}): LiveTurnEntry {
  return {
    id,
    kind: "assistant",
    text: id,
    timestamp: "2026-12-30T00:00:00Z",
    ...patch,
  };
}

describe("engagement binding", () => {
  const tasks = [task("tsk_1", "PWN-1", "Recon API"), task("tsk_2", "PWN-2", "Verify IDOR", "in_progress")];

  it("reports unbound when the snapshot has no active task", () => {
    const binding = resolveEngagementBinding(snapshot(), tasks);
    expect(binding).toEqual({ bound: false, taskId: "", issueKey: "", title: "", label: "" });
  });

  it("resolves the active task by id and renders PWN-N · title", () => {
    const binding = resolveEngagementBinding(snapshot({ activeTaskId: "tsk_1", activeIssueKey: "PWN-1" }), tasks);
    expect(binding).toEqual({
      bound: true,
      taskId: "tsk_1",
      issueKey: "PWN-1",
      title: "Recon API",
      label: "PWN-1 · Recon API",
    });
  });

  it("falls back to the issue key when the task is not on the board", () => {
    const binding = resolveEngagementBinding(snapshot({ activeTaskId: "tsk_gone", activeIssueKey: "PWN-9" }), tasks);
    expect(binding.bound).toBe(true);
    expect(binding.issueKey).toBe("PWN-9");
    expect(binding.taskId).toBe("tsk_gone");
    expect(binding.label).toBe("PWN-9");
  });

  it("uses the active task id when no issue key is present", () => {
    const binding = resolveEngagementBinding(snapshot({ activeTaskId: "tsk_2" }), tasks);
    expect(binding.issueKey).toBe("PWN-2");
    expect(binding.label).toBe("PWN-2 · Verify IDOR");
  });
});

describe("task picker helpers", () => {
  const tasks = [task("tsk_1", "PWN-1", "Recon API"), task("tsk_2", "PWN-2", "Verify IDOR", "in_progress"), task("tsk_3", "PWN-3", "Report", "done")];

  it("searches issue key, title, goal and status", () => {
    expect(filterTasks(tasks, "pwn-2").map((tk) => tk.id)).toEqual(["tsk_2"]);
    expect(filterTasks(tasks, "idor").map((tk) => tk.id)).toEqual(["tsk_2"]);
    expect(filterTasks(tasks, "report goal").map((tk) => tk.id)).toEqual(["tsk_3"]);
    expect(filterTasks(tasks, "  ").map((tk) => tk.id)).toEqual(["tsk_1", "tsk_2", "tsk_3"]);
  });

  it("groups tasks by canonical board column order and drops empty columns", () => {
    const groups = groupTasksByStatus(tasks);
    expect(groups.map((g) => g.status)).toEqual(["todo", "in_progress", "done"]);
    expect(groups.map((g) => g.tasks.map((tk) => tk.id))).toEqual([["tsk_1"], ["tsk_2"], ["tsk_3"]]);
  });

  it("formats task labels", () => {
    expect(taskLabel(tasks[0])).toBe("PWN-1 · Recon API");
    expect(taskLabel({ issueKey: "", id: "tsk_x", name: "" })).toBe("tsk_x");
  });
});

describe("conversation helpers", () => {
  it("sorts newest-updated first and archived conversations last", () => {
    const items = [
      conversation("ses_old", { title: "Old", updatedAt: "2026-12-29T00:00:00Z" }),
      conversation("ses_new", { title: "New", updatedAt: "2026-12-30T02:00:00Z" }),
      conversation("ses_arch", { title: "Archived", updatedAt: "2026-12-31T00:00:00Z", archivedAt: "2026-12-31T01:00:00Z" }),
    ];
    expect(sortConversations(items).map((c) => c.id)).toEqual(["ses_new", "ses_old", "ses_arch"]);
    expect(pickConversationForTask(items)?.id).toBe("ses_new");
  });

  it("picks nothing when every conversation is archived", () => {
    expect(pickConversationForTask([conversation("ses_a", { archivedAt: "2026-12-30T00:00:00Z" })])).toBeUndefined();
    expect(pickConversationForTask([])).toBeUndefined();
  });

  it("builds title / id labels and searches title, id and task", () => {
    expect(conversationTitle(conversation("ses_a"))).toBe("ses_a");
    expect(conversationDisplayLabel(conversation("ses_a", { title: "Recon" }))).toBe("Recon · ses_a");
    const items = [
      conversation("ses_a", { title: "Recon", taskId: "tsk_1" }),
      conversation("ses_b", { title: "Exploit", taskId: "tsk_2" }),
    ];
    expect(filterConversations(items, "exploit").map((c) => c.id)).toEqual(["ses_b"]);
    expect(filterConversations(items, "ses_a").map((c) => c.id)).toEqual(["ses_a"]);
    expect(filterConversations(items, "tsk_1").map((c) => c.id)).toEqual(["ses_a"]);
    expect(filterConversations(items, "")).toHaveLength(2);
  });
});

describe("run helpers", () => {
  it("sorts runs newest-created first", () => {
    const runs = [
      run("run_old", { createdAt: "2026-12-29T00:00:00Z" }),
      run("run_new", { createdAt: "2026-12-30T00:00:00Z" }),
    ];
    expect(sortRuns(runs).map((r) => r.id)).toEqual(["run_new", "run_old"]);
  });

  it("maps run statuses to tones and bilingual labels", () => {
    expect(runStatusTone("running")).toBe("warn");
    expect(runStatusTone("completed")).toBe("ok");
    expect(runStatusTone("failed")).toBe("bad");
    expect(runStatusTone("interrupted")).toBe("neutral");
    expect(runStatusLabel("running", t)).toBe("运行中");
    expect(runStatusLabel("waiting_approval", t)).toBe("待审批");
    expect(runStatusLabel("weird", t)).toBe("weird");
    expect(runStatusLabel(undefined, t)).toBe("未知");
  });

  it("resolves the current run from the snapshot and run list", () => {
    const runs = [run("run_1", { status: "running" })];
    expect(resolveCurrentRun(snapshot({ runId: "run_1", busy: true }), runs)).toMatchObject({
      runId: "run_1",
      status: "running",
    });
    expect(resolveCurrentRun(snapshot({ runId: "run_1", busy: true }), [])?.status).toBe("running");
    expect(resolveCurrentRun(snapshot({ runId: "run_1", busy: false }), [])?.status).toBe("");
    expect(resolveCurrentRun(snapshot(), runs)).toBeNull();
  });

  it("shortens long run ids for dense UI", () => {
    expect(shortRunId("run_short")).toBe("run_short");
    expect(shortRunId("run_0123456789abcdef0123")).toBe("run_0123456789…");
    expect(shortRunId(undefined)).toBe("");
  });
});

describe("transcript grouping by run", () => {
  it("groups entries by runId, keeps first-appearance order and sorts by seq", () => {
    const entries = [
      entry("a3", { runId: "run_a", seq: 3 }),
      entry("b1", { runId: "run_b", seq: 1 }),
      entry("a1", { runId: "run_a", seq: 1 }),
      entry("a2", { runId: "run_a", seq: 2 }),
      entry("b2", { runId: "run_b", seq: 2 }),
    ];
    const groups = groupTranscriptByRun(entries);
    expect(groups.map((g) => g.runId)).toEqual(["run_a", "run_b"]);
    expect(groups[0].entries.map((e) => e.id)).toEqual(["a1", "a2", "a3"]);
    expect(groups[1].entries.map((e) => e.id)).toEqual(["b1", "b2"]);
    expect(groups[0]).toMatchObject({ seqStart: 1, seqEnd: 3 });
    expect(groups[1]).toMatchObject({ seqStart: 1, seqEnd: 2 });
  });

  it("keeps legacy entries without runId in their own group, in stream order", () => {
    const entries = [entry("legacy-1"), entry("legacy-2", { runId: "run_x", seq: 2 }), entry("legacy-3", { runId: "run_x", seq: 1 })];
    const groups = groupTranscriptByRun(entries);
    expect(groups.map((g) => g.runId)).toEqual(["", "run_x"]);
    expect(groups[0].entries.map((e) => e.id)).toEqual(["legacy-1"]);
    expect(groups[1].entries.map((e) => e.id)).toEqual(["legacy-3", "legacy-2"]);
    expect(groups[0].seqStart).toBeUndefined();
  });

  it("handles an empty transcript", () => {
    expect(groupTranscriptByRun([])).toEqual([]);
    expect(groupTranscriptByRun(null)).toEqual([]);
  });
});

describe("runtime classification", () => {
  const node = (patch: Partial<RuntimeNode>): RuntimeNode => ({
    id: "rt_1",
    name: "node",
    hostname: "host",
    osArch: "linux/amd64",
    version: "3.12.0",
    status: "online",
    lastSeenAt: "2026-12-30T00:00:00Z",
    ...patch,
  });

  it("identifies local console runtimes", () => {
    expect(isLocalRuntime(node({ transport: "local" }))).toBe(true);
    expect(isLocalRuntime(node({ role: "brain", transport: "ws" }))).toBe(true);
    expect(isLocalRuntime(node({ role: "recon", transport: "ws" }))).toBe(false);
  });

  it("identifies stateless zero-key drones", () => {
    expect(isStatelessDrone(node({ role: "recon", transport: "ws", model: "" }))).toBe(true);
    expect(isStatelessDrone(node({ role: "recon", transport: "ws", model: "claude-x" }))).toBe(false);
    expect(isStatelessDrone(node({ transport: "local", model: "" }))).toBe(false);
    expect(isStatelessDrone(undefined)).toBe(false);
  });
});
