import { describe, expect, it } from "vitest";
import type { BoardResponse, Task, TaskDetailResponse } from "../types";
import { normalizeBoard, normalizeDetail, normalizeLists, normalizeTask } from "./normalize";

const baseTask = (over: Partial<Task> = {}): Task => ({
  id: "PWN-1",
  issueNumber: 1,
  issueKey: "PWN-1",
  boardStatus: "todo",
  position: 0,
  name: "Recon",
  goal: "",
  description: "",
  scope: [],
  status: "todo",
  category: "",
  priority: 0,
  createdAt: "2026-01-01T00:00:00Z",
  updatedAt: "2026-01-01T00:00:00Z",
  stats: {} as Task["stats"],
  ...over,
});

describe("normalizeTask", () => {
  it("defaults a null scope and stats without dropping other fields", () => {
    const raw = {
      ...baseTask(),
      scope: null as unknown as string[],
      stats: null as unknown as Task["stats"],
    };
    const out = normalizeTask(raw);
    expect(out.scope).toEqual([]);
    expect(out.stats).toEqual({});
    expect(out.issueKey).toBe("PWN-1");
    expect(out.name).toBe("Recon");
  });

  it("keeps populated scope and stats intact", () => {
    const stats = { assets: 2 } as Task["stats"];
    const out = normalizeTask(baseTask({ scope: ["example.com"], stats }));
    expect(out.scope).toEqual(["example.com"]);
    expect(out.stats).toBe(stats);
  });
});

describe("normalizeBoard", () => {
  it("turns null collections into empty arrays while preserving metadata", () => {
    const board = {
      columns: null,
      tasks: null,
      dashboard: { tasks: 3 },
      egress: { listenAddr: "127.0.0.1:0" },
      runtimes: null,
      cliSnapshots: null,
      pendingApprovals: null,
      runningTasks: null,
    } as unknown as BoardResponse;
    const out = normalizeBoard(board);
    expect(out.columns).toEqual([]);
    expect(out.tasks).toEqual([]);
    expect(out.runtimes).toEqual([]);
    expect(out.cliSnapshots).toEqual([]);
    expect(out.pendingApprovals).toEqual([]);
    expect(out.runningTasks).toEqual([]);
    expect(out.dashboard).toEqual({ tasks: 3 });
    expect(out.egress).toEqual({ listenAddr: "127.0.0.1:0" });
  });

  it("normalizes every task inside the board", () => {
    const board = {
      columns: ["todo"],
      tasks: [{ ...baseTask(), scope: null as unknown as string[] }],
      dashboard: {},
      egress: {},
      runtimes: [],
      cliSnapshots: [],
      pendingApprovals: [],
      runningTasks: [],
    } as unknown as BoardResponse;
    const out = normalizeBoard(board);
    expect(out.columns).toEqual(["todo"]);
    expect(out.tasks[0].scope).toEqual([]);
  });
});

describe("normalizeDetail", () => {
  it("normalizes the task and every nullable detail collection", () => {
    const detail = {
      task: { ...baseTask(), scope: null as unknown as string[] },
      running: true,
      comments: null,
      subTasks: null,
      hypotheses: null,
      approvals: null,
      findings: null,
      evidence: null,
      artifacts: null,
      assets: null,
      coverage: { total: 2, tested: 1, coveragePercent: 50 },
      traffic: null,
      identities: null,
    } as unknown as TaskDetailResponse;
    const out = normalizeDetail(detail);
    expect(out.task.scope).toEqual([]);
    const listKeys = [
      "comments",
      "subTasks",
      "hypotheses",
      "approvals",
      "findings",
      "evidence",
      "artifacts",
      "assets",
      "traffic",
      "identities",
    ] as const;
    for (const key of listKeys) expect(out[key]).toEqual([]);
    expect(out.running).toBe(true);
    expect(out.coverage).toEqual({ total: 2, tested: 1, coveragePercent: 50 });
  });
});

describe("normalizeLists", () => {
  it("coerces nullish list keys to empty arrays and leaves other keys alone", () => {
    const out = normalizeLists<Record<string, unknown>>({
      items: null,
      evidence: undefined,
      artifacts: null,
      other: null,
    });
    expect(out).toEqual({ items: [], evidence: [], artifacts: [], other: null });
  });

  it("does not invent list keys that the response omits", () => {
    const out = normalizeLists<Record<string, unknown>>({ other: 1 });
    expect(out).toEqual({ other: 1 });
    expect("items" in out).toBe(false);
  });

  it("preserves already-populated arrays", () => {
    const items = [{ id: "a" }];
    const out = normalizeLists<{ items: Array<{ id: string }> }>({ items });
    expect(out.items).toBe(items);
  });

  it("returns non-object payloads untouched", () => {
    const arr = [1, 2, 3];
    expect(normalizeLists(null)).toBeNull();
    expect(normalizeLists(arr)).toBe(arr);
    expect(normalizeLists(7)).toBe(7);
  });
});
