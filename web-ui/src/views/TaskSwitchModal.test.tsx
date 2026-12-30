import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { BoardResponse, Task } from "../types";
import type { EngagementBinding } from "../lib/console";

const mocks = vi.hoisted(() => ({
  board: null as BoardResponse | null,
  switchEngagement: vi.fn(async () => ({ ok: true, error: "" })),
}));

vi.mock("../lib/workspace", () => ({
  useWorkspace: () => ({
    t: (zh: string, _en: string) => zh,
    lang: "zh",
    board: mocks.board,
    switchEngagement: mocks.switchEngagement,
  }),
}));

vi.mock("../components/Toast", () => ({
  useToast: () => ({ success: () => {}, error: () => {}, info: () => {} }),
}));

import { TaskSwitchModal } from "./TaskSwitchModal";

function task(id: string, issueKey: string, name: string, boardStatus: Task["boardStatus"]): Task {
  return {
    id,
    issueNumber: 1,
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

const board = {
  columns: [],
  tasks: [
    task("tsk_1", "PWN-1", "Recon API", "todo"),
    task("tsk_2", "PWN-2", "Verify IDOR", "in_progress"),
    task("tsk_3", "PWN-3", "Write report", "done"),
  ],
  dashboard: {},
  egress: {},
  runtimes: [],
  cliSnapshots: [],
  pendingApprovals: [],
  runningTasks: [],
} as unknown as BoardResponse;

const current: EngagementBinding = {
  bound: true,
  taskId: "tsk_1",
  issueKey: "PWN-1",
  title: "Recon API",
  label: "PWN-1 · Recon API",
};

describe("TaskSwitchModal SSR", () => {
  beforeEach(() => {
    mocks.board = board;
  });

  it("renders a searchable, grouped issue picker and marks the current engagement", () => {
    const html = renderToStaticMarkup(
      <TaskSwitchModal current={current} currentRunId="run_1" busy onClose={() => {}} />,
    );
    expect(html).toContain("更换任务");
    expect(html).toContain('aria-label="搜索任务"');
    expect(html).toContain("待办");
    expect(html).toContain("进行中");
    expect(html).toContain("已完成");
    expect(html).toContain("PWN-1");
    expect(html).toContain("Recon API");
    expect(html).toContain("PWN-2");
    expect(html).toContain("Verify IDOR");
    expect(html).toContain("当前绑定");
    expect(html).toContain("当前");
    // The already-bound issue cannot be selected again.
    expect(html).toMatch(/task-pick-item is-current"[^>]*disabled=""/);
  });

  it("explains the unbound state when no engagement is bound", () => {
    const html = renderToStaticMarkup(
      <TaskSwitchModal
        current={{ bound: false, taskId: "", issueKey: "", title: "", label: "" }}
        onClose={() => {}}
      />,
    );
    expect(html).toContain("当前未绑定任务 — 指令不会归档");
    expect(html).not.toContain("当前绑定");
  });

  it("shows an empty state when the board has no issues", () => {
    mocks.board = { ...board, tasks: [] } as BoardResponse;
    const html = renderToStaticMarkup(
      <TaskSwitchModal current={current} onClose={() => {}} />,
    );
    expect(html).toContain("还没有任务");
    expect(html).toContain("先到任务看板新建任务。");
  });
});
