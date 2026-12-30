import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { CLISnapshot, Run, Task } from "../types";
import { resolveEngagementBinding } from "../lib/console";

vi.mock("../lib/workspace", () => ({
  useWorkspace: () => ({
    t: (zh: string, _en: string) => zh,
    openIssue: () => {},
  }),
}));

import { ConsoleContextBar } from "./ConsoleContextBar";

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

const task = {
  id: "tsk_1",
  issueKey: "PWN-1",
  name: "Recon API",
  boardStatus: "in_progress",
} as Task;

const run: Run = {
  id: "run_0123456789abcdef",
  taskId: "tsk_1",
  sessionId: "ses_1",
  status: "running",
  modelId: "model-x",
  createdAt: "2026-12-30T00:00:00Z",
  updatedAt: "2026-12-30T00:01:00Z",
};

function render(patch: Partial<CLISnapshot>, runs: Run[] = []): string {
  const snap = snapshot(patch);
  return renderToStaticMarkup(
    <ConsoleContextBar
      snap={snap}
      binding={resolveEngagementBinding(snap, [task])}
      runs={runs}
      onOpenHistory={() => {}}
      onOpenSessions={() => {}}
      onNewSession={() => {}}
      onChangeTask={() => {}}
      onInterrupt={() => {}}
    />,
  );
}

describe("ConsoleContextBar SSR", () => {
  it("shows the bound engagement, current session and current run with an interrupt control", () => {
    const html = render(
      {
        activeTaskId: "tsk_1",
        activeIssueKey: "PWN-1",
        conversationId: "ses_abc",
        conversationTitle: "Recon session",
        runId: "run_0123456789abcdef",
        busy: true,
      },
      [run],
    );
    expect(html).toContain("任务绑定");
    expect(html).toContain("PWN-1");
    expect(html).toContain("Recon API");
    expect(html).toContain("当前会话");
    expect(html).toContain("Recon session");
    expect(html).toContain("ses_abc");
    expect(html).toContain("当前运行");
    expect(html).toContain("run_0123456789…");
    expect(html).toContain("运行中");
    expect(html).toContain("中断");
    expect(html).not.toContain("未绑定任务");
    expect(html).not.toContain('disabled=""');
  });

  it("shows the unbound warning and empty session/run states for a fresh runtime", () => {
    const html = render({});
    expect(html).toContain("未绑定任务 — 指令不会归档");
    expect(html).toContain("尚未开始会话 — 发送指令后自动创建");
    expect(html).toContain("无进行中的运行");
    expect(html).toContain("空闲");
    expect(html).toContain('disabled=""');
  });

  it("exposes accessible labels for the context strip and actions", () => {
    const html = render({ activeTaskId: "tsk_1", activeIssueKey: "PWN-1" });
    expect(html).toContain('aria-label="运行上下文"');
    expect(html).toContain('title="打开任务 PWN-1 · Recon API"');
    expect(html).toContain('title="搜索并更换当前任务绑定"');
    expect(html).toContain('title="打开会话列表"');
    expect(html).toContain('title="新建会话并打开"');
  });
});
