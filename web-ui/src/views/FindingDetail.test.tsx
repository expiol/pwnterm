import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { Finding } from "../types";

vi.mock("../lib/workspace", () => ({
  useWorkspace: () => ({
    t: (zh: string, _en: string) => zh,
    openIssue: () => {},
    artifactSlices: {},
    loadArtifactSlice: async () => {},
  }),
}));

import { FindingDetail } from "./FindingDetail";

const FINDING: Finding = {
  id: "fnd_1",
  taskId: "tsk_1",
  title: "IDOR on /orders",
  severity: "high",
  confidence: 0.9,
  status: "confirmed",
  createdAt: "2026-01-01T00:00:00Z",
};

describe("FindingDetail exploration lineage entry", () => {
  it("shows the lineage action when the issue key, finding id and callback exist", () => {
    const html = renderToStaticMarkup(
      <FindingDetail finding={FINDING} evidence={[]} artifacts={[]} issueKey="PWN-1" onViewLineage={() => {}} />
    );
    expect(html).toContain("finding-actions");
    expect(html).toContain("查看探索路径");
    expect(html).toContain("PWN-1");
  });

  it("omits the lineage action without a callback or issue key", () => {
    const noCallback = renderToStaticMarkup(
      <FindingDetail finding={FINDING} evidence={[]} artifacts={[]} issueKey="PWN-1" />
    );
    expect(noCallback).not.toContain("查看探索路径");
    const noIssue = renderToStaticMarkup(
      <FindingDetail finding={FINDING} evidence={[]} artifacts={[]} onViewLineage={() => {}} />
    );
    expect(noIssue).not.toContain("查看探索路径");
  });
});
