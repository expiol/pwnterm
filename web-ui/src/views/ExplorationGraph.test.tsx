import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ExplorationProjection } from "../types";

const mocks = vi.hoisted(() => ({
  data: null as ExplorationProjection | null,
  loading: false,
  error: "",
  reload: () => {},
}));

vi.mock("../lib/workspace", () => ({
  useWorkspace: () => ({
    t: (zh: string, _en: string) => zh,
    openIssue: () => {},
  }),
  useListQuery: () => ({
    data: mocks.data,
    loading: mocks.loading,
    error: mocks.error,
    reload: mocks.reload,
  }),
}));

import { ExplorationGraph } from "./ExplorationGraph";

const FIXTURE: ExplorationProjection = {
  schemaVersion: "pwnterm.exploration-projection/1",
  taskId: "tsk_1",
  issueKey: "PWN-1",
  nodes: [
    { id: "goal:tsk_1", kind: "goal", title: "Map the API surface", status: "in_progress" },
    { id: "intent:1", kind: "intent", title: "Check BOLA on orders", status: "open" },
    { id: "fact:1", kind: "fact", title: "Orders endpoint leaks other users", status: "verified" },
    { id: "finding:1", kind: "finding", title: "IDOR on /orders", status: "candidate" },
    { id: "hint:1", kind: "hint", title: "Try the legacy export route" },
  ],
  edges: [
    { src: "goal:tsk_1", dst: "intent:1", relation: "spawns" },
    { src: "intent:1", dst: "fact:1", relation: "yields" },
    { src: "fact:1", dst: "finding:1", relation: "proves" },
  ],
  anchors: [],
};

describe("ExplorationGraph view smoke", () => {
  beforeEach(() => {
    mocks.data = FIXTURE;
    mocks.loading = false;
    mocks.error = "";
  });

  it("renders the graph, kind/relation legends, search and issue entry", () => {
    const html = renderToStaticMarkup(<ExplorationGraph taskRef="PWN-1" />);
    expect(html).toContain("Map the API surface");
    expect(html).toContain("Check BOLA on orders");
    expect(html).toContain("Orders endpoint leaks other users");
    expect(html).toContain("IDOR on /orders");
    expect(html).toContain("Try the legacy export route");
    expect(html).toContain("目标");
    expect(html).toContain("意图");
    expect(html).toContain("事实");
    expect(html).toContain("发现");
    expect(html).toContain("线索");
    expect(html).toContain("spawns");
    expect(html).toContain("derived_from");
    expect(html).toContain("yields");
    expect(html).toContain("proves");
    expect(html).toContain("搜索探索节点");
    expect(html).toContain("PWN-1");
    expect(html).toContain("exp-node");
    expect(html).toContain("exp-edge-pill");
  });

  it("prompts for a task in fleet-only mode without fetching", () => {
    const html = renderToStaticMarkup(<ExplorationGraph taskRef="__fleet__" />);
    expect(html).toContain("探索图谱仅支持单个任务");
    expect(html).not.toContain("exp-node");
  });

  it("renders the empty-data state", () => {
    mocks.data = { ...FIXTURE, nodes: [], edges: [], anchors: [] };
    const html = renderToStaticMarkup(<ExplorationGraph taskRef="PWN-1" />);
    expect(html).toContain("尚无探索数据");
    expect(html).not.toContain("exp-node");
  });

  it("renders status filters and enables the lineage filter only for a valid focus node", () => {
    const plain = renderToStaticMarkup(<ExplorationGraph taskRef="PWN-1" />);
    expect(plain).toContain("探索状态");
    expect(plain).toContain("隐藏已排除分支");
    expect(plain).toContain("仅当前 finding 谱系");
    // No deep-link focus: the lineage filter is visible but disabled.
    expect(plain).toMatch(/disabled=""[^>]*>仅当前 finding 谱系<\/button>/);

    const focused = renderToStaticMarkup(<ExplorationGraph taskRef="PWN-1" focusNodeId="finding:1" />);
    // The lineage button is enabled and advertises the lineage size (4 nodes here).
    expect(focused).toContain('仅当前 finding 谱系<span class="exp-kind-count mono">4</span>');
    expect(focused).not.toMatch(/disabled=""[^>]*>仅当前 finding 谱系/);
  });

  it("ignores an unknown focus node and still renders the full graph", () => {
    const html = renderToStaticMarkup(<ExplorationGraph taskRef="PWN-1" focusNodeId="finding:missing" />);
    expect(html).toContain("Map the API surface");
    expect(html).toContain("IDOR on /orders");
    expect(html).toContain("Try the legacy export route");
    expect(html).toMatch(/disabled=""[^>]*>仅当前 finding 谱系<\/button>/);
  });

  it("renders the loading and error states", () => {
    mocks.data = null;
    mocks.loading = true;
    const loadingHtml = renderToStaticMarkup(<ExplorationGraph taskRef="PWN-1" />);
    expect(loadingHtml).toContain('aria-busy="true"');

    mocks.loading = false;
    mocks.error = "exploration endpoint unavailable";
    const errorHtml = renderToStaticMarkup(<ExplorationGraph taskRef="PWN-1" />);
    expect(errorHtml).toContain("无法加载探索图谱");
    expect(errorHtml).toContain("exploration endpoint unavailable");
  });
});
