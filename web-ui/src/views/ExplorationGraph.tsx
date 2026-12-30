import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ExplorationEdge, ExplorationNode, ExplorationProjection } from "../types";
import { cx } from "../lib/format";
import {
  computeExplorationLayout,
  computeExplorationSpotlight,
  EXPLORATION_KINDS,
  EXPLORATION_RELATIONS,
  explorationEdgeId,
  explorationEvidenceRefs,
  explorationFindingNode,
  explorationIsExcludedStatus,
  explorationIssueKey,
  explorationLineage,
  explorationNodeAssetRefs,
  explorationNodeSummary,
  explorationPayloadRows,
  explorationStatusTone,
  filterExplorationProjection,
  normalizeExploration,
  type ExplorationKindFilter,
  type ExplorationLayoutEdge,
  type ExplorationLayoutNode,
  type ExplorationSelection,
  type ExplorationSpotlight,
  type ExplorationStatusFilter,
} from "../lib/exploration";
import { useListQuery, useWorkspace } from "../lib/workspace";
import { GraphEvidencePanel } from "../components/GraphEvidencePanel";
import { Icon, type IconName } from "../components/Icon";
import { CopyButton, EmptyState, ErrorState, IconButton, Pill, Skeleton } from "../components/ui";

type Translate = (zh: string, en: string) => string;

const MIN_SCALE = 0.35;
const MAX_SCALE = 1.9;

interface CanvasView {
  x: number;
  y: number;
  k: number;
}

const EMPTY_SPOTLIGHT: ExplorationSpotlight = {
  active: false,
  nodeIds: new Set<string>(),
  edgeIds: new Set<string>(),
};

function clampScale(k: number): number {
  return Math.max(MIN_SCALE, Math.min(MAX_SCALE, Number(k.toFixed(3))));
}

const KNOWN_RELATION_CLASS: Record<string, string> = {
  spawns: "exp-rel-spawns",
  derived_from: "exp-rel-derived_from",
  yields: "exp-rel-yields",
  proves: "exp-rel-proves",
};

const KNOWN_RELATION_COLOR: Record<string, string> = {
  spawns: "var(--accent)",
  derived_from: "var(--blue)",
  yields: "var(--green)",
  proves: "var(--amber)",
};

function relationClass(relation: string): string {
  return KNOWN_RELATION_CLASS[relation] || "exp-rel-other";
}

function relationMarkerId(relation: string): string {
  return KNOWN_RELATION_COLOR[relation] ? `exp-arrow-${relation}` : "exp-arrow-other";
}

function relationLabel(relation: string): string {
  return relation;
}

/** Chinese relation gloss; empty in English (the canonical name is already shown). */
function relationDescription(relation: string, t: Translate): string {
  switch (relation) {
    case "spawns":
      return t("派生", "");
    case "derived_from":
      return t("依赖", "");
    case "yields":
      return t("产出", "");
    case "proves":
      return t("证明", "");
    default:
      return "";
  }
}

function explorationKindLabel(kind: string, t: Translate): string {
  switch (kind) {
    case "goal":
      return t("目标", "Goal");
    case "intent":
      return t("意图", "Intent");
    case "fact":
      return t("事实", "Fact");
    case "finding":
      return t("发现", "Finding");
    case "hint":
      return t("线索", "Hint");
    default:
      return kind;
  }
}

function explorationKindIcon(kind: string): IconName {
  switch (kind) {
    case "goal":
      return "target";
    case "intent":
      return "branch";
    case "fact":
      return "check";
    case "finding":
      return "shield";
    case "hint":
      return "sparkle";
    default:
      return "topology";
  }
}

function payloadString(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

function edgeLinkRelations(edge: ExplorationEdge): string[] {
  const raw = edge.payload?.linkRelations;
  return Array.isArray(raw) ? raw.filter((item): item is string => typeof item === "string" && item.trim() !== "") : [];
}

function edgeTitle(edge: ExplorationEdge, t: Translate): string {
  const links = edgeLinkRelations(edge);
  return [relationLabel(edge.relation), links.length ? t(`原始关系: ${links.join(", ")}`, `link: ${links.join(", ")}`) : ""]
    .filter(Boolean)
    .join(" · ");
}

function payloadFieldLabel(key: string, t: Translate): string {
  switch (key) {
    case "issueKey":
      return t("任务编号", "Issue key");
    case "name":
      return t("任务名", "Task name");
    case "boardStatus":
      return t("看板状态", "Board status");
    case "scope":
      return t("范围", "Scope");
    case "hypothesisId":
      return t("意图 ID", "Intent ID");
    case "domain":
      return t("域", "Domain");
    case "targetValue":
      return t("目标值", "Target value");
    case "targetAssetId":
      return t("目标资产 ID", "Target asset ID");
    case "parentId":
      return t("父意图 ID", "Parent intent ID");
    case "dependsOn":
      return t("依赖意图", "Depends on");
    case "priority":
      return t("优先级", "Priority");
    case "riskLevel":
      return t("风险级别", "Risk level");
    case "attempts":
      return t("尝试次数", "Attempts");
    case "findingId":
      return t("发现 ID", "Finding ID");
    case "conclusion":
      return t("结论", "Conclusion");
    case "evidenceId":
      return t("证据 ID", "Evidence ID");
    case "kind":
      return t("类别", "Kind");
    case "category":
      return t("分类", "Category");
    case "trust":
      return t("信任级别", "Trust");
    case "sourceTool":
      return t("来源工具", "Source tool");
    case "host":
      return t("主机", "Host");
    case "severity":
      return t("严重级别", "Severity");
    case "confidence":
      return t("置信度", "Confidence");
    case "cve":
      return "CVE";
    case "assetId":
      return t("资产 ID", "Asset ID");
    case "mergedInto":
      return t("合并至", "Merged into");
    case "graphNodeId":
      return t("图节点 ID", "Graph node ID");
    case "graphPayload":
      return t("图载荷", "Graph payload");
    case "linkRelations":
      return t("原始关系", "Link relations");
    default:
      return key;
  }
}

/**
 * Exploration graph lens for TopologyView. It fetches the read-only
 * `pwnterm.exploration-projection/1` for one task and renders a cycle-safe
 * left-to-right lineage with search, kind/relation legends, spotlighting and
 * a node/edge inspector. The parent keeps all attack-topology state intact.
 */
export function ExplorationGraph({
  taskRef,
  issueKeyFallback,
  focusNodeId,
  focusRequestId = 0,
}: {
  taskRef: string;
  issueKeyFallback?: string;
  /** Deep-link node to select and spotlight once the projection loads. */
  focusNodeId?: string;
  /** Increments when the same focus node is re-opened. */
  focusRequestId?: number;
}) {
  const { t, openIssue } = useWorkspace();
  const fleetOnly = !taskRef || taskRef === "__fleet__";
  const apiPath = fleetOnly ? null : `/api/v1/tasks/${encodeURIComponent(taskRef)}/exploration`;
  const { data: rawData, loading, error, reload } = useListQuery<ExplorationProjection>(apiPath, !fleetOnly);
  const projection = useMemo(
    () => (fleetOnly || !rawData ? null : normalizeExploration(rawData)),
    [fleetOnly, rawData]
  );

  const [query, setQuery] = useState("");
  const [kindFilter, setKindFilter] = useState<ExplorationKindFilter>("all");
  const [statusFilter, setStatusFilter] = useState<ExplorationStatusFilter>("all");
  const [selection, setSelection] = useState<ExplorationSelection>(null);

  const lineage = useMemo(
    () =>
      projection
        ? explorationLineage(projection, focusNodeId)
        : { active: false, focusNodeId: (focusNodeId || "").trim(), nodeIds: new Set<string>() },
    [projection, focusNodeId]
  );

  const filtered = useMemo(
    () =>
      projection
        ? filterExplorationProjection(projection, {
            query,
            kind: kindFilter,
            status: statusFilter,
            focusNodeId,
          })
        : null,
    [projection, query, kindFilter, statusFilter, focusNodeId]
  );
  const layout = useMemo(() => (filtered ? computeExplorationLayout(filtered) : null), [filtered]);
  const spotlight = useMemo(
    () => (filtered ? computeExplorationSpotlight(filtered, selection) : EMPTY_SPOTLIGHT),
    [filtered, selection]
  );
  const issueKey = useMemo(
    () => (projection ? explorationIssueKey(projection, issueKeyFallback) : issueKeyFallback || ""),
    [projection, issueKeyFallback]
  );
  const kindCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const kind of EXPLORATION_KINDS) counts[kind] = 0;
    for (const node of projection?.nodes || []) counts[node.kind] = (counts[node.kind] || 0) + 1;
    return counts;
  }, [projection]);
  const excludedCount = useMemo(
    () => (projection ? projection.nodes.filter((node) => explorationIsExcludedStatus(node.status)).length : 0),
    [projection]
  );
  const focusNode = useMemo(
    () =>
      projection && lineage.active
        ? projection.nodes.find((node) => node.id === lineage.focusNodeId)
        : undefined,
    [projection, lineage]
  );

  // Select the deep-link focus node once the projection is available. A missing
  // node is ignored so the full graph still renders; the request id lets the same
  // finding be re-opened after the user has selected something else.
  const appliedFocusRef = useRef("");
  useEffect(() => {
    if (!projection) return;
    if (!focusNodeId) {
      // The caller dropped the deep-link focus (for example opened the plain
      // exploration view); do not leave the old finding spotlighted.
      if (appliedFocusRef.current) {
        appliedFocusRef.current = "";
        setSelection(null);
      }
      return;
    }
    const token = `${focusRequestId}:${focusNodeId}`;
    if (appliedFocusRef.current === token) return;
    if (!projection.nodes.some((node) => node.id === focusNodeId)) return;
    appliedFocusRef.current = token;
    setSelection({ kind: "node", id: focusNodeId });
  }, [projection, focusNodeId, focusRequestId]);

  // If the focus disappears (for example the user picked another task), fall
  // back to the full graph instead of leaving an unavailable lineage filter on.
  useEffect(() => {
    if (statusFilter === "lineage" && !lineage.active) setStatusFilter("all");
  }, [statusFilter, lineage.active]);

  const selectedNode = useMemo(
    () =>
      filtered && selection?.kind === "node"
        ? filtered.nodes.find((node) => node.id === selection.id)
        : undefined,
    [filtered, selection]
  );
  const selectedEdge = useMemo(
    () =>
      filtered && selection?.kind === "edge"
        ? filtered.edges.find((edge) => explorationEdgeId(edge) === selection.id)
        : undefined,
    [filtered, selection]
  );
  const hasInspector = !!(selectedNode || selectedEdge);

  // ---------- Pan & zoom ----------
  const viewportRef = useRef<HTMLDivElement>(null);
  const [view, setView] = useState<CanvasView>({ x: 16, y: 12, k: 0.92 });
  const [easing, setEasing] = useState(false);
  const [dragging, setDragging] = useState(false);
  const dragRef = useRef<{ active: boolean; moved: boolean; startX: number; startY: number; origX: number; origY: number }>({
    active: false,
    moved: false,
    startX: 0,
    startY: 0,
    origX: 0,
    origY: 0,
  });

  const zoomAt = useCallback((factor: number, anchor?: { x: number; y: number }, ease = true) => {
    const vp = viewportRef.current;
    const rect = vp?.getBoundingClientRect();
    const ax = anchor ? anchor.x : rect ? rect.width / 2 : 0;
    const ay = anchor ? anchor.y : rect ? rect.height / 2 : 0;
    setEasing(ease);
    setView((v) => {
      const k = clampScale(v.k * factor);
      if (k === v.k) return v;
      const ratio = k / v.k;
      return { k, x: ax - (ax - v.x) * ratio, y: ay - (ay - v.y) * ratio };
    });
  }, []);

  const setZoom = useCallback((k: number) => {
    const rect = viewportRef.current?.getBoundingClientRect();
    const ax = rect ? rect.width / 2 : 0;
    const ay = rect ? rect.height / 2 : 0;
    setEasing(true);
    setView((v) => {
      const next = clampScale(k);
      const ratio = next / v.k;
      return { k: next, x: ax - (ax - v.x) * ratio, y: ay - (ay - v.y) * ratio };
    });
  }, []);

  const fitCanvas = useCallback(
    (ease = true) => {
      const vp = viewportRef.current;
      if (!vp || !layout) return;
      const rect = vp.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      const TOP = 54;
      const BOTTOM = 60;
      const sx = (rect.width - 32) / layout.width;
      const sy = (rect.height - TOP - BOTTOM) / layout.height;
      const nextScale = Math.max(0.35, Math.min(1.12, Math.min(sx, sy)));
      const ox = Math.max(12, (rect.width - layout.width * nextScale) / 2);
      const oy = Math.max(TOP, (rect.height - BOTTOM + TOP - layout.height * nextScale) / 2);
      setEasing(ease);
      setView({ k: Number(nextScale.toFixed(3)), x: Math.round(ox), y: Math.round(oy) });
    },
    [layout]
  );

  const layoutKey = useMemo(
    () =>
      layout
        ? `${layout.nodes.map((box) => box.node.id).join(",")}|${layout.edges.map((item) => item.id).join(",")}|${Math.round(
            layout.width
          )}x${Math.round(layout.height)}`
        : "",
    [layout]
  );
  const lastFittedKey = useRef("");
  useEffect(() => {
    if (!layout || !layoutKey) return;
    if (lastFittedKey.current === layoutKey) return;
    const first = lastFittedKey.current === "";
    lastFittedKey.current = layoutKey;
    const id = window.requestAnimationFrame(() => fitCanvas(!first));
    return () => window.cancelAnimationFrame(id);
  }, [layout, layoutKey, fitCanvas]);

  // Keep the selected card visible after the inspector narrows the canvas.
  const viewRef = useRef(view);
  viewRef.current = view;
  const selectedNodeKey = selection?.kind === "node" ? selection.id : null;
  useEffect(() => {
    if (!selectedNodeKey || !layout) return;
    let raf2 = 0;
    const raf1 = window.requestAnimationFrame(() => {
      raf2 = window.requestAnimationFrame(() => {
        const vp = viewportRef.current;
        const box = layout.nodeById.get(selectedNodeKey);
        if (!vp || !box) return;
        const { width, height } = vp.getBoundingClientRect();
        const v = viewRef.current;
        const left = v.x + box.x * v.k;
        const top = v.y + box.y * v.k;
        const right = left + box.width * v.k;
        const bottom = top + box.height * v.k;
        const M = 16;
        const TOP = 52;
        const outX = left < M || right > width - M;
        const outY = top < TOP || bottom > height - M;
        if (!outX && !outY) return;
        setEasing(true);
        setView({
          k: v.k,
          x: outX ? Math.round(width / 2 - (box.x + box.width / 2) * v.k) : v.x,
          y: outY ? Math.round((height + TOP) / 2 - (box.y + box.height / 2) * v.k) : v.y,
        });
      });
    });
    return () => {
      window.cancelAnimationFrame(raf1);
      window.cancelAnimationFrame(raf2);
    };
  }, [selectedNodeKey, layout]);

  // Clear a selection that disappeared after a filter/search or data reload.
  useEffect(() => {
    if (!selection || !filtered) return;
    if (selection.kind === "node") {
      if (!filtered.nodes.some((node) => node.id === selection.id)) setSelection(null);
    } else if (!filtered.edges.some((edge) => explorationEdgeId(edge) === selection.id)) {
      setSelection(null);
    }
  }, [filtered, selection]);

  // Keyboard: Esc clears focus, 0 fits, + / - zoom. Inputs keep their keys.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey || e.defaultPrevented) return;
      const el = e.target as HTMLElement;
      if (el?.closest("input, textarea, select, [contenteditable=true]")) return;
      if (document.querySelector("[data-dialog]")) return;
      if (e.key === "Escape" && selection) {
        setSelection(null);
      } else if (e.key === "0") {
        fitCanvas();
      } else if (e.key === "+" || e.key === "=") {
        zoomAt(1.15);
      } else if (e.key === "-" || e.key === "_") {
        zoomAt(1 / 1.15);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [selection, fitCanvas, zoomAt]);

  // Non-passive wheel listener so pinch / Ctrl+wheel zooms only the canvas.
  useEffect(() => {
    const vp = viewportRef.current;
    if (!vp) return;
    const handleWheel = (e: WheelEvent) => {
      e.preventDefault();
      if (e.ctrlKey || e.metaKey) {
        const rect = vp.getBoundingClientRect();
        const factor = Math.exp(-e.deltaY * (e.deltaMode === 1 ? 0.05 : 0.0022));
        zoomAt(factor, { x: e.clientX - rect.left, y: e.clientY - rect.top }, false);
      } else {
        setEasing(false);
        setView((v) => ({ ...v, x: v.x - e.deltaX, y: v.y - e.deltaY }));
      }
    };
    vp.addEventListener("wheel", handleWheel, { passive: false });
    return () => vp.removeEventListener("wheel", handleWheel);
  }, [layout, zoomAt]);

  const onPointerDown = (e: React.PointerEvent) => {
    if (e.button !== 0) return;
    const target = e.target as HTMLElement;
    if (target.closest("[data-exp-interactive]")) return;
    dragRef.current = {
      active: true,
      moved: false,
      startX: e.clientX,
      startY: e.clientY,
      origX: view.x,
      origY: view.y,
    };
    setEasing(false);
    (e.currentTarget as HTMLElement).setPointerCapture?.(e.pointerId);
  };

  const onPointerMove = (e: React.PointerEvent) => {
    const d = dragRef.current;
    if (!d.active) return;
    const dx = e.clientX - d.startX;
    const dy = e.clientY - d.startY;
    if (!d.moved && (Math.abs(dx) > 3 || Math.abs(dy) > 3)) {
      d.moved = true;
      setDragging(true);
    }
    if (d.moved) setView((v) => ({ ...v, x: d.origX + dx, y: d.origY + dy }));
  };

  const onPointerUp = (e: React.PointerEvent) => {
    if (!dragRef.current.active) return;
    const wasMoved = dragRef.current.moved;
    dragRef.current.active = false;
    setDragging(false);
    (e.currentTarget as HTMLElement).releasePointerCapture?.(e.pointerId);
    const target = e.target as HTMLElement;
    if (!wasMoved && !target.closest("[data-exp-interactive]")) setSelection(null);
  };

  const onPointerCancel = (e: React.PointerEvent) => {
    if (!dragRef.current.active) return;
    dragRef.current.active = false;
    setDragging(false);
    (e.currentTarget as HTMLElement).releasePointerCapture?.(e.pointerId);
  };

  const selectNode = useCallback((id: string) => {
    setSelection((cur) => (cur?.kind === "node" && cur.id === id ? null : { kind: "node", id }));
  }, []);

  const selectEdge = useCallback((id: string) => {
    setSelection((cur) => (cur?.kind === "edge" && cur.id === id ? null : { kind: "edge", id }));
  }, []);

  const clearFocus = useCallback(() => setSelection(null), []);

  const focusLabel = useMemo(() => {
    if (!spotlight.active) return "";
    if (selectedNode) return selectedNode.title;
    if (selectedEdge && filtered) {
      const src = filtered.nodes.find((node) => node.id === selectedEdge.src)?.title || selectedEdge.src;
      const dst = filtered.nodes.find((node) => node.id === selectedEdge.dst)?.title || selectedEdge.dst;
      return `${src} → ${dst}`;
    }
    return "";
  }, [spotlight.active, selectedNode, selectedEdge, filtered]);

  if (fleetOnly) {
    return (
      <div className="exp-view">
        <EmptyState
          icon="topology"
          title={t("探索图谱仅支持单个任务", "Exploration graph needs a single task")}
          hint={t(
            "请先在任务选择器中选择一个行动任务。全局运行节点视图不提供探索图谱。",
            "Pick an engagement in the task selector first; the global fleet view has no exploration graph."
          )}
        />
      </div>
    );
  }

  if (error) {
    return (
      <div className="exp-view">
        <ErrorState
          title={t("无法加载探索图谱", "Couldn't load exploration graph")}
          message={error}
          onRetry={reload}
          retryLabel={t("重试", "Retry")}
        />
      </div>
    );
  }

  if (!projection) {
    return (
      <div className="exp-view">
        <div className="pad">
          <Skeleton rows={10} />
        </div>
      </div>
    );
  }

  const emptyData = projection.nodes.length === 0;
  const emptyFiltered = !emptyData && (!filtered || filtered.nodes.length === 0);

  return (
    <div className="exp-view">
      {/* Search, node-kind legend/filter, relation legend, task entry */}
      <div className="exp-strip" role="region" aria-label={t("探索图谱筛选与图例", "Exploration filters and legend")}>
        <label className="search exp-search">
          <Icon name="search" size={14} />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t(
              "搜索标题、ID、payload、资产或证据…",
              "Search title, ID, payload, asset or evidence…"
            )}
            aria-label={t("搜索探索节点", "Search exploration nodes")}
            disabled={emptyData}
          />
          {query && (
            <button
              type="button"
              className="exp-search-clear"
              aria-label={t("清除搜索", "Clear search")}
              onClick={() => setQuery("")}
            >
              <Icon name="x" size={12} />
            </button>
          )}
        </label>

        <div
          className="exp-kind-filter"
          role="group"
          aria-label={t("节点类型图例与筛选", "Node kind legend and filter")}
        >
          <span className="exp-strip-caption">{t("节点类型", "Node kinds")}</span>
          <button
            type="button"
            className={cx("exp-kind-btn", kindFilter === "all" && "active")}
            aria-pressed={kindFilter === "all"}
            onClick={() => setKindFilter("all")}
          >
            {t("全部", "All")}
            <span className="exp-kind-count mono">{projection.nodes.length}</span>
          </button>
          {EXPLORATION_KINDS.map((kind) => (
            <button
              key={kind}
              type="button"
              className={cx("exp-kind-btn", `kind-${kind}`, kindFilter === kind && "active")}
              aria-pressed={kindFilter === kind}
              aria-label={`${explorationKindLabel(kind, t)} · ${kindCounts[kind] || 0}`}
              disabled={(kindCounts[kind] || 0) === 0 && kindFilter !== kind}
              onClick={() => setKindFilter(kind)}
            >
              <i className="exp-kind-dot" aria-hidden="true" />
              {explorationKindLabel(kind, t)}
              <span className="exp-kind-count mono">{kindCounts[kind] || 0}</span>
            </button>
          ))}
        </div>

        <div
          className="exp-status-filter"
          role="group"
          aria-label={t("探索状态筛选", "Exploration status filter")}
        >
          <span className="exp-strip-caption">{t("探索状态", "Exploration status")}</span>
          <button
            type="button"
            className={cx("exp-kind-btn", "exp-status-btn", statusFilter === "all" && "active")}
            aria-pressed={statusFilter === "all"}
            onClick={() => setStatusFilter("all")}
          >
            {t("全部", "All")}
          </button>
          <button
            type="button"
            className={cx("exp-kind-btn", "exp-status-btn", statusFilter === "active" && "active")}
            aria-pressed={statusFilter === "active"}
            disabled={excludedCount === 0 && statusFilter !== "active"}
            title={t(
              "隐藏 falsified / stalled / false_positive / duplicate / fixed 节点及其直连关系；其余节点与连接保持不变",
              "Hide falsified / stalled / false_positive / duplicate / fixed nodes and their direct links; all other nodes and links stay unchanged"
            )}
            onClick={() => setStatusFilter("active")}
          >
            {t("隐藏已排除分支", "Hide excluded")}
            {excludedCount > 0 && <span className="exp-kind-count mono">{excludedCount}</span>}
          </button>
          <button
            type="button"
            className={cx("exp-kind-btn", "exp-status-btn", statusFilter === "lineage" && "active")}
            aria-pressed={statusFilter === "lineage"}
            disabled={!lineage.active && statusFilter !== "lineage"}
            title={
              lineage.active
                ? t(
                    "仅显示当前聚焦节点及其祖先/后代；关系只保留两端都在谱系内的连接",
                    "Show only the focused node plus its ancestors and descendants; keep links whose endpoints are both in the lineage"
                  )
                : t(
                    "从漏洞详情的“查看探索路径”打开探索图谱后可用",
                    "Available after opening the graph from a finding's View exploration lineage"
                  )
            }
            onClick={() => setStatusFilter("lineage")}
          >
            {t("仅当前 finding 谱系", "Current finding lineage")}
            {lineage.active && <span className="exp-kind-count mono">{lineage.nodeIds.size}</span>}
          </button>
        </div>

        <div className="exp-rel-legend" role="group" aria-label={t("边关系图例", "Edge relation legend")}>
          <span className="exp-strip-caption">{t("关系", "Relations")}</span>
          {EXPLORATION_RELATIONS.map((relation) => {
            const description = relationDescription(relation, t);
            return (
              <span key={relation} className={cx("topo-legend-item", "exp-rel-item", relationClass(relation))}>
                <i className="line" aria-hidden="true" />
                <span className="mono">{relationLabel(relation)}</span>
                {description && <span className="exp-rel-desc">{description}</span>}
              </span>
            );
          })}
        </div>

        <span className="toolbar-spacer" />

        <span className="exp-result-count mono" aria-live="polite">
          {query.trim() || kindFilter !== "all" || statusFilter !== "all"
            ? t(
                `显示 ${filtered?.nodes.length ?? 0} / ${projection.nodes.length} 节点`,
                `Showing ${filtered?.nodes.length ?? 0} of ${projection.nodes.length} nodes`
              )
            : t(
                `${projection.nodes.length} 节点 · ${projection.edges.length} 关系`,
                `${projection.nodes.length} nodes · ${projection.edges.length} links`
              )}
        </span>
        {issueKey && (
          <button
            type="button"
            className="btn btn-sm exp-issue-btn"
            onClick={() => openIssue(issueKey)}
            title={t(`打开任务 ${issueKey}`, `Open ${issueKey}`)}
          >
            <Icon name="external" size={12} />
            <span className="mono">{issueKey}</span>
          </button>
        )}
        <IconButton
          icon="refresh"
          label={t("刷新探索图谱", "Refresh exploration graph")}
          onClick={reload}
          disabled={loading}
        />
      </div>

      {statusFilter !== "all" && !emptyData && (statusFilter !== "lineage" || lineage.active) && (
        <div className="exp-status-banner" role="status">
          <Icon name="filter" size={13} />
          <span className="exp-status-banner-text">
            {statusFilter === "active"
              ? t(
                  `已隐藏 ${excludedCount} 个已排除节点（falsified / stalled / false_positive / duplicate / fixed）及与其直连的关系；其余节点与连接保持不变。`,
                  `Hid ${excludedCount} excluded node(s) (falsified / stalled / false_positive / duplicate / fixed) and their direct links; all other nodes and links stay unchanged.`
                )
              : t(
                  `仅显示「${focusNode?.title || lineage.focusNodeId}」及其祖先/后代；关系只保留两端都在谱系内的连接。`,
                  `Showing “${focusNode?.title || lineage.focusNodeId}” plus its ancestors and descendants; only links with both endpoints in the lineage are kept.`
                )}
          </span>
          <button type="button" className="btn btn-sm" onClick={() => setStatusFilter("all")}>
            <Icon name="x" size={12} />
            {t("清除状态筛选", "Clear status filter")}
          </button>
        </div>
      )}

      {emptyData ? (
        <EmptyState
          icon="topology"
          title={t("尚无探索数据", "No exploration data yet")}
          hint={t(
            "先运行任务：当 Agent 记录目标、拆解意图、沉淀事实并产出发现后，探索图谱会自动形成可追溯的链路。",
            "Run the task first: as agents record the goal, spawn intents, capture facts and yield findings, the exploration lineage populates automatically."
          )}
          action={
            <button type="button" className="btn" onClick={reload} disabled={loading}>
              <Icon name="refresh" size={14} />
              {t("刷新", "Refresh")}
            </button>
          }
        />
      ) : emptyFiltered ? (
        <EmptyState
          icon="search"
          title={t("当前筛选下没有匹配的探索节点", "No exploration nodes match the active filter")}
          hint={t(
            "尝试更短的关键词，或清除节点类型/状态筛选。",
            "Try a shorter query or clear the node-kind/status filters."
          )}
          action={
            <button
              type="button"
              className="btn"
              onClick={() => {
                setQuery("");
                setKindFilter("all");
                setStatusFilter("all");
              }}
            >
              {t("清除搜索与筛选", "Clear search and filters")}
            </button>
          }
        />
      ) : (
        <div className={cx("topo-workspace exp-workspace", hasInspector && "has-inspector")}>
          <div
            ref={viewportRef}
            className={cx(
              "topo-viewport exp-viewport",
              dragging && "is-dragging",
              spotlight.active && "is-focused"
            )}
            role="group"
            aria-label={t("探索图谱画布", "Exploration graph canvas")}
            onPointerDown={onPointerDown}
            onPointerMove={onPointerMove}
            onPointerUp={onPointerUp}
            onPointerCancel={onPointerCancel}
            onScroll={(e) => {
              const el = e.currentTarget;
              if (el.scrollLeft || el.scrollTop) {
                el.scrollLeft = 0;
                el.scrollTop = 0;
              }
            }}
          >
            <div
              className={cx("topo-stage exp-stage", easing && "is-easing")}
              style={{
                width: layout!.width,
                height: layout!.height,
                transform: `translate3d(${view.x}px, ${view.y}px, 0) scale(${view.k})`,
              }}
              onTransitionEnd={(e) => {
                if (e.target === e.currentTarget && e.propertyName === "transform") setEasing(false);
              }}
            >
              {/* SVG directional edges */}
              <svg
                className="topo-svg exp-svg"
                width={layout!.width}
                height={layout!.height}
                viewBox={`0 0 ${layout!.width} ${layout!.height}`}
                aria-hidden="true"
              >
                <defs>
                  {EXPLORATION_RELATIONS.map((relation) => (
                    <marker
                      key={relation}
                      id={`exp-arrow-${relation}`}
                      viewBox="0 0 10 10"
                      refX="8.6"
                      refY="5"
                      markerWidth="6"
                      markerHeight="6"
                      orient="auto-start-reverse"
                    >
                      <path
                        d="M 0.5 1.2 L 9.5 5 L 0.5 8.8 L 2.6 5 z"
                        fill={KNOWN_RELATION_COLOR[relation] || "var(--muted)"}
                      />
                    </marker>
                  ))}
                  <marker
                    id="exp-arrow-other"
                    viewBox="0 0 10 10"
                    refX="8.6"
                    refY="5"
                    markerWidth="6"
                    markerHeight="6"
                    orient="auto-start-reverse"
                  >
                    <path d="M 0.5 1.2 L 9.5 5 L 0.5 8.8 L 2.6 5 z" fill="var(--muted)" />
                  </marker>
                </defs>

                {layout!.edges.map((item) => (
                  <ExplorationEdgeGroup
                    key={item.id}
                    item={item}
                    t={t}
                    selected={selection?.kind === "edge" && selection.id === item.id}
                    highlighted={spotlight.edgeIds.has(item.id)}
                    dimmed={spotlight.active && !spotlight.edgeIds.has(item.id)}
                    onSelect={() => selectEdge(item.id)}
                  />
                ))}
              </svg>

              {/* Relation pills */}
              {layout!.edges.map((item) => {
                const isSelected = selection?.kind === "edge" && selection.id === item.id;
                const isHighlighted = spotlight.edgeIds.has(item.id);
                const isDimmed = spotlight.active && !isHighlighted;
                const srcTitle = layout!.nodeById.get(item.edge.src)?.node.title || item.edge.src;
                const dstTitle = layout!.nodeById.get(item.edge.dst)?.node.title || item.edge.dst;
                return (
                  <button
                    key={`lbl-${item.id}`}
                    type="button"
                    data-exp-interactive="true"
                    data-exp-edge-id={item.id}
                    title={edgeTitle(item.edge, t)}
                    aria-label={`${relationLabel(item.relation)}: ${srcTitle} → ${dstTitle}`}
                    aria-pressed={isSelected}
                    className={cx(
                      "topo-edge-pill exp-edge-pill",
                      relationClass(item.relation),
                      isSelected && "selected",
                      isHighlighted && !isSelected && "highlighted",
                      isDimmed && "dimmed"
                    )}
                    style={{ left: item.labelX, top: item.labelY }}
                    onClick={() => selectEdge(item.id)}
                  >
                    <span className="topo-edge-pill-text mono">{relationLabel(item.relation)}</span>
                  </button>
                );
              })}

              {/* Node cards */}
              {layout!.nodes.map((box) => (
                <ExplorationNodeCard
                  key={box.node.id}
                  box={box}
                  t={t}
                  selected={selection?.kind === "node" && selection.id === box.node.id}
                  highlighted={spotlight.nodeIds.has(box.node.id)}
                  dimmed={spotlight.active && !spotlight.nodeIds.has(box.node.id)}
                  onSelect={() => selectNode(box.node.id)}
                />
              ))}
            </div>

            {/* Focus banner */}
            {spotlight.active && (
              <div className="topo-focus exp-focus" data-exp-interactive="true" role="status">
                <Icon name="target" size={13} />
                <span className="topo-focus-label mono" title={focusLabel}>
                  {focusLabel}
                </span>
                <span className="topo-focus-count">
                  {t(
                    `${spotlight.nodeIds.size} 个节点 · ${spotlight.edgeIds.size} 条关系`,
                    `${spotlight.nodeIds.size} nodes · ${spotlight.edgeIds.size} relations`
                  )}
                </span>
                <button type="button" className="topo-focus-clear" onClick={clearFocus}>
                  {t("退出聚焦", "Clear")}
                  <kbd>Esc</kbd>
                </button>
              </div>
            )}

            {/* Zoom HUD */}
            <div className="topo-hud exp-hud" data-exp-interactive="true">
              <div className="topo-zoom-bar" role="group" aria-label={t("画布缩放", "Canvas zoom")}>
                <IconButton
                  icon="zoomOut"
                  size={14}
                  label={t("缩小 (-)", "Zoom out (-)")}
                  onClick={() => zoomAt(1 / 1.2)}
                />
                <button
                  type="button"
                  className="topo-zoom-pct mono"
                  onClick={() => setZoom(1)}
                  title={t("重置为 100%", "Reset to 100%")}
                >
                  {Math.round(view.k * 100)}%
                </button>
                <IconButton
                  icon="zoomIn"
                  size={14}
                  label={t("放大 (+)", "Zoom in (+)")}
                  onClick={() => zoomAt(1.2)}
                />
                <span className="topo-hud-sep" aria-hidden="true" />
                <IconButton
                  icon="maximize"
                  size={14}
                  label={t("适应画布 (0)", "Fit to view (0)")}
                  onClick={() => fitCanvas()}
                />
              </div>
            </div>
          </div>

          {/* Right inspector */}
          {hasInspector && (
            <aside
              key={selection ? `${selection.kind}:${selection.id}` : "none"}
              className="topo-inspector exp-inspector"
              aria-label={t("探索图谱详情抽屉", "Exploration inspector")}
            >
              {selectedNode ? (
                <ExplorationNodeInspector
                  node={selectedNode}
                  projection={filtered!}
                  issueKey={issueKey}
                  t={t}
                  onClose={clearFocus}
                  onSelectNode={selectNode}
                  onSelectEdge={selectEdge}
                  onOpenIssue={openIssue}
                />
              ) : selectedEdge ? (
                <ExplorationEdgeInspector
                  edge={selectedEdge}
                  projection={filtered!}
                  t={t}
                  onClose={clearFocus}
                  onSelectNode={selectNode}
                />
              ) : null}
            </aside>
          )}
        </div>
      )}
    </div>
  );
}

function ExplorationEdgeGroup({
  item,
  t,
  selected,
  highlighted,
  dimmed,
  onSelect,
}: {
  item: ExplorationLayoutEdge;
  t: Translate;
  selected: boolean;
  highlighted: boolean;
  dimmed: boolean;
  onSelect: () => void;
}) {
  return (
    <g
      data-exp-interactive="true"
      className={cx(
        "topo-edge-group exp-edge-group",
        relationClass(item.relation),
        item.dashed && "is-dashed",
        selected && "is-selected",
        highlighted && "is-highlighted",
        dimmed && "is-dimmed"
      )}
      onClick={onSelect}
    >
      <path d={item.path} className="topo-edge-hit" />
      <path d={item.path} className="topo-edge-glow" />
      <path
        d={item.path}
        className="topo-edge-line"
        markerEnd={`url(#${relationMarkerId(item.relation)})`}
      />
      <title>{edgeTitle(item.edge, t)}</title>
    </g>
  );
}

function ExplorationNodeCard({
  box,
  t,
  selected,
  highlighted,
  dimmed,
  onSelect,
}: {
  box: ExplorationLayoutNode;
  t: Translate;
  selected: boolean;
  highlighted: boolean;
  dimmed: boolean;
  onSelect: () => void;
}) {
  const { node } = box;
  const kindLabel = explorationKindLabel(node.kind, t);
  const summary = explorationNodeSummary(node);
  const metaParts: string[] = [];
  if (summary.primary) metaParts.push(summary.primary);
  if (summary.assetCount > 0) metaParts.push(t(`${summary.assetCount} 资产`, `${summary.assetCount} assets`));
  if (summary.evidenceCount > 0) metaParts.push(t(`${summary.evidenceCount} 证据`, `${summary.evidenceCount} evidence`));
  const meta = metaParts.join(" · ");
  const statusTone = explorationStatusTone(node.status);

  return (
    <button
      type="button"
      data-exp-interactive="true"
      data-exp-node-id={node.id}
      data-exp-node-kind={node.kind}
      aria-pressed={selected}
      aria-label={`${kindLabel}: ${node.title}${node.status ? ` · ${node.status}` : ""}`}
      title={node.title}
      className={cx(
        "exp-node",
        `kind-${node.kind}`,
        selected && "is-selected",
        highlighted && "is-highlighted",
        dimmed && "is-dimmed"
      )}
      style={{ left: box.x, top: box.y, width: box.width, height: box.height }}
      onClick={onSelect}
    >
      <span className="exp-node-top">
        <span className="exp-node-icon" aria-hidden="true">
          <Icon name={explorationKindIcon(node.kind)} size={12} />
        </span>
        <span className="exp-node-kind">{kindLabel}</span>
        {node.status && (
          <Pill tone={statusTone} mono className="exp-node-status">
            {node.status}
          </Pill>
        )}
      </span>
      <span className="exp-node-title">{node.title}</span>
      {meta && (
        <span className="exp-node-meta mono" title={meta}>
          {meta}
        </span>
      )}
    </button>
  );
}

function InspSection({
  icon,
  title,
  count,
  children,
}: {
  icon: IconName;
  title: string;
  count?: number;
  children: React.ReactNode;
}) {
  return (
    <section className="topo-insp-sec">
      <header className="topo-insp-sec-head">
        <Icon name={icon} size={13} />
        <span>{title}</span>
        {count != null && <span className="topo-insp-count mono">{count}</span>}
      </header>
      {children}
    </section>
  );
}

function PayloadRows({ payload, t }: { payload?: Record<string, unknown>; t: Translate }) {
  const rows = useMemo(() => explorationPayloadRows(payload), [payload]);
  if (rows.length === 0) return null;
  return (
    <InspSection icon="file" title={t("Payload 关键字段", "Payload fields")} count={rows.length}>
      <dl className="exp-payload">
        {rows.map((row) => {
          const label = payloadFieldLabel(row.key, t);
          return (
            <div key={row.key} className={cx("exp-payload-row", row.multiline && "is-multiline")}>
              <dt>
                {label}
                {label !== row.key && <span className="exp-payload-key mono">{row.key}</span>}
              </dt>
              <dd>
                {row.multiline ? (
                  <pre className="exp-payload-pre mono">{row.value}</pre>
                ) : (
                  <span className="mono">{row.value}</span>
                )}
              </dd>
            </div>
          );
        })}
      </dl>
    </InspSection>
  );
}

function ExplorationNodeInspector({
  node,
  projection,
  issueKey,
  t,
  onClose,
  onSelectNode,
  onSelectEdge,
  onOpenIssue,
}: {
  node: ExplorationNode;
  projection: ExplorationProjection;
  issueKey: string;
  t: Translate;
  onClose: () => void;
  onSelectNode: (id: string) => void;
  onSelectEdge: (id: string) => void;
  onOpenIssue: (key: string) => void;
}) {
  const nodeMap = useMemo(() => new Map(projection.nodes.map((item) => [item.id, item])), [projection.nodes]);
  const incoming = useMemo(() => projection.edges.filter((edge) => edge.dst === node.id), [projection.edges, node.id]);
  const outgoing = useMemo(() => projection.edges.filter((edge) => edge.src === node.id), [projection.edges, node.id]);
  const anchors = useMemo(
    () => explorationNodeAssetRefs(node, projection.anchors),
    [node, projection.anchors]
  );
  const evidenceRefs = useMemo(() => explorationEvidenceRefs(node), [node]);
  const findingId = payloadString(node.payload?.findingId);
  const linkedFinding = findingId ? explorationFindingNode(projection, findingId) : undefined;
  const kindLabel = explorationKindLabel(node.kind, t);
  const statusTone = explorationStatusTone(node.status);

  const severity = payloadString(node.payload?.severity);
  const domain = payloadString(node.payload?.domain);
  const targetValue = payloadString(node.payload?.targetValue);
  const host = payloadString(node.payload?.host);
  const cve = payloadString(node.payload?.cve);
  const findingNode = node.kind === "finding";

  return (
    <div className="topo-insp-inner exp-insp-inner">
      <header className="topo-insp-head">
        <div className="topo-insp-crumbs">
          <span className={cx("exp-insp-kind-chip", `kind-${node.kind}`)}>
            <i className="exp-kind-dot" aria-hidden="true" />
            {kindLabel}
          </span>
          {node.status && (
            <Pill tone={statusTone} mono>
              {node.status}
            </Pill>
          )}
          <span className="spacer" />
          <IconButton icon="x" label={t("关闭面板 (Esc)", "Close inspector (Esc)")} onClick={onClose} />
        </div>

        <div className="topo-insp-hero">
          <span className={cx("topo-insp-icon exp-insp-icon", `kind-${node.kind}`)}>
            <Icon name={explorationKindIcon(node.kind)} size={16} />
          </span>
          <div className="topo-insp-hero-text">
            <div className="topo-insp-kind">
              {kindLabel}
              {node.status && <span className="exp-insp-status mono">{node.status}</span>}
            </div>
            <h3 className="topo-insp-title">{node.title}</h3>
            <div className="topo-insp-sub mono">{node.id}</div>
          </div>
        </div>

        <div className="topo-insp-meta">
          {findingId && (
            <Pill tone={findingNode ? "warn" : "neutral"} mono>
              finding:{findingId}
            </Pill>
          )}
          {severity && (
            <Pill tone={severity === "critical" || severity === "high" ? "bad" : "warn"} mono>
              {severity}
            </Pill>
          )}
          {cve && <Pill mono>{cve}</Pill>}
          {domain && <Pill mono>{domain}</Pill>}
          {targetValue && <Pill mono>{targetValue}</Pill>}
          {host && <Pill mono>{host}</Pill>}
        </div>

        {issueKey && (
          <div className="topo-insp-actions">
            <button type="button" className="btn btn-sm" onClick={() => onOpenIssue(issueKey)}>
              <Icon name="external" size={12} />
              <span>{t(`打开任务 ${issueKey}`, `Open ${issueKey}`)}</span>
            </button>
          </div>
        )}
      </header>

      <div className="topo-insp-body">
        {findingNode && findingId && (
          <InspSection icon="shield" title={t("漏洞入口", "Finding entry")}>
            <div className="exp-entry-card">
              <div className="exp-entry-row">
                <span className="exp-entry-label">{t("漏洞 ID", "Finding ID")}</span>
                <Pill mono>{findingId}</Pill>
                <CopyButton text={findingId} label={t("复制漏洞 ID", "Copy finding ID")} />
              </div>
              {issueKey && (
                <button type="button" className="btn btn-sm" onClick={() => onOpenIssue(issueKey)}>
                  <Icon name="external" size={12} />
                  <span>{t(`打开任务 ${issueKey} 查看漏洞`, `Open ${issueKey} to view finding`)}</span>
                </button>
              )}
              <p className="exp-entry-hint">
                {t(
                  "打开任务抽屉后切换到“漏洞”页即可查看该漏洞详情；下方证据引用可直接展开证据包。",
                  "Switch to the Findings tab in the task drawer to inspect this finding; expand the evidence refs below for the packets."
                )}
              </p>
            </div>
          </InspSection>
        )}

        {!findingNode && findingId && (
          <InspSection icon="shield" title={t("关联漏洞", "Linked finding")}>
            <div className="exp-entry-card">
              <div className="exp-entry-row">
                <span className="exp-entry-label">{t("漏洞 ID", "Finding ID")}</span>
                <Pill mono>{findingId}</Pill>
                {linkedFinding ? (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => onSelectNode(linkedFinding.id)}
                  >
                    <Icon name="branch" size={12} />
                    <span>{t("查看发现节点", "View finding node")}</span>
                  </button>
                ) : issueKey ? (
                  <button type="button" className="btn btn-sm" onClick={() => onOpenIssue(issueKey)}>
                    <Icon name="external" size={12} />
                    <span>{t("打开任务查看", "Open task")}</span>
                  </button>
                ) : null}
              </div>
              {!linkedFinding && (
                <p className="exp-entry-hint">
                  {t(
                    "该漏洞节点不在当前探索投影中，可在任务抽屉的“漏洞”页查看。",
                    "This finding node is not in the current exploration projection; inspect it from the task drawer's Findings tab."
                  )}
                </p>
              )}
            </div>
          </InspSection>
        )}

        <PayloadRows payload={node.payload} t={t} />

        {anchors.length > 0 && (
          <InspSection icon="globe" title={t("资产引用 (assetRefs)", "Asset refs")} count={anchors.length}>
            <div className="exp-ref-list">
              {anchors.map((ref) => (
                <div key={ref.assetId} className="exp-ref-row">
                  <Icon name="globe" size={12} />
                  <span className="exp-ref-id mono">{ref.assetId}</span>
                  {ref.assetType && <Pill mono>{ref.assetType}</Pill>}
                  <CopyButton text={ref.assetId} label={t("复制资产 ID", "Copy asset ID")} />
                </div>
              ))}
            </div>
          </InspSection>
        )}

        {evidenceRefs.length > 0 && (
          <InspSection
            icon="shield"
            title={t("证据引用 (evidenceRefs)", "Evidence refs")}
            count={evidenceRefs.length}
          >
            <div className="topo-stack">
              {evidenceRefs.map((evidenceId, index) => (
                <GraphEvidencePanel
                  key={evidenceId}
                  evidenceId={evidenceId}
                  defaultExpanded={index === 0}
                />
              ))}
            </div>
          </InspSection>
        )}

        {(incoming.length > 0 || outgoing.length > 0) && (
          <InspSection
            icon="branch"
            title={t("上下游关系", "Connected relations")}
            count={incoming.length + outgoing.length}
          >
            <div className="topo-hops">
              {incoming.length > 0 && (
                <div className="topo-hop-group">
                  <div className="topo-hop-group-label">{t("上游 · 来源", "Upstream · derived from")}</div>
                  {incoming.map((edge) => (
                    <ExplorationHopRow
                      key={explorationEdgeId(edge)}
                      dir="in"
                      edge={edge}
                      peer={nodeMap.get(edge.src)}
                      peerId={edge.src}
                      t={t}
                      onSelectNode={onSelectNode}
                      onSelectEdge={onSelectEdge}
                    />
                  ))}
                </div>
              )}
              {outgoing.length > 0 && (
                <div className="topo-hop-group">
                  <div className="topo-hop-group-label">{t("下游 · 去向", "Downstream · leads to")}</div>
                  {outgoing.map((edge) => (
                    <ExplorationHopRow
                      key={explorationEdgeId(edge)}
                      dir="out"
                      edge={edge}
                      peer={nodeMap.get(edge.dst)}
                      peerId={edge.dst}
                      t={t}
                      onSelectNode={onSelectNode}
                      onSelectEdge={onSelectEdge}
                    />
                  ))}
                </div>
              )}
            </div>
          </InspSection>
        )}
      </div>
    </div>
  );
}

function ExplorationHopRow({
  dir,
  edge,
  peer,
  peerId,
  t,
  onSelectNode,
  onSelectEdge,
}: {
  dir: "in" | "out";
  edge: ExplorationEdge;
  peer?: ExplorationNode;
  peerId: string;
  t: Translate;
  onSelectNode: (id: string) => void;
  onSelectEdge: (id: string) => void;
}) {
  return (
    <div className={cx("topo-hop-row", "exp-hop-row", relationClass(edge.relation))}>
      <button type="button" className="topo-hop-peer" onClick={() => onSelectNode(peerId)}>
        <span className="topo-hop-dir mono" aria-hidden="true">
          {dir === "in" ? "←" : "→"}
        </span>
        <Icon name={explorationKindIcon(peer?.kind || "hint")} size={12} />
        <span className="topo-hop-name mono">{peer?.title || peerId}</span>
      </button>
      <button
        type="button"
        className="topo-hop-edge exp-hop-edge mono"
        onClick={() => onSelectEdge(explorationEdgeId(edge))}
        title={edgeTitle(edge, t)}
      >
        <i className="exp-rel-dot" aria-hidden="true" />
        {relationLabel(edge.relation)}
      </button>
    </div>
  );
}

function ExplorationEdgeInspector({
  edge,
  projection,
  t,
  onClose,
  onSelectNode,
}: {
  edge: ExplorationEdge;
  projection: ExplorationProjection;
  t: Translate;
  onClose: () => void;
  onSelectNode: (id: string) => void;
}) {
  const srcNode = projection.nodes.find((node) => node.id === edge.src);
  const dstNode = projection.nodes.find((node) => node.id === edge.dst);
  const description = relationDescription(edge.relation, t);
  const endpoint = (node: ExplorationNode | undefined, id: string, role: string) => (
    <button type="button" className="topo-route-node" onClick={() => onSelectNode(id)}>
      <span className="topo-route-role">{role}</span>
      <span className="topo-route-name">
        <Icon name={explorationKindIcon(node?.kind || "hint")} size={13} />
        <span className="mono">{node?.title || id}</span>
      </span>
      {node && <span className="topo-route-kind">{explorationKindLabel(node.kind, t)}</span>}
    </button>
  );

  return (
    <div className="topo-insp-inner exp-insp-inner">
      <header className="topo-insp-head">
        <div className="topo-insp-crumbs">
          <span className={cx("exp-insp-kind-chip", relationClass(edge.relation))}>
            <i className="exp-rel-dot" aria-hidden="true" />
            {relationLabel(edge.relation)}
          </span>
          {description && <Pill mono>{description}</Pill>}
          <span className="spacer" />
          <IconButton icon="x" label={t("关闭面板 (Esc)", "Close inspector (Esc)")} onClick={onClose} />
        </div>

        <div className={cx("topo-route exp-edge-route", relationClass(edge.relation))}>
          {endpoint(srcNode, edge.src, t("起点", "From"))}
          <div className="topo-route-link" aria-hidden="true">
            <span className="topo-route-line" />
            <span className="topo-route-rel mono">{relationLabel(edge.relation)}</span>
          </div>
          {endpoint(dstNode, edge.dst, t("终点", "To"))}
        </div>
      </header>

      <div className="topo-insp-body">
        <PayloadRows payload={edge.payload} t={t} />
        <div className="topo-insp-note">
          <Icon name="branch" size={14} />
          <span>
            {t(
              "关系由后端探索投影按原始记录生成，前端不重算或提升状态。点击端点可跳转到对应节点。",
              "Relations come from the read-only projection; the UI never recomputes or promotes state. Select an endpoint to jump to its node."
            )}
          </span>
        </div>
      </div>
    </div>
  );
}
