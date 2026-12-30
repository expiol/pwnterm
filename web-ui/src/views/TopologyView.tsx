import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { TopologyEdge, TopologyNode, TopologySnapshot } from "../types";
import { cx } from "../lib/format";
import { normalizeTopology } from "../lib/normalize";
import {
  computeTopologyLayout,
  computeTopologySpotlight,
  filterTopologySnapshot,
  ZONE_VISUAL_META,
  type LayoutEdgePath,
  type LayoutNodeBox,
  type TopologyFilterMode,
  type TopologyLens,
  type TopologySelection,
} from "../lib/topology";
import { issueRef, useListQuery, useWorkspace } from "../lib/workspace";
import { AsciinemaPlayer } from "../components/AsciinemaPlayer";
import { GraphEvidencePanel } from "../components/GraphEvidencePanel";
import { Icon, type IconName } from "../components/Icon";
import { NodeBadge } from "../components/NodeBadge";
import { EmptyState, ErrorState, IconButton, Pill, Segmented, SevBadge, Skeleton } from "../components/ui";
import { ExplorationGraph } from "./ExplorationGraph";

export type { TopologyLens } from "../lib/topology";

type Translate = (zh: string, en: string) => string;

function nodeKindIcon(kind: string): IconName {
  switch (kind) {
    case "coordinator":
      return "sparkle";
    case "runtime":
      return "server";
    case "relay":
      return "branch";
    case "proxy_profile":
      return "plug";
    case "listener":
    case "oast":
      return "wifi";
    case "session":
      return "terminal";
    case "endpoint_group":
      return "list";
    case "finding":
      return "shield";
    case "service":
      return "lock";
    case "host":
    default:
      return "globe";
  }
}

const ACTIVE_SESSION_STATUSES = new Set(["", "running", "active", "open", "idle", "attached", "online"]);

function isActiveStatus(status?: string): boolean {
  return ACTIVE_SESSION_STATUSES.has((status || "").trim().toLowerCase());
}

function nodeKindLabel(kind: string, t: Translate, status?: string): string {
  switch (kind) {
    case "coordinator":
      return t("攻击主脑", "Brain");
    case "runtime":
      return t("执行机", "Worker");
    case "relay":
      return t("跳板网关", "Jumpbox");
    case "proxy_profile":
      return t("代理出口", "Proxy");
    case "listener":
      return t("反弹监听", "Listener");
    case "oast":
      return t("带外回调", "OAST");
    case "session":
      return isActiveStatus(status) ? t("活跃终端", "Live Session") : t("终端录像", "Session Cast");
    case "endpoint_group":
      return t("API 路由簇", "API Group");
    case "finding":
      return t("安全漏洞", "Finding");
    case "service":
      return t("网络服务", "Service");
    case "host":
    default:
      return t("目标主机", "Target Host");
  }
}

function edgeKindLabel(kind: string, t: Translate): string {
  switch (kind) {
    case "control_link":
      return t("控制信道", "Control Link");
    case "relay_route":
      return t("跳板转发链路", "Relay Route");
    case "advertises_cidr":
      return t("可达内网段路由", "Reachable Subnet");
    case "probed":
      return t("探测与流量链路", "Traffic & Probe");
    case "session_tunnel":
      return t("交互终端隧道", "Interactive Tunnel");
    case "proves_finding":
      return t("漏洞实证归属", "Vulnerability Proof");
    case "attack_edge":
      return t("横向突破路径", "Attack Pivot");
    case "exposes_endpoints":
      return t("暴露 API 路由聚合", "Exposed API Routes");
    default:
      return kind;
  }
}

function targetGateLabel(state: string, t: Translate): string {
  switch (state.trim().toLowerCase()) {
    case "approved":
      return t("门禁: 已放行", "gate:approved");
    case "denied":
      return t("门禁: 已拦截", "gate:denied");
    case "pending":
      return t("门禁: 待确认", "gate:pending");
    case "unregistered":
      return t("门禁: 未登记", "gate:unregistered");
    default:
      return t(`门禁: ${state}`, `gate:${state}`);
  }
}

/** Zone accent used for the inspector's zone chip, matching the column header colour. */
const ZONE_ACCENT_CLASS: Record<string, string> = {
  control_plane: "zone-accent-control",
  relays_and_proxies: "zone-accent-relay",
  external_surface: "zone-accent-external",
  internal_subnets: "zone-accent-internal",
};

const MIN_SCALE = 0.35;
const MAX_SCALE = 1.85;

interface CanvasView {
  x: number;
  y: number;
  k: number;
}

function clampScale(k: number): number {
  return Math.max(MIN_SCALE, Math.min(MAX_SCALE, Number(k.toFixed(3))));
}

export function TopologyView({
  focusTaskKey,
  focusNodeId,
  focusRequestId,
  onClearFocusNode,
  onClearFocusTask,
  onOpenConnect,
  initialLens = "attack",
  lens: controlledLens,
  onLensChange,
}: {
  focusTaskKey?: string;
  /** Optional deep-link node to focus in the exploration graph (for example `finding:<id>`). */
  focusNodeId?: string;
  /** Increments when the same focus node is re-opened so the graph can re-apply it. */
  focusRequestId?: number;
  /** Called when the user picks another task, clearing any stale focus node. */
  onClearFocusNode?: () => void;
  onClearFocusTask?: () => void;
  onOpenConnect?: () => void;
  /** Initial lens when uncontrolled. Defaults to "attack" so existing callers are unchanged. */
  initialLens?: TopologyLens;
  /** Optional controlled lens. When supplied, the toolbar switch reports via onLensChange. */
  lens?: TopologyLens;
  onLensChange?: (lens: TopologyLens) => void;
}) {
  const { t, board, query, openIssue } = useWorkspace();
  const tasks = board?.tasks || [];

  const [localLens, setLocalLens] = useState<TopologyLens>(initialLens);
  const activeLens = controlledLens ?? localLens;
  const setLens = useCallback(
    (next: TopologyLens) => {
      setLocalLens(next);
      onLensChange?.(next);
    },
    [onLensChange]
  );
  // Keep an uncontrolled view in step with a parent-supplied initialLens (deep links).
  useEffect(() => {
    if (controlledLens === undefined) setLocalLens(initialLens);
  }, [initialLens, controlledLens]);

  const [selectedTaskRef, setSelectedTaskRef] = useState<string>(() => focusTaskKey || "");
  const [filterMode, setFilterMode] = useState<TopologyFilterMode>("all");
  const [selection, setSelection] = useState<TopologySelection>(null);
  const [attackPathIdx, setAttackPathIdx] = useState<number | null>(null);

  // Sync incoming deep-link from IssueDrawer ("View in Topology")
  useEffect(() => {
    if (focusTaskKey) {
      setSelectedTaskRef(focusTaskKey);
      setSelection(null);
      setAttackPathIdx(null);
      // Follow the caller's requested lens on an uncontrolled view. Existing
      // "View in Topology" callers keep the default attack lens; an exploration
      // deep link can pass initialLens="exploration". Controlled parents own lens.
      if (controlledLens === undefined) setLocalLens(initialLens);
      onClearFocusTask?.();
    }
  }, [focusTaskKey, onClearFocusTask, initialLens, controlledLens]);

  // Default to the first running/in_progress task when tasks load and user hasn't explicitly chosen "fleet-only"
  useEffect(() => {
    if (!selectedTaskRef && tasks.length > 0) {
      const active = tasks.find((tk) => tk.boardStatus === "in_progress" || tk.status === "running") || tasks[0];
      if (active) setSelectedTaskRef(issueRef(active));
    }
  }, [tasks, selectedTaskRef]);

  const apiPath = useMemo(() => {
    if (selectedTaskRef && selectedTaskRef !== "__fleet__") {
      return `/api/v1/tasks/${encodeURIComponent(selectedTaskRef)}/topology`;
    }
    return "/api/v1/topology";
  }, [selectedTaskRef]);

  const { data: rawData, loading, error, reload } = useListQuery<TopologySnapshot>(apiPath, true);
  const snapshot = useMemo(() => (rawData ? normalizeTopology(rawData) : null), [rawData]);

  const filtered = useMemo(
    () => (snapshot ? filterTopologySnapshot(snapshot, filterMode, query) : null),
    [snapshot, filterMode, query]
  );

  const layout = useMemo(() => (filtered ? computeTopologyLayout(filtered) : null), [filtered]);

  const spotlight = useMemo(
    () =>
      filtered
        ? computeTopologySpotlight(filtered, selection, attackPathIdx)
        : { active: false, nodeIds: new Set<string>(), edgeIds: new Set<string>() },
    [filtered, selection, attackPathIdx]
  );

  const clearFocus = useCallback(() => {
    setSelection(null);
    setAttackPathIdx(null);
  }, []);

  // ---------- Pan & zoom ----------
  // One state object so a zoom can move the origin in the same update and keep
  // the point under the cursor (or the viewport centre) fixed.
  const viewportRef = useRef<HTMLDivElement>(null);
  const [view, setView] = useState<CanvasView>({ x: 16, y: 12, k: 0.92 });
  // Button, keyboard and fit moves ease; drag and wheel follow the pointer 1:1.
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
      // Leave room above for the focus banner and below for the zoom HUD.
      const TOP = 54;
      const BOTTOM = 60;
      const sx = (rect.width - 32) / layout.width;
      const sy = (rect.height - TOP - BOTTOM) / layout.height;
      const nextScale = Math.max(0.42, Math.min(1.12, Math.min(sx, sy)));
      const ox = Math.max(12, (rect.width - layout.width * nextScale) / 2);
      const oy = Math.max(TOP, (rect.height - BOTTOM + TOP - layout.height * nextScale) / 2);
      setEasing(ease);
      setView({ k: Number(nextScale.toFixed(3)), x: Math.round(ox), y: Math.round(oy) });
    },
    [layout]
  );

  // Auto-fit when switching tasks or first loading layout
  const lastFittedTaskRef = useRef<string>("");
  useEffect(() => {
    if (activeLens !== "attack" || !layout || !snapshot) return;
    const key = `${snapshot.taskId || "fleet"}:${layout.nodes.length}`;
    if (lastFittedTaskRef.current !== key) {
      const first = lastFittedTaskRef.current === "";
      lastFittedTaskRef.current = key;
      const id = window.requestAnimationFrame(() => fitCanvas(!first));
      return () => window.cancelAnimationFrame(id);
    }
  }, [layout, snapshot, fitCanvas, activeLens]);

  // A selected card can end up off-screen — picked from the inspector's hop list, or hidden
  // when the inspector opens and the canvas narrows (on phones it stacks below). Glide it back
  // into view; leave the canvas alone when the card is already visible.
  const viewRef = useRef(view);
  viewRef.current = view;
  const selectedNodeKey = selection?.kind === "node" ? selection.id : null;
  useEffect(() => {
    if (activeLens !== "attack" || !selectedNodeKey || !layout) return;
    let raf2 = 0;
    // Two frames: the first lets the inspector take its place, the second measures the result.
    const raf1 = window.requestAnimationFrame(() => {
      raf2 = window.requestAnimationFrame(() => {
        const vp = viewportRef.current;
        const box = layout.nodes.find((nb) => nb.node.id === selectedNodeKey);
        if (!vp || !box) return;
        const { width, height } = vp.getBoundingClientRect();
        const v = viewRef.current;
        const left = v.x + box.x * v.k;
        const top = v.y + box.y * v.k;
        const right = left + box.width * v.k;
        const bottom = top + box.height * v.k;
        const M = 16;
        const TOP = 52; // keep clear of the focus banner
        const outX = left < M || right > width - M;
        const outY = top < TOP || bottom > height - M;
        if (!outX && !outY) return;
        // Move only along the axis that hides the card, so the rest of the picture stays put.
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
  }, [selectedNodeKey, layout, activeLens]);

  // Keyboard: Esc clears focus, 0 fits, + / - zoom. Browser shortcuts (Cmd/Ctrl) pass through.
  useEffect(() => {
    if (activeLens !== "attack") return;
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey || e.defaultPrevented) return;
      const el = e.target as HTMLElement;
      if (el?.closest("input, textarea, select, [contenteditable=true]")) return;
      if (document.querySelector("[data-dialog]")) return;
      if (e.key === "Escape" && (selection || attackPathIdx != null)) {
        clearFocus();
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
  }, [selection, attackPathIdx, fitCanvas, zoomAt, clearFocus, activeLens]);

  // Non-passive wheel listener so Ctrl/Cmd + wheel / trackpad pinch zooms only
  // the topology canvas (around the pointer) without triggering page zoom.
  useEffect(() => {
    const vp = viewportRef.current;
    if (!vp || activeLens !== "attack") return;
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
  }, [layout, zoomAt, activeLens]);

  const onPointerDown = (e: React.PointerEvent) => {
    if (e.button !== 0) return;
    const target = e.target as HTMLElement;
    if (target.closest("[data-topo-interactive]")) return;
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
    if (!wasMoved && !target.closest("[data-topo-interactive]")) clearFocus();
  };

  const onPointerCancel = (e: React.PointerEvent) => {
    if (!dragRef.current.active) return;
    dragRef.current.active = false;
    setDragging(false);
    (e.currentTarget as HTMLElement).releasePointerCapture?.(e.pointerId);
  };

  const selectedNode: TopologyNode | undefined = useMemo(() => {
    if (!filtered || selection?.kind !== "node") return undefined;
    return filtered.nodes.find((n) => n.id === selection.id);
  }, [filtered, selection]);

  const selectedEdge: TopologyEdge | undefined = useMemo(() => {
    if (!filtered || selection?.kind !== "edge") return undefined;
    return filtered.edges.find((e) => e.id === selection.id);
  }, [filtered, selection]);

  const selectNode = useCallback((id: string) => {
    setAttackPathIdx(null);
    setSelection((cur) => (cur?.kind === "node" && cur.id === id ? null : { kind: "node", id }));
  }, []);

  const selectEdge = useCallback((id: string) => {
    setAttackPathIdx(null);
    setSelection((cur) => (cur?.kind === "edge" && cur.id === id ? null : { kind: "edge", id }));
  }, []);

  const summary = snapshot?.summary;
  const attackPaths = snapshot?.attackPaths || [];
  const selectedIssueKey = useMemo(() => {
    if (!selectedTaskRef || selectedTaskRef === "__fleet__") return "";
    return tasks.find((tk) => issueRef(tk) === selectedTaskRef)?.issueKey || "";
  }, [tasks, selectedTaskRef]);

  // What the focus banner names: the selected node/edge, or the attack path.
  const focusLabel = useMemo(() => {
    if (!spotlight.active) return "";
    if (selectedNode) return selectedNode.label;
    if (selectedEdge && filtered) {
      const s = filtered.nodes.find((n) => n.id === selectedEdge.src)?.label || selectedEdge.src;
      const d = filtered.nodes.find((n) => n.id === selectedEdge.dst)?.label || selectedEdge.dst;
      return `${s} → ${d}`;
    }
    if (attackPathIdx != null) return t(`攻击路径 ${attackPathIdx + 1}`, `Attack path ${attackPathIdx + 1}`);
    return "";
  }, [spotlight.active, selectedNode, selectedEdge, filtered, attackPathIdx, t]);

  const hasInspector = !!(selectedNode || selectedEdge);

  // The situation strip scrolls sideways when narrow; fade its right edge until the end is reached.
  const stripRef = useRef<HTMLDivElement>(null);
  const [stripFade, setStripFade] = useState(false);
  const updateStripFade = useCallback(() => {
    const el = stripRef.current;
    setStripFade(!!el && el.scrollWidth - el.clientWidth - el.scrollLeft > 4);
  }, []);
  useEffect(() => {
    if (activeLens !== "attack") return;
    const el = stripRef.current;
    if (!el) return;
    updateStripFade();
    const ro = new ResizeObserver(updateStripFade);
    ro.observe(el);
    return () => ro.disconnect();
  }, [updateStripFade, summary, attackPaths.length, activeLens]);

  return (
    <div className="view topo-view">
      {/* Controls: engagement + view filter on the left, task actions on the right */}
      <div className="toolbar topo-toolbar">
        <div className="topo-toolbar-main">
          <label className="topo-task-picker">
            <Icon name="target" size={14} />
            <select
              className="topo-task-select"
              value={selectedTaskRef}
              onChange={(e) => {
                setSelectedTaskRef(e.target.value);
                clearFocus();
                onClearFocusNode?.();
              }}
              aria-label={t("选择行动任务", "Select engagement")}
            >
              {tasks.map((tk) => (
                <option key={tk.id} value={issueRef(tk)}>
                  {tk.issueKey} · {tk.name}
                </option>
              ))}
              <option value="__fleet__">{t("全局运行节点拓扑 (Runtimes)", "Global Runtime Topology")}</option>
            </select>
            <Icon name="chevronDown" size={13} />
          </label>

          <Segmented<TopologyLens>
            label={t("拓扑视图切换", "Topology lens")}
            value={activeLens}
            onChange={setLens}
            options={[
              {
                key: "attack",
                label: (
                  <>
                    <Icon name="topology" size={12} />
                    {t("攻击拓扑", "Attack topology")}
                  </>
                ),
              },
              {
                key: "exploration",
                label: (
                  <>
                    <Icon name="branch" size={12} />
                    {t("探索图谱", "Exploration graph")}
                  </>
                ),
              },
            ]}
          />

          {activeLens === "attack" && (
            <Segmented<TopologyFilterMode>
              label={t("拓扑视图筛选", "Topology filter")}
              value={filterMode}
              onChange={(m) => {
                setFilterMode(m);
                setSelection(null);
              }}
              options={[
                { key: "all", label: t("全部拓扑", "All") },
                {
                  key: "verified",
                  label: (
                    <>
                      {t("实证链路", "Verified")}
                      {summary?.verifiedFindings ? <span className="seg-count">{summary.verifiedFindings}</span> : null}
                    </>
                  ),
                },
                { key: "high_risk", label: t("高危突破", "High risk") },
                {
                  key: "sessions",
                  label: (
                    <>
                      {t("活跃隧道", "Tunnels")}
                      {summary?.activeSessions ? <span className="seg-count">{summary.activeSessions}</span> : null}
                    </>
                  ),
                },
              ]}
            />
          )}
        </div>

        <span className="toolbar-spacer" />

        {activeLens === "attack" && (
          <div className="topo-toolbar-actions">
            {snapshot?.issueKey && (
              <button type="button" className="btn btn-sm" onClick={() => openIssue(snapshot.issueKey!)}>
                <Icon name="external" size={13} />
                <span className="mono">{snapshot.issueKey}</span>
              </button>
            )}
            {onOpenConnect && (
              <button type="button" className="btn btn-sm" onClick={onOpenConnect}>
                <Icon name="plug" size={13} />
                <span>{t("接入跳板机", "Add Relay")}</span>
              </button>
            )}
          </div>
        )}
      </div>

      {activeLens === "attack" ? (
        <>
      {/* Situation strip: counts, then the attack paths that can be spotlighted */}
      {(summary || attackPaths.length > 0) && (
        <div ref={stripRef} className={cx("topo-strip", stripFade && "is-overflowing")} onScroll={updateStripFade}>
          {summary && (
            <dl className="topo-stats" aria-label={t("拓扑态势统计", "Topology metrics")}>
              <div className="topo-stat">
                <dt>{t("外网主机", "External")}</dt>
                <dd>{summary.externalHosts}</dd>
              </div>
              <div className="topo-stat">
                <dt>{t("内网目标", "Internal")}</dt>
                <dd>{summary.internalHosts}</dd>
              </div>
              <div className="topo-stat">
                <dt>{t("跳板/代理", "Relays")}</dt>
                <dd>{summary.activeRelays + summary.proxyProfiles}</dd>
              </div>
              {summary.rolledUpEndpoints > 0 && (
                <div
                  className="topo-stat"
                  title={t("自动聚合折叠的 OpenAPI 路由数量", "OpenAPI routes rolled into anti-hairball groups")}
                >
                  <dt>{t("折叠路由", "API routes")}</dt>
                  <dd>{summary.rolledUpEndpoints}</dd>
                </div>
              )}
              <div className="topo-stat is-ok">
                <dt>
                  <i className="topo-dot ok" aria-hidden="true" />
                  {t("已实证", "Verified")}
                </dt>
                <dd>{summary.verifiedFindings}</dd>
              </div>
              {summary.candidateFindings > 0 && (
                <div className="topo-stat is-warn">
                  <dt>
                    <i className="topo-dot warn" aria-hidden="true" />
                    {t("待验证", "Candidates")}
                  </dt>
                  <dd>{summary.candidateFindings}</dd>
                </div>
              )}
            </dl>
          )}

          {attackPaths.length > 0 && (
            <div className="topo-paths" role="group" aria-label={t("多跳攻击路径聚焦", "Attack paths")}>
              <span className="topo-paths-label">
                <Icon name="branch" size={13} />
                {t("攻击路径", "Attack paths")}
              </span>
              <div className="topo-paths-scroll">
                {attackPaths.map((ap, i) => {
                  const active = attackPathIdx === i;
                  const hops = ap.hops || [];
                  const stops = hops.length ? [hops[0].src, ...hops.map((h) => h.dst)] : [];
                  const conf = ap.minConfidence > 0 ? Math.round(ap.minConfidence * 100) : 0;
                  return (
                    <button
                      key={i}
                      type="button"
                      aria-pressed={active}
                      title={stops.join(" → ")}
                      className={cx("topo-path-chip", active && "active", ap.fullyVerified ? "is-verified" : "is-candidate")}
                      onClick={() => {
                        setSelection(null);
                        setAttackPathIdx(active ? null : i);
                      }}
                    >
                      <span className="topo-path-grade">
                        <i className={cx("topo-dot", ap.fullyVerified ? "ok" : "warn")} aria-hidden="true" />
                        {ap.fullyVerified ? t("实证闭环", "Verified") : t("潜在路径", "Candidate")}
                      </span>
                      <span className="topo-path-hops mono">
                        {stops.map((s, si) => (
                          <span key={si} className="topo-path-stop">
                            {si > 0 && <span className="topo-path-arrow">→</span>}
                            {s}
                          </span>
                        ))}
                      </span>
                      {conf > 0 && <span className="topo-path-conf mono">{conf}%</span>}
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Main stage + right inspector */}
      {error ? (
        <ErrorState
          title={t("无法加载攻击拓扑", "Couldn't load topology")}
          message={error}
          onRetry={reload}
          retryLabel={t("重试", "Retry")}
        />
      ) : !layout && loading ? (
        <div className="pad">
          <Skeleton rows={10} />
        </div>
      ) : !layout || !filtered || filtered.nodes.length === 0 ? (
        <EmptyState
          icon="topology"
          title={
            filterMode !== "all" || query
              ? t("当前筛选下没有匹配的拓扑节点", "No topology nodes match the active filter")
              : t("暂无可绘制的攻击拓扑节点", "No topology nodes recorded yet")
          }
          hint={t(
            "当 Agent 发现外网域名、通过跳板机/代理探测内网 CIDR、打开交互终端会话或采集到漏洞实证后，这里将实时呈现 4 分区攻击路径与证据链。",
            "As agents map domains, pivot via relays/proxies into internal CIDRs, open interactive sessions, and verify findings, the 4-zone attack & evidence graph populates automatically."
          )}
          action={
            filterMode !== "all" ? (
              <button type="button" className="btn" onClick={() => setFilterMode("all")}>
                {t("显示全部拓扑", "Show full topology")}
              </button>
            ) : undefined
          }
        />
      ) : (
        <div className={cx("topo-workspace", hasInspector && "has-inspector")}>
          <div
            ref={viewportRef}
            className={cx("topo-viewport", dragging && "is-dragging", spotlight.active && "is-focused")}
            onPointerDown={onPointerDown}
            onPointerMove={onPointerMove}
            onPointerUp={onPointerUp}
            onPointerCancel={onPointerCancel}
            onScroll={(e) => {
              // Focusing a card that sits outside the viewport makes the browser scroll this
              // overflow box, which would also shift the HUD; pan is the only way to move.
              const el = e.currentTarget;
              if (el.scrollLeft || el.scrollTop) {
                el.scrollLeft = 0;
                el.scrollTop = 0;
              }
            }}
          >
            <div
              className={cx("topo-stage", easing && "is-easing")}
              style={{
                width: layout.width,
                height: layout.height,
                transform: `translate3d(${view.x}px, ${view.y}px, 0) scale(${view.k})`,
              }}
              onTransitionEnd={(e) => {
                if (e.target === e.currentTarget && e.propertyName === "transform") setEasing(false);
              }}
            >
              {/* Layer 1: 4 zone columns */}
              {layout.zones.map((z) => {
                const meta = ZONE_VISUAL_META[z.id] || ZONE_VISUAL_META.external_surface;
                return (
                  <section
                    key={z.id}
                    className={cx("topo-zone", `topo-zone-${z.id}`, z.nodeCount === 0 && "is-empty")}
                    style={{ left: z.x, top: z.y, width: z.width, height: z.height }}
                    aria-label={meta.title(t)}
                  >
                    <header className="topo-zone-head">
                      <div className="topo-zone-title-row">
                        <span className="topo-zone-step mono">0{z.order + 1}</span>
                        <h2 className="topo-zone-title">{meta.title(t)}</h2>
                        <span className="spacer" />
                        <span className="topo-zone-count mono">{z.nodeCount}</span>
                      </div>
                      <div className="topo-zone-sub">{meta.subtitle(t)}</div>
                    </header>
                    {z.nodeCount === 0 && <div className="topo-zone-empty">{t("暂无节点", "Nothing here yet")}</div>}
                  </section>
                );
              })}

              {/* Layer 2: domain & RFC1918 CIDR boundary frames */}
              {layout.groups.map((gb) => (
                <div
                  key={gb.group.id}
                  className={cx("topo-group", `topo-group-${gb.group.kind}`)}
                  style={{ left: gb.x, top: gb.y, width: gb.width, height: gb.height }}
                >
                  <div className="topo-group-head">
                    <Icon name={gb.group.kind === "cidr" ? "lock" : "globe"} size={12} />
                    <span className="topo-group-title mono">{gb.group.label}</span>
                    <span className="spacer" />
                    <span className="topo-group-kind mono">
                      {gb.group.kind === "cidr" ? "SUBNET" : "DOMAIN"} · {gb.memberCount}
                    </span>
                  </div>
                </div>
              ))}

              {/* Layer 3: SVG directional Bezier edges */}
              <svg
                className="topo-svg"
                width={layout.width}
                height={layout.height}
                viewBox={`0 0 ${layout.width} ${layout.height}`}
              >
                <defs>
                  {(
                    [
                      ["verified", "var(--green)"],
                      ["high", "var(--red)"],
                      ["tunnel", "var(--blue)"],
                      ["relay", "var(--accent)"],
                      ["candidate", "var(--amber)"],
                      ["neutral", "var(--muted)"],
                    ] as const
                  ).map(([id, fill]) => (
                    <marker
                      key={id}
                      id={`topo-arrow-${id}`}
                      viewBox="0 0 10 10"
                      refX="8.6"
                      refY="5"
                      markerWidth="6"
                      markerHeight="6"
                      orient="auto-start-reverse"
                    >
                      <path d="M 0.5 1.2 L 9.5 5 L 0.5 8.8 L 2.6 5 z" fill={fill} />
                    </marker>
                  ))}
                </defs>

                {layout.edges.map((ep) => (
                  <EdgeSvgGroup
                    key={ep.edge.id}
                    item={ep}
                    selected={selection?.kind === "edge" && selection.id === ep.edge.id}
                    highlighted={spotlight.edgeIds.has(ep.edge.id)}
                    dimmed={spotlight.active && !spotlight.edgeIds.has(ep.edge.id)}
                    onSelect={() => selectEdge(ep.edge.id)}
                  />
                ))}
              </svg>

              {/* Layer 4: mid-edge provenance pills (truncated to the gutter, full text on hover) */}
              {layout.edges.map((ep) => {
                if (!ep.badgeText) return null;
                const isSelected = selection?.kind === "edge" && selection.id === ep.edge.id;
                const isHighlighted = spotlight.edgeIds.has(ep.edge.id);
                const isDimmed = spotlight.active && !isHighlighted;
                return (
                  <button
                    key={`lbl-${ep.edge.id}`}
                    type="button"
                    data-topo-interactive="true"
                    data-edge-id={ep.edge.id}
                    title={ep.badgeText}
                    className={cx(
                      "topo-edge-pill mono",
                      `tone-${ep.tone}`,
                      isSelected && "selected",
                      isHighlighted && !isSelected && "highlighted",
                      isDimmed && "dimmed"
                    )}
                    style={{ left: ep.labelX, top: ep.labelY }}
                    onClick={() => selectEdge(ep.edge.id)}
                  >
                    <span className="topo-edge-pill-text">{ep.badgeText}</span>
                  </button>
                );
              })}

              {/* Layer 5: node cards */}
              {layout.nodes.map((nb) => (
                <TopologyNodeCard
                  key={nb.node.id}
                  box={nb}
                  t={t}
                  selected={selection?.kind === "node" && selection.id === nb.node.id}
                  highlighted={spotlight.nodeIds.has(nb.node.id)}
                  dimmed={spotlight.active && !spotlight.nodeIds.has(nb.node.id)}
                  onSelect={() => selectNode(nb.node.id)}
                />
              ))}
            </div>

            {/* Focus banner: what is spotlighted and how to leave */}
            {spotlight.active && (
              <div className="topo-focus" data-topo-interactive="true" role="status">
                <Icon name="target" size={13} />
                <span className="topo-focus-label mono" title={focusLabel}>
                  {focusLabel}
                </span>
                <span className="topo-focus-count">
                  {t(
                    `${spotlight.nodeIds.size} 个节点 · ${spotlight.edgeIds.size} 条链路`,
                    `${spotlight.nodeIds.size} nodes · ${spotlight.edgeIds.size} links`
                  )}
                </span>
                <button type="button" className="topo-focus-clear" onClick={clearFocus}>
                  {t("退出聚焦", "Clear")}
                  <kbd>Esc</kbd>
                </button>
              </div>
            )}

            {/* Bottom-left zoom controls */}
            <div className="topo-hud" data-topo-interactive="true">
              <div className="topo-zoom-bar" role="group" aria-label={t("画布缩放", "Canvas zoom")}>
                <IconButton icon="zoomOut" size={14} label={t("缩小 (-)", "Zoom out (-)")} onClick={() => zoomAt(1 / 1.2)} />
                <button
                  type="button"
                  className="topo-zoom-pct mono"
                  onClick={() => setZoom(1)}
                  title={t("重置为 100%", "Reset to 100%")}
                >
                  {Math.round(view.k * 100)}%
                </button>
                <IconButton icon="zoomIn" size={14} label={t("放大 (+)", "Zoom in (+)")} onClick={() => zoomAt(1.2)} />
                <span className="topo-hud-sep" aria-hidden="true" />
                <IconButton icon="maximize" size={14} label={t("适应画布 (0)", "Fit to view (0)")} onClick={() => fitCanvas()} />
              </div>
            </div>

            {/* Bottom-right legend */}
            <div className="topo-legend" aria-label={t("图例", "Legend")}>
              <span className="topo-legend-item">
                <i className="line verified" />
                {t("实证突破", "Verified")}
              </span>
              <span className="topo-legend-item">
                <i className="line high" />
                {t("高危实证", "High risk")}
              </span>
              <span className="topo-legend-item">
                <i className="line tunnel" />
                {t("活跃隧道", "Live tunnel")}
              </span>
              <span className="topo-legend-item">
                <i className="line relay" />
                {t("跳板路由", "Relay")}
              </span>
              <span className="topo-legend-item">
                <i className="line candidate" />
                {t("待验证", "Candidate")}
              </span>
            </div>
          </div>

          {/* Right inspector */}
          {hasInspector && (
            <aside
              key={selection ? `${selection.kind}:${selection.id}` : "none"}
              className="topo-inspector"
              aria-label={t("拓扑详情与证据链抽屉", "Topology & Evidence Inspector")}
            >
              {selectedNode ? (
                <NodeInspector
                  node={selectedNode}
                  snapshot={filtered}
                  t={t}
                  onClose={() => setSelection(null)}
                  onSelectNode={(id) => setSelection({ kind: "node", id })}
                  onSelectEdge={(id) => setSelection({ kind: "edge", id })}
                  onOpenIssue={openIssue}
                />
              ) : selectedEdge ? (
                <EdgeInspector
                  edge={selectedEdge}
                  snapshot={filtered}
                  t={t}
                  onClose={() => setSelection(null)}
                  onSelectNode={(id) => setSelection({ kind: "node", id })}
                />
              ) : null}
            </aside>
          )}
        </div>
      )}
        </>
      ) : (
        <ExplorationGraph
          key={selectedTaskRef || "__none__"}
          taskRef={selectedTaskRef}
          issueKeyFallback={selectedIssueKey}
          focusNodeId={focusNodeId}
          focusRequestId={focusRequestId}
        />
      )}
    </div>
  );
}

function EdgeSvgGroup({
  item,
  selected,
  highlighted,
  dimmed,
  onSelect,
}: {
  item: LayoutEdgePath;
  selected: boolean;
  highlighted: boolean;
  dimmed: boolean;
  onSelect: () => void;
}) {
  const { edge, path, tone, animated, dashed } = item;
  return (
    <g
      data-topo-interactive="true"
      className={cx(
        "topo-edge-group",
        `edge-tone-${tone}`,
        animated && "is-animated",
        dashed && "is-dashed",
        selected && "is-selected",
        highlighted && "is-highlighted",
        dimmed && "is-dimmed"
      )}
      onClick={onSelect}
    >
      {/* Wide transparent hit area for effortless clicking */}
      <path d={path} className="topo-edge-hit" />
      <path d={path} className="topo-edge-glow" />
      <path d={path} className="topo-edge-line" markerEnd={`url(#topo-arrow-${tone})`} />
      <title>
        {[edge.kind, edge.rel, edge.label, edge.proxyProfile ? `proxy:${edge.proxyProfile}` : ""]
          .filter(Boolean)
          .join(" · ")}
      </title>
    </g>
  );
}

function TopologyNodeCard({
  box,
  t,
  selected,
  highlighted,
  dimmed,
  onSelect,
}: {
  box: LayoutNodeBox;
  t: Translate;
  selected: boolean;
  highlighted: boolean;
  dimmed: boolean;
  onSelect: () => void;
}) {
  const { node } = box;
  const isLiveSession =
    (node.metrics?.activeSessionCount || 0) > 0 || (node.status ? isActiveStatus(node.status) : false);
  const subline =
    node.sublabel ||
    (node.ip && node.port ? `${node.ip}:${node.port}` : node.ip) ||
    node.url ||
    (node.cidrs?.length ? node.cidrs.join(", ") : "");
  const kindLabel = nodeKindLabel(node.kind, t, node.status);
  const sev =
    node.severity === "critical" || node.severity === "high" || node.severity === "medium" || node.severity === "low"
      ? (node.severity as "critical" | "high" | "medium" | "low")
      : null;

  return (
    <button
      type="button"
      data-topo-interactive="true"
      data-node-id={node.id}
      data-node-kind={node.kind}
      aria-pressed={selected}
      aria-label={`${kindLabel}: ${node.label}`}
      className={cx(
        "topo-node",
        `kind-${node.kind}`,
        `risk-${node.risk || "none"}`,
        node.verified && "is-verified",
        node.verificationLevel === "candidate" && "is-candidate",
        selected && "is-selected",
        highlighted && "is-highlighted",
        dimmed && "is-dimmed"
      )}
      style={{ left: box.x, top: box.y, width: box.width, height: box.height }}
      onClick={onSelect}
    >
      <span className="topo-port in" aria-hidden="true" />
      <span className="topo-port out" aria-hidden="true" />

      <div className="topo-node-top">
        <span className="topo-node-icon" aria-hidden="true">
          <Icon name={nodeKindIcon(node.kind)} size={12} />
        </span>
        <span className="topo-node-kind">{kindLabel}</span>
        {isLiveSession && <span className="topo-live-pulse" title={t("在线 / 活跃", "Online / Active")} />}
        <span className="spacer" />
        {sev && <SevBadge sev={sev} />}
        {node.kind === "finding" ? (
          node.verified ? (
            <span className="topo-verdict verified">
              <Icon name="check" size={10} />
              {t("已实证", "Verified")}
            </span>
          ) : (
            <span className="topo-verdict candidate">{t("候选", "Candidate")}</span>
          )
        ) : (node.metrics?.verifiedFindingCount || 0) > 0 ? (
          <span className="topo-verdict verified">
            <Icon name="check" size={10} />
            {node.metrics!.verifiedFindingCount}
          </span>
        ) : (node.metrics?.candidateFindingCount || 0) > 0 ? (
          <span className="topo-verdict candidate">
            {node.metrics!.candidateFindingCount} {t("候选", "cand.")}
          </span>
        ) : null}
      </div>

      <div className="topo-node-label mono" title={node.label}>
        {node.label}
      </div>

      {subline && (
        <div className="topo-node-sub mono" title={subline}>
          {subline}
        </div>
      )}

      <div className="topo-node-chips">
        {(node.metrics?.endpointCount || 0) > 0 && (
          <span className="topo-micro-chip accent mono">
            {node.metrics!.endpointCount} {t("路由", "routes")}
          </span>
        )}
        {(node.metrics?.evidenceCount || 0) > 0 && (
          <span className="topo-micro-chip ok mono">
            {node.metrics!.evidenceCount} {t("证据", "proofs")}
          </span>
        )}
        {(node.sessionIds?.length || 0) > 0 && (
          <span className="topo-micro-chip info mono">
            <Icon name="terminal" size={9} />
            .cast {node.sessionIds!.length}
          </span>
        )}
        {(node.identityRoles || []).slice(0, 2).map((r) => (
          <span key={r} className="topo-micro-chip mono">
            @{r}
          </span>
        ))}
        {(node.tech || []).slice(0, 2).map((tc) => (
          <span key={tc} className="topo-micro-chip mono faint">
            {tc}
          </span>
        ))}
      </div>
    </button>
  );
}

/** A titled inspector section with an optional count badge. */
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

function NodeInspector({
  node,
  snapshot,
  t,
  onClose,
  onSelectNode,
  onSelectEdge,
  onOpenIssue,
}: {
  node: TopologyNode;
  snapshot: TopologySnapshot;
  t: Translate;
  onClose: () => void;
  onSelectNode: (id: string) => void;
  onSelectEdge: (id: string) => void;
  onOpenIssue: (key: string) => void;
}) {
  const nodeMap = useMemo(() => new Map(snapshot.nodes.map((n) => [n.id, n])), [snapshot.nodes]);
  const incoming = useMemo(() => snapshot.edges.filter((e) => e.dst === node.id), [snapshot.edges, node.id]);
  const outgoing = useMemo(() => snapshot.edges.filter((e) => e.src === node.id), [snapshot.edges, node.id]);
  const evidenceIds = useMemo(() => {
    const ids = new Set<string>(node.evidenceIds || []);
    for (const e of [...incoming, ...outgoing]) {
      for (const id of e.evidenceIds || []) ids.add(id);
    }
    return Array.from(ids);
  }, [node.evidenceIds, incoming, outgoing]);

  const sessionIds = useMemo(() => {
    const ids = new Set<string>(node.sessionIds || []);
    for (const e of [...incoming, ...outgoing]) {
      for (const id of e.sessionIds || []) ids.add(id);
    }
    return Array.from(ids);
  }, [node.sessionIds, incoming, outgoing]);

  const zoneMeta = ZONE_VISUAL_META[node.zone] || ZONE_VISUAL_META.external_surface;
  const sev =
    node.severity === "critical" || node.severity === "high" || node.severity === "medium" || node.severity === "low"
      ? (node.severity as "critical" | "high" | "medium" | "low")
      : null;

  return (
    <div className="topo-insp-inner">
      <header className="topo-insp-head">
        <div className="topo-insp-crumbs">
          <span className={cx("topo-zone-chip", ZONE_ACCENT_CLASS[node.zone])}>
            <span className="topo-zone-chip-step mono">0{zoneMeta.order + 1}</span>
            {zoneMeta.title(t)}
          </span>
          <span className="spacer" />
          <IconButton icon="x" label={t("关闭面板 (Esc)", "Close inspector (Esc)")} onClick={onClose} />
        </div>

        <div className="topo-insp-hero">
          <span className={cx("topo-insp-icon", `kind-${node.kind}`, node.verified && "is-verified", `risk-${node.risk || "none"}`)}>
            <Icon name={nodeKindIcon(node.kind)} size={16} />
          </span>
          <div className="topo-insp-hero-text">
            <div className="topo-insp-kind">
              {nodeKindLabel(node.kind, t, node.status)}
              {sev && <SevBadge sev={sev} />}
              {node.kind === "finding" &&
                (node.verified ? (
                  <Pill tone="ok">{t("已实证", "Verified")}</Pill>
                ) : node.verificationLevel === "candidate" ? (
                  <Pill tone="warn">{t("候选", "Candidate")}</Pill>
                ) : null)}
            </div>
            <h3 className="topo-insp-title mono">{node.label}</h3>
            {node.sublabel && <div className="topo-insp-sub mono">{node.sublabel}</div>}
          </div>
        </div>

        <div className="topo-insp-meta">
          {node.ip && (
            <Pill mono>
              {node.ip}
              {node.port ? `:${node.port}` : ""}
            </Pill>
          )}
          {node.protocol && <Pill mono>{node.protocol.toUpperCase()}</Pill>}
          {node.targetGateState && (
            <Pill tone={node.targetGateState === "approved" ? "ok" : node.targetGateState === "denied" ? "bad" : "warn"}>
              {targetGateLabel(node.targetGateState, t)}
            </Pill>
          )}
          {node.runtimeId && <NodeBadge runtimeId={node.runtimeId} viaRuntimeId={node.viaRuntimeId} compact />}
          {node.proxyProfile && (
            <Pill tone="info" mono>
              proxy:{node.proxyProfile}
            </Pill>
          )}
          {(node.identityRoles || []).map((r) => (
            <Pill key={r} tone="accent" mono>
              role:{r}
            </Pill>
          ))}
          {(node.cidrs || []).map((c) => (
            <Pill key={c} tone="bad" mono>
              {c}
            </Pill>
          ))}
          {(node.tech || []).map((tc) => (
            <Pill key={tc} mono>
              {tc}
            </Pill>
          ))}
        </div>

        {snapshot.issueKey && (
          <div className="topo-insp-actions">
            <button type="button" className="btn btn-sm" onClick={() => onOpenIssue(snapshot.issueKey!)}>
              <Icon name="external" size={12} />
              <span>{t(`打开任务 ${snapshot.issueKey}`, `Open ${snapshot.issueKey}`)}</span>
            </button>
          </div>
        )}
      </header>

      <div className="topo-insp-body">
        {/* Rolled-up OpenAPI endpoint samples */}
        {node.endpointSamples && node.endpointSamples.length > 0 && (
          <InspSection
            icon="list"
            title={t("已折叠 API 路由样本", "Rolled-up API routes")}
            count={node.metrics?.endpointCount || node.endpointSamples.length}
          >
            <ul className="topo-sample-list mono">
              {node.endpointSamples.map((ep) => {
                const sp = ep.indexOf(" ");
                const method = sp > 0 ? ep.slice(0, sp) : "";
                const path = sp > 0 ? ep.slice(sp + 1) : ep;
                return (
                  <li key={ep} className="topo-sample-row">
                    {method && <span className={cx("topo-method", `m-${method.toLowerCase()}`)}>{method}</span>}
                    <span className="topo-sample-path">{path}</span>
                  </li>
                );
              })}
            </ul>
          </InspSection>
        )}

        {/* Interactive asciinema v2 terminal recordings */}
        {sessionIds.length > 0 && (
          <InspSection icon="terminal" title={t("终端录像 (.cast)", "Terminal recordings (.cast)")} count={sessionIds.length}>
            <div className="topo-stack">
              {sessionIds.map((sid, idx) => (
                <AsciinemaPlayer key={sid} sessionId={sid} autoLoad={idx === 0} />
              ))}
            </div>
          </InspSection>
        )}

        {/* Graph-native evidence packets */}
        {evidenceIds.length > 0 && (
          <InspSection icon="shield" title={t("证据包", "Evidence packets")} count={evidenceIds.length}>
            <div className="topo-stack">
              {evidenceIds.map((eid, idx) => (
                <GraphEvidencePanel key={eid} evidenceId={eid} defaultExpanded={idx === 0} />
              ))}
            </div>
          </InspSection>
        )}

        {/* Upstream & downstream hops */}
        {(incoming.length > 0 || outgoing.length > 0) && (
          <InspSection icon="branch" title={t("上下游连接", "Connected hops")} count={incoming.length + outgoing.length}>
            <div className="topo-hops">
              {incoming.length > 0 && (
                <div className="topo-hop-group">
                  <div className="topo-hop-group-label">{t("上游 · 从哪里到达", "Upstream · reached from")}</div>
                  {incoming.map((e) => (
                    <HopRow
                      key={e.id}
                      dir="in"
                      edge={e}
                      peer={nodeMap.get(e.src)}
                      peerId={e.src}
                      t={t}
                      onSelectNode={onSelectNode}
                      onSelectEdge={onSelectEdge}
                    />
                  ))}
                </div>
              )}
              {outgoing.length > 0 && (
                <div className="topo-hop-group">
                  <div className="topo-hop-group-label">{t("下游 · 通向哪里", "Downstream · leads to")}</div>
                  {outgoing.map((e) => (
                    <HopRow
                      key={e.id}
                      dir="out"
                      edge={e}
                      peer={nodeMap.get(e.dst)}
                      peerId={e.dst}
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

function HopRow({
  dir,
  edge,
  peer,
  peerId,
  t,
  onSelectNode,
  onSelectEdge,
}: {
  dir: "in" | "out";
  edge: TopologyEdge;
  peer?: TopologyNode;
  peerId: string;
  t: Translate;
  onSelectNode: (id: string) => void;
  onSelectEdge: (id: string) => void;
}) {
  return (
    <div className={cx("topo-hop-row", edge.verified ? "is-verified" : "is-candidate")}>
      <button type="button" className="topo-hop-peer" onClick={() => onSelectNode(peerId)}>
        <span className="topo-hop-dir mono" aria-hidden="true">
          {dir === "in" ? "←" : "→"}
        </span>
        <Icon name={nodeKindIcon(peer?.kind || "host")} size={12} />
        <span className="topo-hop-name mono">{peer?.label || peerId}</span>
      </button>
      <button
        type="button"
        className="topo-hop-edge mono"
        onClick={() => onSelectEdge(edge.id)}
        title={edgeKindLabel(edge.kind, t)}
      >
        {edge.verified && <Icon name="check" size={10} />}
        {edge.proxyProfile || edge.rel || edgeKindLabel(edge.kind, t)}
      </button>
    </div>
  );
}

function EdgeInspector({
  edge,
  snapshot,
  t,
  onClose,
  onSelectNode,
}: {
  edge: TopologyEdge;
  snapshot: TopologySnapshot;
  t: Translate;
  onClose: () => void;
  onSelectNode: (id: string) => void;
}) {
  const srcNode = snapshot.nodes.find((n) => n.id === edge.src);
  const dstNode = snapshot.nodes.find((n) => n.id === edge.dst);
  const evidenceIds = edge.evidenceIds || [];
  const sessionIds = edge.sessionIds || [];

  const endpoint = (n: TopologyNode | undefined, id: string, role: string) => (
    <button type="button" className="topo-route-node" onClick={() => onSelectNode(id)}>
      <span className="topo-route-role">{role}</span>
      <span className="topo-route-name">
        <Icon name={nodeKindIcon(n?.kind || "host")} size={13} />
        <span className="mono">{n?.label || id}</span>
      </span>
      {n && <span className="topo-route-kind">{nodeKindLabel(n.kind, t, n.status)}</span>}
    </button>
  );

  return (
    <div className="topo-insp-inner">
      <header className="topo-insp-head">
        <div className="topo-insp-crumbs">
          <Pill tone={edge.verified ? "ok" : "warn"}>
            {edge.verified ? t("已验证链路", "Verified hop") : t("待验证链路", "Candidate hop")}
          </Pill>
          <Pill mono>{edgeKindLabel(edge.kind, t)}</Pill>
          <span className="spacer" />
          <IconButton icon="x" label={t("关闭面板 (Esc)", "Close inspector (Esc)")} onClick={onClose} />
        </div>

        <div className={cx("topo-route", edge.verified ? "is-verified" : "is-candidate")}>
          {endpoint(srcNode, edge.src, t("起点", "From"))}
          <div className="topo-route-link" aria-hidden="true">
            <span className="topo-route-line" />
            <span className="topo-route-rel mono">{edge.proxyProfile || edge.rel || edge.transport || edgeKindLabel(edge.kind, t)}</span>
          </div>
          {endpoint(dstNode, edge.dst, t("终点", "To"))}
        </div>

        <div className="topo-insp-meta">
          {edge.transport && <Pill mono>transport:{edge.transport}</Pill>}
          {edge.proxyProfile && (
            <Pill tone="info" mono>
              proxy:{edge.proxyProfile}
            </Pill>
          )}
          {(edge.identityRoles || []).map((r) => (
            <Pill key={r} tone="accent" mono>
              role:{r}
            </Pill>
          ))}
          {edge.trafficCount ? <Pill mono>{t(`${edge.trafficCount} 次 HTTP 请求`, `${edge.trafficCount} HTTP reqs`)}</Pill> : null}
          {edge.confidence ? <Pill mono>conf {Math.round(edge.confidence * 100)}%</Pill> : null}
        </div>
      </header>

      <div className="topo-insp-body">
        {sessionIds.length > 0 && (
          <InspSection icon="terminal" title={t("隧道终端回放 (.cast)", "Tunnel session replay (.cast)")} count={sessionIds.length}>
            <div className="topo-stack">
              {sessionIds.map((sid, idx) => (
                <AsciinemaPlayer key={sid} sessionId={sid} autoLoad={idx === 0} />
              ))}
            </div>
          </InspSection>
        )}

        {evidenceIds.length > 0 ? (
          <InspSection icon="shield" title={t("链路证据包", "Hop evidence")} count={evidenceIds.length}>
            <div className="topo-stack">
              {evidenceIds.map((eid, idx) => (
                <GraphEvidencePanel key={eid} evidenceId={eid} defaultExpanded={idx === 0} />
              ))}
            </div>
          </InspSection>
        ) : (
          <div className="topo-insp-note">
            <Icon name="branch" size={14} />
            <span>
              {t(
                "该拓扑边当前为结构路由或控制连接，尚未直接挂载独立证据包。",
                "This edge represents a control/routing link without standalone evidence packets attached yet."
              )}
            </span>
          </div>
        )}
      </div>
    </div>
  );
}
