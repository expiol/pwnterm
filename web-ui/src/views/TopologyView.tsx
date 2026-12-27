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
  type TopologySelection,
} from "../lib/topology";
import { issueRef, useListQuery, useWorkspace } from "../lib/workspace";
import { AsciinemaPlayer } from "../components/AsciinemaPlayer";
import { GraphEvidencePanel } from "../components/GraphEvidencePanel";
import { Icon, type IconName } from "../components/Icon";
import { NodeBadge } from "../components/NodeBadge";
import { EmptyState, ErrorState, IconButton, Pill, SectionLabel, Segmented, SevBadge, Skeleton } from "../components/ui";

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

function nodeKindLabel(kind: string, t: (zh: string, en: string) => string, status?: string): string {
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
      return isActiveStatus(status)
        ? t("活跃终端", "Live Session")
        : t("终端录像", "Session Cast");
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

function edgeKindLabel(kind: string, t: (zh: string, en: string) => string): string {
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

export function TopologyView({
  focusTaskKey,
  onClearFocusTask,
  onOpenConnect,
}: {
  focusTaskKey?: string;
  onClearFocusTask?: () => void;
  onOpenConnect?: () => void;
}) {
  const { t, board, query, openIssue } = useWorkspace();
  const tasks = board?.tasks || [];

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
      onClearFocusTask?.();
    }
  }, [focusTaskKey, onClearFocusTask]);

  // Default to the first running/in_progress task when tasks load and user hasn't explicitly chosen "fleet-only"
  useEffect(() => {
    if (!selectedTaskRef && tasks.length > 0) {
      const active =
        tasks.find((tk) => tk.boardStatus === "in_progress" || tk.status === "running") || tasks[0];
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
    () => (filtered ? computeTopologySpotlight(filtered, selection, attackPathIdx) : { active: false, nodeIds: new Set<string>(), edgeIds: new Set<string>() }),
    [filtered, selection, attackPathIdx]
  );

  // Pan & Zoom state
  const viewportRef = useRef<HTMLDivElement>(null);
  const [scale, setScale] = useState(0.92);
  const [pan, setPan] = useState({ x: 16, y: 12 });
  const dragRef = useRef<{ active: boolean; moved: boolean; startX: number; startY: number; origX: number; origY: number }>({
    active: false,
    moved: false,
    startX: 0,
    startY: 0,
    origX: 0,
    origY: 0,
  });

  const fitCanvas = useCallback(() => {
    const vp = viewportRef.current;
    if (!vp || !layout) return;
    const rect = vp.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const sx = (rect.width - 32) / layout.width;
    const sy = (rect.height - 32) / layout.height;
    const nextScale = Math.max(0.42, Math.min(1.12, Math.min(sx, sy)));
    const ox = Math.max(12, (rect.width - layout.width * nextScale) / 2);
    const oy = Math.max(12, Math.min(36, (rect.height - layout.height * nextScale) / 2));
    setScale(Number(nextScale.toFixed(3)));
    setPan({ x: Math.round(ox), y: Math.round(oy) });
  }, [layout]);

  // Auto-fit when switching tasks or first loading layout
  const lastFittedTaskRef = useRef<string>("");
  useEffect(() => {
    if (!layout || !snapshot) return;
    const key = `${snapshot.taskId || "fleet"}:${layout.nodes.length}`;
    if (lastFittedTaskRef.current !== key) {
      lastFittedTaskRef.current = key;
      const id = window.requestAnimationFrame(fitCanvas);
      return () => window.cancelAnimationFrame(id);
    }
  }, [layout, snapshot, fitCanvas]);

  // Keyboard shortcuts: Escape clears selection, "0" fits canvas
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement;
      if (el?.closest("input, textarea, select")) return;
      if (e.key === "Escape" && (selection || attackPathIdx != null)) {
        setSelection(null);
        setAttackPathIdx(null);
      } else if (e.key === "0") {
        fitCanvas();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [selection, attackPathIdx, fitCanvas]);

  // Non-passive wheel listener so Ctrl/Cmd + wheel / trackpad pinch zooms only
  // the topology canvas without triggering browser-wide page zoom.
  useEffect(() => {
    const vp = viewportRef.current;
    if (!vp) return;
    const handleWheel = (e: WheelEvent) => {
      if (e.ctrlKey || e.metaKey) {
        e.preventDefault();
        const factor = e.deltaY < 0 ? 1.1 : 0.9;
        setScale((s) => Math.max(0.35, Math.min(1.85, Number((s * factor).toFixed(3)))));
      } else {
        setPan((p) => ({ x: p.x - e.deltaX, y: p.y - e.deltaY }));
      }
    };
    vp.addEventListener("wheel", handleWheel, { passive: false });
    return () => vp.removeEventListener("wheel", handleWheel);
  }, [layout]);

  const onPointerDown = (e: React.PointerEvent) => {
    if (e.button !== 0) return;
    const target = e.target as HTMLElement;
    if (target.closest("[data-topo-interactive]")) return;
    dragRef.current = {
      active: true,
      moved: false,
      startX: e.clientX,
      startY: e.clientY,
      origX: pan.x,
      origY: pan.y,
    };
    (e.currentTarget as HTMLElement).setPointerCapture?.(e.pointerId);
  };

  const onPointerMove = (e: React.PointerEvent) => {
    if (!dragRef.current.active) return;
    const dx = e.clientX - dragRef.current.startX;
    const dy = e.clientY - dragRef.current.startY;
    if (Math.abs(dx) > 3 || Math.abs(dy) > 3) dragRef.current.moved = true;
    setPan({ x: dragRef.current.origX + dx, y: dragRef.current.origY + dy });
  };

  const onPointerUp = (e: React.PointerEvent) => {
    if (!dragRef.current.active) return;
    const wasMoved = dragRef.current.moved;
    dragRef.current.active = false;
    (e.currentTarget as HTMLElement).releasePointerCapture?.(e.pointerId);
    const target = e.target as HTMLElement;
    if (!wasMoved && !target.closest("[data-topo-interactive]")) {
      setSelection(null);
      setAttackPathIdx(null);
    }
  };

  const onPointerCancel = (e: React.PointerEvent) => {
    if (!dragRef.current.active) return;
    dragRef.current.active = false;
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

  const summary = snapshot?.summary;
  const attackPaths = snapshot?.attackPaths || [];

  return (
    <div className="view topo-view">
      {/* Top Tactical Control Bar */}
      <div className="toolbar topo-toolbar">
        <div className="toolbar-group">
          <select
            className="select topo-task-select"
            value={selectedTaskRef}
            onChange={(e) => {
              setSelectedTaskRef(e.target.value);
              setSelection(null);
              setAttackPathIdx(null);
            }}
            aria-label={t("选择行动任务", "Select engagement")}
          >
            {tasks.map((tk) => (
              <option key={tk.id} value={issueRef(tk)}>
                {tk.issueKey} · {tk.name}
              </option>
            ))}
            <option value="__fleet__">{t("全局机群拓扑 (Fleet)", "Global Fleet Topology")}</option>
          </select>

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
        </div>

        {summary && (
          <div className="topo-kpis" aria-label={t("拓扑态势统计", "Topology metrics")}>
            <span className="topo-kpi">
              <strong>{summary.externalHosts}</strong> {t("外网主机", "ext hosts")}
            </span>
            <span className="topo-kpi">
              <strong>{summary.internalHosts}</strong> {t("内网目标", "int targets")}
            </span>
            <span className="topo-kpi">
              <strong>{summary.activeRelays + summary.proxyProfiles}</strong> {t("跳板/代理", "relays")}
            </span>
            {summary.rolledUpEndpoints > 0 && (
              <span className="topo-kpi" title={t("自动聚合折叠的 OpenAPI 路由数量", "OpenAPI routes rolled into anti-hairball groups")}>
                <strong>{summary.rolledUpEndpoints}</strong> {t("折叠路由", "API routes")}
              </span>
            )}
            <span className="topo-kpi is-verified">
              <span className="topo-kpi-dot ok" />
              <strong>{summary.verifiedFindings}</strong> {t("已实证漏洞", "verified")}
            </span>
            {summary.candidateFindings > 0 && (
              <span className="topo-kpi is-candidate">
                <span className="topo-kpi-dot warn" />
                <strong>{summary.candidateFindings}</strong> {t("待验证", "candidates")}
              </span>
            )}
          </div>
        )}

        <span className="toolbar-spacer" />

        {snapshot?.issueKey && (
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => openIssue(snapshot.issueKey!)}
          >
            <Icon name="external" size={13} />
            <span>{snapshot.issueKey}</span>
          </button>
        )}
        {onOpenConnect && (
          <button type="button" className="btn btn-sm" onClick={onOpenConnect}>
            <Icon name="plug" size={13} />
            <span>{t("接入跳板机", "Add Relay")}</span>
          </button>
        )}
      </div>

      {/* Multi-Hop Attack Path Quick-Spotlight Strip */}
      {attackPaths.length > 0 && (
        <div className="topo-paths-strip" role="region" aria-label={t("多跳攻击路径聚焦", "Attack paths")}>
          <span className="topo-paths-label">
            <Icon name="branch" size={13} />
            {t("攻击突破路径：", "Attack Paths:")}
          </span>
          {attackPaths.map((ap, i) => {
            const active = attackPathIdx === i;
            const label = (ap.hops || [])
              .map((h, hi) => (hi === 0 ? `${h.src} → ${h.dst}` : `→ ${h.dst}`))
              .join(" ");
            return (
              <button
                key={i}
                type="button"
                className={cx("topo-path-chip", active && "active", ap.fullyVerified ? "is-verified" : "is-candidate")}
                onClick={() => {
                  setSelection(null);
                  setAttackPathIdx(active ? null : i);
                }}
              >
                <span className="topo-path-grade">
                  {ap.fullyVerified ? t("实证闭环", "Verified Chain") : t("潜在路径", "Candidate Path")}
                </span>
                <span className="mono">{label}</span>
              </button>
            );
          })}
        </div>
      )}

      {/* Main Tactical Stage + Right Evidence/Session Inspector */}
      {error ? (
        <ErrorState title={t("无法加载攻击拓扑", "Couldn't load topology")} message={error} onRetry={reload} retryLabel={t("重试", "Retry")} />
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
        <div className={cx("topo-workspace", (selectedNode || selectedEdge) && "has-inspector")}>
          <div
            ref={viewportRef}
            className="topo-viewport"
            onPointerDown={onPointerDown}
            onPointerMove={onPointerMove}
            onPointerUp={onPointerUp}
            onPointerCancel={onPointerCancel}
          >
            <div
              className="topo-stage"
              style={{
                width: layout.width,
                height: layout.height,
                transform: `translate3d(${pan.x}px, ${pan.y}px, 0) scale(${scale})`,
              }}
            >
              {/* Layer 1: 4 Tactical Zone Columns */}
              {layout.zones.map((z) => {
                const meta = ZONE_VISUAL_META[z.id] || ZONE_VISUAL_META.external_surface;
                return (
                  <section
                    key={z.id}
                    className={cx("topo-zone", `topo-zone-${z.id}`)}
                    style={{ left: z.x, top: z.y, width: z.width, height: z.height }}
                    aria-label={meta.title(t)}
                  >
                    <header className="topo-zone-head">
                      <div className="topo-zone-title-row">
                        <span className="topo-zone-step mono">0{z.order + 1}</span>
                        <h2 className="topo-zone-title">{meta.title(t)}</h2>
                        <span className="spacer" />
                        <Pill tone={meta.badgeTone} mono>
                          {z.nodeCount}
                        </Pill>
                      </div>
                      <div className="topo-zone-sub">{meta.subtitle(t)}</div>
                    </header>
                  </section>
                );
              })}

              {/* Layer 2: Domain & RFC1918 CIDR Compound Boundary Frames */}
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

              {/* Layer 3: SVG Directional Bezier Edges & Signal Flows */}
              <svg
                className="topo-svg"
                width={layout.width}
                height={layout.height}
                viewBox={`0 0 ${layout.width} ${layout.height}`}
              >
                <defs>
                  <marker id="topo-arrow-verified" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
                    <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="var(--green)" />
                  </marker>
                  <marker id="topo-arrow-high" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
                    <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="var(--red)" />
                  </marker>
                  <marker id="topo-arrow-tunnel" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
                    <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="var(--blue)" />
                  </marker>
                  <marker id="topo-arrow-relay" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
                    <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="var(--accent)" />
                  </marker>
                  <marker id="topo-arrow-candidate" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                    <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="var(--amber)" />
                  </marker>
                  <marker id="topo-arrow-neutral" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                    <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="var(--muted)" />
                  </marker>
                </defs>

                {layout.edges.map((ep) => (
                  <EdgeSvgGroup
                    key={ep.edge.id}
                    item={ep}
                    selected={selection?.kind === "edge" && selection.id === ep.edge.id}
                    highlighted={spotlight.edgeIds.has(ep.edge.id)}
                    dimmed={spotlight.active && !spotlight.edgeIds.has(ep.edge.id)}
                    onSelect={() => {
                      setAttackPathIdx(null);
                      setSelection((cur) =>
                        cur?.kind === "edge" && cur.id === ep.edge.id ? null : { kind: "edge", id: ep.edge.id }
                      );
                    }}
                  />
                ))}
              </svg>

              {/* Layer 4: Mid-Edge Interactive Provenance Pills */}
              {layout.edges.map((ep) => {
                if (!ep.badgeText) return null;
                const isSelected = selection?.kind === "edge" && selection.id === ep.edge.id;
                const isDimmed = spotlight.active && !spotlight.edgeIds.has(ep.edge.id);
                return (
                  <button
                    key={`lbl-${ep.edge.id}`}
                    type="button"
                    data-topo-interactive="true"
                    data-edge-id={ep.edge.id}
                    className={cx(
                      "topo-edge-pill mono",
                      `tone-${ep.tone}`,
                      isSelected && "selected",
                      isDimmed && "dimmed"
                    )}
                    style={{ left: ep.labelX, top: ep.labelY }}
                    onClick={() => {
                      setAttackPathIdx(null);
                      setSelection((cur) =>
                        cur?.kind === "edge" && cur.id === ep.edge.id ? null : { kind: "edge", id: ep.edge.id }
                      );
                    }}
                  >
                    {ep.badgeText}
                  </button>
                );
              })}

              {/* Layer 5: Crisp Interactive Tactical Node Cards */}
              {layout.nodes.map((nb) => (
                <TopologyNodeCard
                  key={nb.node.id}
                  box={nb}
                  t={t}
                  selected={selection?.kind === "node" && selection.id === nb.node.id}
                  highlighted={spotlight.nodeIds.has(nb.node.id)}
                  dimmed={spotlight.active && !spotlight.nodeIds.has(nb.node.id)}
                  onSelect={() => {
                    setAttackPathIdx(null);
                    setSelection((cur) =>
                      cur?.kind === "node" && cur.id === nb.node.id ? null : { kind: "node", id: nb.node.id }
                    );
                  }}
                />
              ))}
            </div>

            {/* Bottom-Left Canvas Zoom & Legend HUD */}
            <div className="topo-hud" data-topo-interactive="true">
              <div className="topo-zoom-bar">
                <IconButton
                  icon="zoomOut"
                  size={14}
                  label={t("缩小", "Zoom out")}
                  onClick={() => setScale((s) => Math.max(0.35, Number((s - 0.12).toFixed(2))))}
                />
                <button
                  type="button"
                  className="topo-zoom-pct mono"
                  onClick={() => setScale(1)}
                  title={t("重置 100%", "Reset 100%")}
                >
                  {Math.round(scale * 100)}%
                </button>
                <IconButton
                  icon="zoomIn"
                  size={14}
                  label={t("放大", "Zoom in")}
                  onClick={() => setScale((s) => Math.min(1.85, Number((s + 0.12).toFixed(2))))}
                />
                <IconButton icon="maximize" size={14} label={t("自适应画布 (0)", "Fit to view (0)")} onClick={fitCanvas} />
              </div>

              <div className="topo-legend">
                <span className="topo-legend-item">
                  <i className="line verified" />
                  {t("实证突破", "Verified")}
                </span>
                <span className="topo-legend-item">
                  <i className="line tunnel" />
                  {t("活跃隧道", "Live Tunnel")}
                </span>
                <span className="topo-legend-item">
                  <i className="line candidate" />
                  {t("待验证探测", "Candidate")}
                </span>
                {spotlight.active && (
                  <button
                    type="button"
                    className="topo-clear-btn"
                    onClick={() => {
                      setSelection(null);
                      setAttackPathIdx(null);
                    }}
                  >
                    <Icon name="x" size={11} />
                    {t("退出聚焦", "Clear focus")}
                  </button>
                )}
              </div>
            </div>
          </div>

          {/* Right-Side Tactical Evidence & Terminal Replay Inspector */}
          {(selectedNode || selectedEdge) && (
            <aside className="topo-inspector" aria-label={t("拓扑详情与证据链抽屉", "Topology & Evidence Inspector")}>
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
      {(selected || highlighted) && <path d={path} className="topo-edge-glow" />}
      <path
        d={path}
        className="topo-edge-line"
        markerEnd={`url(#topo-arrow-${tone})`}
      />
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
  t: (zh: string, en: string) => string;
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

  return (
    <button
      type="button"
      data-topo-interactive="true"
      data-node-id={node.id}
      data-node-kind={node.kind}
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
        <span className="topo-node-icon">
          <Icon name={nodeKindIcon(node.kind)} size={14} />
        </span>
        <span className="topo-node-kind">{nodeKindLabel(node.kind, t, node.status)}</span>
        {isLiveSession && <span className="topo-live-pulse" title={t("在线 / 活跃", "Online / Active")} />}
        <span className="spacer" />
        {node.severity && (node.severity === "critical" || node.severity === "high" || node.severity === "medium" || node.severity === "low") && (
          <SevBadge sev={node.severity as "critical" | "high" | "medium" | "low"} />
        )}
        {node.kind === "finding" ? (
          node.verified ? (
            <span className="topo-verdict verified">{t("已实证", "VERIFIED")}</span>
          ) : (
            <span className="topo-verdict candidate">{t("候选", "CANDIDATE")}</span>
          )
        ) : (node.metrics?.verifiedFindingCount || 0) > 0 ? (
          <span className="topo-verdict verified">
            {node.metrics!.verifiedFindingCount} {t("实证", "VERIFIED")}
          </span>
        ) : (node.metrics?.candidateFindingCount || 0) > 0 ? (
          <span className="topo-verdict candidate">
            {node.metrics!.candidateFindingCount} {t("候选", "CAND")}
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
            .cast ({node.sessionIds!.length})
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
  t: (zh: string, en: string) => string;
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

  return (
    <div className="topo-insp-inner">
      <header className="topo-insp-head">
        <div className="topo-insp-crumbs">
          <Pill tone={zoneMeta.badgeTone}>{zoneMeta.title(t)}</Pill>
          <Pill mono>{nodeKindLabel(node.kind, t)}</Pill>
          {node.targetGateState && (
            <Pill tone={node.targetGateState === "approved" ? "ok" : node.targetGateState === "denied" ? "bad" : "warn"}>
              gate:{node.targetGateState}
            </Pill>
          )}
          <span className="spacer" />
          <IconButton icon="x" label={t("关闭面板", "Close inspector")} onClick={onClose} />
        </div>

        <h3 className="topo-insp-title mono">{node.label}</h3>
        {node.sublabel && <div className="muted small mono">{node.sublabel}</div>}

        <div className="topo-insp-meta">
          {node.ip && <Pill mono>IP: {node.ip}{node.port ? `:${node.port}` : ""}</Pill>}
          {node.protocol && <Pill mono>{node.protocol.toUpperCase()}</Pill>}
          {node.runtimeId && <NodeBadge runtimeId={node.runtimeId} viaRuntimeId={node.viaRuntimeId} compact />}
          {node.proxyProfile && <Pill tone="info" mono>proxy:{node.proxyProfile}</Pill>}
          {(node.identityRoles || []).map((r) => (
            <Pill key={r} tone="accent" mono>role:{r}</Pill>
          ))}
          {(node.cidrs || []).map((c) => (
            <Pill key={c} tone="bad" mono>{c}</Pill>
          ))}
          {(node.tech || []).map((tc) => (
            <Pill key={tc} mono>{tc}</Pill>
          ))}
        </div>

        {snapshot.issueKey && (
          <div className="topo-insp-actions">
            <button type="button" className="btn btn-sm" onClick={() => onOpenIssue(snapshot.issueKey!)}>
              <Icon name="external" size={12} />
              <span>{t(`打开任务抽屉 ${snapshot.issueKey}`, `Open ${snapshot.issueKey} drawer`)}</span>
            </button>
          </div>
        )}
      </header>

      <div className="topo-insp-body">
        {/* Rolled-up OpenAPI Endpoint Samples */}
        {node.endpointSamples && node.endpointSamples.length > 0 && (
          <section className="topo-insp-sec">
            <SectionLabel>
              {t("已折叠 API 路由样本", "Rolled-Up OpenAPI Routes")} ({node.metrics?.endpointCount || node.endpointSamples.length})
            </SectionLabel>
            <div className="topo-sample-list mono">
              {node.endpointSamples.map((ep) => (
                <div key={ep} className="topo-sample-row">{ep}</div>
              ))}
            </div>
          </section>
        )}

        {/* Interactive Asciinema v2 Terminal Recordings */}
        {sessionIds.length > 0 && (
          <section className="topo-insp-sec">
            <SectionLabel>
              {t("交互式终端录像 (.cast)", "Interactive Terminal Recordings (.cast)")} ({sessionIds.length})
            </SectionLabel>
            <div className="topo-stack">
              {sessionIds.map((sid, idx) => (
                <AsciinemaPlayer key={sid} sessionId={sid} autoLoad={idx === 0} />
              ))}
            </div>
          </section>
        )}

        {/* Graph-Native Evidence Chain Packets */}
        {evidenceIds.length > 0 && (
          <section className="topo-insp-sec">
            <SectionLabel>
              {t("图原生安全证据包 (pwnterm.evidence/1)", "Graph-Native Evidence Packets")} ({evidenceIds.length})
            </SectionLabel>
            <div className="topo-stack">
              {evidenceIds.map((eid, idx) => (
                <GraphEvidencePanel key={eid} evidenceId={eid} defaultExpanded={idx === 0} />
              ))}
            </div>
          </section>
        )}

        {/* Incoming & Outgoing Causal Hops */}
        {(incoming.length > 0 || outgoing.length > 0) && (
          <section className="topo-insp-sec">
            <SectionLabel>{t("上下游拓扑连接跳点", "Connected Attack & Network Hops")}</SectionLabel>
            <div className="topo-hop-list">
              {incoming.map((e) => {
                const peer = nodeMap.get(e.src);
                return (
                  <div key={e.id} className="topo-hop-row">
                    <button type="button" className="topo-hop-peer mono" onClick={() => onSelectNode(e.src)}>
                      ← {peer?.label || e.src}
                    </button>
                    <button type="button" className="topo-hop-edge" onClick={() => onSelectEdge(e.id)}>
                      <Pill tone={e.verified ? "ok" : "neutral"} mono>
                        {e.proxyProfile || e.rel || edgeKindLabel(e.kind, t)}
                      </Pill>
                    </button>
                  </div>
                );
              })}
              {outgoing.map((e) => {
                const peer = nodeMap.get(e.dst);
                return (
                  <div key={e.id} className="topo-hop-row">
                    <button type="button" className="topo-hop-edge" onClick={() => onSelectEdge(e.id)}>
                      <Pill tone={e.verified ? "ok" : "neutral"} mono>
                        {e.proxyProfile || e.rel || edgeKindLabel(e.kind, t)}
                      </Pill>
                    </button>
                    <button type="button" className="topo-hop-peer mono" onClick={() => onSelectNode(e.dst)}>
                      → {peer?.label || e.dst}
                    </button>
                  </div>
                );
              })}
            </div>
          </section>
        )}
      </div>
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
  t: (zh: string, en: string) => string;
  onClose: () => void;
  onSelectNode: (id: string) => void;
}) {
  const srcNode = snapshot.nodes.find((n) => n.id === edge.src);
  const dstNode = snapshot.nodes.find((n) => n.id === edge.dst);
  const evidenceIds = edge.evidenceIds || [];
  const sessionIds = edge.sessionIds || [];

  return (
    <div className="topo-insp-inner">
      <header className="topo-insp-head">
        <div className="topo-insp-crumbs">
          <Pill tone={edge.verified ? "ok" : "warn"}>
            {edge.verified ? t("已验证链路", "Verified Hop") : t("待验证链路", "Candidate Hop")}
          </Pill>
          <Pill mono>{edgeKindLabel(edge.kind, t)}</Pill>
          <span className="spacer" />
          <IconButton icon="x" label={t("关闭面板", "Close inspector")} onClick={onClose} />
        </div>

        <div className="topo-route-banner">
          <button type="button" className="topo-route-node mono" onClick={() => onSelectNode(edge.src)}>
            {srcNode?.label || edge.src}
          </button>
          <span className="topo-route-arrow mono">──{edge.rel ? `[${edge.rel}]` : ""}──▶</span>
          <button type="button" className="topo-route-node mono" onClick={() => onSelectNode(edge.dst)}>
            {dstNode?.label || edge.dst}
          </button>
        </div>

        <div className="topo-insp-meta">
          {edge.transport && <Pill mono>transport:{edge.transport}</Pill>}
          {edge.proxyProfile && <Pill tone="info" mono>proxy:{edge.proxyProfile}</Pill>}
          {(edge.identityRoles || []).map((r) => (
            <Pill key={r} tone="accent" mono>role:{r}</Pill>
          ))}
          {edge.trafficCount ? <Pill mono>{edge.trafficCount} HTTP reqs</Pill> : null}
          {edge.confidence ? <Pill mono>conf:{Math.round(edge.confidence * 100)}%</Pill> : null}
        </div>
      </header>

      <div className="topo-insp-body">
        {sessionIds.length > 0 && (
          <section className="topo-insp-sec">
            <SectionLabel>
              {t("隧道交互终端回放 (.cast)", "Tunnel Session Replay (.cast)")} ({sessionIds.length})
            </SectionLabel>
            <div className="topo-stack">
              {sessionIds.map((sid, idx) => (
                <AsciinemaPlayer key={sid} sessionId={sid} autoLoad={idx === 0} />
              ))}
            </div>
          </section>
        )}

        {evidenceIds.length > 0 ? (
          <section className="topo-insp-sec">
            <SectionLabel>
              {t("链路承载的图原生证据包", "Hop Evidence Proofs")} ({evidenceIds.length})
            </SectionLabel>
            <div className="topo-stack">
              {evidenceIds.map((eid, idx) => (
                <GraphEvidencePanel key={eid} evidenceId={eid} defaultExpanded={idx === 0} />
              ))}
            </div>
          </section>
        ) : (
          <div className="muted small">
            {t("该拓扑边当前为结构路由或控制连接，尚未直接挂载独立证据包。", "This edge represents a control/routing link without standalone evidence packets attached yet.")}
          </div>
        )}
      </div>
    </div>
  );
}
