import { useEffect, useRef, useState } from "react";
import type { BoardColumn } from "./types";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { Drawer } from "./components/Overlay";
import { ToastProvider } from "./components/Toast";
import { ErrorState } from "./components/ui";
import { useTheme } from "./lib/theme";
import type { TopologyLens } from "./lib/topology";
import { useWorkspace, WorkspaceProvider } from "./lib/workspace";
import { patchSearchParams, readViewParam } from "./lib/consoleUrl";
import { Sidebar, type NavKey } from "./shell/Sidebar";
import { Topbar } from "./shell/Topbar";
import { AssetsView } from "./views/AssetsView";
import { BoardView } from "./views/BoardView";
import { BrowserView } from "./views/BrowserView";
import { CliView } from "./views/CliView";
import { EvidenceView } from "./views/EvidenceView";
import { FindingsView } from "./views/FindingsView";
import { FleetView } from "./views/FleetView";
import { IssueDrawer } from "./views/IssueDrawer";
import { LoginView } from "./views/LoginView";
import { NewIssueModal } from "./views/NewIssueModal";
import { RuntimeModal } from "./views/RuntimeModal";
import { TopologyView } from "./views/TopologyView";
import { TrafficView } from "./views/TrafficView";

export function App() {
  return (
    <ToastProvider>
      <WorkspaceProvider>
        <Root />
      </WorkspaceProvider>
    </ToastProvider>
  );
}

const NAV_KEYS: NavKey[] = ["board", "topology", "assets", "findings", "evidence", "cli", "browser", "fleet", "traffic"];

function initialNav(): NavKey {
  if (typeof window === "undefined") return "board";
  const view = readViewParam(window.location.search);
  return (NAV_KEYS as string[]).includes(view) ? (view as NavKey) : "board";
}

function syncViewParam(view: NavKey) {
  if (typeof window === "undefined") return;
  const next = patchSearchParams(window.location.search, { view });
  window.history.replaceState(null, "", window.location.pathname + next + window.location.hash);
}

function Root() {
  const { booted, locked, lang } = useWorkspace();
  useEffect(() => {
    document.documentElement.lang = lang === "zh" ? "zh-CN" : "en";
  }, [lang]);
  if (!booted) return <div className="boot" aria-busy="true" />;
  if (locked) return <LoginView />;
  return <Shell />;
}

function Shell() {
  const ws = useWorkspace();
  const { t, activeIssueKey, closeIssue, updateProgress } = ws;
  const theme = useTheme();
  const [nav, setNav] = useState<NavKey>(initialNav);
  const [topologyTaskKey, setTopologyTaskKey] = useState("");
  const [topologyLens, setTopologyLens] = useState<TopologyLens>("attack");
  const [explorationFocus, setExplorationFocus] = useState<{ nodeId: string; requestId: number }>({
    nodeId: "",
    requestId: 0,
  });
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [newIssueCol, setNewIssueCol] = useState<BoardColumn | null>(null);
  const [showRuntimes, setShowRuntimes] = useState(false);
  const searchRef = useRef<HTMLInputElement>(null);

  const go = (k: NavKey) => {
    setNav(k);
    syncViewParam(k);
    setSidebarOpen(false);
  };

  const openExploration = (issueKey: string, focusNodeId = "") => {
    setTopologyLens("exploration");
    setTopologyTaskKey(issueKey);
    setExplorationFocus((cur) => ({ nodeId: focusNodeId, requestId: cur.requestId + 1 }));
    go("topology");
  };

  // Global shortcuts: "/" focuses search, "c" opens New issue.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey || e.defaultPrevented) return;
      const el = e.target as HTMLElement;
      if (el.closest("input, textarea, select, [contenteditable=true]")) return;
      if (document.querySelector("[data-dialog]")) return;
      if (e.key === "/") {
        e.preventDefault();
        searchRef.current?.focus();
      } else if (e.key === "c") {
        e.preventDefault();
        setNewIssueCol("todo");
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  const titles: Record<NavKey, string> = {
    board: t("任务看板", "Issues"),
    topology: t("攻击拓扑与证据链", "Attack Topology & Evidence Graph"),
    assets: t("攻击面", "Attack surface"),
    findings: t("漏洞", "Findings"),
    evidence: t("证据库", "Evidence vault"),
    cli: t("运行控制台", "Run Console"),
    browser: t("受控浏览器", "Controlled browser"),
    fleet: t("运行节点", "Runtimes"),
    traffic: t("HTTP 流量", "HTTP traffic"),
  };
  const placeholders: Record<NavKey, string> = {
    board: t("筛选 PWN-N、标题、范围…", "Filter issues…"),
    topology: t("搜索主机、内网 CIDR、跳板机、角色、漏洞…", "Filter hosts, CIDRs, relays, roles, findings…"),
    assets: t("搜索域名、URL、IP、@节点…", "Search assets…"),
    findings: t("搜索漏洞、@节点…", "Search findings…"),
    evidence: t("搜索证据…", "Search evidence…"),
    cli: t("搜索…", "Search…"),
    browser: t("搜索标题、URL、会话 ID…", "Search title, URL, session ID…"),
    fleet: t("搜索运行节点、IP、网段…", "Search runtimes…"),
    traffic: t("搜索 URL、主机、@节点…", "Search traffic…"),
  };

  return (
    <div className="app">
      <a className="skip-link" href="#main">
        {t("跳到内容", "Skip to content")}
      </a>
      <Sidebar
        nav={nav}
        onNav={go}
        open={sidebarOpen}
        onClose={() => setSidebarOpen(false)}
        onNewIssue={() => {
          setSidebarOpen(false);
          setNewIssueCol("todo");
        }}
        onConnect={() => {
          setSidebarOpen(false);
          setShowRuntimes(true);
        }}
        theme={theme.mode}
        onCycleTheme={theme.cycle}
      />
      <div className="page">
        <Topbar
          ref={searchRef}
          title={titles[nav]}
          onMenu={() => setSidebarOpen(true)}
          onGoCli={() => go("cli")}
          searchPlaceholder={placeholders[nav]}
        />
        <main id="main" className="page-body" tabIndex={-1}>
          <ErrorBoundary resetKey={nav} fallback={(e, reset) => <Crash error={e} onRetry={reset} />}>
          {nav === "board" && <BoardView onNewIssue={(col) => setNewIssueCol(col || "todo")} />}
          {nav === "topology" && (
            <TopologyView
              lens={topologyLens}
              onLensChange={setTopologyLens}
              focusTaskKey={topologyTaskKey}
              focusNodeId={explorationFocus.nodeId}
              focusRequestId={explorationFocus.requestId}
              onClearFocusNode={() =>
                setExplorationFocus((cur) => ({ nodeId: "", requestId: cur.requestId + 1 }))
              }
              onClearFocusTask={() => setTopologyTaskKey("")}
              onOpenConnect={() => setShowRuntimes(true)}
            />
          )}
          {nav === "assets" && <AssetsView />}
          {nav === "findings" && <FindingsView onOpenExploration={openExploration} />}
          {nav === "evidence" && <EvidenceView />}
          {nav === "cli" && <CliView onConnect={() => setShowRuntimes(true)} />}
          {nav === "browser" && <BrowserView />}
          {nav === "fleet" && (
            <FleetView
              onConnect={() => setShowRuntimes(true)}
              onOpenCli={(rtId) => {
                ws.setSelectedRuntimeId(rtId);
                go("cli");
              }}
            />
          )}
          {nav === "traffic" && <TrafficView />}
          </ErrorBoundary>
        </main>
      </div>

      {activeIssueKey && (
        <ErrorBoundary
          resetKey={activeIssueKey}
          fallback={(e, reset) => (
            <Drawer label={activeIssueKey} onClose={closeIssue}>
              <Crash error={e} onRetry={reset} />
            </Drawer>
          )}
        >
          <IssueDrawer
            onOpenTopology={(k) => {
              setExplorationFocus((cur) => ({ nodeId: "", requestId: cur.requestId + 1 }));
              setTopologyLens("attack");
              setTopologyTaskKey(k);
              go("topology");
            }}
            onOpenExploration={openExploration}
          />
        </ErrorBoundary>
      )}
      {newIssueCol && <NewIssueModal initialCol={newIssueCol} onClose={() => setNewIssueCol(null)} />}
      {showRuntimes && <RuntimeModal onClose={() => setShowRuntimes(false)} />}
      {updateProgress?.stage === "restarting" && (
        <div className="update-restart-overlay" role="status" aria-live="polite">
          <div className="update-restart-card">
            <div className="update-restart-spinner" aria-hidden="true" />
            <div className="update-restart-title">
              {t(
                `正在自动重启并应用 PwnTerm v${updateProgress.version || ""}…`,
                `Restarting PwnTerm into v${updateProgress.version || ""}…`
              )}
            </div>
            <div className="update-restart-sub">
              {t("校验已完成，新服务就绪后页面将自动刷新连接。", "Verification complete — this page will reconnect automatically.")}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function Crash({ error, onRetry }: { error: Error; onRetry: () => void }) {
  const { t } = useWorkspace();
  return (
    <ErrorState
      title={t("这部分显示出错了", "This part failed to render")}
      message={error.message || String(error)}
      onRetry={onRetry}
      retryLabel={t("重试", "Retry")}
    />
  );
}
