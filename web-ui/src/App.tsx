import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiFetch, AuthError, exchangeHashTokenIfPresent, getApiBase, setApiBase } from "./api";
import type {
  Approval,
  Artifact,
  Asset,
  BoardColumn,
  BoardResponse,
  CLISnapshot,
  Evidence,
  Finding,
  LiveTurnEntry,
  RuntimeToken,
  Task,
  TaskDetailResponse,
  Traffic,
} from "./types";

type NavTab = "board" | "assets" | "findings" | "cli" | "traffic";
type DrawerTab = "milestones" | "assets" | "findings" | "graph" | "cli";
type Lang = "zh" | "en";

const COLUMNS: BoardColumn[] = [
  "backlog",
  "todo",
  "in_progress",
  "in_review",
  "blocked",
  "done",
  "cancelled",
];

const COL_LABELS: Record<Lang, Record<BoardColumn, string>> = {
  en: {
    backlog: "Backlog",
    todo: "Todo",
    in_progress: "In Progress",
    in_review: "In Review",
    blocked: "Blocked",
    done: "Done",
    cancelled: "Cancelled",
  },
  zh: {
    backlog: "待规划",
    todo: "待办",
    in_progress: "进行中",
    in_review: "待验收",
    blocked: "阻塞 / 待批",
    done: "已完成",
    cancelled: "已取消",
  },
};

export function App() {
  const [lang, setLang] = useState<Lang>(() =>
    navigator.language.toLowerCase().startsWith("zh") ? "zh" : "en"
  );
  const t = useCallback((zh: string, en: string) => (lang === "zh" ? zh : en), [lang]);

  // Auth state
  const [locked, setLocked] = useState(false);
  const [passwordSupported, setPasswordSupported] = useState(false);
  const [loginMode, setLoginMode] = useState<"password" | "token">("token");
  const [endpointInput, setEndpointInput] = useState(getApiBase());
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [tokenInput, setTokenInput] = useState("");
  const [authErr, setAuthErr] = useState("");

  // Workspace data
  const [nav, setNav] = useState<NavTab>("board");
  const [wsLive, setWsLive] = useState(false);
  const [board, setBoard] = useState<BoardResponse | null>(null);
  const [search, setSearch] = useState("");

  // Global security views
  const [allAssets, setAllAssets] = useState<Asset[]>([]);
  const [assetTypeFilter, setAssetTypeFilter] = useState("all");
  const [assetTaskFilter, setAssetTaskFilter] = useState("");
  const [allFindings, setAllFindings] = useState<Finding[]>([]);
  const [allEvidence, setAllEvidence] = useState<Evidence[]>([]);
  const [allArtifacts, setAllArtifacts] = useState<Artifact[]>([]);
  const [sevFilter, setSevFilter] = useState("");
  const [selectedFindingId, setSelectedFindingId] = useState("");
  const [artifactSlices, setArtifactSlices] = useState<Record<string, string>>({});
  const [trafficItems, setTrafficItems] = useState<Traffic[]>([]);
  const [selectedTraffic, setSelectedTraffic] = useState<Traffic | null>(null);

  // Live CLI & Runtimes
  const [selectedRuntimeId, setSelectedRuntimeId] = useState("");
  const [cliPromptText, setCliPromptText] = useState("");
  const [cliTaskRef, setCliTaskRef] = useState("");
  const [showRuntimeModal, setShowRuntimeModal] = useState(false);
  const [runtimeTokens, setRuntimeTokens] = useState<RuntimeToken[]>([]);
  const [newTokenName, setNewTokenName] = useState("laptop-cli");
  const [mintedConnectCmd, setMintedConnectCmd] = useState("");

  // Selected PWN-N Issue Drawer
  const [activeIssueKey, setActiveIssueKey] = useState("");
  const [issueDetail, setIssueDetail] = useState<TaskDetailResponse | null>(null);
  const [drawerTab, setDrawerTab] = useState<DrawerTab>("milestones");
  const [commentText, setCommentText] = useState("");
  const [commentSteer, setCommentSteer] = useState(false);
  const [subTaskTitle, setSubTaskTitle] = useState("");

  // New Issue Modal
  const [showNewIssue, setShowNewIssue] = useState(false);
  const [newName, setNewName] = useState("");
  const [newGoal, setNewGoal] = useState("");
  const [newScope, setNewScope] = useState("");
  const [newCol, setNewCol] = useState<BoardColumn>("todo");
  const [newParent, setNewParent] = useState("");
  const [newRuntime, setNewRuntime] = useState("");
  const [newAutoRun, setNewAutoRun] = useState(false);

  const dragTaskRef = useRef<string>("");

  const taskMap = useMemo(() => {
    const m = new Map<string, Task>();
    for (const tk of board?.tasks || []) {
      m.set(tk.id, tk);
      if (tk.issueKey) m.set(tk.issueKey, tk);
    }
    return m;
  }, [board]);

  const loadBoard = useCallback(async () => {
    try {
      const data = await apiFetch<BoardResponse>("/api/v1/board");
      setBoard(data);
      setLocked(false);
      if (!selectedRuntimeId && data.cliSnapshots && data.cliSnapshots.length > 0) {
        setSelectedRuntimeId(data.cliSnapshots[0].runtimeId);
      }
    } catch (e) {
      if (e instanceof AuthError) setLocked(true);
    }
  }, [selectedRuntimeId]);

  const loadIssueDetail = useCallback(async (keyOrId: string) => {
    if (!keyOrId) return;
    try {
      const d = await apiFetch<TaskDetailResponse>(`/api/v1/tasks/${encodeURIComponent(keyOrId)}`);
      setIssueDetail(d);
    } catch (e) {
      if (e instanceof AuthError) setLocked(true);
    }
  }, []);

  const loadAssets = useCallback(async () => {
    try {
      const qs = new URLSearchParams();
      if (assetTaskFilter) qs.set("task_id", assetTaskFilter);
      if (assetTypeFilter !== "all") qs.set("type", assetTypeFilter);
      if (search) qs.set("query", search);
      const res = await apiFetch<{ items: Asset[] }>(`/api/v1/assets?${qs.toString()}`);
      setAllAssets(res.items || []);
    } catch {
      // ignore
    }
  }, [assetTaskFilter, assetTypeFilter, search]);

  const loadFindings = useCallback(async () => {
    try {
      const qs = new URLSearchParams();
      if (sevFilter) qs.set("severity", sevFilter);
      if (search) qs.set("query", search);
      const res = await apiFetch<{ items: Finding[]; evidence: Evidence[]; artifacts: Artifact[] }>(
        `/api/v1/findings?${qs.toString()}`
      );
      const items = res.items || [];
      setAllFindings(items);
      setAllEvidence(res.evidence || []);
      setAllArtifacts(res.artifacts || []);
      if (items.length > 0 && !selectedFindingId) {
        setSelectedFindingId(items[0].id);
      }
    } catch {
      // ignore
    }
  }, [sevFilter, search, selectedFindingId]);

  const loadTraffic = useCallback(async () => {
    try {
      const qs = new URLSearchParams();
      if (search) qs.set("query", search);
      const res = await apiFetch<{ items: Traffic[] }>(`/api/v1/traffic?${qs.toString()}`);
      const items = res.items || [];
      setTrafficItems(items);
      if (items.length > 0 && !selectedTraffic) setSelectedTraffic(items[0]);
    } catch {
      // ignore
    }
  }, [search, selectedTraffic]);

  // Boot & Auth Check
  useEffect(() => {
    (async () => {
      await exchangeHashTokenIfPresent();
      try {
        const st = await apiFetch<{
          authenticated: boolean;
          passwordLogin: boolean;
          tokenRequired: boolean;
        }>("/api/v1/auth/status");
        setPasswordSupported(!!st.passwordLogin);
        if (st.passwordLogin) setLoginMode("password");
        if (!st.authenticated && st.tokenRequired) {
          setLocked(true);
          return;
        }
        await loadBoard();
      } catch {
        setLocked(true);
      }
    })();
  }, [loadBoard]);

  // View-specific refresh
  useEffect(() => {
    if (locked) return;
    if (nav === "assets") void loadAssets();
    if (nav === "findings") void loadFindings();
    if (nav === "traffic") void loadTraffic();
  }, [nav, locked, loadAssets, loadFindings, loadTraffic]);

  useEffect(() => {
    if (!locked && activeIssueKey) {
      void loadIssueDetail(activeIssueKey);
    }
  }, [activeIssueKey, locked, loadIssueDetail]);

  // Real-time WebSocket stream (Kanban updates + Live CLI deltas + Approvals)
  useEffect(() => {
    if (locked) return;
    const base = getApiBase();
    let wsUrl = "";
    if (base) {
      wsUrl = base.replace(/^http/i, "ws") + "/api/v1/ws";
    } else {
      const proto = window.location.protocol === "https:" ? "wss://" : "ws://";
      wsUrl = proto + window.location.host + "/api/v1/ws";
    }

    let closed = false;
    let sock: WebSocket | null = null;
    let retryTimer: number | undefined;

    const connect = () => {
      if (closed) return;
      sock = new WebSocket(wsUrl);
      sock.onopen = () => setWsLive(true);
      sock.onclose = () => {
        setWsLive(false);
        if (!closed) retryTimer = window.setTimeout(connect, 2200);
      };
      sock.onmessage = (ev) => {
        try {
          const msg = JSON.parse(ev.data);
          if (
            msg.kind === "cli_delta" ||
            msg.kind === "cli_entry_upsert" ||
            msg.kind === "cli_approval_prompt" ||
            msg.kind === "cli_approval_resolved"
          ) {
            setBoard((prev) => {
              if (!prev) return prev;
              const snaps = [...(prev.cliSnapshots || [])];
              let idx = snaps.findIndex((s) => s.runtimeId === msg.runtimeId);
              if (idx < 0 && snaps.length > 0) idx = 0;
              if (idx < 0) return prev;
              const snap: CLISnapshot = {
                ...snaps[idx],
                transcript: [...(snaps[idx].transcript || [])],
              };
              if (msg.kind === "cli_entry_upsert" && msg.entry) {
                const eIdx = snap.transcript!.findIndex((e) => e.id === msg.entry.id);
                if (eIdx >= 0) snap.transcript![eIdx] = msg.entry;
                else snap.transcript!.push(msg.entry);
              } else if (msg.kind === "cli_delta" && msg.entryId) {
                const eIdx = snap.transcript!.findIndex((e) => e.id === msg.entryId);
                if (eIdx >= 0) {
                  snap.transcript![eIdx] = {
                    ...snap.transcript![eIdx],
                    text: (snap.transcript![eIdx].text || "") + (msg.delta || ""),
                    streaming: true,
                  };
                } else {
                  snap.transcript!.push({
                    id: msg.entryId,
                    kind: msg.field === "thinking" ? "thinking" : "assistant",
                    text: msg.delta || "",
                    streaming: true,
                    timestamp: msg.timestamp || new Date().toISOString(),
                  });
                }
              } else if (msg.kind === "cli_approval_prompt") {
                snap.pendingPrompt = msg.approval;
              } else if (msg.kind === "cli_approval_resolved") {
                snap.pendingPrompt = undefined;
              }
              snaps[idx] = snap;
              return { ...prev, cliSnapshots: snaps };
            });
            return;
          }
          void loadBoard();
          if (activeIssueKey) void loadIssueDetail(activeIssueKey);
        } catch {
          // ignore
        }
      };
    };
    connect();
    return () => {
      closed = true;
      if (retryTimer) window.clearTimeout(retryTimer);
      if (sock) sock.close();
    };
  }, [locked, activeIssueKey, loadBoard, loadIssueDetail]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthErr("");
    setApiBase(endpointInput);
    const payload =
      loginMode === "password"
        ? { username: username.trim(), password }
        : { token: tokenInput.trim() };
    try {
      const res = await fetch(getApiBase() + "/api/v1/auth/login", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        setAuthErr(body.error || t("鉴权失败", "Authentication failed"));
        return;
      }
      setPassword("");
      setTokenInput("");
      setLocked(false);
      await loadBoard();
    } catch (err) {
      setAuthErr((err as Error).message);
    }
  };

  const handleLogout = async () => {
    await fetch(getApiBase() + "/api/v1/auth/logout", {
      method: "POST",
      credentials: "include",
    }).catch(() => {});
    setLocked(true);
  };

  const moveIssueColumn = async (taskKeyOrId: string, col: BoardColumn) => {
    await apiFetch(`/api/v1/tasks/${encodeURIComponent(taskKeyOrId)}`, {
      method: "PATCH",
      body: JSON.stringify({ boardStatus: col }),
    });
    await loadBoard();
    if (activeIssueKey) await loadIssueDetail(activeIssueKey);
  };

  const handleCreateIssue = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newGoal.trim() && !newName.trim()) return;
    const scopeArr = newScope
      .split(/[,\n]/)
      .map((s) => s.trim())
      .filter(Boolean);
    const created = await apiFetch<Task>("/api/v1/tasks", {
      method: "POST",
      body: JSON.stringify({
        name: newName.trim() || newGoal.trim(),
        goal: newGoal.trim() || newName.trim(),
        scope: scopeArr,
        boardStatus: newCol,
        parentId: newParent.trim(),
        assigneeRuntime: newRuntime,
        autoRun: newAutoRun,
      }),
    });
    setNewName("");
    setNewGoal("");
    setNewScope("");
    setNewParent("");
    setShowNewIssue(false);
    await loadBoard();
    setActiveIssueKey(created.issueKey || created.id);
  };

  const handlePostComment = async () => {
    if (!issueDetail || !commentText.trim()) return;
    await apiFetch(`/api/v1/tasks/${encodeURIComponent(issueDetail.task.issueKey || issueDetail.task.id)}/comments`, {
      method: "POST",
      body: JSON.stringify({
        body: commentText.trim(),
        steer: commentSteer,
        runtimeId: selectedRuntimeId,
      }),
    });
    setCommentText("");
    await loadIssueDetail(issueDetail.task.issueKey || issueDetail.task.id);
    await loadBoard();
  };

  const handleAddSubTask = async () => {
    if (!issueDetail || !subTaskTitle.trim()) return;
    await apiFetch("/api/v1/tasks", {
      method: "POST",
      body: JSON.stringify({
        name: subTaskTitle.trim(),
        goal: subTaskTitle.trim(),
        scope: issueDetail.task.scope,
        parentId: issueDetail.task.id,
        boardStatus: "todo",
      }),
    });
    setSubTaskTitle("");
    await loadIssueDetail(issueDetail.task.issueKey || issueDetail.task.id);
    await loadBoard();
  };

  const handleRunIssueOnCLI = async (issueKeyOrId: string) => {
    await apiFetch(`/api/v1/tasks/${encodeURIComponent(issueKeyOrId)}/run-cli`, {
      method: "POST",
      body: JSON.stringify({ runtimeId: selectedRuntimeId }),
    });
    await loadBoard();
    if (activeIssueKey) await loadIssueDetail(activeIssueKey);
  };

  const handleSendCLIPrompt = async (taskOverride?: string) => {
    const text = cliPromptText.trim();
    if (!text) return;
    setCliPromptText("");
    await apiFetch("/api/v1/cli/prompt", {
      method: "POST",
      body: JSON.stringify({
        runtimeId: selectedRuntimeId,
        taskId: taskOverride ?? cliTaskRef,
        prompt: text,
      }),
    });
  };

  const handleCLIInterrupt = async () => {
    await apiFetch("/api/v1/cli/interrupt", {
      method: "POST",
      body: JSON.stringify({ runtimeId: selectedRuntimeId }),
    });
  };

  const handleCLIApprove = async (promptId: string, choice: "y" | "a" | "n") => {
    await apiFetch("/api/v1/cli/approve", {
      method: "POST",
      body: JSON.stringify({ runtimeId: selectedRuntimeId, promptId, choice }),
    });
  };

  const handleDecideL3Approval = async (apv: Approval, decision: "approved" | "denied") => {
    await apiFetch(`/api/v1/approvals/${encodeURIComponent(apv.id)}/decide`, {
      method: "POST",
      body: JSON.stringify({ decision, by: "web-operator" }),
    });
    await loadBoard();
    if (activeIssueKey) await loadIssueDetail(activeIssueKey);
  };

  const handleLoadArtifactSlice = async (artId: string) => {
    const res = await apiFetch<{ content: string }>(`/api/v1/artifacts/${encodeURIComponent(artId)}/slice?max_bytes=16384`);
    setArtifactSlices((prev) => ({ ...prev, [artId]: res.content }));
  };

  const openRuntimeTokensModal = async () => {
    setShowRuntimeModal(true);
    setMintedConnectCmd("");
    try {
      const res = await apiFetch<{ tokens: RuntimeToken[] }>("/api/v1/runtimes");
      setRuntimeTokens(res.tokens || []);
    } catch {
      // ignore
    }
  };

  const handleMintRuntimeToken = async () => {
    const res = await apiFetch<{ connectCommand: string; meta: RuntimeToken }>("/api/v1/runtimes/tokens", {
      method: "POST",
      body: JSON.stringify({ name: newTokenName.trim() || "cli-runtime" }),
    });
    setMintedConnectCmd(res.connectCommand);
    setRuntimeTokens((prev) => [res.meta, ...prev]);
  };

  const activeSnap: CLISnapshot | undefined = useMemo(() => {
    const snaps = board?.cliSnapshots || [];
    return snaps.find((s) => s.runtimeId === selectedRuntimeId) || snaps[0];
  }, [board, selectedRuntimeId]);

  const filteredTasks = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (board?.tasks || []).filter((tk) => {
      if (!q) return true;
      return (
        tk.issueKey?.toLowerCase().includes(q) ||
        tk.name.toLowerCase().includes(q) ||
        tk.goal.toLowerCase().includes(q) ||
        tk.scope.some((s) => s.toLowerCase().includes(q))
      );
    });
  }, [board, search]);

  const selectedFinding = useMemo(() => {
    return allFindings.find((f) => f.id === selectedFindingId) || allFindings[0] || null;
  }, [allFindings, selectedFindingId]);

  if (locked) {
    return (
      <div className="modal-backdrop" style={{ background: "var(--bg)" }}>
        <form className="modal-box" style={{ width: 410 }} onSubmit={handleLogin}>
          <div className="brand-title">
            <span className="brand-glyph">&gt;_</span>
            <span>PwnTerm Workspace</span>
          </div>
          <p style={{ color: "var(--ink-secondary)", fontSize: 12.5 }}>
            {t(
              "登录本机 /remote 看板或自托管 Cloud Hub（支持 HttpOnly 加密会话与防爆破锁定）。",
              "Sign in to your local /remote workspace or self-hosted Cloud Hub."
            )}
          </p>

          {passwordSupported && (
            <div style={{ display: "flex", gap: 6 }}>
              <button
                type="button"
                className={`btn ${loginMode === "password" ? "btn-primary" : ""}`}
                style={{ flex: 1 }}
                onClick={() => setLoginMode("password")}
              >
                {t("账号密码", "Password")}
              </button>
              <button
                type="button"
                className={`btn ${loginMode === "token" ? "btn-primary" : ""}`}
                style={{ flex: 1 }}
                onClick={() => setLoginMode("token")}
              >
                {t("访问密钥", "Access Token")}
              </button>
            </div>
          )}

          {loginMode === "password" ? (
            <>
              <input
                className="input"
                placeholder={t("管理员用户名", "Username")}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
              />
              <input
                className="input"
                type="password"
                placeholder={t("密码", "Password")}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </>
          ) : (
            <input
              className="input mono"
              type="password"
              placeholder="ap_... (from `/remote` or `pwnterm hub`)"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
            />
          )}

          <input
            className="input mono"
            placeholder={t("可选：远程 Hub 地址（同源部署留空）", "Optional: Remote Hub URL (leave blank if same-origin)")}
            value={endpointInput}
            onChange={(e) => setEndpointInput(e.target.value)}
          />

          {authErr && <div style={{ color: "var(--red)", fontSize: 12 }}>{authErr}</div>}

          <button type="submit" className="btn btn-primary" style={{ width: "100%", padding: "8px 12px" }}>
            {t("解锁加密工作区", "Unlock Workspace")}
          </button>
        </form>
      </div>
    );
  }

  const dash = board?.dashboard;
  const egress = board?.egress;

  return (
    <div className="app-shell">
      {/* Left Multica-style Workspace Sidebar */}
      <aside className="sidebar">
        <div className="brand-row">
          <div className="brand-title">
            <span className="brand-glyph">&gt;_</span>
            <span>PwnTerm</span>
          </div>
          <span className={`ws-dot ${wsLive ? "live" : ""}`} title={wsLive ? "Live WebSocket" : "Reconnecting"} />
        </div>

        <button className="btn btn-primary" style={{ width: "100%" }} onClick={() => setShowNewIssue(true)}>
          + {t("新建任务 (PWN-N)", "New Issue")}
        </button>

        <div className="nav-group">
          <div className="nav-label">{t("攻防工作区", "Workspace")}</div>
          <button className={`nav-btn ${nav === "board" ? "active" : ""}`} onClick={() => setNav("board")}>
            <span>{t("任务看板 (Kanban)", "Issue Board")}</span>
            <span className="count-pill">{dash?.tasks ?? 0}</span>
          </button>
          <button className={`nav-btn ${nav === "assets" ? "active" : ""}`} onClick={() => setNav("assets")}>
            <span>{t("资产测绘全景", "Attack Surface")}</span>
            <span className="count-pill">{dash?.assets ?? 0}</span>
          </button>
          <button className={`nav-btn ${nav === "findings" ? "active" : ""}`} onClick={() => setNav("findings")}>
            <span>{t("漏洞与证据链库", "Findings & Evidence")}</span>
            <span className={`count-pill ${(dash?.critical || 0) + (dash?.high || 0) > 0 ? "alert" : ""}`}>
              {dash?.findings ?? 0}
            </span>
          </button>
          <button className={`nav-btn ${nav === "cli" ? "active" : ""}`} onClick={() => setNav("cli")}>
            <span>{t("实时 CLI 控盘", "Live CLI & Runtimes")}</span>
            <span className={`count-pill ${activeSnap?.pendingPrompt ? "alert" : ""}`}>
              {(board?.runtimes || []).filter((r) => r.status !== "offline").length || (activeSnap ? 1 : 0)}
            </span>
          </button>
          <button className={`nav-btn ${nav === "traffic" ? "active" : ""}`} onClick={() => setNav("traffic")}>
            <span>{t("脱敏流量审计", "HTTP Traffic")}</span>
            <span className="count-pill">{dash?.traffic ?? 0}</span>
          </button>
        </div>

        <div className="nav-group">
          <div className="nav-label" style={{ display: "flex", justifyContent: "space-between" }}>
            <span>{t("在线 CLI 节点", "CLI Runtimes")}</span>
            <button
              type="button"
              style={{ background: "none", border: "none", color: "var(--ink)", cursor: "pointer" }}
              onClick={openRuntimeTokensModal}
              title={t("接入新机器", "Connect machine")}
            >
              +
            </button>
          </div>
          {(board?.runtimes || []).map((rt) => (
            <button
              key={rt.id}
              className={`nav-btn ${selectedRuntimeId === rt.id ? "active" : ""}`}
              onClick={() => {
                setSelectedRuntimeId(rt.id);
                setNav("cli");
              }}
            >
              <span style={{ display: "flex", alignItems: "center", gap: 6, overflow: "hidden" }}>
                <span
                  className="ws-dot"
                  style={{
                    background:
                      rt.status === "busy"
                        ? "var(--amber)"
                        : rt.status === "online"
                        ? "var(--green)"
                        : "var(--muted)",
                  }}
                />
                <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>{rt.name}</span>
              </span>
              <span className="mono" style={{ fontSize: 10.5, color: "var(--muted)" }}>
                {rt.status}
              </span>
            </button>
          ))}
        </div>

        <div className="sidebar-footer">
          <div className="egress-box">
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
              <span className="mono" style={{ fontSize: 10.5, color: "var(--muted)" }}>
                EGRESS GATEWAY
              </span>
              {egress?.upstream?.locked ? (
                <span className="chip crit">LOCKED</span>
              ) : egress?.upstream?.enabled ? (
                <span className="chip ok">PINNED</span>
              ) : (
                <span className="chip">DIRECT</span>
              )}
            </div>
            <div className="mono" style={{ fontSize: 11, color: "var(--ink-secondary)" }}>
              {egress?.upstream?.locked
                ? egress.upstream.lockReason || "Proxy Kill-Switch Engaged"
                : egress?.upstream?.enabled
                ? egress.upstream.url
                : `${egress?.allowedRequests ?? 0} ok · ${egress?.blockedRequests ?? 0} blocked`}
            </div>
          </div>
        </div>
      </aside>

      {/* Main Surface */}
      <div className="workspace-main">
        <header className="topbar">
          <div className="topbar-left">
            <input
              className="input"
              style={{ width: 280 }}
              placeholder={t("搜索 PWN-N、域名、漏洞、路径…", "Filter PWN-N, assets, findings, URLs…")}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            {(board?.pendingApprovals?.length || 0) > 0 && (
              <span className="chip crit" style={{ cursor: "pointer" }} onClick={() => setNav("cli")}>
                ⚠ {board!.pendingApprovals.length} {t("项高危操作待批", "Pending Approvals")}
              </span>
            )}
            {activeSnap?.pendingPrompt && (
              <span className="chip crit" style={{ cursor: "pointer" }} onClick={() => setNav("cli")}>
                ⚡ CLI [{activeSnap.pendingPrompt.toolName}] {t("等待确认", "Awaiting [y/N/a]")}
              </span>
            )}
          </div>
          <div className="topbar-right">
            <button className="btn" onClick={openRuntimeTokensModal}>
              {t("接入远程 CLI", "Connect CLI")}
            </button>
            <button className="btn" onClick={() => setLang(lang === "zh" ? "en" : "zh")}>
              {lang === "zh" ? "EN" : "中文"}
            </button>
            <button className="btn" onClick={() => void loadBoard()}>
              ↻
            </button>
            <button className="btn" onClick={handleLogout}>
              {t("锁定", "Lock")}
            </button>
          </div>
        </header>

        {/* 1. KANBAN BOARD VIEW */}
        {nav === "board" && (
          <div className="kanban-wrap">
            {COLUMNS.map((col) => {
              const items = filteredTasks.filter((tk) => (tk.boardStatus || "todo") === col);
              return (
                <div
                  key={col}
                  className="kanban-col"
                  onDragOver={(e) => e.preventDefault()}
                  onDrop={() => {
                    if (dragTaskRef.current) {
                      void moveIssueColumn(dragTaskRef.current, col);
                      dragTaskRef.current = "";
                    }
                  }}
                >
                  <div className="kanban-col-head">
                    <span>{COL_LABELS[lang][col]}</span>
                    <span className="count-pill">{items.length}</span>
                  </div>
                  <div className="kanban-col-body">
                    {items.map((tk) => (
                      <article
                        key={tk.id}
                        className="issue-card"
                        draggable
                        onDragStart={() => {
                          dragTaskRef.current = tk.issueKey || tk.id;
                        }}
                        onClick={() => setActiveIssueKey(tk.issueKey || tk.id)}
                      >
                        <div className="issue-card-top">
                          <span className="issue-key">{tk.issueKey || tk.id}</span>
                          {tk.assigneeRuntime && <span className="chip brand">● {tk.assigneeRuntime}</span>}
                        </div>
                        <div className="issue-title">{tk.name}</div>
                        <div className="chip-row">
                          <span className="chip">
                            🎯 {tk.stats.assets} {t("资产", "assets")}
                          </span>
                          {tk.stats.critical > 0 && <span className="chip crit">{tk.stats.critical} CRIT</span>}
                          {tk.stats.high > 0 && <span className="chip high">{tk.stats.high} HIGH</span>}
                          {tk.stats.medium > 0 && <span className="chip med">{tk.stats.medium} MED</span>}
                          {tk.stats.subTasks > 0 && (
                            <span className="chip">
                              ↳ {tk.stats.subTasksDone}/{tk.stats.subTasks}
                            </span>
                          )}
                          {tk.stats.comments > 0 && <span className="chip">💬 {tk.stats.comments}</span>}
                        </div>
                        {tk.scope.length > 0 && (
                          <div className="chip-row">
                            {tk.scope.slice(0, 3).map((sc) => (
                              <span
                                key={sc}
                                className="chip"
                                style={sc.startsWith("!") ? { color: "#fca5a5" } : undefined}
                              >
                                {sc}
                              </span>
                            ))}
                          </div>
                        )}
                      </article>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {/* 2. ATTACK SURFACE & ASSETS VIEW */}
        {nav === "assets" && (
          <div className="page-scroll">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14, gap: 10, flexWrap: "wrap" }}>
              <div>
                <h2 style={{ fontSize: 16, fontWeight: 600 }}>{t("资产测绘与攻击面全景", "Attack Surface & Discovered Assets")}</h2>
                <p style={{ color: "var(--muted)", fontSize: 12 }}>
                  {t(
                    "由 subfinder / httpx / naabu / nuclei 及手工探测自动蒸馏去重入库的存活域名、端口服务、API 端点与技术栈指纹。",
                    "Deduplicated domains, open ports, live endpoints, status codes, and tech fingerprints distilled from recon & probing."
                  )}
                </p>
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <select className="select" value={assetTaskFilter} onChange={(e) => setAssetTaskFilter(e.target.value)}>
                  <option value="">{t("全部任务 (All Issues)", "All Issues")}</option>
                  {(board?.tasks || []).map((tk) => (
                    <option key={tk.id} value={tk.id}>
                      {tk.issueKey} · {tk.name}
                    </option>
                  ))}
                </select>
                {(["all", "domain", "ip", "service", "url", "endpoint"] as const).map((tp) => (
                  <button
                    key={tp}
                    className={`btn ${assetTypeFilter === tp ? "btn-primary" : ""}`}
                    onClick={() => setAssetTypeFilter(tp)}
                  >
                    {tp.toUpperCase()}
                  </button>
                ))}
              </div>
            </div>

            <table className="data-table">
              <thead>
                <tr>
                  <th>Issue</th>
                  <th>{t("类型", "Type")}</th>
                  <th>{t("资产 / URL", "Asset / Endpoint")}</th>
                  <th>{t("状态码", "HTTP")}</th>
                  <th>IP / Port</th>
                  <th>{t("标题 & 指纹", "Title & Tech Stack")}</th>
                  <th>{t("来源", "Source")}</th>
                </tr>
              </thead>
              <tbody>
                {allAssets.map((a) => {
                  const tk = taskMap.get(a.taskId);
                  return (
                    <tr key={a.id}>
                      <td>
                        <span
                          className="chip brand"
                          style={{ cursor: "pointer" }}
                          onClick={() => setActiveIssueKey(tk?.issueKey || a.taskId)}
                        >
                          {tk?.issueKey || a.taskId.slice(0, 8)}
                        </span>
                      </td>
                      <td>
                        <span className="chip">{a.type}</span>
                      </td>
                      <td className="mono" style={{ fontWeight: 500 }}>
                        {a.url || a.value}
                      </td>
                      <td>
                        {a.statusCode ? (
                          <span className={`chip ${a.statusCode < 300 ? "ok" : a.statusCode >= 400 ? "med" : ""}`}>
                            {a.statusCode}
                          </span>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="mono" style={{ color: "var(--ink-secondary)" }}>
                        {a.ip || "—"}
                        {a.port ? `:${a.port}` : ""}
                      </td>
                      <td>
                        <div>{a.title || ""}</div>
                        <div className="chip-row" style={{ marginTop: 3 }}>
                          {(a.tech || []).map((tc) => (
                            <span key={tc} className="chip brand">
                              {tc}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="mono" style={{ color: "var(--muted)" }}>
                        {a.source || "agent"}
                      </td>
                    </tr>
                  );
                })}
                {allAssets.length === 0 && (
                  <tr>
                    <td colSpan={7} style={{ textAlign: "center", color: "var(--muted)", padding: 32 }}>
                      {t("暂无已发现资产", "No discovered assets yet.")}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}

        {/* 3. FINDINGS & REPRODUCIBLE EVIDENCE VAULT VIEW */}
        {nav === "findings" && (
          <div className="split-pane">
            <div className="pane-left">
              <div className="chip-row" style={{ marginBottom: 6 }}>
                {["", "critical", "high", "medium", "low", "info"].map((sv) => (
                  <button
                    key={sv || "all"}
                    className={`btn ${sevFilter === sv ? "btn-primary" : ""}`}
                    style={{ padding: "4px 9px", fontSize: 11.5 }}
                    onClick={() => setSevFilter(sv)}
                  >
                    {sv ? sv.toUpperCase() : t("全部", "ALL")}
                  </button>
                ))}
              </div>
              {allFindings.map((f) => {
                const tk = taskMap.get(f.taskId);
                return (
                  <div
                    key={f.id}
                    className="issue-card"
                    style={selectedFinding?.id === f.id ? { borderColor: "var(--ink)" } : undefined}
                    onClick={() => setSelectedFindingId(f.id)}
                  >
                    <div className="issue-card-top">
                      <span
                        className={`chip ${
                          f.severity === "critical"
                            ? "crit"
                            : f.severity === "high"
                            ? "high"
                            : f.severity === "medium"
                            ? "med"
                            : ""
                        }`}
                      >
                        {f.severity.toUpperCase()}
                      </span>
                      <span className="issue-key">{tk?.issueKey || f.taskId.slice(0, 8)}</span>
                    </div>
                    <div className="issue-title">{f.title}</div>
                    <div className="mono" style={{ fontSize: 11, color: "var(--muted)" }}>
                      {f.url || f.target}
                    </div>
                  </div>
                );
              })}
              {allFindings.length === 0 && (
                <div style={{ color: "var(--muted)", padding: 20, textAlign: "center" }}>
                  {t("暂无已记录漏洞", "No findings recorded yet.")}
                </div>
              )}
            </div>

            <div className="pane-right">
              {selectedFinding ? (
                <FindingEvidenceInspector
                  finding={selectedFinding}
                  evidence={allEvidence.filter(
                    (e) => e.findingId === selectedFinding.id || e.taskId === selectedFinding.taskId
                  )}
                  artifacts={allArtifacts.filter((a) => a.taskId === selectedFinding.taskId)}
                  artifactSlices={artifactSlices}
                  onLoadSlice={handleLoadArtifactSlice}
                  issueKey={taskMap.get(selectedFinding.taskId)?.issueKey}
                  onOpenIssue={(k) => setActiveIssueKey(k)}
                  t={t}
                />
              ) : (
                <div style={{ color: "var(--muted)", padding: 40 }}>
                  {t("选择左侧漏洞查看完整复现步骤、原始 HTTP 报文与 SHA-256 证据制品。", "Select a finding to inspect full reproduction proof, raw HTTP packets, and SHA-256 evidence.")}
                </div>
              )}
            </div>
          </div>
        )}

        {/* 4. LIVE INTERACTIVE CLI & RUNTIMES VIEW */}
        {nav === "cli" && (
          <div className="cli-console">
            {activeSnap?.pendingPrompt && (
              <div className="approval-banner">
                <div>
                  <div style={{ fontWeight: 600, marginBottom: 3 }}>
                    ⚡ {t("实时 CLI 工具执行请求确认", "Live CLI Tool Approval Required")}:{" "}
                    <span className="mono">{activeSnap.pendingPrompt.toolName}</span>
                  </div>
                  <div style={{ fontSize: 12, color: "var(--ink-secondary)" }}>
                    {activeSnap.pendingPrompt.reason} —{" "}
                    <span className="mono">{activeSnap.pendingPrompt.detail}</span>
                  </div>
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  <button
                    className="btn btn-green"
                    onClick={() => void handleCLIApprove(activeSnap.pendingPrompt!.id, "y")}
                  >
                    {t("允许一次 (y)", "Allow (y)")}
                  </button>
                  {activeSnap.pendingPrompt.allowSessionTool && (
                    <button
                      className="btn btn-primary"
                      onClick={() => void handleCLIApprove(activeSnap.pendingPrompt!.id, "a")}
                    >
                      {t("本会话始终允许 (a)", "Always for Session (a)")}
                    </button>
                  )}
                  <button
                    className="btn btn-danger"
                    onClick={() => void handleCLIApprove(activeSnap.pendingPrompt!.id, "n")}
                  >
                    {t("拒绝 (n)", "Deny (n)")}
                  </button>
                </div>
              </div>
            )}

            {(board?.pendingApprovals || []).map((apv) => (
              <div key={apv.id} className="approval-banner">
                <div>
                  <div style={{ fontWeight: 600 }}>
                    [{apv.riskLevel}] {t("高危假设分支待批", "Frozen Branch Approval")}:{" "}
                    <span className="mono">{apv.toolName}</span>
                  </div>
                  <div className="mono" style={{ fontSize: 11.5, color: "var(--ink-secondary)" }}>
                    {apv.riskReason} · {apv.toolInput}
                  </div>
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  <button className="btn btn-green" onClick={() => void handleDecideL3Approval(apv, "approved")}>
                    {t("批准继续", "Approve")}
                  </button>
                  <button className="btn btn-danger" onClick={() => void handleDecideL3Approval(apv, "denied")}>
                    {t("拒绝", "Deny")}
                  </button>
                </div>
              </div>
            ))}

            <div style={{ padding: "10px 20px", borderBottom: "1px solid var(--border)", display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <span className="mono" style={{ fontWeight: 600 }}>
                  {activeSnap?.runtimeName || t("未连接 CLI 节点", "No CLI Runtime Connected")}
                </span>
                {activeSnap?.model && <span className="chip">{activeSnap.model}</span>}
                {activeSnap?.activeIssueKey && (
                  <span
                    className="chip brand"
                    style={{ cursor: "pointer" }}
                    onClick={() => setActiveIssueKey(activeSnap.activeIssueKey!)}
                  >
                    {activeSnap.activeIssueKey}
                  </span>
                )}
                {activeSnap?.proxyStatus && <span className="chip ok">{activeSnap.proxyStatus}</span>}
                {activeSnap?.busy && <span className="chip med">● Running</span>}
              </div>
              {activeSnap?.busy && (
                <button className="btn btn-danger" onClick={() => void handleCLIInterrupt()}>
                  ■ {t("中断当前回合 (Esc)", "Interrupt Turn")}
                </button>
              )}
            </div>

            <div className="cli-stream">
              {(activeSnap?.transcript || []).map((entry) => (
                <LiveEntryCard key={entry.id} entry={entry} />
              ))}
              {(!activeSnap?.transcript || activeSnap.transcript.length === 0) && (
                <div style={{ color: "var(--muted)", padding: 28, textAlign: "center" }}>
                  {t(
                    "实时终端流就绪。在下方输入任何自然语言指令（如：目标探测、锁定 SOCKS5 代理、多身份越权验证、导出报告），本机或远程 CLI 会同步执行并实时回传思考与工具输出。",
                    "Live CLI stream ready. Send any natural-language instruction below to drive the connected PwnTerm CLI in real time."
                  )}
                </div>
              )}
            </div>

            <div className="cli-composer">
              <select
                className="select"
                style={{ width: 170 }}
                value={cliTaskRef}
                onChange={(e) => setCliTaskRef(e.target.value)}
              >
                <option value="">{t("当前绑定任务", "Current Issue")}</option>
                {(board?.tasks || []).map((tk) => (
                  <option key={tk.id} value={tk.issueKey || tk.id}>
                    {tk.issueKey} · {tk.name}
                  </option>
                ))}
              </select>
              <input
                className="input"
                style={{ flex: 1 }}
                placeholder={
                  activeSnap?.busy
                    ? t("CLI 正在执行，回车可追加实时控盘/排队指令…", "CLI is running — press Enter to queue/steer mid-flight…")
                    : t("直接输入自然语言控制 CLI（测目标、锁代理、跑越权矩阵、生成报告…）", "Type plain language to control CLI…")
                }
                value={cliPromptText}
                onChange={(e) => setCliPromptText(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") void handleSendCLIPrompt();
                }}
              />
              <button className="btn btn-primary" onClick={() => void handleSendCLIPrompt()}>
                {activeSnap?.busy ? t("追加控盘", "Queue / Steer") : t("发送执行", "Send")}
              </button>
            </div>
          </div>
        )}

        {/* 5. HTTP TRAFFIC & EGRESS AUDIT VIEW */}
        {nav === "traffic" && (
          <div className="split-pane">
            <div className="pane-left">
              {trafficItems.map((tr) => (
                <div
                  key={tr.id}
                  className="issue-card"
                  style={selectedTraffic?.id === tr.id ? { borderColor: "var(--ink)" } : undefined}
                  onClick={() => setSelectedTraffic(tr)}
                >
                  <div className="issue-card-top">
                    <span className="chip">{tr.method}</span>
                    <span className={`chip ${tr.statusCode < 300 ? "ok" : tr.statusCode >= 400 ? "med" : ""}`}>
                      {tr.statusCode} · {tr.durationMs ?? 0}ms
                    </span>
                  </div>
                  <div className="mono" style={{ fontSize: 11.5, wordBreak: "break-all" }}>
                    {tr.url}
                  </div>
                </div>
              ))}
              {trafficItems.length === 0 && (
                <div style={{ color: "var(--muted)", padding: 20, textAlign: "center" }}>
                  {t("暂无已录制 HTTP 流量", "No recorded HTTP traffic yet.")}
                </div>
              )}
            </div>
            <div className="pane-right">
              {selectedTraffic ? (
                <div>
                  <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 12 }}>
                    <span className="chip brand">{selectedTraffic.method}</span>
                    <span className="mono" style={{ fontWeight: 600 }}>
                      {selectedTraffic.url}
                    </span>
                    <span className="chip">{selectedTraffic.statusCode}</span>
                  </div>
                  <div className="http-grid">
                    <div>
                      <div className="nav-label">REQUEST (AUTO-REDACTED)</div>
                      <pre className="code-block">
                        {(selectedTraffic.requestHeaders || "") + "\n\n" + (selectedTraffic.requestBody || "")}
                      </pre>
                    </div>
                    <div>
                      <div className="nav-label">RESPONSE</div>
                      <pre className="code-block">
                        {(selectedTraffic.responseHeaders || "") + "\n\n" + (selectedTraffic.responseBody || "")}
                      </pre>
                    </div>
                  </div>
                </div>
              ) : null}
            </div>
          </div>
        )}
      </div>

      {/* PWN-N ISSUE DETAIL WORKSPACE DRAWER */}
      {activeIssueKey && issueDetail && (
        <div className="drawer-backdrop" onClick={() => setActiveIssueKey("")}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-header">
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <span className="chip brand" style={{ fontSize: 12.5, fontWeight: 700 }}>
                  {issueDetail.task.issueKey}
                </span>
                <select
                  className="select"
                  value={issueDetail.task.boardStatus}
                  onChange={(e) =>
                    void moveIssueColumn(issueDetail.task.issueKey || issueDetail.task.id, e.target.value as BoardColumn)
                  }
                >
                  {COLUMNS.map((c) => (
                    <option key={c} value={c}>
                      {COL_LABELS[lang][c]}
                    </option>
                  ))}
                </select>
                <strong style={{ fontSize: 15 }}>{issueDetail.task.name}</strong>
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button
                  className="btn btn-green"
                  onClick={() => void handleRunIssueOnCLI(issueDetail.task.issueKey || issueDetail.task.id)}
                >
                  ▶ {t("派发到 CLI 执行", "Run on CLI")}
                </button>
                <a
                  className="btn"
                  href={`${getApiBase()}/api/v1/tasks/${encodeURIComponent(issueDetail.task.issueKey || issueDetail.task.id)}/report?format=bundle`}
                  target="_blank"
                  rel="noreferrer"
                  style={{ textDecoration: "none" }}
                >
                  ⬇ {t("证据包 (.ZIP)", "Evidence .ZIP")}
                </a>
                <button className="btn" onClick={() => setActiveIssueKey("")}>
                  ✕
                </button>
              </div>
            </div>

            <div className="tab-bar">
              <button
                className={`tab-btn ${drawerTab === "milestones" ? "active" : ""}`}
                onClick={() => setDrawerTab("milestones")}
              >
                {t("进展汇报 & 子任务", "Milestones & Sub-Issues")} ({issueDetail.comments.length})
              </button>
              <button
                className={`tab-btn ${drawerTab === "assets" ? "active" : ""}`}
                onClick={() => setDrawerTab("assets")}
              >
                {t("资产与覆盖率", "Assets")} ({issueDetail.assets.length})
              </button>
              <button
                className={`tab-btn ${drawerTab === "findings" ? "active" : ""}`}
                onClick={() => setDrawerTab("findings")}
              >
                {t("漏洞与证据链", "Findings & Evidence")} ({issueDetail.findings.length})
              </button>
              <button
                className={`tab-btn ${drawerTab === "graph" ? "active" : ""}`}
                onClick={() => setDrawerTab("graph")}
              >
                {t("攻击假设树 & 身份", "Attack Tree & Roles")} ({issueDetail.hypotheses.length})
              </button>
              <button
                className={`tab-btn ${drawerTab === "cli" ? "active" : ""}`}
                onClick={() => setDrawerTab("cli")}
              >
                {t("实时 CLI 控制", "Live CLI")}
              </button>
            </div>

            <div className="drawer-body">
              {drawerTab === "milestones" && (
                <div>
                  <div className="comment-card" style={{ marginBottom: 16 }}>
                    <div className="nav-label" style={{ padding: 0, marginBottom: 4 }}>
                      {t("测试目标与边界", "OBJECTIVE & BOUNDARIES")}
                    </div>
                    <div style={{ fontSize: 13.5, marginBottom: 8 }}>{issueDetail.task.goal}</div>
                    <div className="chip-row">
                      {issueDetail.task.scope.map((s) => (
                        <span key={s} className="chip" style={s.startsWith("!") ? { color: "#fca5a5" } : undefined}>
                          {s}
                        </span>
                      ))}
                    </div>
                  </div>

                  {/* Sub-issues */}
                  <div style={{ marginBottom: 18 }}>
                    <div className="nav-label" style={{ padding: 0, marginBottom: 6 }}>
                      {t("子任务拆分", "SUB-ISSUES")} ({issueDetail.subTasks.length})
                    </div>
                    {issueDetail.subTasks.map((st) => (
                      <div
                        key={st.id}
                        className="issue-card"
                        style={{ marginBottom: 6, flexDirection: "row", alignItems: "center", justifyContent: "space-between" }}
                        onClick={() => setActiveIssueKey(st.issueKey || st.id)}
                      >
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <span className="chip brand">{st.issueKey}</span>
                          <span>{st.name}</span>
                        </div>
                        <span className="chip">{COL_LABELS[lang][st.boardStatus] || st.boardStatus}</span>
                      </div>
                    ))}
                    <div style={{ display: "flex", gap: 8, marginTop: 6 }}>
                      <input
                        className="input"
                        style={{ flex: 1 }}
                        placeholder={t("拆分新的子任务（回车创建 PWN-N）…", "Add sub-issue under this task…")}
                        value={subTaskTitle}
                        onChange={(e) => setSubTaskTitle(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") void handleAddSubTask();
                        }}
                      />
                      <button className="btn" onClick={() => void handleAddSubTask()}>
                        + {t("添加子任务", "Add")}
                      </button>
                    </div>
                  </div>

                  {/* Milestone & Progress Timeline */}
                  <div className="nav-label" style={{ padding: 0, marginBottom: 8 }}>
                    {t("关键节点进展时间线", "MILESTONES & PROGRESS TIMELINE")}
                  </div>
                  {issueDetail.comments.map((c) => (
                    <div key={c.id} className={`comment-card ${c.kind}`}>
                      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 6, fontSize: 11.5, color: "var(--muted)" }}>
                        <span>
                          <strong style={{ color: "var(--ink)" }}>{c.authorName}</strong> · {c.kind.toUpperCase()}
                          {c.milestone ? ` (${c.milestone})` : ""}
                        </span>
                        <span className="mono">{new Date(c.createdAt).toLocaleString()}</span>
                      </div>
                      <div style={{ whiteSpace: "pre-wrap", lineHeight: 1.5 }}>{c.body}</div>
                    </div>
                  ))}

                  <div style={{ marginTop: 14, display: "flex", flexDirection: "column", gap: 8 }}>
                    <textarea
                      className="textarea"
                      rows={3}
                      placeholder={t(
                        "写下备注，或勾选「同步实时控盘 CLI」把新指令直接推给正在执行的 Agent…",
                        "Write a comment, or check 'Steer running CLI' to push this directive straight into the active agent run…"
                      )}
                      value={commentText}
                      onChange={(e) => setCommentText(e.target.value)}
                    />
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12, color: "var(--ink-secondary)", cursor: "pointer" }}>
                        <input
                          type="checkbox"
                          checked={commentSteer}
                          onChange={(e) => setCommentSteer(e.target.checked)}
                        />
                        {t("同时作为实时控盘指令发送给运行中的 CLI (Steer Agent)", "Also steer active CLI run immediately")}
                      </label>
                      <button className="btn btn-primary" onClick={() => void handlePostComment()}>
                        {commentSteer ? t("评论并控盘 CLI", "Comment & Steer") : t("发布评论", "Post Comment")}
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {drawerTab === "assets" && (
                <div>
                  {issueDetail.coverage && (
                    <div className="comment-card" style={{ marginBottom: 14, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <span>
                        {t("攻击面探测覆盖率", "Attack Surface Coverage")}:{" "}
                        <strong>
                          {issueDetail.coverage.tested} / {issueDetail.coverage.total}
                        </strong>{" "}
                        ({Math.round(issueDetail.coverage.coveragePercent || 0)}%)
                      </span>
                    </div>
                  )}
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Type</th>
                        <th>Asset / URL</th>
                        <th>HTTP</th>
                        <th>IP / Port</th>
                        <th>Tech</th>
                      </tr>
                    </thead>
                    <tbody>
                      {issueDetail.assets.map((a) => (
                        <tr key={a.id}>
                          <td><span className="chip">{a.type}</span></td>
                          <td className="mono">{a.url || a.value}</td>
                          <td>{a.statusCode || "—"}</td>
                          <td className="mono">{a.ip || "—"}{a.port ? `:${a.port}` : ""}</td>
                          <td>
                            <div className="chip-row">
                              {(a.tech || []).map((tc) => (
                                <span key={tc} className="chip brand">{tc}</span>
                              ))}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {drawerTab === "findings" && (
                <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
                  {issueDetail.findings.map((f) => (
                    <div key={f.id} className="comment-card">
                      <FindingEvidenceInspector
                        finding={f}
                        evidence={issueDetail.evidence.filter((e) => !e.findingId || e.findingId === f.id)}
                        artifacts={issueDetail.artifacts}
                        artifactSlices={artifactSlices}
                        onLoadSlice={handleLoadArtifactSlice}
                        t={t}
                      />
                    </div>
                  ))}
                  {issueDetail.findings.length === 0 && (
                    <div style={{ color: "var(--muted)", textAlign: "center", padding: 30 }}>
                      {t("该任务下暂未确认漏洞。", "No verified findings on this issue yet.")}
                    </div>
                  )}
                </div>
              )}

              {drawerTab === "graph" && (
                <div>
                  <div className="nav-label" style={{ padding: 0, marginBottom: 8 }}>
                    {t("已注册测试身份 (BOLA / 多角色回放凭证)", "REGISTERED AUTH IDENTITIES")} ({issueDetail.identities.length})
                  </div>
                  <div className="chip-row" style={{ marginBottom: 16 }}>
                    {issueDetail.identities.map((idn) => (
                      <span key={idn.id} className="chip brand">
                        🔑 {idn.roleName} ({idn.kind})
                      </span>
                    ))}
                    {issueDetail.identities.length === 0 && (
                      <span style={{ color: "var(--muted)", fontSize: 12 }}>
                        {t("暂无多角色凭证", "No identities registered yet.")}
                      </span>
                    )}
                  </div>

                  <div className="nav-label" style={{ padding: 0, marginBottom: 8 }}>
                    {t("攻击假设验证树 (Hypothesis DAG)", "HYPOTHESIS EXPLORATION TREE")}
                  </div>
                  {issueDetail.hypotheses.map((h) => (
                    <div key={h.id} className="comment-card">
                      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
                        <strong>{h.title}</strong>
                        <div className="chip-row">
                          <span className="chip">{h.domain}</span>
                          <span className="chip">{h.riskLevel}</span>
                          <span
                            className={`chip ${
                              h.status === "verified"
                                ? "ok"
                                : h.status === "waiting_approval"
                                ? "crit"
                                : h.status === "running"
                                ? "med"
                                : ""
                            }`}
                          >
                            {h.status}
                          </span>
                        </div>
                      </div>
                      {h.targetValue && <div className="mono" style={{ fontSize: 11.5, color: "var(--ink-secondary)" }}>{h.targetValue}</div>}
                      {h.conclusion && <div style={{ marginTop: 6, color: "var(--ink-secondary)" }}>↳ {h.conclusion}</div>}
                    </div>
                  ))}
                </div>
              )}

              {drawerTab === "cli" && (
                <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  <div style={{ display: "flex", gap: 8 }}>
                    <input
                      className="input"
                      style={{ flex: 1 }}
                      placeholder={t(`针对 ${issueDetail.task.issueKey} 直接向 CLI 发送指令…`, `Send instruction to CLI for ${issueDetail.task.issueKey}…`)}
                      value={cliPromptText}
                      onChange={(e) => setCliPromptText(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void handleSendCLIPrompt(issueDetail.task.issueKey || issueDetail.task.id);
                      }}
                    />
                    <button
                      className="btn btn-primary"
                      onClick={() => void handleSendCLIPrompt(issueDetail.task.issueKey || issueDetail.task.id)}
                    >
                      {t("发送到 CLI", "Send to CLI")}
                    </button>
                  </div>
                  {(activeSnap?.transcript || []).slice(-25).map((entry) => (
                    <LiveEntryCard key={entry.id} entry={entry} />
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* NEW ISSUE MODAL */}
      {showNewIssue && (
        <div className="modal-backdrop" onClick={() => setShowNewIssue(false)}>
          <form className="modal-box" onClick={(e) => e.stopPropagation()} onSubmit={handleCreateIssue}>
            <h3 style={{ fontSize: 15 }}>{t("新建安全测试任务 (自动编号 PWN-N)", "New Security Issue (PWN-N)")}</h3>
            <input
              className="input"
              placeholder={t("任务标题（例如：Acme 核心 API 多租户越权测试）", "Title (e.g. Acme API BOLA & Auth Assessment)")}
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
            />
            <textarea
              className="textarea"
              rows={3}
              placeholder={t("测试目标与重点（自然语言描述即可）", "Objective & focus areas")}
              value={newGoal}
              onChange={(e) => setNewGoal(e.target.value)}
            />
            <input
              className="input mono"
              placeholder={t("可选：目标范围与排除项（如 api.acme.com, !*/logout*）", "Optional targets & !exclusions (e.g. api.acme.com, !*/admin*)")}
              value={newScope}
              onChange={(e) => setNewScope(e.target.value)}
            />
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
              <select className="select" value={newCol} onChange={(e) => setNewCol(e.target.value as BoardColumn)}>
                {COLUMNS.map((c) => (
                  <option key={c} value={c}>
                    {COL_LABELS[lang][c]}
                  </option>
                ))}
              </select>
              <input
                className="input mono"
                placeholder={t("父任务编号（如 PWN-1，可留空）", "Optional parent (e.g. PWN-1)")}
                value={newParent}
                onChange={(e) => setNewParent(e.target.value)}
              />
            </div>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <select className="select" value={newRuntime} onChange={(e) => setNewRuntime(e.target.value)}>
                <option value="">{t("指派节点：默认当前 CLI", "Runtime: Default CLI")}</option>
                {(board?.runtimes || []).map((rt) => (
                  <option key={rt.id} value={rt.id}>
                    {rt.name} ({rt.status})
                  </option>
                ))}
              </select>
              <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12 }}>
                <input type="checkbox" checked={newAutoRun} onChange={(e) => setNewAutoRun(e.target.checked)} />
                {t("创建后立即在 CLI 开跑", "Start on CLI immediately")}
              </label>
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn" onClick={() => setShowNewIssue(false)}>
                {t("取消", "Cancel")}
              </button>
              <button type="submit" className="btn btn-primary">
                {t("创建任务", "Create Issue")}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* CONNECT CLI RUNTIME MODAL */}
      {showRuntimeModal && (
        <div className="modal-backdrop" onClick={() => setShowRuntimeModal(false)}>
          <div className="modal-box" style={{ width: 540 }} onClick={(e) => e.stopPropagation()}>
            <h3 style={{ fontSize: 15 }}>{t("接入远程 PwnTerm CLI 节点 (Runtime)", "Connect a PwnTerm CLI Runtime")}</h3>
            <p style={{ color: "var(--ink-secondary)", fontSize: 12 }}>
              {t(
                "生成独立可吊销的 pwn_rt_ 凭证，在任意笔记本、跳板机或内网测试机的 pwnterm 中粘贴即可反向加密接入此看板（无需开放本机公网端口）。",
                "Mint a revocable pwn_rt_ token and paste the command into any PwnTerm CLI to connect it outbound over TLS 1.3 WebSocket."
              )}
            </p>
            <div style={{ display: "flex", gap: 8 }}>
              <input
                className="input"
                style={{ flex: 1 }}
                placeholder="Runtime Name (e.g. macbook-pro, kali-vpn)"
                value={newTokenName}
                onChange={(e) => setNewTokenName(e.target.value)}
              />
              <button className="btn btn-primary" onClick={() => void handleMintRuntimeToken()}>
                {t("生成接入命令", "Generate Command")}
              </button>
            </div>
            {mintedConnectCmd && (
              <div>
                <div className="nav-label" style={{ padding: 0, marginBottom: 4 }}>
                  {t("在目标机器的 pwnterm 中执行（或直接用自然语言发给它）：", "Run inside pwnterm on your machine:")}
                </div>
                <pre className="code-block">{mintedConnectCmd}</pre>
              </div>
            )}
            {runtimeTokens.length > 0 && (
              <div style={{ maxHeight: 160, overflowY: "auto" }}>
                {runtimeTokens.map((tk) => (
                  <div
                    key={tk.id}
                    style={{ display: "flex", justifyContent: "space-between", padding: "6px 0", borderBottom: "1px solid var(--border)", fontSize: 12 }}
                  >
                    <span>
                      <strong>{tk.name}</strong> · <span className="mono">{tk.tokenPrefix}…</span>
                    </span>
                    <span className="mono" style={{ color: tk.revoked ? "var(--red)" : "var(--green)" }}>
                      {tk.revoked ? "revoked" : "active"}
                    </span>
                  </div>
                ))}
              </div>
            )}
            <div style={{ display: "flex", justifyContent: "flex-end" }}>
              <button className="btn" onClick={() => setShowRuntimeModal(false)}>
                {t("关闭", "Close")}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function FindingEvidenceInspector({
  finding,
  evidence,
  artifacts,
  artifactSlices,
  onLoadSlice,
  issueKey,
  onOpenIssue,
  t,
}: {
  finding: Finding;
  evidence: Evidence[];
  artifacts: Artifact[];
  artifactSlices: Record<string, string>;
  onLoadSlice: (id: string) => void;
  issueKey?: string;
  onOpenIssue?: (k: string) => void;
  t: (zh: string, en: string) => string;
}) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span
            className={`chip ${
              finding.severity === "critical"
                ? "crit"
                : finding.severity === "high"
                ? "high"
                : finding.severity === "medium"
                ? "med"
                : ""
            }`}
          >
            {finding.severity.toUpperCase()}
          </span>
          <h3 style={{ fontSize: 16, fontWeight: 600 }}>{finding.title}</h3>
        </div>
        <div className="chip-row">
          {issueKey && onOpenIssue && (
            <span className="chip brand" style={{ cursor: "pointer" }} onClick={() => onOpenIssue(issueKey)}>
              {issueKey}
            </span>
          )}
          <span className="chip">Confidence {Math.round((finding.confidence || 0.9) * 100)}%</span>
          {finding.cvss ? <span className="chip">CVSS {finding.cvss}</span> : null}
          {finding.cve ? <span className="chip">{finding.cve}</span> : null}
        </div>
      </div>

      <div className="mono" style={{ color: "var(--ink-secondary)", fontSize: 12 }}>
        {finding.url || finding.target}
      </div>

      {finding.description && (
        <div>
          <div className="nav-label" style={{ padding: 0 }}>{t("漏洞详情", "DESCRIPTION")}</div>
          <p style={{ marginTop: 4, whiteSpace: "pre-wrap" }}>{finding.description}</p>
        </div>
      )}

      {finding.impact && (
        <div>
          <div className="nav-label" style={{ padding: 0 }}>{t("危害影响", "IMPACT")}</div>
          <p style={{ marginTop: 4, whiteSpace: "pre-wrap" }}>{finding.impact}</p>
        </div>
      )}

      {finding.reproduction && (
        <div>
          <div className="nav-label" style={{ padding: 0 }}>{t("复现命令 / PoC 证据", "REPRODUCTION / POC")}</div>
          <pre className="code-block" style={{ marginTop: 4 }}>{finding.reproduction}</pre>
        </div>
      )}

      {(finding.request || finding.response) && (
        <div>
          <div className="nav-label" style={{ padding: 0 }}>{t("原始 HTTP 请求与响应证据", "RAW HTTP REQUEST & RESPONSE PROOF")}</div>
          <div className="http-grid">
            <div>
              <pre className="code-block">{finding.request || "(no raw request captured)"}</pre>
            </div>
            <div>
              <pre className="code-block">{finding.response || "(no raw response captured)"}</pre>
            </div>
          </div>
        </div>
      )}

      {evidence.length > 0 && (
        <div>
          <div className="nav-label" style={{ padding: 0, marginBottom: 6 }}>
            {t("关联证据链制品 (SHA-256 校验)", "VERIFIED EVIDENCE ARTIFACTS")} ({evidence.length})
          </div>
          {evidence.map((ev) => (
            <div key={ev.id} className="comment-card" style={{ marginBottom: 8 }}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 6 }}>
                <span>
                  <span className="chip">{ev.kind}</span> <strong>{ev.title}</strong>
                </span>
                {ev.sha256 && <span className="mono" style={{ fontSize: 11, color: "var(--muted)" }}>sha256:{ev.sha256.slice(0, 16)}…</span>}
              </div>
              {ev.content && <pre className="code-block">{ev.content}</pre>}
            </div>
          ))}
        </div>
      )}

      {artifacts.length > 0 && (
        <div>
          <div className="nav-label" style={{ padding: 0, marginBottom: 6 }}>
            {t("冷存储原始扫描输出 (按需切片检视)", "COLD SCANNER ARTIFACTS")} ({artifacts.length})
          </div>
          {artifacts.slice(0, 8).map((art) => (
            <div key={art.id} className="comment-card" style={{ marginBottom: 8 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span>
                  <span className="chip">{art.toolName}</span>{" "}
                  <span className="mono" style={{ fontSize: 11.5 }}>{art.byteSize} bytes · sha256:{art.sha256.slice(0, 12)}</span>
                </span>
                <button className="btn" onClick={() => onLoadSlice(art.id)}>
                  {t("查看原始输出切片", "Inspect Raw Slice")}
                </button>
              </div>
              {art.distilledSummary && (
                <div style={{ marginTop: 6, fontSize: 12, color: "var(--ink-secondary)" }}>{art.distilledSummary}</div>
              )}
              {artifactSlices[art.id] && (
                <pre className="code-block" style={{ marginTop: 8 }}>{artifactSlices[art.id]}</pre>
              )}
            </div>
          ))}
        </div>
      )}

      {finding.remediation && (
        <div>
          <div className="nav-label" style={{ padding: 0 }}>{t("修复建议", "REMEDIATION")}</div>
          <p style={{ marginTop: 4, whiteSpace: "pre-wrap", color: "var(--ink-secondary)" }}>{finding.remediation}</p>
        </div>
      )}
    </div>
  );
}

function LiveEntryCard({ entry }: { entry: LiveTurnEntry }) {
  if (entry.kind === "thinking") {
    return (
      <div className="cli-entry thinking">
        ✦ Thinking{entry.streaming ? "…" : ""}: {entry.text}
      </div>
    );
  }
  if (entry.kind === "tool") {
    return (
      <details className="cli-entry tool">
        <summary style={{ cursor: "pointer", display: "flex", justifyContent: "space-between" }}>
          <span>
            <span style={{ color: entry.isError ? "var(--red)" : "var(--green)" }}>●</span>{" "}
            <strong>{entry.toolName}</strong>{" "}
            <span style={{ color: "var(--muted)" }}>
              {entry.toolInput ? entry.toolInput.slice(0, 90) : ""}
            </span>
          </span>
          <span style={{ color: "var(--muted)" }}>{entry.durationMs ?? 0}ms</span>
        </summary>
        {entry.toolInput && (
          <pre className="code-block" style={{ marginTop: 8 }}>
            {entry.toolInput}
          </pre>
        )}
        {entry.toolOutput && (
          <pre className="code-block" style={{ marginTop: 6 }}>
            {entry.toolOutput}
          </pre>
        )}
      </details>
    );
  }
  return (
    <div className={`cli-entry ${entry.kind}`}>
      <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11, color: "var(--muted)", marginBottom: 4 }}>
        <span className="mono">
          {entry.kind === "user" ? "❯ OPERATOR" : "◆ PWNTERM"}
          {entry.issueKey ? ` · ${entry.issueKey}` : ""}
        </span>
        {entry.streaming && <span style={{ color: "var(--green)" }}>● streaming</span>}
      </div>
      <div style={{ whiteSpace: "pre-wrap", lineHeight: 1.55 }}>{entry.text}</div>
    </div>
  );
}
