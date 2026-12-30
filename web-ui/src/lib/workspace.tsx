import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import {
  apiFetch,
  AuthError,
  exchangeHashTokenIfPresent,
  getApiBase,
  resetTransientApiBaseIfSameOrigin,
  setCsrfToken,
  setSavedHubUrl,
} from "../api";
import type {
  AgentRun,
  Approval,
  BoardColumn,
  BoardResponse,
  CLISnapshot,
  Conversation,
  LiveTurnEntry,
  RuntimeNode,
  SSHNodeEnrollInput,
  Task,
  TaskDetailResponse,
  UpdateApplyResponse,
  UpdateProgressEvent,
  UpdateStatus,
} from "../types";
import { useToast } from "../components/Toast";
import { normalizeBoard, normalizeDetail, normalizeLists } from "./normalize";
import { pickConversationForTask, taskLabel } from "./console";
import { loadLang, persistLang, type Lang, type T } from "./i18n";

export interface AuthStatus {
  authenticated: boolean;
  passwordLogin: boolean;
  tokenRequired: boolean;
  csrfToken?: string;
}

export interface NewIssueInput {
  name: string;
  goal: string;
  scope: string[];
  boardStatus: BoardColumn;
  parentId: string;
  assigneeRuntime: string;
  autoRun: boolean;
}

export const issueRef = (tk: Pick<Task, "issueKey" | "id">) => tk.issueKey || tk.id;

/** Apply one streaming CLI event from the WebSocket to the board's snapshots. */
export function applyCliEvent(prev: BoardResponse, msg: any): BoardResponse {
  const snaps = [...(prev.cliSnapshots || [])];
  const incomingRtId = typeof msg.runtimeId === "string" ? msg.runtimeId.trim() : "";
  let idx = incomingRtId ? snaps.findIndex((s) => s.runtimeId === incomingRtId) : -1;
  if (idx < 0 && incomingRtId) {
    const rt = (prev.runtimes || []).find((r) => r.id === incomingRtId || r.name === incomingRtId);
    snaps.push({
      runtimeId: incomingRtId,
      runtimeName: rt?.name || incomingRtId,
      hostname: rt?.hostname || incomingRtId,
      osArch: rt?.osArch || "",
      version: rt?.version || "",
      cwd: rt?.cwd || "",
      model: rt?.model || "",
      busy: false,
      transcript: [],
    });
    idx = snaps.length - 1;
  }
  if (idx < 0 && snaps.length > 0) idx = 0;
  if (idx < 0) return prev;
  const transcript: LiveTurnEntry[] = [...(snaps[idx].transcript || [])];
  const snap: CLISnapshot = { ...snaps[idx], transcript };
  if (msg.kind === "cli_entry_upsert" && msg.entry) {
    const i = transcript.findIndex((e) => e.id === msg.entry.id);
    if (i >= 0) transcript[i] = msg.entry;
    else transcript.push(msg.entry);
  } else if (msg.kind === "cli_delta" && msg.entryId) {
    snap.busy = true;
    const i = transcript.findIndex((e) => e.id === msg.entryId);
    if (i >= 0) {
      transcript[i] = {
        ...transcript[i],
        text: (transcript[i].text || "") + (msg.delta || ""),
        streaming: true,
        taskId: transcript[i].taskId || msg.taskId,
        issueKey: transcript[i].issueKey || msg.issueKey,
      };
    } else {
      transcript.push({
        id: msg.entryId,
        kind: msg.field === "thinking" ? "thinking" : "assistant",
        text: msg.delta || "",
        streaming: true,
        taskId: msg.taskId,
        issueKey: msg.issueKey,
        timestamp: msg.timestamp || new Date().toISOString(),
      });
    }
  } else if (msg.kind === "cli_status") {
    if (typeof msg.busy === "boolean") snap.busy = msg.busy;
    if (typeof msg.queuedCount === "number") snap.queuedCount = msg.queuedCount;
  } else if (msg.kind === "cli_approval_prompt") {
    snap.pendingPrompt = msg.approval;
  } else if (msg.kind === "cli_approval_resolved") {
    snap.pendingPrompt = undefined;
  } else if (msg.kind === "cli_agent_run" && msg.agentRun) {
    const runs: AgentRun[] = [...(snap.agentRuns || [])];
    const i = runs.findIndex((run) => run.id === msg.agentRun.id);
    if (i >= 0) runs[i] = msg.agentRun;
    else runs.unshift(msg.agentRun);
    snap.agentRuns = runs;
  }
  snaps[idx] = snap;
  return { ...prev, cliSnapshots: snaps };
}

const CLI_EVENTS = new Set([
  "cli_delta",
  "cli_entry_upsert",
  "cli_status",
  "cli_approval_prompt",
  "cli_approval_resolved",
  "cli_agent_run",
]);

function useDebounced<V>(value: V, ms: number): V {
  const [v, setV] = useState(value);
  useEffect(() => {
    const id = window.setTimeout(() => setV(value), ms);
    return () => window.clearTimeout(id);
  }, [value, ms]);
  return v;
}

function useWorkspaceState() {
  const toast = useToast();
  const [lang, setLangState] = useState<Lang>(loadLang);
  const setLang = useCallback((next: Lang) => {
    setLangState(next);
    persistLang(next);
  }, []);
  const t = useCallback<T>((zh, en) => (lang === "zh" ? zh : en), [lang]);

  // Auth
  const [booted, setBooted] = useState(false);
  const [locked, setLocked] = useState(false);
  const [passwordSupported, setPasswordSupported] = useState(false);
  const [bootError, setBootError] = useState("");

  // Board
  const [board, setBoard] = useState<BoardResponse | null>(null);
  const [boardError, setBoardError] = useState("");
  const [wsLive, setWsLive] = useState(false);
  const [search, setSearch] = useState("");
  const query = useDebounced(search.trim(), 250);
  const [updateStatus, setUpdateStatus] = useState<UpdateStatus | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [updating, setUpdating] = useState(false);
  const [updateProgress, setUpdateProgress] = useState<UpdateProgressEvent | null>(null);
  const [dismissedUpdate, setDismissedUpdate] = useState<string>(() => {
    try {
      return localStorage.getItem("pwnterm_update_dismissed") || "";
    } catch {
      return "";
    }
  });

  // Runtime + issue selection
  const [selectedRuntimeId, setSelectedRuntimeId] = useState("");
  const [pinnedRuntimeIds, setPinnedRuntimeIds] = useState<string[]>([]);
  const [activeIssueKey, setActiveIssueKey] = useState("");
  const [issueDetail, setIssueDetail] = useState<TaskDetailResponse | null>(null);
  const [issueError, setIssueError] = useState("");
  const [artifactSlices, setArtifactSlices] = useState<Record<string, string>>({});

  const activeIssueRef = useRef("");
  activeIssueRef.current = activeIssueKey;

  const handleError = useCallback(
    (e: unknown) => {
      if (e instanceof AuthError) {
        setLocked(true);
        return;
      }
      toast.error((e as Error)?.message || "Request failed");
    },
    [toast]
  );

  const loadUpdateStatus = useCallback(async () => {
    try {
      const status = await apiFetch<UpdateStatus>("/api/v1/update");
      setUpdateStatus(status);
    } catch {
      // Update detection is optional and must never block the workspace.
    }
  }, []);

  const checkForUpdates = useCallback(async () => {
    if (checkingUpdate || updating) return;
    setCheckingUpdate(true);
    try {
      const status = await apiFetch<UpdateStatus>("/api/v1/update?force=1");
      setUpdateStatus(status);
      if (status.disabled) {
        toast.info(t("已通过环境变量禁用更新检查", "Update checks are disabled by environment settings"));
        return;
      }
      if (status.error) {
        toast.error(status.error);
        return;
      }
      if (status.updateAvailable && status.latestVersion) {
        try {
          localStorage.removeItem("pwnterm_update_dismissed");
        } catch {
          // ignore storage failures
        }
        setDismissedUpdate("");
        const zhHint =
          status.updateEnabled !== false
            ? "，可点击顶部「一键更新」立即升级"
            : "，可点击顶部版本标签查看发布页";
        toast.success(
          t(
            `发现新版本 v${status.latestVersion}（当前 v${status.currentVersion || "—"}）${zhHint}`,
            `New version v${status.latestVersion} available (current v${status.currentVersion || "—"})`
          )
        );
        return;
      }
      toast.success(
        t(
          `当前已是最新版本 (v${status.currentVersion || "—"})`,
          `Already up to date (v${status.currentVersion || "—"})`
        )
      );
    } catch (e) {
      handleError(e);
    } finally {
      setCheckingUpdate(false);
    }
  }, [checkingUpdate, updating, toast, t, handleError]);

  const applySystemUpdate = useCallback(async () => {
    if (updating) return;
    setUpdating(true);
    const targetVer = updateStatus?.latestVersion || "";
    setUpdateProgress({
      stage: "checking",
      version: targetVer,
      message: t("正在下载并校验更新…", "Downloading and verifying update…"),
    });
    try {
      let prevInstanceId = "";
      try {
        const health = await apiFetch<{ instanceId?: string }>("/api/v1/health");
        prevInstanceId = health?.instanceId || "";
      } catch {
        // ignore pre-check error
      }

      const res = await apiFetch<UpdateApplyResponse>("/api/v1/update/apply", {
        method: "POST",
        body: "{}",
      });
      const verLabel = res.version || targetVer;
      if (res.restarting || res.mode === "restart") {
        const baselineId = res.previousInstanceId || prevInstanceId;
        setUpdateProgress({
          stage: "restarting",
          version: verLabel,
          message: t(`正在自动重启并切换至 v${verLabel}…`, `Automatically restarting into v${verLabel}…`),
        });
        const deadline = Date.now() + 25_000;
        while (Date.now() < deadline) {
          await new Promise((r) => window.setTimeout(r, 850));
          try {
            const hRes = await fetch(getApiBase() + "/api/v1/health", { cache: "no-store" });
            if (hRes.ok) {
              const hBody = (await hRes.json()) as { instanceId?: string; version?: string };
              if (
                (baselineId && hBody.instanceId && hBody.instanceId !== baselineId) ||
                (!baselineId && verLabel && hBody.version === verLabel)
              ) {
                window.location.reload();
                return;
              }
            }
          } catch {
            // Expected briefly while listener restarts.
          }
        }
        window.location.reload();
        return;
      }

      // stage-only mode (embedded inside active CLI TUI): Web UI bundle was already hot-swapped!
      toast.success(
        t(
          `已更新至 v${verLabel}，正在刷新新版 Web 工作台（终端 CLI 下次启动即生效）`,
          `Updated to v${verLabel}; reloading Web UI (CLI takes effect on next launch)`
        )
      );
      window.setTimeout(() => window.location.reload(), 650);
    } catch (e) {
      setUpdating(false);
      setUpdateProgress(null);
      handleError(e);
    }
  }, [updating, updateStatus, t, toast, handleError]);
  const dismissUpdate = useCallback(() => {
    if (!updateStatus?.latestVersion) return;
    try {
      localStorage.setItem("pwnterm_update_dismissed", updateStatus.latestVersion);
    } catch {
      // ignore storage failures (private mode)
    }
    setDismissedUpdate(updateStatus.latestVersion);
  }, [updateStatus]);

  const loadBoard = useCallback(async () => {
    try {
      const data = normalizeBoard(await apiFetch<BoardResponse>("/api/v1/board"));
      setBoard(data);
      setBoardError("");
      setLocked(false);
      setSelectedRuntimeId((cur) => cur || data.cliSnapshots?.[0]?.runtimeId || "");
    } catch (e) {
      if (e instanceof AuthError) setLocked(true);
      else setBoardError((e as Error).message || "Request failed");
    }
  }, []);

  const loadIssueDetail = useCallback(async (keyOrId: string) => {
    if (!keyOrId) return;
    try {
      const d = normalizeDetail(await apiFetch<TaskDetailResponse>(`/api/v1/tasks/${encodeURIComponent(keyOrId)}`));
      if (activeIssueRef.current === keyOrId) {
        setIssueDetail(d);
        setIssueError("");
      }
    } catch (e) {
      if (e instanceof AuthError) setLocked(true);
      else setIssueError((e as Error).message || "Request failed");
    }
  }, []);

  const refreshAll = useCallback(async () => {
    await loadBoard();
    if (activeIssueRef.current) await loadIssueDetail(activeIssueRef.current);
  }, [loadBoard, loadIssueDetail]);

  // Manual refresh also re-fetches whichever list view is open.
  const [listNonce, setListNonce] = useState(0);
  const refreshEverything = useCallback(() => {
    setListNonce((n) => n + 1);
    void loadUpdateStatus();
    return refreshAll();
  }, [refreshAll, loadUpdateStatus]);

  // Boot: clean stale transient API base, hash-token exchange, auth status, first board load.
  useEffect(() => {
    (async () => {
      resetTransientApiBaseIfSameOrigin();
      await exchangeHashTokenIfPresent().catch(() => false);
      try {
        const st = await apiFetch<AuthStatus>("/api/v1/auth/status");
        setPasswordSupported(!!st.passwordLogin);
        if (!st.authenticated && st.tokenRequired) setLocked(true);
        else {
          await loadBoard();
          void loadUpdateStatus();
        }
      } catch (e) {
        setLocked(true);
        if (!(e instanceof AuthError)) setBootError((e as Error).message);
      } finally {
        setBooted(true);
      }
    })();
  }, [loadBoard, loadUpdateStatus]);

  useEffect(() => {
    if (!locked && activeIssueKey) void loadIssueDetail(activeIssueKey);
  }, [activeIssueKey, locked, loadIssueDetail]);

  // Live stream: CLI deltas patch in place, anything else triggers a refresh.
  useEffect(() => {
    if (locked || !booted) return;
    const base = getApiBase();
    const wsUrl = base
      ? base.replace(/^http/i, "ws") + "/api/v1/ws"
      : (window.location.protocol === "https:" ? "wss://" : "ws://") + window.location.host + "/api/v1/ws";
    let closed = false;
    let sock: WebSocket | null = null;
    let retry: number | undefined;
    const connect = () => {
      if (closed) return;
      sock = new WebSocket(wsUrl);
      sock.onopen = () => setWsLive(true);
      sock.onclose = () => {
        setWsLive(false);
        if (!closed) retry = window.setTimeout(connect, 2200);
      };
      sock.onmessage = (ev) => {
        try {
          const msg = JSON.parse(ev.data);
          if (CLI_EVENTS.has(msg.kind)) {
            setBoard((prev) => (prev ? applyCliEvent(prev, msg) : prev));
            return;
          }
          if (msg.kind === "update_status" && msg.update) {
            setUpdateStatus(msg.update as UpdateStatus);
            return;
          }
          if (msg.kind === "update_progress") {
            setUpdateProgress(msg as UpdateProgressEvent);
            return;
          }
          if (msg.kind === "ui_bundle_ready") {
            // If an async initial bundle fetch finished while showing fallback or older assets, reload once when idle.
            return;
          }
          setListNonce((n) => n + 1);
          void refreshAll();
        } catch {
          // ignore malformed frames
        }
      };
    };
    connect();
    return () => {
      closed = true;
      if (retry) window.clearTimeout(retry);
      sock?.close();
    };
  }, [locked, booted, refreshAll]);

  const taskMap = useMemo(() => {
    const m = new Map<string, Task>();
    for (const tk of board?.tasks || []) {
      m.set(tk.id, tk);
      if (tk.issueKey) m.set(tk.issueKey, tk);
    }
    return m;
  }, [board]);

  const runtimeMap = useMemo(() => {
    const m = new Map<string, RuntimeNode>();
    for (const rt of board?.runtimes || []) {
      m.set(rt.id, rt);
      if (rt.name) m.set(rt.name, rt);
    }
    return m;
  }, [board]);

  const resolveNodeLabel = useCallback(
    (ref?: string) => {
      const clean = (ref || "").trim().replace(/^@/, "");
      if (!clean) return "";
      const rt = runtimeMap.get(clean);
      return rt?.name || clean.replace(/^rt_/, "");
    },
    [runtimeMap]
  );

  const togglePinRuntime = useCallback((runtimeId: string) => {
    const id = runtimeId.trim();
    if (!id) return;
    setPinnedRuntimeIds((prev) => {
      if (prev.includes(id)) return prev.filter((x) => x !== id);
      const next = [...prev, id];
      return next.length > 3 ? next.slice(next.length - 3) : next;
    });
  }, []);

  const activeSnap = useMemo<CLISnapshot | undefined>(() => {
    const snaps = board?.cliSnapshots || [];
    return snaps.find((s) => s.runtimeId === selectedRuntimeId) || snaps[0];
  }, [board, selectedRuntimeId]);

  const allAgentRuns = useMemo<AgentRun[]>(
    () =>
      (board?.cliSnapshots || []).flatMap((snap) =>
        (snap.agentRuns || []).map((run) => ({ ...run, runtimeId: run.runtimeId || snap.runtimeId }))
      ),
    [board]
  );

  const openIssue = useCallback((key: string) => {
    setIssueDetail((d) => (d && issueRef(d.task) === key ? d : null));
    setIssueError("");
    setActiveIssueKey(key);
  }, []);
  const closeIssue = useCallback(() => {
    setActiveIssueKey("");
    setIssueDetail(null);
  }, []);

  /** Run a mutation; surface errors as a toast. Returns true on success. */
  const act = useCallback(
    async (fn: () => Promise<unknown>, okMsg?: string): Promise<boolean> => {
      try {
        await fn();
        if (okMsg) toast.success(okMsg);
        return true;
      } catch (e) {
        handleError(e);
        return false;
      }
    },
    [handleError, toast]
  );

  const post = (path: string, body: unknown) =>
    apiFetch(path, { method: "POST", body: JSON.stringify(body) });

  /**
   * Run a console/session mutation without toasting. Modal callers show the
   * returned error inline, so a failed switch never looks like a success.
   */
  const attempt = useCallback(async (fn: () => Promise<void>): Promise<string> => {
    try {
      await fn();
      return "";
    } catch (e) {
      if (e instanceof AuthError) {
        setLocked(true);
        return (e as Error).message || "Authentication required";
      }
      return (e as Error)?.message || "Request failed";
    }
  }, []);

  const login = useCallback(
    async (endpoint: string, payload: Record<string, string>): Promise<string> => {
      setSavedHubUrl(endpoint);
      try {
        const res = await fetch(getApiBase() + "/api/v1/auth/login", {
          method: "POST",
          credentials: "include",
          headers: { "Content-Type": "application/json", "X-PwnTerm-UI": "1" },
          body: JSON.stringify(payload),
        });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) return body.error || t("鉴权失败", "Authentication failed");
        if (typeof body.csrfToken === "string" && body.csrfToken) {
          setCsrfToken(body.csrfToken);
        }
        setLocked(false);
        setBootError("");
        await loadBoard();
        void loadUpdateStatus();
        return "";
      } catch (err) {
        return (err as Error).message;
      }
    },
    [loadBoard, loadUpdateStatus, t]
  );

  const logout = useCallback(async () => {
    await apiFetch("/api/v1/auth/logout", { method: "POST", body: "{}" }).catch(() => {});
    setCsrfToken("");
    setLocked(true);
    setUpdateStatus(null);
    closeIssue();
  }, [closeIssue]);

  const moveIssue = useCallback(
    (key: string, col: BoardColumn) =>
      act(async () => {
        // Optimistic: move the card now, reconcile with the server after.
        setBoard((prev) =>
          prev
            ? { ...prev, tasks: prev.tasks.map((tk) => (issueRef(tk) === key ? { ...tk, boardStatus: col } : tk)) }
            : prev
        );
        try {
          await apiFetch(`/api/v1/tasks/${encodeURIComponent(key)}`, {
            method: "PATCH",
            body: JSON.stringify({ boardStatus: col }),
          });
        } finally {
          await refreshAll();
        }
      }),
    [act, refreshAll]
  );

  const createIssue = useCallback(
    (input: NewIssueInput) =>
      act(async () => {
        const created = await apiFetch<Task>("/api/v1/tasks", { method: "POST", body: JSON.stringify(input) });
        await loadBoard();
        openIssue(issueRef(created));
      }, t("已创建", "Issue created")),
    [act, loadBoard, openIssue, t]
  );

  const postComment = useCallback(
    (task: Task, body: string, steer: boolean) =>
      act(async () => {
        await post(`/api/v1/tasks/${encodeURIComponent(issueRef(task))}/comments`, {
          body,
          steer,
          runtimeId: selectedRuntimeId,
        });
        await refreshAll();
      }),
    [act, refreshAll, selectedRuntimeId]
  );

  const addSubTask = useCallback(
    (parent: Task, title: string) =>
      act(async () => {
        await post("/api/v1/tasks", {
          name: title,
          goal: title,
          scope: parent.scope,
          parentId: parent.id,
          boardStatus: "todo",
        });
        await refreshAll();
      }),
    [act, refreshAll]
  );

  /**
   * Dispatch a task run on an explicit runtime. Returns the daemon's runId
   * when the endpoint provides one; callers must not invent a run id.
   */
  const runIssueOnCLI = useCallback(
    async (key: string, runtimeId?: string): Promise<{ ok: boolean; error: string; runId: string }> => {
      let runId = "";
      const error = await attempt(async () => {
        const res = await apiFetch<{ runId?: string; run?: { id?: string } }>(
          `/api/v1/tasks/${encodeURIComponent(key)}/run-cli`,
          { method: "POST", body: JSON.stringify({ runtimeId: runtimeId || selectedRuntimeId }) }
        );
        runId = (res?.runId || res?.run?.id || "").trim();
        await refreshAll();
      });
      return { ok: !error, error, runId };
    },
    [attempt, refreshAll, selectedRuntimeId]
  );

  const sendCLIPromptTo = useCallback(
    (runtimeId: string, prompt: string, taskId: string, conversationId?: string) => {
      const payload: Record<string, unknown> = { runtimeId: runtimeId || selectedRuntimeId, taskId, prompt };
      if (conversationId) payload.conversationId = conversationId;
      return act(() => post("/api/v1/cli/prompt", payload));
    },
    [act, selectedRuntimeId]
  );

  const sendCLIPrompt = useCallback(
    (prompt: string, taskId: string, conversationId?: string) =>
      sendCLIPromptTo(selectedRuntimeId, prompt, taskId, conversationId),
    [sendCLIPromptTo, selectedRuntimeId]
  );

  /** Switch the active conversation for the selected runtime. */
  const switchConversation = useCallback(
    async (conversationId: string, runtimeId?: string): Promise<{ ok: boolean; error: string }> => {
      const error = await attempt(async () => {
        await post("/api/v1/cli/conversation", {
          conversationId,
          runtimeId: runtimeId || selectedRuntimeId,
        });
        await refreshAll();
      });
      return { ok: !error, error };
    },
    [attempt, refreshAll, selectedRuntimeId]
  );

  /** Create a durable conversation (optionally bound to an engagement). */
  const createConversation = useCallback(
    async (input: { title?: string; taskId?: string; runtimeId?: string }): Promise<{
      ok: boolean;
      error: string;
      conversation?: Conversation;
    }> => {
      let conversation: Conversation | undefined;
      const error = await attempt(async () => {
        const res = await apiFetch<Conversation>("/api/v1/conversations", {
          method: "POST",
          body: JSON.stringify({
            ...(input.title?.trim() ? { title: input.title.trim() } : {}),
            ...(input.taskId ? { taskId: input.taskId } : {}),
            runtimeId: input.runtimeId || selectedRuntimeId,
          }),
        });
        if (!res || !res.id) throw new Error("conversation response is missing an id");
        conversation = res;
        await refreshAll();
      });
      return error ? { ok: false, error } : { ok: true, error: "", conversation };
    },
    [attempt, refreshAll, selectedRuntimeId]
  );

  const renameConversation = useCallback(
    async (conversationId: string, title: string): Promise<{ ok: boolean; error: string; conversation?: Conversation }> => {
      let conversation: Conversation | undefined;
      const error = await attempt(async () => {
        const res = await apiFetch<Conversation>(`/api/v1/conversations/${encodeURIComponent(conversationId)}`, {
          method: "PATCH",
          body: JSON.stringify({ title }),
        });
        conversation = res;
        await refreshAll();
      });
      return error ? { ok: false, error } : { ok: true, error: "", conversation };
    },
    [attempt, refreshAll]
  );

  /**
   * Switch the console to a different engagement: open that engagement's
   * latest conversation, or create a fresh bound one when none exists. The
   * previous conversation is never deleted and remains in run history.
   */
  const switchEngagement = useCallback(
    async (task: Task, runtimeIdOverride?: string): Promise<{ ok: boolean; error: string; conversation?: Conversation }> => {
      let conversation: Conversation | undefined;
      const error = await attempt(async () => {
        const runtimeId = runtimeIdOverride || selectedRuntimeId;
        const list = await apiFetch<{ items?: Conversation[] }>(
          `/api/v1/conversations?task_id=${encodeURIComponent(task.id)}&limit=20`
        );
        let target = pickConversationForTask(list?.items || []);
        if (!target) {
          target = await apiFetch<Conversation>("/api/v1/conversations", {
            method: "POST",
            body: JSON.stringify({
              title: taskLabel(task),
              taskId: task.id,
              runtimeId,
            }),
          });
        }
        if (!target || !target.id) throw new Error("conversation response is missing an id");
        conversation = target;
        await post("/api/v1/cli/conversation", { conversationId: target.id, runtimeId });
        await refreshAll();
      });
      return error ? { ok: false, error } : { ok: true, error: "", conversation };
    },
    [attempt, refreshAll, selectedRuntimeId]
  );

  const interruptRuntime = useCallback(
    (runtimeId: string) => act(() => post("/api/v1/cli/interrupt", { runtimeId: runtimeId || selectedRuntimeId })),
    [act, selectedRuntimeId]
  );

  const interruptCLI = useCallback(
    () => interruptRuntime(selectedRuntimeId),
    [interruptRuntime, selectedRuntimeId]
  );

  const approveRuntime = useCallback(
    (runtimeId: string, promptId: string, choice: "y" | "a" | "n", modifiedInput?: string) =>
      act(() =>
        post("/api/v1/cli/approve", {
          runtimeId: runtimeId || selectedRuntimeId,
          promptId,
          choice,
          ...(modifiedInput !== undefined ? { modifiedInput } : {}),
        })
      ),
    [act, selectedRuntimeId]
  );

  const approveCLI = useCallback(
    (promptId: string, choice: "y" | "a" | "n", modifiedInput?: string) =>
      approveRuntime(selectedRuntimeId, promptId, choice, modifiedInput),
    [approveRuntime, selectedRuntimeId]
  );

  const enrollSSHNode = useCallback(
    async (input: SSHNodeEnrollInput): Promise<RuntimeNode | null> => {
      let created: RuntimeNode | null = null;
      await act(async () => {
        const res = await apiFetch<{ node?: RuntimeNode } & RuntimeNode>("/api/v1/fleet/nodes", {
          method: "POST",
          body: JSON.stringify({ action: "add_ssh", ...input }),
        });
        created = res.node || (res.id ? res : null);
        await refreshEverything();
      }, t("SSH 机器已接入", "SSH machine connected"));
      return created;
    },
    [act, refreshEverything, t]
  );

  const setNodeDefaultRelay = useCallback(
    (nodeId: string, viaId: string) =>
      act(
        async () => {
          await post(`/api/v1/fleet/nodes/${encodeURIComponent(nodeId)}/relay`, { defaultVia: viaId });
          await refreshEverything();
        },
        viaId ? t("已设置默认跳板", "Default relay updated") : t("已切换为直连", "Cleared default relay")
      ),
    [act, refreshEverything, t]
  );

  const setNodeRole = useCallback(
    (nodeId: string, role: string) =>
      act(async () => {
        await post(`/api/v1/fleet/nodes/${encodeURIComponent(nodeId)}/role`, { role });
        await refreshEverything();
      }, t("角色已更新", "Node role updated")),
    [act, refreshEverything, t]
  );

  const removeFleetNode = useCallback(
    (nodeId: string) =>
      act(async () => {
        await apiFetch(`/api/v1/fleet/nodes/${encodeURIComponent(nodeId)}`, { method: "DELETE" });
        setPinnedRuntimeIds((prev) => prev.filter((x) => x !== nodeId));
        await refreshEverything();
      }, t("节点已断开并吊销凭证", "Node disconnected & token revoked")),
    [act, refreshEverything, t]
  );

  const decideApproval = useCallback(
    (apv: Approval, decision: "approved" | "denied", modifiedInput?: string) =>
      act(async () => {
        await post(`/api/v1/approvals/${encodeURIComponent(apv.id)}/decide`, {
          decision,
          by: "web-operator",
          ...(modifiedInput !== undefined ? { modifiedInput } : {}),
        });
        await refreshAll();
      }),
    [act, refreshAll]
  );

  const loadArtifactSlice = useCallback(
    (artId: string) =>
      act(async () => {
        const res = await apiFetch<{ content: string }>(
          `/api/v1/artifacts/${encodeURIComponent(artId)}/slice?max_bytes=16384`
        );
        setArtifactSlices((prev) => ({ ...prev, [artId]: res.content }));
      }),
    [act]
  );

  return {
    lang,
    setLang,
    t,
    booted,
    locked,
    passwordSupported,
    bootError,
    login,
    logout,
    board,
    boardError,
    loadBoard,
    refreshAll,
    refreshEverything,
    listNonce,
    wsLive,
    updateStatus,
    checkingUpdate,
    updating,
    updateProgress,
    checkForUpdates,
    applySystemUpdate,
    dismissedUpdate,
    dismissUpdate,
    loadUpdateStatus,
    search,
    setSearch,
    query,
    taskMap,
    runtimeMap,
    resolveNodeLabel,
    selectedRuntimeId,
    setSelectedRuntimeId,
    pinnedRuntimeIds,
    togglePinRuntime,
    activeSnap,
    allAgentRuns,
    activeIssueKey,
    issueDetail,
    issueError,
    openIssue,
    closeIssue,
    artifactSlices,
    loadArtifactSlice,
    act,
    handleError,
    moveIssue,
    createIssue,
    postComment,
    addSubTask,
    runIssueOnCLI,
    sendCLIPrompt,
    sendCLIPromptTo,
    switchConversation,
    createConversation,
    renameConversation,
    switchEngagement,
    interruptCLI,
    interruptRuntime,
    approveCLI,
    approveRuntime,
    enrollSSHNode,
    setNodeDefaultRelay,
    setNodeRole,
    removeFleetNode,
    decideApproval,
  };
}

export type Workspace = ReturnType<typeof useWorkspaceState>;

const Ctx = createContext<Workspace | null>(null);

export function WorkspaceProvider({ children }: { children: React.ReactNode }) {
  const ws = useWorkspaceState();
  return <Ctx.Provider value={ws}>{children}</Ctx.Provider>;
}

export function useWorkspace(): Workspace {
  const v = useContext(Ctx);
  if (!v) throw new Error("useWorkspace outside WorkspaceProvider");
  return v;
}

/** Fetch a list endpoint for a view; tracks loading and error. */
export function useListQuery<R>(path: string | null, enabled: boolean) {
  const { handleError, listNonce } = useWorkspace();
  const [data, setData] = useState<R | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    if (!enabled || !path) return;
    let cancelled = false;
    setLoading(true);
    apiFetch<R>(path)
      .then((r) => {
        if (cancelled) return;
        setData(normalizeLists(r));
        setError("");
      })
      .catch((e) => {
        if (cancelled) return;
        if (e instanceof AuthError) handleError(e);
        else setError((e as Error).message || "Request failed");
      })
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [path, enabled, nonce, listNonce, handleError]);

  const reload = useCallback(() => setNonce((n) => n + 1), []);
  return { data, loading, error, reload };
}
