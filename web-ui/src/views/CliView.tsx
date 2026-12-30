import { useEffect, useMemo, useRef, useState } from "react";
import type { CLISnapshot, LiveTurnEntry, RuntimeNode, Run } from "../types";
import { cx } from "../lib/format";
import { isStatelessDrone, resolveEngagementBinding, type EngagementBinding } from "../lib/console";
import { patchSearchParams, readConsoleUrl, type ConsoleUrlState } from "../lib/consoleUrl";
import { useListQuery, useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { NodeBadge, normalizeNodeRole, RolePill } from "../components/NodeBadge";
import { EmptyState, ErrorState, Pill, Segmented, Skeleton } from "../components/ui";
import { AgentRunList, agentRunsByRuntime, splitPaneEntries } from "./AgentRuns";
import { ApprovalBanners } from "./ApprovalBanners";
import { ConsoleContextBar } from "./ConsoleContextBar";
import { LiveEntry } from "./LiveEntry";
import { RunHistoryPanel } from "./RunHistoryPanel";
import { RunTag, TranscriptRunGroups } from "./RunGroups";
import { SessionModal } from "./SessionModal";
import { TaskSwitchModal } from "./TaskSwitchModal";

type CliLayoutMode = "single" | "split" | "unified";

/**
 * Prompt box that drives the selected runtime. The engagement and session are
 * chosen in the page-level context bar above, never in the composer itself.
 */
export function CliComposer({
  snap,
  binding,
  autoFocus,
}: {
  snap: CLISnapshot;
  binding: EngagementBinding;
  autoFocus?: boolean;
}) {
  const { t, board, sendCLIPrompt } = useWorkspace();
  const [text, setText] = useState("");
  const [viaRef, setViaRef] = useState("");
  const [mentionIdx, setMentionIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const busy = !!snap.busy;

  const onlineNodes = useMemo(
    () => (board?.runtimes || []).filter((r) => r.status !== "offline"),
    [board]
  );

  // Detect trailing `@partial` token before cursor or end of text for instant @node autocomplete.
  const mentionMatch = useMemo(() => {
    const m = /(?:^|\s)@([A-Za-z0-9_.-]*)$/.exec(text);
    if (!m || onlineNodes.length === 0) return null;
    const q = m[1].toLowerCase();
    const candidates = onlineNodes.filter(
      (n) =>
        n.name.toLowerCase().includes(q) ||
        n.id.toLowerCase().includes(q) ||
        normalizeNodeRole(n.role).includes(q)
    );
    return candidates.length > 0 ? { prefixLen: m[1].length + 1, candidates: candidates.slice(0, 6) } : null;
  }, [text, onlineNodes]);

  useEffect(() => {
    setMentionIdx(0);
  }, [mentionMatch?.candidates.length]);

  const applyMention = (node: RuntimeNode) => {
    if (!mentionMatch) return;
    const base = text.slice(0, text.length - mentionMatch.prefixLen);
    setText(`${base}@${node.name} `);
    inputRef.current?.focus();
  };

  const send = async () => {
    const v = text.trim();
    if (!v) return;
    const finalPrompt = viaRef ? `[via @${viaRef}] ${v}` : v;
    setText("");
    // Keep passing taskId; conversationId guards against a stale active session.
    const ok = await sendCLIPrompt(finalPrompt, binding.taskId, snap.conversationId);
    if (!ok) setText(v);
  };

  const placeholder = binding.bound
    ? busy
      ? t(
          `运行中 — 给 ${binding.issueKey} 追加或转向（输入 @ 点名节点）…`,
          `Running — queue or steer ${binding.issueKey} (type @ to target a runtime)…`
        )
      : t(`给 ${binding.issueKey} 发指令（输入 @ 点名节点）…`, `Instruct ${binding.issueKey} (type @ to target a runtime)…`)
    : busy
      ? t("运行中，回车追加或转向（支持 @节点）…", "Running — Enter to queue or steer (@node supported)…")
      : onlineNodes.length > 1
        ? t(
            "用自然语言指挥运行节点（输入 @ 点名节点，如 @recon-vps）…",
            "Command your runtimes (type @ to mention a node, e.g. @recon-vps)…"
          )
        : t("用自然语言指挥控制台…", "Tell the console what to do…");

  return (
    <form
      className="composer"
      onSubmit={(e) => {
        e.preventDefault();
        void send();
      }}
    >
      {mentionMatch && (
        <div className="mention-menu" role="listbox" aria-label={t("选择运行节点", "Select runtime")}>
          {mentionMatch.candidates.map((n, idx) => (
            <button
              type="button"
              key={n.id}
              role="option"
              aria-selected={idx === mentionIdx}
              className={cx("mention-item", idx === mentionIdx && "active")}
              onMouseDown={(e) => {
                e.preventDefault();
                applyMention(n);
              }}
            >
              <span className="mono strong">@{n.name}</span>
              <RolePill role={n.role} small />
              {n.egressIp && <span className="mono faint small">{n.egressIp}</span>}
              {(n.internalCidrs || [])[0] && <span className="mono faint small">{(n.internalCidrs || [])[0]}</span>}
            </button>
          ))}
        </div>
      )}

      {onlineNodes.length > 1 && (
        <select
          className="select composer-via hide-sm"
          value={viaRef}
          onChange={(e) => setViaRef(e.target.value)}
          aria-label={t("借道跳板", "Relay via")}
          title={t("可选：指定本次指令默认借道的跳板节点", "Optional: route outbound probes via a relay node")}
        >
          <option value="">{t("直出 / 自动路由", "Auto route")}</option>
          {onlineNodes.map((n) => (
            <option key={n.id} value={n.name}>
              via @{n.name}
            </option>
          ))}
        </select>
      )}

      <input
        ref={inputRef}
        className="input composer-input"
        value={text}
        onChange={(e) => setText(e.target.value)}
        onKeyDown={(e) => {
          if (!mentionMatch) return;
          if (e.key === "ArrowDown") {
            e.preventDefault();
            setMentionIdx((i) => (i + 1) % mentionMatch.candidates.length);
          } else if (e.key === "ArrowUp") {
            e.preventDefault();
            setMentionIdx((i) => (i - 1 + mentionMatch.candidates.length) % mentionMatch.candidates.length);
          } else if (e.key === "Tab" || (e.key === "Enter" && mentionMatch.candidates[mentionIdx])) {
            if (e.key === "Tab") {
              e.preventDefault();
              applyMention(mentionMatch.candidates[mentionIdx]);
            }
          }
        }}
        autoFocus={autoFocus}
        aria-label={t("运行控制台指令", "Run console instruction")}
        placeholder={placeholder}
      />
      <button type="submit" className="btn btn-primary" disabled={!text.trim()}>
        <Icon name="send" size={14} />
        <span className="hide-sm">{busy ? t("追加", "Queue") : t("发送", "Send")}</span>
      </button>
    </form>
  );
}

function LiveStreamPane({
  snap,
  entries,
  role,
  pinned,
  onTogglePin,
  onSelect,
  onInterrupt,
  openIssue,
}: {
  snap: CLISnapshot;
  entries: LiveTurnEntry[];
  role?: string;
  pinned: boolean;
  onTogglePin: () => void;
  onSelect: () => void;
  onInterrupt: () => void;
  openIssue: (k: string) => void;
}) {
  const { t } = useWorkspace();
  const ref = useRef<HTMLDivElement>(null);
  const stick = useRef(true);
  const lastLen = entries[entries.length - 1]?.text?.length ?? 0;

  useEffect(() => {
    const el = ref.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [entries.length, lastLen]);

  return (
    <section className="cli-split-pane">
      <header className="cli-pane-head">
        <button type="button" className="cli-pane-title mono" onClick={onSelect}>
          @{snap.runtimeName}
        </button>
        <RolePill role={role} small />
        {snap.busy ? <Pill tone="warn">{t("运行中", "Running")}</Pill> : <Pill tone="ok">{t("空闲", "Idle")}</Pill>}
        {snap.activeIssueKey && (
          <button type="button" className="key-link" onClick={() => openIssue(snap.activeIssueKey!)}>
            {snap.activeIssueKey}
          </button>
        )}
        <span className="spacer" />
        {snap.busy && (
          <button type="button" className="btn btn-sm btn-danger" onClick={onInterrupt} aria-label={t("中断", "Interrupt")}>
            <Icon name="stop" size={11} />
          </button>
        )}
        <button
          type="button"
          className={cx("btn btn-sm", pinned && "btn-active")}
          onClick={onTogglePin}
          title={pinned ? t("取消分屏固定", "Unpin pane") : t("固定到分屏", "Pin pane")}
        >
          <Icon name="x" size={11} />
        </button>
      </header>
      <div
        className="cli-stream"
        ref={ref}
        onScroll={(e) => {
          const el = e.currentTarget;
          stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
        }}
      >
        {entries.length === 0 ? (
          <EmptyState compact icon="terminal" title={`@${snap.runtimeName}`} hint={t("等待任务或远程指令执行…", "Waiting for execution…")} />
        ) : (
          <TranscriptRunGroups entries={entries} currentRunId={snap.runId} />
        )}
      </div>
    </section>
  );
}

export function CliView({ onConnect }: { onConnect: () => void }) {
  const {
    t,
    board,
    boardError,
    loadBoard,
    activeSnap,
    runtimeMap,
    selectedRuntimeId,
    setSelectedRuntimeId,
    pinnedRuntimeIds,
    togglePinRuntime,
    openIssue,
    interruptRuntime,
    handleError,
    switchConversation,
    switchEngagement,
  } = useWorkspace();

  const [mode, setMode] = useState<CliLayoutMode>("single");
  const [historyOpen, setHistoryOpen] = useState(false);
  const [historyRunId, setHistoryRunId] = useState("");
  const [sessionsOpen, setSessionsOpen] = useState(false);
  const [sessionsNew, setSessionsNew] = useState(false);
  const [taskSwitchOpen, setTaskSwitchOpen] = useState(false);
  const [urlReady, setUrlReady] = useState(false);
  const initialLink = useRef<ConsoleUrlState>(
    readConsoleUrl(typeof window !== "undefined" ? window.location.search : ""),
  );
  const deepLinkApplied = useRef(false);
  const streamRef = useRef<HTMLDivElement>(null);
  const stick = useRef(true);

  // Merge snapshots with online RuntimeNodes so newly connected nodes can be pinned/inspected immediately even before their first output!
  const allSnaps = useMemo<CLISnapshot[]>(() => {
    if (!board) return [];
    const byId = new Map<string, CLISnapshot>();
    for (const s of board.cliSnapshots || []) {
      byId.set(s.runtimeId, s);
    }
    for (const rt of board.runtimes || []) {
      if (!byId.has(rt.id) && rt.status !== "offline") {
        byId.set(rt.id, {
          runtimeId: rt.id,
          runtimeName: rt.name,
          hostname: rt.hostname,
          osArch: rt.osArch,
          version: rt.version,
          cwd: rt.cwd || "",
          model: rt.model || "",
          busy: rt.status === "busy",
          activeTaskId: rt.activeTaskId,
          transcript: [],
        });
      }
    }
    return Array.from(byId.values());
  }, [board]);

  // Auto-switch to split view when user explicitly pins >= 2 nodes from FleetView.
  useEffect(() => {
    if (pinnedRuntimeIds.length >= 2 && mode === "single") {
      setMode("split");
    }
  }, [pinnedRuntimeIds.length]);

  const currentSnap = useMemo(
    () => allSnaps.find((s) => s.runtimeId === selectedRuntimeId) || activeSnap || allSnaps[0],
    [allSnaps, selectedRuntimeId, activeSnap]
  );

  const splitSnaps = useMemo(() => {
    if (pinnedRuntimeIds.length > 0) {
      const pinned = pinnedRuntimeIds
        .map((id) => allSnaps.find((s) => s.runtimeId === id))
        .filter((s): s is CLISnapshot => !!s);
      if (pinned.length > 0) return pinned;
    }
    return allSnaps.slice(0, 3);
  }, [allSnaps, pinnedRuntimeIds]);

  const runsByRuntime = useMemo(() => agentRunsByRuntime(allSnaps), [allSnaps]);

  const unifiedEntries = useMemo(() => {
    const items: Array<{ runtimeId: string; entry: LiveTurnEntry }> = [];
    for (const s of allSnaps) {
      for (const e of s.transcript || []) {
        if (!e.agentRunId) items.push({ runtimeId: s.runtimeId, entry: e });
      }
    }
    return items.sort((a, b) => Date.parse(a.entry.timestamp || "") - Date.parse(b.entry.timestamp || ""));
  }, [allSnaps]);

  const transcript = currentSnap?.transcript || [];
  const parentTranscript = transcript.filter((entry) => !entry.agentRunId);
  const agentRuns = useMemo(
    () =>
      mode === "single"
        ? currentSnap?.agentRuns || []
        : allSnaps.flatMap((s) => (s.agentRuns || []).map((r) => ({ ...r, runtimeId: r.runtimeId || s.runtimeId }))),
    [mode, currentSnap, allSnaps]
  );
  const lastText = transcript[transcript.length - 1]?.text?.length ?? 0;

  const binding = useMemo(() => resolveEngagementBinding(currentSnap, board?.tasks), [currentSnap, board]);
  const runsPath = binding.bound
    ? `/api/v1/runs?task_id=${encodeURIComponent(binding.taskId || binding.issueKey)}&limit=30`
    : "/api/v1/runs?limit=30";
  const runsQuery = useListQuery<{ items: Run[] }>(currentSnap ? runsPath : null, !!currentSnap);
  const runs = runsQuery.data?.items || [];

  const currentRuntime = currentSnap ? runtimeMap.get(currentSnap.runtimeId) : undefined;
  const currentIsStateless = currentRuntime
    ? isStatelessDrone(currentRuntime)
    : !!currentSnap && !/^local/i.test(currentSnap.runtimeId) && !(currentSnap.model || "").trim();

  const runtimeOptionSuffix = (snap: CLISnapshot) => {
    const rt = runtimeMap.get(snap.runtimeId);
    const stateless = rt
      ? isStatelessDrone(rt)
      : !/^local/i.test(snap.runtimeId) && !(snap.model || "").trim();
    return stateless ? ` · ${t("由本机代执行", "via local")}` : "";
  };

  const openHistory = (runId = "") => {
    setHistoryRunId(runId);
    setHistoryOpen(true);
  };
  const openSessions = (startNew = false) => {
    setSessionsNew(startNew);
    setSessionsOpen(true);
  };

  // Deep links: `?view=cli&runtime=&task=&session=&run=` restore the console state once.
  useEffect(() => {
    if (!board || !currentSnap || deepLinkApplied.current) return;
    deepLinkApplied.current = true;
    const link = initialLink.current;
    const linkedRuntime = link.runtime
      ? allSnaps.find((s) => s.runtimeId === link.runtime)?.runtimeId ||
        (board.runtimes || []).find((r) => r.id === link.runtime || r.name === link.runtime)?.id ||
        ""
      : "";
    const runtimeId = linkedRuntime || currentSnap.runtimeId;
    if (linkedRuntime && linkedRuntime !== currentSnap.runtimeId) setSelectedRuntimeId(linkedRuntime);
    if (link.run) {
      setHistoryRunId(link.run);
      setHistoryOpen(true);
    }
    const apply = async () => {
      if (link.session && link.session !== currentSnap.conversationId) {
        const res = await switchConversation(link.session, runtimeId);
        if (!res.ok) handleError(new Error(res.error));
      } else if (link.task && link.task !== binding.taskId && link.task !== binding.issueKey) {
        const task = (board.tasks || []).find((tk) => tk.id === link.task || tk.issueKey === link.task);
        if (task) {
          const res = await switchEngagement(task, runtimeId);
          if (!res.ok) handleError(new Error(res.error));
        }
      }
      setUrlReady(true);
    };
    void apply();
  }, [
    board,
    currentSnap,
    allSnaps,
    binding.taskId,
    binding.issueKey,
    handleError,
    setSelectedRuntimeId,
    switchConversation,
    switchEngagement,
  ]);

  // Keep runtime/task/session/run in the URL so the console state is shareable.
  useEffect(() => {
    if (!urlReady || !currentSnap || typeof window === "undefined") return;
    const next = patchSearchParams(window.location.search, {
      runtime: currentSnap.runtimeId,
      task: binding.taskId || binding.issueKey,
      session: currentSnap.conversationId || "",
      run: historyOpen ? historyRunId || currentSnap.runId || "" : "",
    });
    if (next !== window.location.search) {
      window.history.replaceState(null, "", window.location.pathname + next + window.location.hash);
    }
  }, [urlReady, currentSnap, binding.taskId, binding.issueKey, historyOpen, historyRunId]);

  // Console params only describe the console view; drop them when leaving it.
  useEffect(() => {
    return () => {
      if (typeof window === "undefined") return;
      const next = patchSearchParams(window.location.search, { runtime: "", task: "", session: "", run: "" });
      window.history.replaceState(null, "", window.location.pathname + next + window.location.hash);
    };
  }, []);

  useEffect(() => {
    const el = streamRef.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [transcript.length, unifiedEntries.length, lastText, currentSnap?.runtimeId, mode]);

  if (!board) {
    return boardError ? (
      <ErrorState title={t("加载失败", "Couldn't load")} message={boardError} onRetry={() => void loadBoard()} retryLabel={t("重试", "Retry")} />
    ) : (
      <div className="pad">
        <Skeleton />
      </div>
    );
  }

  return (
    <div className="cli">
      <ApprovalBanners prompt={currentSnap?.pendingPrompt} approvals={board.pendingApprovals || []} />

      {!currentSnap ? (
        <EmptyState
          icon="terminal"
          title={t("没有连接的运行节点", "No runtimes connected")}
          hint={t(
            "通过 SSH 接入运行节点，或在任意主机运行接入命令；本机控制台会自动出现在这里。",
            "Connect a runtime over SSH or run the pairing command on any host; the local console appears here automatically."
          )}
          action={
            <button className="btn btn-primary" onClick={onConnect}>
              <Icon name="plug" size={14} />
              {t("接入运行节点", "Connect runtime")}
            </button>
          }
        />
      ) : (
        <>
          <div className="cli-head">
            {mode === "single" && allSnaps.length > 1 ? (
              <select
                className="select cli-runtime"
                value={currentSnap.runtimeId}
                onChange={(e) => setSelectedRuntimeId(e.target.value)}
                aria-label={t("运行节点", "Runtime")}
              >
                {allSnaps.map((s) => (
                  <option key={s.runtimeId} value={s.runtimeId}>
                    @{s.runtimeName}
                    {runtimeOptionSuffix(s)}
                  </option>
                ))}
              </select>
            ) : mode === "single" ? (
              <span className="cli-name mono">@{currentSnap.runtimeName}</span>
            ) : (
              <div className="cli-pin-chips">
                {allSnaps.map((s) => {
                  const active = splitSnaps.some((p) => p.runtimeId === s.runtimeId);
                  return (
                    <button
                      type="button"
                      key={s.runtimeId}
                      className={cx("node-chip mono", active && "active")}
                      onClick={() => togglePinRuntime(s.runtimeId)}
                    >
                      @{s.runtimeName}
                    </button>
                  );
                })}
              </div>
            )}

            {mode === "single" && (
              <div className="cli-meta">
                <RolePill role={runtimeMap.get(currentSnap.runtimeId)?.role} small />
                {currentSnap.busy ? <Pill tone="warn">{t("运行中", "Running")}</Pill> : <Pill tone="ok">{t("空闲", "Idle")}</Pill>}
                {currentSnap.model && <Pill mono>{currentSnap.model}</Pill>}
                {currentSnap.proxyStatus && (
                  <Pill tone="ok" className="hide-sm">
                    {currentSnap.proxyStatus}
                  </Pill>
                )}
                {!!currentSnap.queuedCount && (
                  <Pill>
                    {currentSnap.queuedCount} {t("排队", "queued")}
                  </Pill>
                )}
                <span className="cli-host mono hide-sm" title={currentSnap.cwd}>
                  {currentSnap.hostname}
                  {currentSnap.cwd ? ` · ${currentSnap.cwd}` : ""}
                </span>
              </div>
            )}

            <span className="spacer" />

            {allSnaps.length > 1 && (
              <Segmented
                label={t("视图模式", "View mode")}
                value={mode}
                onChange={setMode}
                options={[
                  { key: "single", label: t("单机", "Single") },
                  { key: "split", label: t("多机分屏", "Split") },
                  { key: "unified", label: t("全局流", "Unified") },
                ]}
              />
            )}

            <button
              type="button"
              className="btn btn-sm"
              onClick={() => openHistory()}
              title={t("查看运行历史与 transcript", "View run history and transcripts")}
            >
              <Icon name="list" size={12} />
              <span>{t("运行历史", "Run history")}</span>
            </button>
          </div>

          <ConsoleContextBar
            snap={currentSnap}
            binding={binding}
            runs={runs}
            onOpenHistory={openHistory}
            onOpenSessions={() => openSessions(false)}
            onNewSession={() => openSessions(true)}
            onChangeTask={() => setTaskSwitchOpen(true)}
            onInterrupt={() => void interruptRuntime(currentSnap.runtimeId)}
          />

          {currentIsStateless && (
            <div className="console-note" role="note">
              <Icon name="alert" size={13} />
              <span>
                {t(
                  "该节点无密钥：不提供独立实时流，指令由本机控制台代执行并归档。",
                  "This node has no key: no standalone live stream; the local console executes and archives prompts."
                )}
              </span>
            </div>
          )}

          {agentRuns.length > 0 && <AgentRunList runs={agentRuns.slice(0, 8)} entries={transcript} />}

          {mode === "split" && allSnaps.length > 1 ? (
            <div className={cx("cli-split-grid", `cols-${Math.min(splitSnaps.length, 3)}`)}>
              {splitSnaps.map((snap) => (
                <LiveStreamPane
                  key={snap.runtimeId}
                  snap={snap}
                  entries={splitPaneEntries(snap, allSnaps, runsByRuntime)}
                  role={runtimeMap.get(snap.runtimeId)?.role}
                  pinned={pinnedRuntimeIds.includes(snap.runtimeId)}
                  onTogglePin={() => togglePinRuntime(snap.runtimeId)}
                  onSelect={() => {
                    setSelectedRuntimeId(snap.runtimeId);
                    setMode("single");
                  }}
                  onInterrupt={() => void interruptRuntime(snap.runtimeId)}
                  openIssue={openIssue}
                />
              ))}
            </div>
          ) : mode === "unified" && allSnaps.length > 1 ? (
            <div
              className="cli-stream"
              ref={streamRef}
              onScroll={(e) => {
                const el = e.currentTarget;
                stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
              }}
              aria-live="polite"
            >
              {unifiedEntries.length === 0 ? (
                <EmptyState
                  compact
                  icon="terminal"
                  title={t("运行节点就绪", "Runtimes ready")}
                  hint={t("发送一条指令开始多机协同。", "Send an instruction to coordinate the runtimes.")}
                />
              ) : (
                unifiedEntries.map(({ runtimeId, entry }) => (
                  <div key={`${runtimeId}:${entry.id}`} className="unified-entry-wrap">
                    <div className="unified-entry-node">
                      <NodeBadge runtimeId={runtimeId} compact />
                      <RunTag runId={entry.runId} current={!!entry.runId && entry.runId === currentSnap.runId} />
                    </div>
                    <LiveEntry entry={entry} />
                  </div>
                ))
              )}
            </div>
          ) : (
            <div
              className="cli-stream"
              ref={streamRef}
              onScroll={(e) => {
                const el = e.currentTarget;
                stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
              }}
              aria-live="polite"
            >
              {parentTranscript.length === 0 ? (
                <EmptyState compact icon="terminal" title={t("就绪", "Ready")} hint={t("发送一条指令开始。", "Send an instruction to start.")} />
              ) : (
                <TranscriptRunGroups entries={parentTranscript} currentRunId={currentSnap.runId} />
              )}
            </div>
          )}

          <CliComposer snap={currentSnap} binding={binding} />

          {historyOpen && (
            <RunHistoryPanel
              taskId={binding.taskId}
              taskLabel={binding.label}
              currentRunId={currentSnap.runId}
              initialRunId={historyRunId}
              onSelectRun={(runId) => setHistoryRunId(runId)}
              onClose={() => {
                setHistoryOpen(false);
                setHistoryRunId("");
              }}
            />
          )}
          {sessionsOpen && (
            <SessionModal
              taskId={binding.taskId}
              taskLabel={binding.label}
              currentConversationId={currentSnap.conversationId}
              initialNew={sessionsNew}
              onClose={() => setSessionsOpen(false)}
              onBindTask={() => {
                setSessionsOpen(false);
                setTaskSwitchOpen(true);
              }}
            />
          )}
          {taskSwitchOpen && (
            <TaskSwitchModal
              current={binding}
              currentRunId={currentSnap.runId}
              busy={currentSnap.busy}
              onClose={() => setTaskSwitchOpen(false)}
            />
          )}
        </>
      )}
    </div>
  );
}
