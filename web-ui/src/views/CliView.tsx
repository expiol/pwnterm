import { useEffect, useRef, useState } from "react";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { EmptyState, ErrorState, Pill, Skeleton } from "../components/ui";
import { AgentRunList } from "./AgentRuns";
import { ApprovalBanners } from "./ApprovalBanners";
import { LiveEntry } from "./LiveEntry";

/** Prompt box that drives the selected runtime. `fixedTask` pins it to one issue. */
export function CliComposer({ fixedTask, autoFocus }: { fixedTask?: string; autoFocus?: boolean }) {
  const { t, board, activeSnap, sendCLIPrompt } = useWorkspace();
  const [text, setText] = useState("");
  const [taskRef, setTaskRef] = useState("");
  const busy = !!activeSnap?.busy;

  const send = async () => {
    const v = text.trim();
    if (!v) return;
    setText("");
    const ok = await sendCLIPrompt(v, fixedTask ?? taskRef);
    if (!ok) setText(v);
  };

  return (
    <form
      className="composer"
      onSubmit={(e) => {
        e.preventDefault();
        void send();
      }}
    >
      {fixedTask === undefined && (
        <select className="select composer-task" value={taskRef} onChange={(e) => setTaskRef(e.target.value)} aria-label={t("任务", "Issue")}>
          <option value="">{t("当前任务", "Current issue")}</option>
          {(board?.tasks || []).map((tk) => (
            <option key={tk.id} value={tk.issueKey || tk.id}>
              {tk.issueKey} · {tk.name}
            </option>
          ))}
        </select>
      )}
      <input
        className="input composer-input"
        value={text}
        onChange={(e) => setText(e.target.value)}
        autoFocus={autoFocus}
        aria-label={t("CLI 指令", "Instruction")}
        placeholder={
          fixedTask
            ? t(`给 ${fixedTask} 发指令…`, `Instruct the CLI on ${fixedTask}…`)
            : busy
              ? t("运行中，回车追加或转向…", "Running — Enter to queue or steer…")
              : t("用自然语言指挥 CLI…", "Tell the CLI what to do…")
        }
      />
      <button type="submit" className="btn btn-primary" disabled={!text.trim()}>
        <Icon name="send" size={14} />
        <span className="hide-sm">{busy ? t("追加", "Queue") : t("发送", "Send")}</span>
      </button>
    </form>
  );
}

export function CliView({ onConnect }: { onConnect: () => void }) {
  const { t, board, boardError, loadBoard, activeSnap, setSelectedRuntimeId, openIssue, interruptCLI } = useWorkspace();
  const streamRef = useRef<HTMLDivElement>(null);
  const stick = useRef(true);
  const transcript = activeSnap?.transcript || [];
  const parentTranscript = transcript.filter((entry) => !entry.agentRunId);
  const agentRuns = activeSnap?.agentRuns || [];
  const lastText = transcript[transcript.length - 1]?.text?.length ?? 0;

  useEffect(() => {
    const el = streamRef.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [transcript.length, lastText, activeSnap?.runtimeId]);

  if (!board) {
    return boardError ? (
      <ErrorState title={t("加载失败", "Couldn't load")} message={boardError} onRetry={() => void loadBoard()} retryLabel={t("重试", "Retry")} />
    ) : (
      <div className="pad">
        <Skeleton />
      </div>
    );
  }

  const snaps = board.cliSnapshots || [];

  return (
    <div className="cli">
      <ApprovalBanners prompt={activeSnap?.pendingPrompt} approvals={board.pendingApprovals || []} />

      {!activeSnap ? (
        <EmptyState
          icon="terminal"
          title={t("没有连接的 CLI", "No CLI connected")}
          hint={t("在任意机器上的 pwnterm 里运行接入命令。", "Run the connect command inside pwnterm on any machine.")}
          action={
            <button className="btn btn-primary" onClick={onConnect}>
              <Icon name="plug" size={14} />
              {t("接入 CLI", "Connect CLI")}
            </button>
          }
        />
      ) : (
        <>
          <div className="cli-head">
            {snaps.length > 1 ? (
              <select
                className="select cli-runtime"
                value={activeSnap.runtimeId}
                onChange={(e) => setSelectedRuntimeId(e.target.value)}
                aria-label={t("CLI 节点", "Runtime")}
              >
                {snaps.map((s) => (
                  <option key={s.runtimeId} value={s.runtimeId}>
                    {s.runtimeName}
                  </option>
                ))}
              </select>
            ) : (
              <span className="cli-name mono">{activeSnap.runtimeName}</span>
            )}
            <div className="cli-meta">
              {activeSnap.busy ? <Pill tone="warn">{t("运行中", "Running")}</Pill> : <Pill tone="ok">{t("空闲", "Idle")}</Pill>}
              {activeSnap.model && <Pill mono>{activeSnap.model}</Pill>}
              {activeSnap.activeIssueKey && (
                <button className="key-link" onClick={() => openIssue(activeSnap.activeIssueKey!)}>
                  {activeSnap.activeIssueKey}
                </button>
              )}
              {activeSnap.proxyStatus && (
                <Pill tone="ok" className="hide-sm">
                  {activeSnap.proxyStatus}
                </Pill>
              )}
              {!!activeSnap.queuedCount && <Pill>{activeSnap.queuedCount} {t("排队", "queued")}</Pill>}
              <span className="cli-host mono hide-sm" title={activeSnap.cwd}>
                {activeSnap.hostname} · {activeSnap.cwd}
              </span>
            </div>
            {activeSnap.busy && (
              <button className="btn btn-sm btn-danger" onClick={() => void interruptCLI()}>
                <Icon name="stop" size={12} />
                {t("中断", "Interrupt")}
              </button>
            )}
          </div>

          {agentRuns.length > 0 && (
            <AgentRunList runs={agentRuns.slice(0, 8)} entries={transcript} />
          )}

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
              parentTranscript.map((entry) => <LiveEntry key={entry.id} entry={entry} />)
            )}
          </div>

          <CliComposer />
        </>
      )}
    </div>
  );
}
