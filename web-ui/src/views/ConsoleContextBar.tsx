import type { CLISnapshot, Run } from "../types";
import type { EngagementBinding } from "../lib/console";
import { resolveCurrentRun, runStatusLabel, runStatusTone, shortRunId } from "../lib/console";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { Pill } from "../components/ui";

/**
 * Page-level context strip for the Run Console: which runtime is selected is
 * shown in the header, while this strip answers the three questions that used
 * to hide inside the composer — bound engagement, current session, current run.
 */
export function ConsoleContextBar({
  snap,
  binding,
  runs,
  onOpenHistory,
  onOpenSessions,
  onNewSession,
  onChangeTask,
  onInterrupt,
}: {
  snap: CLISnapshot;
  binding: EngagementBinding;
  runs: Run[];
  onOpenHistory: (runId?: string) => void;
  onOpenSessions: () => void;
  onNewSession: () => void;
  onChangeTask: () => void;
  onInterrupt: () => void;
}) {
  const { t, openIssue } = useWorkspace();
  const current = resolveCurrentRun(snap, runs);
  const status = current ? current.status || (snap.busy ? "running" : "idle") : snap.busy ? "running" : "idle";
  const conversationId = (snap.conversationId || "").trim();
  const conversationTitle = (snap.conversationTitle || "").trim();

  return (
    <section className="console-context" aria-label={t("运行上下文", "Run context")}>
      <div className="ctx-cell ctx-engagement">
        <span className="ctx-label">{t("任务绑定", "Engagement")}</span>
        <div className="ctx-line">
          {binding.bound ? (
            <button
              type="button"
              className="ctx-value ctx-link"
              onClick={() => openIssue(binding.issueKey)}
              title={t(`打开任务 ${binding.label}`, `Open issue ${binding.label}`)}
            >
              <span className="issue-key">{binding.issueKey}</span>
              {binding.title && <span className="ctx-title"> · {binding.title}</span>}
            </button>
          ) : (
            <span className="ctx-value ctx-unbound">{t("未绑定任务 — 指令不会归档", "No engagement bound — prompts won't be archived")}</span>
          )}
          <button
            type="button"
            className="btn btn-sm"
            onClick={onChangeTask}
            title={t("搜索并更换当前任务绑定", "Search and change the bound engagement")}
          >
            <Icon name="board" size={12} />
            <span>{t("更换任务", "Change")}</span>
          </button>
        </div>
      </div>

      <div className="ctx-cell ctx-session">
        <span className="ctx-label">{t("当前会话", "Session")}</span>
        <div className="ctx-line">
          {conversationId ? (
            <button
              type="button"
              className="ctx-value ctx-link"
              onClick={onOpenSessions}
              title={t(`会话 ${conversationId}`, `Session ${conversationId}`)}
            >
              {conversationTitle && <span className="ctx-title">{conversationTitle}</span>}
              {conversationTitle && <span className="ctx-sep"> · </span>}
              <span className="mono ctx-id">{conversationId}</span>
            </button>
          ) : (
            <span className="ctx-value faint">{t("尚未开始会话 — 发送指令后自动创建", "No session yet — created on first prompt")}</span>
          )}
          <button
            type="button"
            className="btn btn-sm"
            onClick={onOpenSessions}
            title={t("打开会话列表", "Open sessions")}
          >
            <Icon name="message" size={12} />
            <span>{t("会话", "Sessions")}</span>
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={onNewSession}
            title={t("新建会话并打开", "Create and open a new session")}
          >
            <Icon name="plus" size={12} />
            <span>{t("新建", "New")}</span>
          </button>
        </div>
      </div>

      <div className="ctx-cell ctx-run">
        <span className="ctx-label">{t("当前运行", "Current run")}</span>
        <div className="ctx-line">
          {current ? (
            <button
              type="button"
              className="ctx-value ctx-link mono"
              onClick={() => onOpenHistory(current.runId)}
              title={t(`run ${current.runId} — 查看运行历史`, `run ${current.runId} — view run history`)}
            >
              {shortRunId(current.runId)}
            </button>
          ) : (
            <span className="ctx-value faint">{t("无进行中的运行", "No active run")}</span>
          )}
          <Pill tone={runStatusTone(status)}>{runStatusLabel(status, t)}</Pill>
          <button
            type="button"
            className="btn btn-sm btn-danger"
            onClick={onInterrupt}
            disabled={!snap.busy}
            title={snap.busy ? t("中断当前运行", "Interrupt the current run") : t("当前没有运行中的任务", "Nothing is running")}
          >
            <Icon name="stop" size={11} />
            <span>{t("中断", "Interrupt")}</span>
          </button>
        </div>
      </div>
    </section>
  );
}
