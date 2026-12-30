import { useMemo, useState } from "react";
import type { Task } from "../types";
import { COL_LABELS } from "../lib/i18n";
import { cx } from "../lib/format";
import type { EngagementBinding } from "../lib/console";
import { filterTasks, groupTasksByStatus, shortRunId, taskLabel } from "../lib/console";
import { useWorkspace } from "../lib/workspace";
import { useToast } from "../components/Toast";
import { Icon } from "../components/Icon";
import { Modal } from "../components/Overlay";
import { EmptyState, Pill } from "../components/ui";

/**
 * Searchable engagement picker. Selecting a different task moves to a
 * confirmation step that explains the current run ending and how session
 * context is preserved; the actual switch only reports success after the
 * daemon confirms the conversation switch.
 */
export function TaskSwitchModal({
  current,
  currentRunId,
  busy: runBusy,
  onClose,
}: {
  current: EngagementBinding;
  currentRunId?: string;
  busy?: boolean;
  onClose: () => void;
}) {
  const { t, lang, board, switchEngagement } = useWorkspace();
  const toast = useToast();
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<Task | null>(null);
  const [switching, setSwitching] = useState(false);
  const [error, setError] = useState("");

  const groups = useMemo(() => groupTasksByStatus(filterTasks(board?.tasks || [], query)), [board, query]);
  const allTasks = board?.tasks || [];
  const hasQuery = query.trim().length > 0;

  const isCurrent = (tk: Task) =>
    current.bound &&
    ((!!current.taskId && tk.id === current.taskId) ||
      (!!current.issueKey && (tk.issueKey === current.issueKey || tk.id === current.issueKey)));

  const confirm = async () => {
    if (!selected || switching) return;
    setSwitching(true);
    setError("");
    const res = await switchEngagement(selected);
    setSwitching(false);
    if (!res.ok) {
      setError(res.error);
      return;
    }
    toast.success(t(`已切换到 ${taskLabel(selected)}`, `Switched to ${taskLabel(selected)}`));
    onClose();
  };

  if (selected) {
    const label = taskLabel(selected);
    return (
      <Modal
        title={t("确认更换任务", "Confirm engagement change")}
        onClose={() => {
          if (!switching) onClose();
        }}
        width={560}
        footer={
          <>
            <button type="button" className="btn" disabled={switching} onClick={() => setSelected(null)}>
              {t("返回", "Back")}
            </button>
            <button type="button" className="btn btn-primary" disabled={switching} onClick={() => void confirm()}>
              <Icon name="play" size={12} />
              {switching
                ? t("正在切换…", "Switching…")
                : runBusy
                  ? t("结束当前运行并切换", "End current run & switch")
                  : t("切换并打开会话", "Switch & open session")}
            </button>
          </>
        }
      >
        <div className="confirm-box">
          <div className="confirm-row">
            <span className="ctx-label">{t("当前", "From")}</span>
            <span>{current.bound ? current.label : t("未绑定任务", "Unbound")}</span>
          </div>
          <div className="confirm-row">
            <span className="ctx-label">{t("切换到", "To")}</span>
            <span className="strong">{label}</span>
          </div>
        </div>
        <ul className="confirm-points">
          <li>
            {runBusy
              ? currentRunId
                ? t(
                    `当前运行 ${shortRunId(currentRunId)} 将结束，已产生的输出会保留在运行历史中。`,
                    `The current run ${shortRunId(currentRunId)} will end; output already produced stays in run history.`
                  )
                : t("当前进行中的运行将结束，已产生的输出会保留在运行历史中。", "The active run will end; output already produced stays in run history.")
              : t("当前没有进行中的运行。", "No run is currently active.")}
          </li>
          <li>
            {t(
              `将打开 ${selected.issueKey || selected.id} 最近的会话；若该任务还没有会话，将新建一个绑定到该任务的会话。`,
              `The latest session for ${selected.issueKey || selected.id} opens; if it has none, a new session bound to that issue is created.`
            )}
          </li>
          <li>
            {t(
              "当前会话不会被删除，仍可在“会话”和“运行历史”中打开。后续指令会带上目标任务 ID，并归档到新任务。",
              "The current session is kept and remains available under Sessions and Run history. Later prompts carry the target issue id and archive to the new issue."
            )}
          </li>
        </ul>
        {error && (
          <div className="form-error" role="alert">
            <Icon name="alert" size={13} />
            <span>{error}</span>
          </div>
        )}
      </Modal>
    );
  }

  return (
    <Modal
      title={t("更换任务", "Change engagement")}
      onClose={onClose}
      width={600}
      footer={
        <button type="button" className="btn" onClick={onClose}>
          {t("关闭", "Close")}
        </button>
      }
    >
      <p className="modal-copy">
        {t(
          "选择要绑定到当前运行控制台的任务。选中不同任务后需要确认，因为当前运行会结束。",
          "Pick the engagement to bind to this Run Console. Choosing a different issue asks for confirmation because the current run ends."
        )}
      </p>

      {current.bound ? (
        <div className="task-pick-current">
          <span className="ctx-label">{t("当前绑定", "Current")}</span>
          <span className="issue-key">{current.issueKey}</span>
          {current.title && <span className="ctx-title"> · {current.title}</span>}
        </div>
      ) : (
        <div className="task-pick-current unbound">
          <Icon name="alert" size={13} />
          <span>{t("当前未绑定任务 — 指令不会归档", "Currently unbound — prompts won't be archived")}</span>
        </div>
      )}

      <div className="task-pick-search">
        <Icon name="search" size={14} />
        <input
          className="input"
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={t("搜索 PWN-N、标题、目标或状态…", "Search PWN-N, title, goal or status…")}
          aria-label={t("搜索任务", "Search issues")}
          data-autofocus
        />
      </div>

      {allTasks.length === 0 ? (
        <EmptyState compact icon="board" title={t("还没有任务", "No issues yet")} hint={t("先到任务看板新建任务。", "Create an issue on the board first.")} />
      ) : groups.length === 0 ? (
        <EmptyState
          compact
          icon="search"
          title={t("没有匹配的任务", "No matching issues")}
          hint={hasQuery ? t("换个关键词试试。", "Try another keyword.") : undefined}
        />
      ) : (
        <div className="task-pick-groups" aria-label={t("任务列表", "Issue list")}>
          {groups.map((group) => (
            <section key={group.status} className="task-pick-group" aria-label={COL_LABELS[lang][group.status]}>
              <div className="task-pick-group-label">
                <span>{COL_LABELS[lang][group.status]}</span>
                <span className="count">{group.tasks.length}</span>
              </div>
              <div className="task-pick-list">
                {group.tasks.map((tk) => {
                  const currentTask = isCurrent(tk);
                  return (
                    <button
                      type="button"
                      key={tk.id}
                      className={cx("task-pick-item", currentTask && "is-current")}
                      disabled={currentTask}
                      aria-current={currentTask ? "true" : undefined}
                      onClick={() => {
                        setError("");
                        setSelected(tk);
                      }}
                    >
                      <span className="issue-key">{tk.issueKey || tk.id}</span>
                      <span className="task-pick-name">{tk.name}</span>
                      {currentTask && <Pill tone="accent">{t("当前", "Current")}</Pill>}
                      <span className="spacer" />
                      {tk.assigneeRuntime && <span className="faint small mono">@{tk.assigneeRuntime}</span>}
                    </button>
                  );
                })}
              </div>
            </section>
          ))}
        </div>
      )}
    </Modal>
  );
}
