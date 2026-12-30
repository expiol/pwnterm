import { useMemo, useState } from "react";
import type { Conversation } from "../types";
import { cx, timeAgo } from "../lib/format";
import {
  conversationTitle,
  filterConversations,
  sortConversations,
} from "../lib/console";
import { useListQuery, useWorkspace } from "../lib/workspace";
import { useToast } from "../components/Toast";
import { Icon } from "../components/Icon";
import { Modal } from "../components/Overlay";
import { EmptyState, Pill, Skeleton } from "../components/ui";

/**
 * Session picker for the bound engagement: list, open, create and rename
 * conversations. Every mutation waits for the daemon response and surfaces
 * failures inline; a 404/500 from an older daemon is shown as an error, never
 * as a successful switch.
 */
export function SessionModal({
  taskId,
  taskLabel,
  currentConversationId,
  initialNew,
  onClose,
  onBindTask,
}: {
  taskId: string;
  taskLabel: string;
  currentConversationId?: string;
  initialNew?: boolean;
  onClose: () => void;
  onBindTask?: () => void;
}) {
  const { t, lang, selectedRuntimeId, createConversation, switchConversation, renameConversation } = useWorkspace();
  const toast = useToast();
  const query = taskId ? `/api/v1/conversations?task_id=${encodeURIComponent(taskId)}&limit=50` : null;
  const { data, loading, error, reload } = useListQuery<{ items: Conversation[] }>(query, !!taskId);

  const [search, setSearch] = useState("");
  const [showNew, setShowNew] = useState(!!initialNew);
  const [newTitle, setNewTitle] = useState("");
  const [creating, setCreating] = useState(false);
  const [editingId, setEditingId] = useState("");
  const [editTitle, setEditTitle] = useState("");
  const [busyId, setBusyId] = useState("");
  const [actionError, setActionError] = useState("");

  const items = useMemo(
    () => sortConversations(filterConversations(data?.items || [], search)),
    [data, search],
  );

  const open = async (c: Conversation) => {
    if (busyId) return;
    setBusyId(c.id);
    setActionError("");
    const res = await switchConversation(c.id);
    setBusyId("");
    if (!res.ok) {
      setActionError(res.error);
      return;
    }
    toast.success(t(`已打开会话 ${conversationTitle(c)}`, `Opened session ${conversationTitle(c)}`));
    onClose();
  };

  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    if (creating) return;
    setCreating(true);
    setActionError("");
    const created = await createConversation({
      title: newTitle.trim() || undefined,
      taskId,
      runtimeId: selectedRuntimeId,
    });
    if (!created.ok || !created.conversation) {
      setCreating(false);
      setActionError(created.error || t("创建会话失败", "Couldn't create session"));
      return;
    }
    const switched = await switchConversation(created.conversation.id);
    setCreating(false);
    if (!switched.ok) {
      // The conversation exists but is not active; refresh the list and show why.
      setActionError(switched.error);
      reload();
      return;
    }
    toast.success(t("已新建并打开会话", "Created and opened a new session"));
    onClose();
  };

  const startEdit = (c: Conversation) => {
    setEditingId(c.id);
    setEditTitle(c.title || "");
    setActionError("");
  };

  const rename = async (c: Conversation) => {
    const title = editTitle.trim();
    if (!title) {
      setActionError(t("会话标题不能为空", "Session title is required"));
      return;
    }
    if (busyId) return;
    setBusyId(c.id);
    setActionError("");
    const res = await renameConversation(c.id, title);
    setBusyId("");
    if (!res.ok) {
      setActionError(res.error);
      return;
    }
    setEditingId("");
    reload();
    toast.success(t("会话已重命名", "Session renamed"));
  };

  return (
    <Modal
      title={t("会话", "Sessions")}
      onClose={onClose}
      width={640}
      footer={
        <button type="button" className="btn" onClick={onClose}>
          {t("关闭", "Close")}
        </button>
      }
    >
      {!taskId ? (
        <EmptyState
          compact
          icon="message"
          title={t("未绑定任务", "No engagement bound")}
          hint={t(
            "会话按任务归档。先更换任务绑定 Engagement，才能列出并打开该任务的会话。",
            "Sessions are scoped to an engagement. Bind one first to list and open its sessions."
          )}
          action={
            onBindTask ? (
              <button type="button" className="btn btn-primary" onClick={onBindTask}>
                <Icon name="board" size={13} />
                {t("更换任务", "Change engagement")}
              </button>
            ) : undefined
          }
        />
      ) : (
        <>
          <div className="modal-copy">
            {t("当前任务", "Engagement")}: <span className="strong">{taskLabel}</span>
          </div>

          <div className="session-toolbar">
            <div className="task-pick-search">
              <Icon name="search" size={14} />
              <input
                className="input"
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t("搜索会话标题或 ID…", "Search session title or ID…")}
                aria-label={t("搜索会话", "Search sessions")}
                data-autofocus={!showNew ? true : undefined}
              />
            </div>
            <button
              type="button"
              className={cx("btn btn-sm", showNew && "btn-active")}
              onClick={() => setShowNew((v) => !v)}
              aria-expanded={showNew}
            >
              <Icon name="plus" size={12} />
              <span>{showNew ? t("收起新建", "Hide new") : t("新建会话", "New session")}</span>
            </button>
          </div>

          {showNew && (
            <form className="session-new" onSubmit={create}>
              <input
                className="input"
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder={t("会话标题（可选）", "Session title (optional)")}
                aria-label={t("新会话标题", "New session title")}
                data-autofocus={showNew ? true : undefined}
                autoFocus
              />
              <button type="submit" className="btn btn-primary" disabled={creating}>
                <Icon name="plus" size={12} />
                {creating ? t("正在新建…", "Creating…") : t("新建并打开", "Create & open")}
              </button>
            </form>
          )}

          {error && (
            <div className="form-error session-error" role="alert">
              <Icon name="alert" size={13} />
              <span>
                {t("加载会话失败", "Couldn't load sessions")}: {error}
              </span>
              <button type="button" className="btn btn-sm" onClick={reload}>
                {t("重试", "Retry")}
              </button>
            </div>
          )}
          {actionError && (
            <div className="form-error session-error" role="alert">
              <Icon name="alert" size={13} />
              <span>{actionError}</span>
            </div>
          )}

          {loading && !data ? (
            <Skeleton rows={4} />
          ) : items.length === 0 ? (
            <EmptyState
              compact
              icon="message"
              title={t("还没有会话", "No sessions yet")}
              hint={t(
                "新建一个会话，或直接发送指令由服务端自动创建。",
                "Create one here, or send a prompt and let the daemon create it."
              )}
              action={
                <button type="button" className="btn btn-primary btn-sm" onClick={() => setShowNew(true)}>
                  <Icon name="plus" size={12} />
                  {t("新建会话", "New session")}
                </button>
              }
            />
          ) : (
            <div className="session-list" aria-label={t("会话列表", "Session list")}>
              {items.map((c) => {
                const current = !!currentConversationId && c.id === currentConversationId;
                const editing = editingId === c.id;
                return (
                  <div key={c.id} className={cx("session-item", current && "is-current")}>
                    <div className="session-item-main">
                      {editing ? (
                        <form
                          className="session-edit"
                          onSubmit={(e) => {
                            e.preventDefault();
                            void rename(c);
                          }}
                        >
                          <input
                            className="input"
                            value={editTitle}
                            onChange={(e) => setEditTitle(e.target.value)}
                            aria-label={t("会话标题", "Session title")}
                            autoFocus
                          />
                          <button type="submit" className="btn btn-sm btn-primary" disabled={busyId === c.id || !editTitle.trim()}>
                            {busyId === c.id ? t("保存中…", "Saving…") : t("保存", "Save")}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busyId === c.id}
                            onClick={() => {
                              setEditingId("");
                              setActionError("");
                            }}
                          >
                            {t("取消", "Cancel")}
                          </button>
                        </form>
                      ) : (
                        <>
                          <div className="session-item-head">
                            <span className="session-item-title">{conversationTitle(c)}</span>
                            {current && <Pill tone="accent">{t("当前", "Current")}</Pill>}
                            {c.archivedAt && <Pill>{t("已归档", "Archived")}</Pill>}
                          </div>
                          <div className="session-item-meta mono">
                            <span>{c.id}</span>
                            <span className="faint">
                              {" · "}
                              {t("更新于", "Updated")} {timeAgo(c.updatedAt || c.createdAt, lang)}
                            </span>
                          </div>
                        </>
                      )}
                    </div>
                    {!editing && (
                      <div className="session-actions">
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={current || !!busyId}
                          onClick={() => void open(c)}
                          title={current ? t("已是当前会话", "Already the current session") : t("打开此会话", "Open this session")}
                        >
                          {busyId === c.id ? t("打开中…", "Opening…") : current ? t("已打开", "Open") : t("打开", "Open")}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={!!busyId}
                          onClick={() => startEdit(c)}
                        >
                          {t("重命名", "Rename")}
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </>
      )}
    </Modal>
  );
}
