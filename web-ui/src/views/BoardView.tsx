import { useMemo, useRef, useState } from "react";
import type { BoardColumn, Task } from "../types";
import { COL_LABELS, COLUMNS } from "../lib/i18n";
import { cx } from "../lib/format";
import { issueRef, useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { EmptyState, ErrorState, IconButton, SevBadge, Skeleton, StatusIcon } from "../components/ui";
import { isActiveAgentRun, runMatchesIssue } from "./AgentRuns";

export function BoardView({ onNewIssue }: { onNewIssue: (col?: BoardColumn) => void }) {
  const { t, lang, board, boardError, loadBoard, query, moveIssue, openIssue, allAgentRuns } = useWorkspace();
  const dragRef = useRef("");
  const [dropCol, setDropCol] = useState<BoardColumn | null>(null);

  const grouped = useMemo(() => {
    const q = query.toLowerCase();
    const map = new Map<BoardColumn, Task[]>(COLUMNS.map((c) => [c, []]));
    for (const tk of board?.tasks || []) {
      if (
        q &&
        !(
          tk.issueKey?.toLowerCase().includes(q) ||
          tk.name.toLowerCase().includes(q) ||
          tk.goal.toLowerCase().includes(q) ||
          tk.scope.some((s) => s.toLowerCase().includes(q))
        )
      )
        continue;
      map.get(tk.boardStatus || "todo")?.push(tk);
    }
    for (const list of map.values()) list.sort((a, b) => a.position - b.position);
    return map;
  }, [board, query]);

  if (!board) {
    return boardError ? (
      <ErrorState title={t("加载失败", "Couldn't load")} message={boardError} onRetry={() => void loadBoard()} retryLabel={t("重试", "Retry")} />
    ) : (
      <div className="pad">
        <Skeleton />
      </div>
    );
  }

  if (board.tasks.length === 0) {
    return (
      <EmptyState
        icon="board"
        title={t("还没有任务", "No issues yet")}
        hint={t("新建一个 PWN-N 任务，让 CLI 开始工作。", "Create a PWN-N issue to give the CLI something to work on.")}
        action={
          <button className="btn btn-primary" onClick={() => onNewIssue()}>
            <Icon name="plus" size={14} />
            {t("新建任务", "New issue")}
          </button>
        }
      />
    );
  }

  const running = new Set(board.runningTasks || []);
  for (const snap of board.cliSnapshots || []) {
    if (snap.busy && snap.activeTaskId) running.add(snap.activeTaskId);
  }

  return (
    <div className="board" role="list" aria-label={t("任务看板", "Issue board")}>
      {COLUMNS.map((col) => {
        const items = grouped.get(col) || [];
        return (
          <section
            key={col}
            role="listitem"
            aria-label={`${COL_LABELS[lang][col]} (${items.length})`}
            className={cx("column", dropCol === col && "drop")}
            onDragOver={(e) => {
              e.preventDefault();
              if (dropCol !== col) setDropCol(col);
            }}
            onDragLeave={(e) => {
              if (!e.currentTarget.contains(e.relatedTarget as Node)) setDropCol(null);
            }}
            onDrop={() => {
              setDropCol(null);
              const key = dragRef.current;
              dragRef.current = "";
              const tk = board.tasks.find((x) => issueRef(x) === key);
              if (key && tk && tk.boardStatus !== col) void moveIssue(key, col);
            }}
          >
            <header className="column-head">
              <StatusIcon status={col} />
              <span className="column-title">{COL_LABELS[lang][col]}</span>
              <span className="column-count">{items.length}</span>
              <IconButton
                icon="plus"
                size={14}
                className="sm column-add"
                label={`${t("新建任务到", "New issue in")} ${COL_LABELS[lang][col]}`}
                onClick={() => onNewIssue(col)}
              />
            </header>
            <div className="column-body">
              {items.map((tk) => (
                <IssueCard
                  key={tk.id}
                  task={tk}
                  running={running.has(tk.id)}
                  agentRuns={allAgentRuns.filter((run) => runMatchesIssue(run, tk.issueKey, tk.id))}
                  onOpen={() => openIssue(issueRef(tk))}
                  onDragStart={() => {
                    dragRef.current = issueRef(tk);
                  }}
                />
              ))}
              {items.length === 0 && <div className="column-empty">{t("无", "No issues")}</div>}
            </div>
          </section>
        );
      })}
    </div>
  );
}

function IssueCard({
  task: tk,
  running,
  agentRuns,
  onOpen,
  onDragStart,
}: {
  task: Task;
  running: boolean;
  agentRuns: ReturnType<typeof useWorkspace>["allAgentRuns"];
  onOpen: () => void;
  onDragStart: () => void;
}) {
  const { t } = useWorkspace();
  const s = tk.stats;
  const scope = tk.scope.slice(0, 2);
  const activeAgents = agentRuns.filter(isActiveAgentRun).length;
  return (
    <article
      className="card"
      draggable
      tabIndex={0}
      role="button"
      aria-label={`${tk.issueKey} ${tk.name}`}
      onDragStart={(e) => {
        e.dataTransfer.effectAllowed = "move";
        onDragStart();
      }}
      onClick={onOpen}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onOpen();
        }
      }}
    >
      <div className="card-top">
        <span className="issue-key">{tk.issueKey || tk.id.slice(0, 8)}</span>
        {running && <span className="running" title={t("运行中", "Running")} aria-label={t("运行中", "Running")} />}
        {tk.parentId && (
          <span className="card-sub" title={t("子任务", "Sub-issue")}>
            <Icon name="subtask" size={12} />
          </span>
        )}
        {tk.assigneeRuntime && (
          <span className="card-runtime" title={t("指派节点", "Runtime")}>
            <Icon name="server" size={11} />
            {tk.assigneeRuntime}
          </span>
        )}
      </div>
      <div className="card-title">{tk.name}</div>
      {(s.critical > 0 ||
        s.high > 0 ||
        s.medium > 0 ||
        s.assets > 0 ||
        s.subTasks > 0 ||
        s.comments > 0 ||
        agentRuns.length > 0) && (
        <div className="card-meta">
          {s.critical > 0 && <SevBadge sev="critical" count={s.critical} />}
          {s.high > 0 && <SevBadge sev="high" count={s.high} />}
          {s.medium > 0 && <SevBadge sev="medium" count={s.medium} />}
          {s.assets > 0 && (
            <span className="meta" title={t("资产", "Assets")}>
              <Icon name="target" size={12} />
              {s.assets}
            </span>
          )}
          {s.subTasks > 0 && (
            <span className="meta" title={t("子任务", "Sub-issues")}>
              <Icon name="subtask" size={12} />
              {s.subTasksDone}/{s.subTasks}
            </span>
          )}
          {s.comments > 0 && (
            <span className="meta" title={t("评论", "Comments")}>
              <Icon name="message" size={12} />
              {s.comments}
            </span>
          )}
          {agentRuns.length > 0 && (
            <span
              className={`meta agent-meta${activeAgents > 0 ? " active" : ""}`}
              title={t("子 Agent 运行", "Agent runs")}
            >
              <Icon name="sparkle" size={12} />
              {activeAgents > 0 ? activeAgents : agentRuns.length}
            </span>
          )}
        </div>
      )}
      {scope.length > 0 && (
        <div className="card-scope">
          {scope.map((sc) => (
            <span key={sc} className={cx("scope", sc.startsWith("!") && "excluded")}>
              {sc}
            </span>
          ))}
          {tk.scope.length > 2 && <span className="scope more">+{tk.scope.length - 2}</span>}
        </div>
      )}
    </article>
  );
}
