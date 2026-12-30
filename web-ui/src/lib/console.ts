import type {
  BoardColumn,
  CLISnapshot,
  Conversation,
  LiveTurnEntry,
  Run,
  RuntimeNode,
  Task,
} from "../types";
import { COLUMNS } from "./i18n";

/* =====================================================================
   Engagement binding
   ===================================================================== */

export interface EngagementBinding {
  /** True when the runtime snapshot carries an active task / issue key. */
  bound: boolean;
  taskId: string;
  issueKey: string;
  title: string;
  /** `PWN-N · title`, or the bare key when the task is not on the board. */
  label: string;
}

/**
 * Resolve the engagement bound to the current conversation from the runtime
 * snapshot. The snapshot is the source of truth: the Web UI never invents a
 * binding that the daemon has not confirmed.
 */
export function resolveEngagementBinding(
  snap: Pick<CLISnapshot, "activeTaskId" | "activeIssueKey"> | null | undefined,
  tasks: Task[] | null | undefined,
): EngagementBinding {
  const rawId = (snap?.activeTaskId || "").trim();
  const rawKey = (snap?.activeIssueKey || "").trim();
  if (!rawId && !rawKey) {
    return { bound: false, taskId: "", issueKey: "", title: "", label: "" };
  }
  const task = (tasks || []).find(
    (tk) => (!!rawId && tk.id === rawId) || (!!rawKey && (tk.issueKey === rawKey || tk.id === rawKey)),
  );
  const issueKey = (task?.issueKey || rawKey || rawId).trim();
  const title = (task?.name || "").trim();
  return {
    bound: true,
    taskId: (task?.id || rawId || rawKey).trim(),
    issueKey,
    title,
    label: title ? `${issueKey} · ${title}` : issueKey,
  };
}

export function taskLabel(tk: Pick<Task, "issueKey" | "id" | "name">): string {
  const key = (tk.issueKey || tk.id || "").trim();
  const name = (tk.name || "").trim();
  return name ? `${key} · ${name}` : key;
}

export function matchesTaskQuery(tk: Task, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  return [tk.issueKey, tk.id, tk.name, tk.goal, tk.boardStatus].some((value) =>
    (value || "").toLowerCase().includes(q),
  );
}

export function filterTasks(tasks: Task[] | null | undefined, query: string): Task[] {
  const list = tasks || [];
  const q = query.trim();
  if (!q) return [...list];
  return list.filter((tk) => matchesTaskQuery(tk, q));
}

export interface TaskStatusGroup {
  status: BoardColumn;
  tasks: Task[];
}

/** Group tasks by board column, preserving the canonical column order. */
export function groupTasksByStatus(tasks: Task[] | null | undefined): TaskStatusGroup[] {
  const buckets = new Map<BoardColumn, Task[]>();
  for (const col of COLUMNS) buckets.set(col, []);
  for (const tk of tasks || []) {
    const col = (COLUMNS as BoardColumn[]).includes(tk.boardStatus) ? tk.boardStatus : "todo";
    buckets.get(col)!.push(tk);
  }
  return COLUMNS.map((status) => ({ status, tasks: buckets.get(status) || [] })).filter((g) => g.tasks.length > 0);
}

/* =====================================================================
   Conversations
   ===================================================================== */

function stamp(value: string | undefined): number {
  const ms = Date.parse(value || "");
  return Number.isNaN(ms) ? 0 : ms;
}

/** Newest-updated first; archived conversations sink to the bottom. */
export function sortConversations(items: Conversation[] | null | undefined): Conversation[] {
  return [...(items || [])].sort((a, b) => {
    const archived = Number(!!a.archivedAt) - Number(!!b.archivedAt);
    if (archived !== 0) return archived;
    const updated = stamp(b.updatedAt || b.createdAt) - stamp(a.updatedAt || a.createdAt);
    if (updated !== 0) return updated;
    return (a.id || "").localeCompare(b.id || "");
  });
}

/** Pick the conversation to open when switching to an engagement. */
export function pickConversationForTask(items: Conversation[] | null | undefined): Conversation | undefined {
  return sortConversations(items).find((c) => !c.archivedAt);
}

export function conversationTitle(c: Pick<Conversation, "title" | "id">): string {
  return (c.title || "").trim() || c.id;
}

export function conversationDisplayLabel(c: Pick<Conversation, "title" | "id">): string {
  const title = (c.title || "").trim();
  return title ? `${title} · ${c.id}` : c.id;
}

export function matchesConversationQuery(c: Conversation, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  return [c.title, c.id, c.taskId, c.runtimeId].some((value) => (value || "").toLowerCase().includes(q));
}

export function filterConversations(items: Conversation[] | null | undefined, query: string): Conversation[] {
  const list = items || [];
  const q = query.trim();
  if (!q) return [...list];
  return list.filter((c) => matchesConversationQuery(c, q));
}

/* =====================================================================
   Runs
   ===================================================================== */

export type RunTone = "neutral" | "accent" | "ok" | "warn" | "bad" | "info";

export function runStatusTone(status?: string): RunTone {
  switch ((status || "").trim().toLowerCase()) {
    case "running":
    case "waiting_approval":
    case "waiting_window":
      return "warn";
    case "needs_operator":
    case "blocked":
      return "bad";
    case "completed":
      return "ok";
    case "partial":
      return "info";
    case "failed":
    case "refused":
      return "bad";
    default:
      return "neutral";
  }
}

export function isActiveRunStatus(status?: string): boolean {
  return ["running", "queued", "waiting_approval", "waiting_window", "needs_operator", "blocked"].includes(
    (status || "").trim().toLowerCase(),
  );
}

export function runStatusLabel(status: string | undefined, t: (zh: string, en: string) => string): string {
  switch ((status || "").trim().toLowerCase()) {
    case "running":
      return t("运行中", "Running");
    case "queued":
      return t("排队中", "Queued");
    case "waiting_approval":
      return t("待审批", "Waiting approval");
    case "waiting_window":
      return t("等待窗口", "Waiting window");
    case "completed":
      return t("已完成", "Completed");
    case "partial":
      return t("部分完成", "Partial");
    case "blocked":
      return t("阻塞", "Blocked");
    case "needs_operator":
      return t("待人工", "Needs operator");
    case "refused":
      return t("已拒绝", "Refused");
    case "failed":
      return t("失败", "Failed");
    case "interrupted":
      return t("已中断", "Interrupted");
    case "cancelled":
      return t("已取消", "Cancelled");
    case "idle":
      return t("空闲", "Idle");
    default:
      return status || t("未知", "Unknown");
  }
}

export function sortRuns(items: Run[] | null | undefined): Run[] {
  return [...(items || [])].sort((a, b) => {
    const created = stamp(b.createdAt) - stamp(a.createdAt);
    if (created !== 0) return created;
    return (b.id || "").localeCompare(a.id || "");
  });
}

export interface CurrentRunInfo {
  runId: string;
  /** Run row status when known, otherwise a status inferred from snapshot.busy. */
  status: string;
  run?: Run;
}

export function resolveCurrentRun(
  snap: Pick<CLISnapshot, "runId" | "busy"> | null | undefined,
  runs: Run[] | null | undefined,
): CurrentRunInfo | null {
  const runId = (snap?.runId || "").trim();
  if (!runId) return null;
  const run = (runs || []).find((r) => r.id === runId);
  const status = run?.status || (snap?.busy ? "running" : "");
  return { runId, status, run };
}

/** Compact run identifier for dense UI; full id stays available via title/aria. */
export function shortRunId(runId: string | undefined): string {
  const id = (runId || "").trim();
  if (id.length <= 18) return id;
  return `${id.slice(0, 14)}…`;
}

/* =====================================================================
   Transcript grouping by run
   ===================================================================== */

export interface TranscriptRunGroup {
  /** Empty string groups legacy entries that carry no runId. */
  runId: string;
  entries: LiveTurnEntry[];
  seqStart?: number;
  seqEnd?: number;
}

/**
 * Group live transcript entries by run. Groups keep first-appearance order and
 * entries inside a group are ordered by `seq` when available (falling back to
 * the original stream order), so a run's steps stay together even when the
 * daemon interleaves frames from several runs.
 */
export function groupTranscriptByRun(entries: LiveTurnEntry[] | null | undefined): TranscriptRunGroup[] {
  const groups: TranscriptRunGroup[] = [];
  const index = new Map<string, number>();
  for (const entry of entries || []) {
    const runId = (entry.runId || "").trim();
    let at = index.get(runId);
    if (at == null) {
      at = groups.length;
      index.set(runId, at);
      groups.push({ runId, entries: [] });
    }
    groups[at].entries.push(entry);
  }
  for (const group of groups) {
    group.entries = group.entries
      .map((entry, i) => ({ entry, i }))
      .sort((a, b) => {
        const as = a.entry.seq;
        const bs = b.entry.seq;
        if (typeof as === "number" && typeof bs === "number" && as !== bs) return as - bs;
        return a.i - b.i;
      })
      .map(({ entry }) => entry);
    const seqs = group.entries.map((e) => e.seq).filter((s): s is number => typeof s === "number");
    if (seqs.length > 0) {
      group.seqStart = Math.min(...seqs);
      group.seqEnd = Math.max(...seqs);
    }
  }
  return groups;
}

/* =====================================================================
   Runtime classification
   ===================================================================== */

export function isLocalRuntime(rt: Pick<RuntimeNode, "transport" | "role"> | null | undefined): boolean {
  if (!rt) return false;
  const role = (rt.role || "").trim().toLowerCase();
  return rt.transport === "local" || role === "brain" || role === "coordinator" || role === "local";
}

/**
 * A stateless zero-key drone carries no LLM credentials, so it has no real
 * standalone live console: prompts are proxied through the local console.
 */
export function isStatelessDrone(
  rt: Pick<RuntimeNode, "transport" | "role" | "model"> | null | undefined,
): boolean {
  if (!rt) return false;
  return !isLocalRuntime(rt) && !(rt.model || "").trim();
}
