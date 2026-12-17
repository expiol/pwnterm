import type { BoardResponse, Task, TaskDetailResponse } from "../types";

// The hub can send `null` for a list that has no rows yet (an issue with
// assets but no comments, findings or hypotheses). The views read these as
// arrays, so every response is normalized here once, at the fetch boundary.
const list = <T,>(v: T[] | null | undefined): T[] => (Array.isArray(v) ? v : []);

export function normalizeTask(t: Task): Task {
  return { ...t, scope: list(t.scope), stats: t.stats ?? ({} as Task["stats"]) };
}

export function normalizeBoard(b: BoardResponse): BoardResponse {
  return {
    ...b,
    columns: list(b.columns),
    tasks: list(b.tasks).map(normalizeTask),
    runtimes: list(b.runtimes),
    cliSnapshots: list(b.cliSnapshots),
    pendingApprovals: list(b.pendingApprovals),
    runningTasks: list(b.runningTasks),
  };
}

export function normalizeDetail(d: TaskDetailResponse): TaskDetailResponse {
  return {
    ...d,
    task: normalizeTask(d.task),
    comments: list(d.comments),
    subTasks: list(d.subTasks).map(normalizeTask),
    hypotheses: list(d.hypotheses),
    approvals: list(d.approvals),
    findings: list(d.findings),
    evidence: list(d.evidence),
    artifacts: list(d.artifacts),
    assets: list(d.assets),
    traffic: list(d.traffic),
    identities: list(d.identities),
  };
}

// List endpoints answer `{ items }`, and findings also carry `evidence` and `artifacts`.
const LIST_KEYS = ["items", "evidence", "artifacts"];

export function normalizeLists<R>(r: R): R {
  if (!r || typeof r !== "object" || Array.isArray(r)) return r;
  const out: Record<string, unknown> = { ...(r as Record<string, unknown>) };
  for (const k of LIST_KEYS) if (k in out && out[k] == null) out[k] = [];
  return out as R;
}
