import type { AgentRun, CLISnapshot, LiveTurnEntry } from "../types";
import { timeAgo } from "../lib/format";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { Pill, type Tone } from "../components/ui";
import { LiveEntry } from "./LiveEntry";

const RUN_TONE: Record<AgentRun["status"], Tone> = {
  queued: "neutral",
  running: "warn",
  waiting_approval: "bad",
  completed: "ok",
  failed: "bad",
  cancelled: "neutral",
};

const RUN_LABEL: Record<AgentRun["status"], [string, string]> = {
  queued: ["排队", "queued"],
  running: ["运行中", "running"],
  waiting_approval: ["待审批", "waiting approval"],
  completed: ["已完成", "completed"],
  failed: ["失败", "failed"],
  cancelled: ["已取消", "cancelled"],
};

export function isActiveAgentRun(run: AgentRun): boolean {
  return run.status === "queued" || run.status === "running" || run.status === "waiting_approval";
}

export function runMatchesIssue(run: AgentRun, issueKey: string, taskId?: string): boolean {
  if (taskId && run.parentTaskId === taskId) return true;
  return !!issueKey && run.issueKey === issueKey;
}

/**
 * Group runs by the runtime they should be attributed to. A Fleet-pinned
 * sub-agent may be shipped inside the coordinator's snapshot; its explicit
 * runtimeId still places it under the target node. Local runs inherit the
 * owning snapshot's runtime.
 */
export function agentRunsByRuntime(snapshots: CLISnapshot[]): Map<string, AgentRun[]> {
  const grouped = new Map<string, AgentRun[]>();
  for (const snap of snapshots) {
    for (const original of snap.agentRuns || []) {
      const runtimeId = (original.runtimeId || snap.runtimeId || "").trim();
      if (!runtimeId) continue;
      const run = original.runtimeId === runtimeId ? original : { ...original, runtimeId };
      const runs = grouped.get(runtimeId) || [];
      if (!runs.some((existing) => existing.id === run.id)) runs.push(run);
      grouped.set(runtimeId, runs);
    }
  }
  return grouped;
}

/** Entries belonging to one sub-agent run (optionally its latest steps only). */
export function agentRunSteps(entries: LiveTurnEntry[], runId: string, maxSteps?: number): LiveTurnEntry[] {
  const matching = entries.filter((entry) => entry.agentRunId === runId);
  if (maxSteps == null) return matching;
  if (maxSteps <= 0) return [];
  return matching.slice(-maxSteps);
}

/**
 * Build a Split pane's stream from its own top-level transcript plus the
 * sub-agent entries attributed to that runtime. Agent entries are emitted by
 * the coordinator's live buffer, so they must be found across all snapshots
 * via their run ID rather than only in the pane's transcript.
 */
export function splitPaneEntries(
  snap: CLISnapshot,
  snapshots: CLISnapshot[],
  runsByRuntime: Map<string, AgentRun[]>,
): LiveTurnEntry[] {
  const runIds = new Set((runsByRuntime.get(snap.runtimeId) || []).map((run) => run.id));
  const merged = new Map<string, { entry: LiveTurnEntry; order: number }>();
  let order = 0;
  const add = (entry: LiveTurnEntry) => {
    const existing = merged.get(entry.id);
    merged.set(entry.id, { entry, order: existing?.order ?? order++ });
  };

  for (const entry of snap.transcript || []) {
    if (!entry.agentRunId) add(entry);
  }
  for (const source of snapshots) {
    for (const entry of source.transcript || []) {
      if (entry.agentRunId && runIds.has(entry.agentRunId)) add(entry);
    }
  }

  return Array.from(merged.values())
    .sort((a, b) => {
      const aTime = Date.parse(a.entry.timestamp || "");
      const bTime = Date.parse(b.entry.timestamp || "");
      if (!Number.isNaN(aTime) && !Number.isNaN(bTime) && aTime !== bTime) return aTime - bTime;
      return a.order - b.order;
    })
    .map(({ entry }) => entry);
}

/** Live sub-agent cards with their tool/session steps nested underneath. */
export function AgentRunList({
  runs,
  entries,
  maxSteps = 6,
}: {
  runs: AgentRun[];
  entries: LiveTurnEntry[];
  maxSteps?: number;
}) {
  const { t, lang } = useWorkspace();
  if (runs.length === 0) return null;
  return (
    <div className="agent-runs" aria-label={t("子 Agent 运行", "Agent runs")}>
      {runs.map((run) => {
        const steps = agentRunSteps(entries, run.id, maxSteps);
        const active = isActiveAgentRun(run);
        const label = RUN_LABEL[run.status] || [run.status, run.status];
        return (
          <section key={run.id} className={`agent-run${active ? " active" : ""}`}>
            <header className="agent-run-head">
              <Icon name="sparkle" size={13} />
              <span className="agent-run-title">{run.title}</span>
              <Pill tone={RUN_TONE[run.status] || "neutral"}>{t(label[0], label[1])}</Pill>
              {run.background && <Pill>{t("后台", "background")}</Pill>}
              {run.issueKey && <span className="issue-key">{run.issueKey}</span>}
              <span className="spacer" />
              {!!run.toolUseCount && (
                <span className="faint small">
                  {run.toolUseCount} <span className="hide-sm">{t("工具", "tools")}</span>
                </span>
              )}
              <span className="faint small hide-sm">{timeAgo(run.startedAt, lang)}</span>
            </header>
            {active && (run.currentTool || run.currentInput) && (
              <div className="agent-run-current">
                {run.currentTool && <span className="mono">{run.currentTool}</span>}
                {run.currentInput && <span className="agent-run-input">{run.currentInput}</span>}
              </div>
            )}
            {run.error && <div className="agent-run-error">{run.error}</div>}
            {run.resultSummary && <div className="agent-run-summary">{run.resultSummary}</div>}
            {steps.length > 0 && (
              <div className="agent-run-steps">
                {steps.map((entry) => (
                  <LiveEntry key={entry.id} entry={entry} />
                ))}
              </div>
            )}
          </section>
        );
      })}
    </div>
  );
}
