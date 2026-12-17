import type { AgentRun, LiveTurnEntry } from "../types";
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
        const steps = entries.filter((e) => e.agentRunId === run.id).slice(-maxSteps);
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
