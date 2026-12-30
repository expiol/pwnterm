import { useEffect, useState } from "react";
import { getApiBase } from "../api";
import type { AgentRun, BoardColumn, Hypothesis, LiveTurnEntry, TaskComment, TaskDetailResponse } from "../types";
import { COL_LABELS, COLUMNS } from "../lib/i18n";
import { cx, fullTime, statusTone, timeAgo } from "../lib/format";
import { issueRef, useWorkspace } from "../lib/workspace";
import { evidenceToItem } from "../lib/evidence";
import { buildTaskPulse, type PulseStepKind } from "../lib/taskPulse";
import { Icon } from "../components/Icon";
import { Markdown } from "../components/Markdown";
import { NodeBadge } from "../components/NodeBadge";
import { Drawer } from "../components/Overlay";
import { ProofBody, ProofCategoryBadge, ProofKindSummaryPill } from "../components/ProofCard";
import {
  EmptyState,
  ErrorState,
  IconButton,
  Pill,
  SectionLabel,
  SevBadge,
  Skeleton,
  StatusIcon,
  TabPanel,
  Tabs,
  type Tone,
} from "../components/ui";
import { DispatchRunModal } from "./DispatchRunModal";
import { AgentRunList, runMatchesIssue } from "./AgentRuns";
import { FindingDetail } from "./FindingDetail";
import { RunHistoryPanel, TaskRunsTab } from "./RunHistoryPanel";

type DrawerTab = "activity" | "assets" | "findings" | "evidence" | "graph" | "agents" | "runs";

export function IssueDrawer({
  onOpenTopology,
  onOpenExploration,
}: {
  onOpenTopology?: (issueKey: string) => void;
  /** Open the exploration graph for an issue, optionally focused on one node. */
  onOpenExploration?: (issueKey: string, focusNodeId?: string) => void;
} = {}) {
  const {
    t,
    lang,
    board,
    allAgentRuns,
    activeIssueKey,
    issueDetail: d,
    issueError,
    closeIssue,
    moveIssue,
    refreshAll,
    activeSnap,
  } = useWorkspace();
  const [tab, setTab] = useState<DrawerTab>("activity");
  const [dispatchOpen, setDispatchOpen] = useState(false);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [historyRunId, setHistoryRunId] = useState("");

  const key = d ? issueRef(d.task) : activeIssueKey;
  // Run-history / dispatch dialogs belong to the issue they were opened for.
  useEffect(() => {
    setDispatchOpen(false);
    setHistoryOpen(false);
    setHistoryRunId("");
  }, [key]);
  const currentRunId =
    d && activeSnap && (activeSnap.activeTaskId === d.task.id || activeSnap.activeIssueKey === issueRef(d.task))
      ? activeSnap.runId
      : undefined;
  const allEntries: LiveTurnEntry[] = (board?.cliSnapshots || []).flatMap((snap) => snap.transcript || []);
  const issueRuns: AgentRun[] = d ? allAgentRuns.filter((run) => runMatchesIssue(run, issueRef(d.task), d.task.id)) : [];
  const issueEntries = d
    ? allEntries.filter(
        (entry) =>
          (!!entry.issueKey && entry.issueKey === issueRef(d.task)) ||
          (!!entry.taskId && (entry.taskId === d.task.id || entry.taskId === issueRef(d.task)))
      )
    : [];

  return (
    <>
      <Drawer label={`${key} ${d?.task.name || ""}`} onClose={closeIssue}>
      <div className="drawer-head">
        <div className="drawer-crumbs">
          <span className="issue-key">{key}</span>
          {d?.running && <Pill tone="warn">{t("运行中", "Running")}</Pill>}
          <span className="spacer" />
          {d && (
            <>
              {onOpenTopology && (
                <button
                  className="btn btn-sm"
                  onClick={() => {
                    closeIssue();
                    onOpenTopology(key);
                  }}
                >
                  <Icon name="topology" size={13} />
                  <span>{t("攻击拓扑", "Topology")}</span>
                </button>
              )}
              {onOpenExploration && (
                <button
                  className="btn btn-sm"
                  onClick={() => {
                    closeIssue();
                    onOpenExploration(key);
                  }}
                >
                  <Icon name="branch" size={13} />
                  <span>{t("探索图谱", "Exploration")}</span>
                </button>
              )}
              <button
                className="btn btn-sm"
                onClick={() => setDispatchOpen(true)}
                title={t("选择运行节点并派发一次运行", "Choose a runtime and dispatch a run")}
              >
                <Icon name="play" size={12} />
                <span>{t("派发运行", "Dispatch run")}</span>
              </button>
              <a
                className="btn btn-sm"
                href={`${getApiBase()}/api/v1/tasks/${encodeURIComponent(key)}/report?format=bundle`}
                target="_blank"
                rel="noreferrer"
                title={t("下载证据包 (.zip)", "Download evidence bundle (.zip)")}
              >
                <Icon name="download" size={13} />
                <span className="hide-sm">.zip</span>
              </a>
            </>
          )}
          <IconButton icon="x" label={t("关闭", "Close")} onClick={closeIssue} />
        </div>
        {d && (
          <>
            <h2 className="drawer-title">{d.task.name}</h2>
            <div className="props">
              <label className="prop prop-status">
                <StatusIcon status={d.task.boardStatus} />
                <select
                  value={d.task.boardStatus}
                  onChange={(e) => void moveIssue(key, e.target.value as BoardColumn)}
                  aria-label={t("状态", "Status")}
                >
                  {COLUMNS.map((c) => (
                    <option key={c} value={c}>
                      {COL_LABELS[lang][c]}
                    </option>
                  ))}
                </select>
              </label>
              {d.task.assigneeRuntime && (
                <span className="prop">
                  <Icon name="server" size={13} />
                  {d.task.assigneeRuntime}
                </span>
              )}
              {d.task.stats.findings > 0 && (
                <span className="prop">
                  <Icon name="shield" size={13} />
                  {d.task.stats.findings}
                </span>
              )}
              <span className="prop faint" title={fullTime(d.task.updatedAt)}>
                {t("更新于", "Updated")} {timeAgo(d.task.updatedAt, lang)}
              </span>
            </div>
          </>
        )}
      </div>

      {!d ? (
        issueError ? (
          <ErrorState title={t("加载失败", "Couldn't load")} message={issueError} onRetry={() => void refreshAll()} retryLabel={t("重试", "Retry")} />
        ) : (
          <div className="pad">
            <Skeleton rows={8} />
          </div>
        )
      ) : (
        <>
          <Tabs
            idBase="issue"
            label={t("任务详情", "Issue details")}
            value={tab}
            onChange={setTab}
            tabs={[
              { key: "activity", label: t("进展", "Activity"), count: d.comments.length },
              { key: "assets", label: t("资产", "Assets"), count: d.assets.length },
              { key: "findings", label: t("漏洞", "Findings"), count: d.findings.length },
              { key: "evidence", label: t("证据", "Evidence"), count: d.evidence.length },
              { key: "graph", label: t("攻击树", "Attack tree"), count: d.hypotheses.length },
              { key: "agents", label: t("子 Agent", "Agents"), count: issueRuns.length },
              { key: "runs", label: t("运行", "Runs") },
            ]}
          />
          <div className="drawer-body">
            <TabPanel idBase="issue" value={tab}>
              {tab === "activity" && <ActivityTab d={d} onNavigate={setTab} />}
              {tab === "assets" && <AssetsTab d={d} />}
              {tab === "findings" && (
                <FindingsTab
                  d={d}
                  issueKey={key}
                  onViewLineage={
                    onOpenExploration
                      ? (findingId) => {
                          closeIssue();
                          onOpenExploration(key, `finding:${findingId}`);
                        }
                      : undefined
                  }
                />
              )}
              {tab === "evidence" && <EvidenceTab d={d} />}
              {tab === "graph" && (
                <GraphTab
                  d={d}
                  onOpenExploration={
                    onOpenExploration
                      ? () => {
                          closeIssue();
                          onOpenExploration(key);
                        }
                      : undefined
                  }
                />
              )}
              {tab === "agents" && <AgentsTab runs={issueRuns} entries={issueEntries} />}
              {tab === "runs" && (
                <TaskRunsTab
                  taskId={d.task.id}
                  currentRunId={currentRunId}
                  onOpenRun={(runId) => {
                    setHistoryRunId(runId);
                    setHistoryOpen(true);
                  }}
                  onDispatch={() => setDispatchOpen(true)}
                />
              )}
            </TabPanel>
          </div>
        </>
      )}
      </Drawer>
      {d && dispatchOpen && (
        <DispatchRunModal
          issueKey={key}
          taskId={d.task.id}
          taskName={d.task.name}
          assigneeRuntime={d.task.assigneeRuntime}
          onClose={() => setDispatchOpen(false)}
          onOpenHistory={(runId) => {
            setDispatchOpen(false);
            setHistoryRunId(runId);
            setHistoryOpen(true);
          }}
        />
      )}
      {d && historyOpen && (
        <RunHistoryPanel
          taskId={d.task.id}
          taskLabel={`${key} · ${d.task.name}`}
          currentRunId={currentRunId}
          initialRunId={historyRunId}
          onClose={() => {
            setHistoryOpen(false);
            setHistoryRunId("");
          }}
        />
      )}
    </>
  );
}

const KIND_TONE: Record<TaskComment["kind"], Tone> = {
  comment: "neutral",
  milestone: "accent",
  blocker: "bad",
  deliverable: "ok",
  steer: "warn",
};

function pulseStepText(kind: PulseStepKind, count: number, t: (zh: string, en: string) => string): string {
  switch (kind) {
    case "approvals":
      return t(`处理待审批操作 (${count})`, `Resolve pending approvals (${count})`);
    case "goalGate":
      return t(`验收未满足 (${count})`, `Acceptance not met (${count})`);
    case "candidates":
      return t(`验证候选漏洞 (${count})`, `Verify candidate findings (${count})`);
    case "runningHypotheses":
      return t(`跟踪运行中假设 (${count})`, `Follow running hypotheses (${count})`);
    case "pendingHypotheses":
      return t(`推进待执行假设 (${count})`, `Advance pending hypotheses (${count})`);
    case "blockedHypotheses":
      return t(`解除阻塞假设 (${count})`, `Unblock hypotheses (${count})`);
    case "waitingHypotheses":
      return t(`等待审批的假设 (${count})`, `Hypotheses waiting for approval (${count})`);
    case "coverageGap":
      return t(`继续覆盖剩余资产 (${count})`, `Cover remaining assets (${count})`);
    case "reportReady":
      return t("当前没有阻塞项，可生成报告或结束任务", "No blockers — ready to report or close");
  }
  return "";
}

function TaskPulseSection({ d, onNavigate }: { d: TaskDetailResponse; onNavigate: (tab: DrawerTab) => void }) {
  const { t } = useWorkspace();
  const pulse = buildTaskPulse(d);
  const coverage = pulse.coverage;
  return (
    <section>
      <SectionLabel>{t("任务态势", "Task pulse")}</SectionLabel>
      {coverage && (
        <div className="coverage">
          <div className="coverage-row">
            <span>{t("测试覆盖", "Coverage")}</span>
            <span className="mono">
              {coverage.tested}/{coverage.total} · {coverage.percent}%
            </span>
          </div>
          <div
            className="meter"
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={coverage.percent}
            aria-label={t("测试覆盖", "Coverage")}
          >
            <span style={{ width: `${coverage.percent}%` }} />
          </div>
        </div>
      )}
      <div className="pill-row">
        <Pill tone={pulse.hypotheses.running > 0 ? "info" : "neutral"}>
          {t(
            `假设 运行 ${pulse.hypotheses.running} / 待执行 ${pulse.hypotheses.pending} / 阻塞 ${pulse.hypotheses.blocked}`,
            `Hypotheses ${pulse.hypotheses.running} running / ${pulse.hypotheses.pending} pending / ${pulse.hypotheses.blocked} blocked`
          )}
        </Pill>
        <Pill tone={pulse.findings.candidate > 0 ? "warn" : "neutral"}>
          {t(
            `候选漏洞 ${pulse.findings.candidate} / 其他 ${pulse.findings.other}`,
            `Candidates ${pulse.findings.candidate} / other ${pulse.findings.other}`
          )}
        </Pill>
        <Pill tone={pulse.approvalsPending > 0 ? "bad" : "neutral"}>
          {t(`待审批 ${pulse.approvalsPending}`, `Pending approvals ${pulse.approvalsPending}`)}
        </Pill>
        {pulse.goalGate && (
          <Pill tone={pulse.goalGate.allowed ? "ok" : "bad"}>
            {pulse.goalGate.allowed
              ? t(
                  `验收 ${pulse.goalGate.verifiedRequired}/${pulse.goalGate.totalRequired} · 可 goal_met`,
                  `Acceptance ${pulse.goalGate.verifiedRequired}/${pulse.goalGate.totalRequired} · goal_met open`
                )
              : t(
                  `验收 ${pulse.goalGate.verifiedRequired}/${pulse.goalGate.totalRequired} · 未满足`,
                  `Acceptance ${pulse.goalGate.verifiedRequired}/${pulse.goalGate.totalRequired} · blocked`
                )}
          </Pill>
        )}
      </div>
      <div className="pill-row">
        {pulse.steps.map((step) => {
          const label = pulseStepText(step.kind, step.count, t);
          if (step.kind === "reportReady" || !step.tab) {
            return (
              <Pill key={step.kind} tone={step.tone}>
                {label}
              </Pill>
            );
          }
          return (
            <button
              key={step.kind}
              type="button"
              className="btn btn-sm"
              onClick={() => onNavigate(step.tab as DrawerTab)}
            >
              {label}
            </button>
          );
        })}
      </div>
    </section>
  );
}

function criterionTone(status: string): Tone {
  switch ((status || "").toLowerCase()) {
    case "verified":
      return "ok";
    case "falsified":
      return "bad";
    case "partial":
      return "warn";
    default:
      return "neutral";
  }
}

function AcceptanceSection({ d }: { d: TaskDetailResponse }) {
  const { t } = useWorkspace();
  const gate = d.goalGate;
  const criteria = gate?.remaining || d.situation?.criteria || [];
  const untested = d.situation?.untestedTop || [];
  if (!gate && criteria.length === 0 && untested.length === 0) return null;
  return (
    <section>
      <SectionLabel>{t("验收与阻塞", "Acceptance & blockers")}</SectionLabel>
      {gate && (
        <div className="pill-row">
          <Pill tone={gate.allowed ? "ok" : "bad"}>
            {gate.allowed ? t("goal_met 已允许", "goal_met allowed") : t("goal_met 被阻塞", "goal_met blocked")}
          </Pill>
          <Pill mono>
            {t(
              `必需验收 ${gate.verifiedRequired}/${gate.totalRequired}`,
              `Required ${gate.verifiedRequired}/${gate.totalRequired}`
            )}
          </Pill>
          {gate.recommendedStatus && <Pill mono>{gate.recommendedStatus}</Pill>}
        </div>
      )}
      {gate && gate.blockers && gate.blockers.length > 0 && (
        <div className="acceptance-list">
          {gate.blockers.slice(0, 6).map((blocker, idx) => (
            <div key={idx} className="acceptance-blocker mono">
              {blocker}
            </div>
          ))}
          {gate.blockers.length > 6 && (
            <div className="faint small">{t(`还有 ${gate.blockers.length - 6} 个阻塞项`, `${gate.blockers.length - 6} more blockers`)}</div>
          )}
        </div>
      )}
      {criteria.length > 0 && (
        <div className="acceptance-list">
          {criteria.slice(0, 6).map((c) => (
            <div key={c.id} className="acceptance-item">
              <div className="acceptance-item-head">
                <Pill tone={criterionTone(c.status)}>{c.status}</Pill>
                {c.required && <Pill tone="accent">{t("必需", "Required")}</Pill>}
                <span className="strong small break">{c.statement}</span>
              </div>
              {c.blocker && <div className="acceptance-blocker small">{c.blocker}</div>}
            </div>
          ))}
          {criteria.length > 6 && (
            <div className="faint small">{t(`还有 ${criteria.length - 6} 条验收项`, `${criteria.length - 6} more criteria`)}</div>
          )}
        </div>
      )}
      {untested.length > 0 && (
        <div className="pill-row">
          <span className="faint small">{t("未覆盖资产（Top）", "Untested assets (top)")}</span>
          {untested.slice(0, 5).map((a) => (
            <Pill key={a.id} mono title={a.url || a.value}>
              {a.value || a.url}
            </Pill>
          ))}
        </div>
      )}
    </section>
  );
}

function ActivityTab({ d, onNavigate }: { d: TaskDetailResponse; onNavigate: (tab: DrawerTab) => void }) {
  const { t, lang, openIssue, postComment, addSubTask } = useWorkspace();
  const [text, setText] = useState("");
  const [steer, setSteer] = useState(false);
  const [sub, setSub] = useState("");

  const submitComment = async () => {
    const v = text.trim();
    if (!v) return;
    if (await postComment(d.task, v, steer)) setText("");
  };
  const submitSub = async () => {
    const v = sub.trim();
    if (!v) return;
    if (await addSubTask(d.task, v)) setSub("");
  };

  return (
    <div className="activity">
      <section>
        <SectionLabel>{t("目标与范围", "Goal & scope")}</SectionLabel>
        {d.task.goal ? <Markdown text={d.task.goal} onIssueClick={openIssue} /> : <p className="prose faint">—</p>}
        {d.task.description && d.task.description !== d.task.goal && (
          <Markdown text={d.task.description} className="muted" onIssueClick={openIssue} />
        )}
        {d.task.scope.length > 0 && (
          <div className="pill-row">
            {d.task.scope.map((s) => (
              <span key={s} className={cx("scope", s.startsWith("!") && "excluded")}>
                {s}
              </span>
            ))}
          </div>
        )}
      </section>

      <TaskPulseSection d={d} onNavigate={onNavigate} />

      <AcceptanceSection d={d} />

      <section>
        <SectionLabel>
          {t("子任务", "Sub-issues")} <span className="count">{d.subTasks.length}</span>
        </SectionLabel>
        <div className="sub-list">
          {d.subTasks.map((st) => (
            <button key={st.id} className="row sub-row" onClick={() => openIssue(issueRef(st))}>
              <StatusIcon status={st.boardStatus} />
              <span className="issue-key">{st.issueKey}</span>
              <span className="row-title">{st.name}</span>
              <span className="faint small hide-sm">{COL_LABELS[lang][st.boardStatus] || st.boardStatus}</span>
            </button>
          ))}
          <form
            className="inline-add"
            onSubmit={(e) => {
              e.preventDefault();
              void submitSub();
            }}
          >
            <Icon name="plus" size={14} />
            <input
              className="input-bare"
              value={sub}
              onChange={(e) => setSub(e.target.value)}
              placeholder={t("添加子任务…", "Add sub-issue…")}
              aria-label={t("子任务标题", "Sub-issue title")}
            />
            {sub.trim() && (
              <button type="submit" className="btn btn-sm">
                {t("添加", "Add")}
              </button>
            )}
          </form>
        </div>
      </section>

      <section>
        <SectionLabel>{t("时间线", "Timeline")}</SectionLabel>
        {d.comments.length === 0 ? (
          <div className="faint small">{t("暂无进展", "Nothing yet.")}</div>
        ) : (
          <ol className="timeline">
            {d.comments.map((c) => (
              <li key={c.id} className={cx("tl-item", `tl-${c.kind}`)}>
                <span className="tl-marker" aria-hidden="true" />
                <div className="tl-content">
                  <div className="tl-head">
                    <span className="tl-author">{c.authorName}</span>
                    {c.kind !== "comment" && <Pill tone={KIND_TONE[c.kind]}>{c.kind}</Pill>}
                    {c.milestone && <span className="faint small">{c.milestone}</span>}
                    <span className="tl-time" title={fullTime(c.createdAt)}>
                      {timeAgo(c.createdAt, lang)}
                    </span>
                  </div>
                  <div className="tl-body">
                    <Markdown text={c.body} onIssueClick={openIssue} />
                  </div>
                </div>
              </li>
            ))}
          </ol>
        )}
      </section>

      <form
        className="comment-box"
        onSubmit={(e) => {
          e.preventDefault();
          void submitComment();
        }}
      >
        <textarea
          className="textarea"
          rows={3}
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
              e.preventDefault();
              void submitComment();
            }
          }}
          placeholder={t("写评论…", "Leave a comment…")}
          aria-label={t("评论", "Comment")}
        />
        <div className="comment-actions">
          <label className="check">
            <input type="checkbox" checked={steer} onChange={(e) => setSteer(e.target.checked)} />
            {t("同时转向运行中的 CLI", "Also steer the running CLI")}
          </label>
          <button type="submit" className="btn btn-primary btn-sm" disabled={!text.trim()}>
            {steer ? t("评论并转向", "Comment & steer") : t("评论", "Comment")}
          </button>
        </div>
      </form>
    </div>
  );
}

function AssetsTab({ d }: { d: TaskDetailResponse }) {
  const { t } = useWorkspace();
  const cov = d.coverage;
  return (
    <div className="tab-stack">
      {cov && (
        <div className="coverage">
          <div className="coverage-row">
            <span>{t("测试覆盖", "Coverage")}</span>
            <span className="mono">
              {cov.tested}/{cov.total} · {Math.round(cov.coveragePercent || 0)}%
            </span>
          </div>
          <div
            className="meter"
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={Math.round(cov.coveragePercent || 0)}
            aria-label={t("测试覆盖", "Coverage")}
          >
            <span style={{ width: `${Math.min(100, cov.coveragePercent || 0)}%` }} />
          </div>
        </div>
      )}
      {d.assets.length === 0 ? (
        <EmptyState compact icon="target" title={t("暂无资产", "No assets yet")} />
      ) : (
        <div className="table-wrap">
          <table className="table stack">
            <thead>
              <tr>
                <th>{t("资产", "Asset")}</th>
                <th>{t("类型", "Type")}</th>
                <th>HTTP</th>
                <th>IP / Port</th>
                <th>Tech</th>
              </tr>
            </thead>
            <tbody>
              {d.assets.map((a) => (
                <tr key={a.id}>
                  <td className="mono strong break" data-label={t("资产", "Asset")}>
                    {a.url || a.value}
                  </td>
                  <td data-label={t("类型", "Type")}>
                    <Pill>{a.type}</Pill>
                  </td>
                  <td data-label="HTTP">
                    {a.statusCode ? (
                      <Pill tone={statusTone(a.statusCode)} mono>
                        {a.statusCode}
                      </Pill>
                    ) : (
                      <span className="faint">—</span>
                    )}
                  </td>
                  <td className="mono muted" data-label="IP / Port">
                    {a.ip || "—"}
                    {a.port ? `:${a.port}` : ""}
                  </td>
                  <td data-label="Tech">
                    <div className="pill-row">
                      {(a.tech || []).map((tc) => (
                        <Pill key={tc} tone="accent">
                          {tc}
                        </Pill>
                      ))}
                      {!(a.tech || []).length && <span className="faint">—</span>}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function FindingsTab({
  d,
  issueKey,
  onViewLineage,
}: {
  d: TaskDetailResponse;
  issueKey: string;
  onViewLineage?: (findingId: string) => void;
}) {
  const { t } = useWorkspace();
  if (d.findings.length === 0) return <EmptyState compact icon="shield" title={t("暂无已确认漏洞", "No verified findings yet")} />;
  return (
    <div className="tab-stack">
      {d.findings.map((f, i) => (
        <details key={f.id} className="fold" open={i === 0}>
          <summary>
            <SevBadge sev={f.severity} />
            <span className="fold-title">{f.title}</span>
            <Icon name="chevronDown" size={14} className="fold-chevron" />
          </summary>
          <div className="fold-body">
            <FindingDetail
              finding={f}
              evidence={d.evidence.filter((e) => e.findingId === f.id || e.links?.some((l) => l.targetKind === "finding" && l.targetId === f.id))}
              artifacts={d.artifacts}
              issueKey={issueKey}
              onViewLineage={onViewLineage}
              headingLevel={3}
              inFold
            />
          </div>
        </details>
      ))}
    </div>
  );
}

function EvidenceTab({ d }: { d: TaskDetailResponse }) {
  const { t } = useWorkspace();
  if (d.evidence.length === 0) {
    return (
      <EmptyState
        compact
        icon="vault"
        title={t("暂无正式证据", "No proofs recorded yet")}
        hint={t(
          "已验证的漏洞实证、安全门禁排除证明与关键暴露面报文会在此集中展示。",
          "Vulnerability proofs, verified defensive controls, and key HTTP/command proofs for this issue appear here."
        )}
      />
    );
  }
  return (
    <div className="tab-stack">
      {d.evidence.map((ev, i) => {
        const item = evidenceToItem(ev);
        return (
          <details key={ev.id} className="fold" open={i === 0}>
            <summary>
              <ProofCategoryBadge category={item.category} />
              <ProofKindSummaryPill item={item} />
              <span className="fold-title">{item.title}</span>
              <NodeBadge runtimeId={item.runtimeId} viaRuntimeId={item.viaRuntimeId} compact />
              <Icon name="chevronDown" size={14} className="fold-chevron" />
            </summary>
            <div className="fold-body">
              <ProofBody item={item} maxHeight={280} />
            </div>
          </details>
        );
      })}
    </div>
  );
}

const HYP_TONE = (s: Hypothesis["status"]): Tone =>
  s === "verified" ? "ok" : s === "waiting_approval" ? "bad" : s === "running" ? "warn" : "neutral";

function GraphTab({ d, onOpenExploration }: { d: TaskDetailResponse; onOpenExploration?: () => void }) {
  const { t } = useWorkspace();
  return (
    <div className="tab-stack">
      {onOpenExploration && (
        <div className="pill-row">
          <button type="button" className="btn btn-sm" onClick={onOpenExploration}>
            <Icon name="branch" size={13} />
            <span>{t("在探索图谱中查看任务谱系", "View task lineage in exploration graph")}</span>
          </button>
        </div>
      )}
      <section>
        <SectionLabel>
          {t("测试身份", "Identities")} <span className="count">{d.identities.length}</span>
        </SectionLabel>
        {d.identities.length === 0 ? (
          <div className="faint small">{t("暂无多角色凭证", "No identities registered.")}</div>
        ) : (
          <div className="pill-row">
            {d.identities.map((idn) => (
              <span key={idn.id} className={cx("identity", !idn.valid && "invalid")} title={idn.note || idn.source}>
                <Icon name="key" size={12} />
                {idn.roleName}
                <span className="faint">{idn.kind}</span>
              </span>
            ))}
          </div>
        )}
      </section>
      <section>
        <SectionLabel>
          {t("攻击假设", "Hypotheses")} <span className="count">{d.hypotheses.length}</span>
        </SectionLabel>
        {d.hypotheses.length === 0 ? (
          <div className="faint small">{t("暂无假设", "No hypotheses yet.")}</div>
        ) : (
          <div className="hyp-list">
            {d.hypotheses.map((h) => (
              <div key={h.id} className="hyp">
                <div className="hyp-head">
                  <Icon name="branch" size={14} className="faint" />
                  <span className="hyp-title">{h.title}</span>
                  <Pill tone={HYP_TONE(h.status)}>{h.status}</Pill>
                  {h.ready === true && <Pill tone="ok">{t("就绪", "Ready")}</Pill>}
                  {h.ready === false && <Pill tone="warn">{t("阻塞", "Blocked")}</Pill>}
                  {h.claimable && <Pill tone="info">{t("可认领", "Claimable")}</Pill>}
                </div>
                <div className="hyp-meta">
                  <Pill>{h.domain}</Pill>
                  <Pill mono>{h.riskLevel}</Pill>
                  {h.evidenceGrade && <Pill mono>{h.evidenceGrade}</Pill>}
                  {h.targetValue && <span className="mono muted small break">{h.targetValue}</span>}
                </div>
                {h.dependsOn && h.dependsOn.length > 0 && (
                  <div className="faint small mono">
                    {t("依赖", "depends_on")}: {h.dependsOn.join(", ")}
                  </div>
                )}
                {h.blockers && h.blockers.length > 0 && (
                  <div className="acceptance-blocker small">
                    {t("阻塞原因", "Blockers")}: {h.blockers.join("; ")}
                  </div>
                )}
                {h.conclusion && (
                  <div className="hyp-conclusion">
                    <Markdown text={h.conclusion} />
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

function AgentsTab({ runs, entries }: { runs: AgentRun[]; entries: LiveTurnEntry[] }) {
  const { t } = useWorkspace();
  if (runs.length === 0) {
    return <EmptyState compact icon="sparkle" title={t("暂无子 Agent 运行", "No agent runs yet")} />;
  }
  return (
    <div className="tab-stack">
      <AgentRunList runs={runs} entries={entries} maxSteps={20} />
    </div>
  );
}
