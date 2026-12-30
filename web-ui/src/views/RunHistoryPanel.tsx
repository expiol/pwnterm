import { useEffect, useMemo, useState } from "react";
import type { Run, RunTranscriptResponse } from "../types";
import { cx, fullTime, timeAgo } from "../lib/format";
import { runStatusLabel, runStatusTone, shortRunId, sortRuns } from "../lib/console";
import { useListQuery, useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { Modal } from "../components/Overlay";
import { EmptyState, ErrorState, IconButton, Pill, Skeleton } from "../components/ui";
import { TranscriptRunGroups } from "./RunGroups";

/** Shared run list: status, time, model, and the current-run marker. */
export function RunList({
  runs,
  selectedId,
  currentRunId,
  onSelect,
}: {
  runs: Run[];
  selectedId?: string;
  currentRunId?: string;
  onSelect: (runId: string) => void;
}) {
  const { t, lang } = useWorkspace();
  return (
    <div className="run-list" aria-label={t("运行列表", "Run list")}>
      {runs.map((run) => {
        const selected = !!selectedId && run.id === selectedId;
        return (
          <button
            type="button"
            key={run.id}
            className={cx("run-item", selected && "is-selected")}
            aria-pressed={selected}
            onClick={() => onSelect(run.id)}
          >
            <div className="run-item-head">
              <Pill tone={runStatusTone(run.status)}>{runStatusLabel(run.status, t)}</Pill>
              {run.id === currentRunId && <Pill tone="accent">{t("当前", "Current")}</Pill>}
              {run.kind && <Pill mono>{run.kind}</Pill>}
            </div>
            <div className="run-item-id mono" title={run.id}>
              {shortRunId(run.id)}
            </div>
            <div className="run-item-meta">
              <span className="mono">{run.modelId || "—"}</span>
              <span className="faint" title={fullTime(run.createdAt)}>
                {timeAgo(run.createdAt, lang)}
              </span>
            </div>
            {(run.sessionId || run.endedAt) && (
              <div className="run-item-sub mono faint">
                {run.sessionId && <span title={run.sessionId}>{run.sessionId}</span>}
                {run.sessionId && run.endedAt && <span> · </span>}
                {run.endedAt && (
                  <span title={fullTime(run.endedAt)}>
                    {t("结束于", "ended")} {timeAgo(run.endedAt, lang)}
                  </span>
                )}
              </div>
            )}
          </button>
        );
      })}
    </div>
  );
}

/** Issue-drawer "运行" tab: task runs with click-through to the transcript. */
export function TaskRunsTab({
  taskId,
  currentRunId,
  onOpenRun,
  onDispatch,
}: {
  taskId: string;
  currentRunId?: string;
  onOpenRun: (runId: string) => void;
  onDispatch: () => void;
}) {
  const { t } = useWorkspace();
  const path = taskId ? `/api/v1/runs?task_id=${encodeURIComponent(taskId)}&limit=30` : null;
  const { data, loading, error, reload } = useListQuery<{ items: Run[] }>(path, !!taskId);
  const runs = useMemo(() => sortRuns(data?.items || []), [data]);

  if (loading && !data) {
    return (
      <div className="pad">
        <Skeleton rows={4} />
      </div>
    );
  }
  if (error && !data) {
    return (
      <ErrorState
        title={t("加载运行记录失败", "Couldn't load runs")}
        message={error}
        onRetry={reload}
        retryLabel={t("重试", "Retry")}
      />
    );
  }

  return (
    <div className="tab-stack runs-tab">
      <div className="run-tab-head">
        <button type="button" className="btn btn-sm btn-primary" onClick={onDispatch}>
          <Icon name="play" size={12} />
          {t("派发运行", "Dispatch run")}
        </button>
        <span className="faint small">{t("点击一条运行查看 transcript", "Select a run to view its transcript")}</span>
        <span className="spacer" />
        <IconButton icon="refresh" label={t("刷新运行记录", "Refresh runs")} onClick={reload} />
      </div>
      {error && (
        <div className="form-error" role="alert">
          <Icon name="alert" size={13} />
          <span>{error}</span>
          <button type="button" className="btn btn-sm" onClick={reload}>
            {t("重试", "Retry")}
          </button>
        </div>
      )}
      {runs.length === 0 ? (
        <EmptyState
          compact
          icon="play"
          title={t("尚无运行记录", "No runs yet")}
          hint={t(
            "派发一次运行，或从运行控制台发送指令后，这里会出现运行历史。",
            "Dispatch a run, or send a prompt from the Run Console, and its history appears here."
          )}
        />
      ) : (
        <RunList runs={runs} currentRunId={currentRunId} onSelect={onOpenRun} />
      )}
    </div>
  );
}

/**
 * Run history modal: lists runs for an engagement (or recent runs when
 * unbound) and loads `/runs/{id}/transcript` for the selected run.
 */
export function RunHistoryPanel({
  taskId,
  taskLabel,
  currentRunId,
  initialRunId,
  onSelectRun,
  onClose,
}: {
  taskId: string;
  taskLabel?: string;
  currentRunId?: string;
  initialRunId?: string;
  /** Lets the host mirror the selected run into the URL / deep link. */
  onSelectRun?: (runId: string) => void;
  onClose: () => void;
}) {
  const { t } = useWorkspace();
  const listPath = taskId
    ? `/api/v1/runs?task_id=${encodeURIComponent(taskId)}&limit=50`
    : "/api/v1/runs?limit=50";
  const { data, loading, error, reload } = useListQuery<{ items: Run[] }>(listPath, true);
  const runs = useMemo(() => sortRuns(data?.items || []), [data]);
  const [selectedRunId, setSelectedRunId] = useState(initialRunId || "");

  useEffect(() => {
    if (initialRunId) setSelectedRunId(initialRunId);
  }, [initialRunId]);

  useEffect(() => {
    if (selectedRunId) return;
    const next = currentRunId || runs[0]?.id || "";
    if (!next) return;
    setSelectedRunId(next);
    onSelectRun?.(next);
  }, [selectedRunId, currentRunId, runs, onSelectRun]);

  const transcriptPath = selectedRunId ? `/api/v1/runs/${encodeURIComponent(selectedRunId)}/transcript` : null;
  const tq = useListQuery<RunTranscriptResponse>(transcriptPath, !!selectedRunId);
  // useListQuery keeps the previous response while the next run loads; only
  // treat it as current when it belongs to the selected run.
  const freshTranscript =
    tq.data && (!tq.data.run || tq.data.run.id === selectedRunId) ? tq.data : null;
  const transcript = freshTranscript?.transcript || [];
  const detailRun = freshTranscript?.run || runs.find((r) => r.id === selectedRunId);
  const transcriptPending =
    !!selectedRunId && !freshTranscript && (tq.loading || !tq.error);

  return (
    <Modal
      title={t("运行历史", "Run history")}
      onClose={onClose}
      width={920}
      footer={
        <button type="button" className="btn" onClick={onClose}>
          {t("关闭", "Close")}
        </button>
      }
    >
      <div className="modal-copy">
        {taskId
          ? t("当前任务", "Engagement")
          : t("未绑定任务 — 显示最近运行", "No engagement bound — showing recent runs")}
        {taskLabel ? `: ${taskLabel}` : ""}
      </div>
      <div className="run-history">
        <aside className="run-history-list" aria-label={t("运行列表", "Run list")}>
          <div className="run-history-head">
            <span className="run-history-count">
              {t("运行", "Runs")} <span className="count">{runs.length}</span>
            </span>
            <span className="spacer" />
            <IconButton icon="refresh" label={t("刷新运行列表", "Refresh runs")} onClick={reload} />
          </div>
          {loading && !data ? (
            <Skeleton rows={5} />
          ) : error && !data ? (
            <ErrorState
              title={t("加载运行记录失败", "Couldn't load runs")}
              message={error}
              onRetry={reload}
              retryLabel={t("重试", "Retry")}
            />
          ) : runs.length === 0 ? (
            <EmptyState
              compact
              icon="play"
              title={t("暂无运行记录", "No runs yet")}
              hint={t("从运行控制台发送指令或派发一次运行后，这里会出现历史。", "Send a prompt from the Run Console or dispatch a run and its history appears here.")}
            />
          ) : (
            <RunList
              runs={runs}
              selectedId={selectedRunId}
              currentRunId={currentRunId}
              onSelect={(runId) => {
                setSelectedRunId(runId);
                onSelectRun?.(runId);
              }}
            />
          )}
          {error && data && (
            <div className="form-error" role="alert">
              <Icon name="alert" size={13} />
              <span>{error}</span>
              <button type="button" className="btn btn-sm" onClick={reload}>
                {t("重试", "Retry")}
              </button>
            </div>
          )}
        </aside>

        <section className="run-history-detail" aria-label={t("运行详情", "Run detail")}>
          {!selectedRunId ? (
            <EmptyState
              compact
              icon="terminal"
              title={t("选择一条运行", "Select a run")}
              hint={t("点击左侧运行查看 transcript。", "Pick a run on the left to view its transcript.")}
            />
          ) : (
            <>
              <div className="run-detail-head">
                <div className="run-detail-id mono" title={selectedRunId}>
                  {selectedRunId}
                </div>
                <div className="pill-row">
                  {detailRun && <Pill tone={runStatusTone(detailRun.status)}>{runStatusLabel(detailRun.status, t)}</Pill>}
                  {detailRun?.modelId && <Pill mono>{detailRun.modelId}</Pill>}
                  {detailRun?.sessionId && (
                    <Pill mono title={detailRun.sessionId}>
                      {detailRun.sessionId}
                    </Pill>
                  )}
                  {detailRun?.createdAt && <span className="faint small">{fullTime(detailRun.createdAt)}</span>}
                </div>
              </div>
              {transcriptPending ? (
                <Skeleton rows={5} />
              ) : tq.error && !freshTranscript ? (
                <ErrorState
                  title={t("加载 transcript 失败", "Couldn't load transcript")}
                  message={tq.error}
                  onRetry={tq.reload}
                  retryLabel={t("重试", "Retry")}
                />
              ) : transcript.length === 0 ? (
                <EmptyState
                  compact
                  icon="terminal"
                  title={t("该运行没有 transcript 记录", "No transcript recorded for this run")}
                  hint={t(
                    "运行事件可能尚未写入，或该运行在产生输出前已结束。",
                    "Run events may not be persisted yet, or the run ended before producing output."
                  )}
                />
              ) : (
                <div className="cli-stream run-transcript">
                  <TranscriptRunGroups entries={transcript} currentRunId={currentRunId} />
                </div>
              )}
            </>
          )}
        </section>
      </div>
    </Modal>
  );
}
