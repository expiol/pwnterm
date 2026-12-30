import { useEffect, useMemo, useState } from "react";
import type { Artifact, Evidence, Finding } from "../types";
import { cx, SEVERITIES, type Severity, timeAgo } from "../lib/format";
import { useListQuery, useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { NodeBadge, NodeFilterSelect } from "../components/NodeBadge";
import { EmptyState, ErrorState, Segmented, SevBadge, Skeleton } from "../components/ui";
import { FindingDetail } from "./FindingDetail";

interface FindingsResponse {
  items: Finding[];
  evidence: Evidence[];
  artifacts: Artifact[];
}

export function FindingsView({
  onOpenExploration,
}: {
  /** Open the exploration graph for an issue, optionally focused on one node. */
  onOpenExploration?: (issueKey: string, focusNodeId?: string) => void;
} = {}) {
  const { t, lang, taskMap, query } = useWorkspace();
  const [sev, setSev] = useState<"" | Severity>("");
  const [runtimeFilter, setRuntimeFilter] = useState("");
  const [selectedId, setSelectedId] = useState("");
  // On narrow screens the detail replaces the list; this tracks whether it is shown.
  const [mobileDetail, setMobileDetail] = useState(false);

  const qs = new URLSearchParams();
  if (sev) qs.set("severity", sev);
  if (runtimeFilter) qs.set("runtime_id", runtimeFilter);
  if (query) qs.set("query", query);
  const { data, loading, error, reload } = useListQuery<FindingsResponse>(`/api/v1/findings?${qs}`, true);
  const items = (data?.items || []).filter(
    (f) => !runtimeFilter || f.runtimeId === runtimeFilter || f.viaRuntimeId === runtimeFilter
  );

  useEffect(() => {
    if (items.length > 0 && !items.some((f) => f.id === selectedId)) setSelectedId(items[0].id);
  }, [items, selectedId]);

  const selected = items.find((f) => f.id === selectedId) || null;
  const selectedIssueKey = selected ? taskMap.get(selected.taskId)?.issueKey : undefined;
  const evidence = useMemo(
    () => (selected ? (data?.evidence || []).filter((e) => e.findingId === selected.id || e.taskId === selected.taskId) : []),
    [data, selected]
  );
  const artifacts = useMemo(
    () => (selected ? (data?.artifacts || []).filter((a) => a.taskId === selected.taskId) : []),
    [data, selected]
  );

  return (
    <div className="view">
      <div className="toolbar">
        <Segmented
          label={t("严重度", "Severity")}
          value={sev || "all"}
          onChange={(k) => setSev(k === "all" ? "" : (k as Severity))}
          options={[
            { key: "all", label: t("全部", "All") },
            ...SEVERITIES.map((s) => ({ key: s, label: <SevBadge sev={s} /> })),
          ]}
        />
        <NodeFilterSelect value={runtimeFilter} onChange={setRuntimeFilter} />
        <span className="toolbar-count">{data ? items.length : ""}</span>
      </div>

      {error ? (
        <ErrorState title={t("加载失败", "Couldn't load")} message={error} onRetry={reload} retryLabel={t("重试", "Retry")} />
      ) : !data && loading ? (
        <div className="pad">
          <Skeleton />
        </div>
      ) : items.length === 0 ? (
        <EmptyState
          icon="shield"
          title={sev || query ? t("没有匹配的漏洞", "No matching findings") : t("还没有漏洞", "No findings yet")}
          hint={sev || query ? undefined : t("确认的漏洞会出现在这里。", "Verified findings show up here.")}
        />
      ) : (
        <div className={cx("split", mobileDetail && "show-detail")}>
          <div className="split-list" role="listbox" aria-label={t("漏洞列表", "Findings")}>
            {items.map((f) => {
              const tk = taskMap.get(f.taskId);
              const sel = selected?.id === f.id;
              return (
                <button
                  key={f.id}
                  role="option"
                  aria-selected={sel}
                  className={cx("row", sel && "selected")}
                  onClick={() => {
                    setSelectedId(f.id);
                    setMobileDetail(true);
                  }}
                >
                  <SevBadge sev={f.severity} />
                  <span className="row-main">
                    <span className="row-title">{f.title}</span>
                    <span className="row-sub mono">{f.url || f.target}</span>
                  </span>
                  <span className="row-side">
                    <NodeBadge runtimeId={f.runtimeId} viaRuntimeId={f.viaRuntimeId} compact />
                    <span className="issue-key">{tk?.issueKey || f.taskId.slice(0, 8)}</span>
                    <span className="faint small">{timeAgo(f.createdAt, lang)}</span>
                  </span>
                </button>
              );
            })}
          </div>
          <div className="split-detail">
            <button className="back-btn" onClick={() => setMobileDetail(false)}>
              <Icon name="chevronLeft" size={15} />
              {t("返回列表", "All findings")}
            </button>
            {selected && (
              <FindingDetail
                key={selected.id}
                finding={selected}
                evidence={evidence}
                artifacts={artifacts}
                issueKey={selectedIssueKey}
                onViewLineage={
                  onOpenExploration && selectedIssueKey
                    ? (findingId) => onOpenExploration(selectedIssueKey, `finding:${findingId}`)
                    : undefined
                }
              />
            )}
          </div>
        </div>
      )}
    </div>
  );
}
