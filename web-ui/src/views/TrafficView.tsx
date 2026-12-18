import { useEffect, useState } from "react";
import type { Traffic } from "../types";
import { cx, fullTime, statusTone, timeAgo } from "../lib/format";
import { useListQuery, useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { NodeBadge, NodeFilterSelect } from "../components/NodeBadge";
import { Code, EmptyState, ErrorState, Pill, Skeleton } from "../components/ui";

const join = (head?: string, body?: string) => [head || "", body || ""].filter(Boolean).join("\n\n");

export function TrafficView() {
  const { t, lang, board, taskMap, query, openIssue } = useWorkspace();
  const [selectedId, setSelectedId] = useState("");
  const [runtimeFilter, setRuntimeFilter] = useState("");
  const [mobileDetail, setMobileDetail] = useState(false);

  const qs = new URLSearchParams();
  if (query) qs.set("query", query);
  if (runtimeFilter) qs.set("runtime_id", runtimeFilter);
  const { data, loading, error, reload } = useListQuery<{ items: Traffic[] }>(`/api/v1/traffic?${qs}`, true);
  const items = (data?.items || []).filter(
    (tr) => !runtimeFilter || tr.runtimeId === runtimeFilter || tr.viaRuntimeId === runtimeFilter
  );

  useEffect(() => {
    if (items.length > 0 && !items.some((x) => x.id === selectedId)) setSelectedId(items[0].id);
  }, [items, selectedId]);
  const sel = items.find((x) => x.id === selectedId);
  const tk = sel ? taskMap.get(sel.taskId) : undefined;

  if (error) return <ErrorState title={t("加载失败", "Couldn't load")} message={error} onRetry={reload} retryLabel={t("重试", "Retry")} />;
  if (!data && loading)
    return (
      <div className="pad">
        <Skeleton />
      </div>
    );
  if (items.length === 0)
    return (
      <EmptyState
        icon="traffic"
        title={query ? t("没有匹配的请求", "No matching requests") : t("还没有流量", "No traffic yet")}
        hint={query ? undefined : t("经过出口网关的请求会记录在这里（已脱敏）。", "Requests through the egress gateway are recorded here, redacted.")}
      />
    );

  return (
    <div className="view">
      {(board?.runtimes || []).length > 1 && (
        <div className="toolbar">
          <NodeFilterSelect value={runtimeFilter} onChange={setRuntimeFilter} />
          <span className="toolbar-count">{items.length}</span>
        </div>
      )}
    <div className={cx("split", mobileDetail && "show-detail")}>
      <div className="split-list" role="listbox" aria-label={t("请求", "Requests")}>
        {items.map((tr) => (
          <button
            key={tr.id}
            role="option"
            aria-selected={tr.id === selectedId}
            className={cx("row traffic-row", tr.id === selectedId && "selected")}
            onClick={() => {
              setSelectedId(tr.id);
              setMobileDetail(true);
            }}
          >
            <span className={cx("method", `m-${tr.method.toLowerCase()}`)}>{tr.method}</span>
            <span className="row-main">
              <span className="row-title mono">{tr.path || tr.url}</span>
              <span className="row-sub mono">{tr.host}</span>
            </span>
            <span className="row-side">
              <NodeBadge runtimeId={tr.runtimeId} viaRuntimeId={tr.viaRuntimeId} compact />
              <Pill tone={statusTone(tr.statusCode)} mono>
                {tr.statusCode}
              </Pill>
              <span className="faint small mono">{tr.durationMs ?? 0}ms</span>
            </span>
          </button>
        ))}
      </div>
      <div className="split-detail">
        <button className="back-btn" onClick={() => setMobileDetail(false)}>
          <Icon name="chevronLeft" size={15} />
          {t("返回列表", "All requests")}
        </button>
        {sel && (
          <div className="traffic-detail">
            <div className="traffic-head">
              <span className={cx("method", `m-${sel.method.toLowerCase()}`)}>{sel.method}</span>
              <Pill tone={statusTone(sel.statusCode)} mono>
                {sel.statusCode}
              </Pill>
              <span className="faint small mono">{sel.durationMs ?? 0}ms</span>
              {tk && (
                <button className="key-link" onClick={() => openIssue(tk.issueKey || tk.id)}>
                  {tk.issueKey}
                </button>
              )}
              <NodeBadge runtimeId={sel.runtimeId} viaRuntimeId={sel.viaRuntimeId} />
              <span className="faint small" title={fullTime(sel.createdAt)}>
                {timeAgo(sel.createdAt, lang)}
              </span>
            </div>
            <h2 className="traffic-url mono">{sel.url}</h2>
            <div className="http-pair">
              <Code label={t("请求 · 已脱敏", "Request · redacted")}>{join(sel.requestHeaders, sel.requestBody)}</Code>
              <Code label={t("响应", "Response")}>{join(sel.responseHeaders, sel.responseBody)}</Code>
            </div>
          </div>
        )}
      </div>
    </div>
    </div>
  );
}
