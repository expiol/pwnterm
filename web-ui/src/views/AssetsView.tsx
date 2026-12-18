import { useState } from "react";
import type { Asset } from "../types";
import { statusTone } from "../lib/format";
import { useListQuery, useWorkspace } from "../lib/workspace";
import { NodeBadge, NodeFilterSelect } from "../components/NodeBadge";
import { EmptyState, ErrorState, Pill, Segmented, Skeleton } from "../components/ui";

const TYPES = ["all", "domain", "ip", "service", "url", "endpoint"] as const;
type AssetType = (typeof TYPES)[number];
const TYPE_LABEL: Record<Exclude<AssetType, "all">, string> = {
  domain: "Domain",
  ip: "IP",
  service: "Service",
  url: "URL",
  endpoint: "Endpoint",
};

export function AssetsView() {
  const { t, board, taskMap, query, openIssue } = useWorkspace();
  const [type, setType] = useState<AssetType>("all");
  const [taskId, setTaskId] = useState("");
  const [runtimeFilter, setRuntimeFilter] = useState("");

  const qs = new URLSearchParams();
  if (taskId) qs.set("task_id", taskId);
  if (type !== "all") qs.set("type", type);
  if (query) qs.set("query", query);
  const { data, loading, error, reload } = useListQuery<{ items: Asset[] }>(`/api/v1/assets?${qs}`, true);
  const items = (data?.items || []).filter(
    (a) => !runtimeFilter || a.runtimeId === runtimeFilter || a.viaRuntimeId === runtimeFilter
  );

  return (
    <div className="view">
      <div className="toolbar">
        <Segmented
          label={t("资产类型", "Asset type")}
          value={type}
          onChange={setType}
          options={TYPES.map((k) => ({ key: k, label: k === "all" ? t("全部", "All") : TYPE_LABEL[k] }))}
        />
        <select className="select" value={taskId} onChange={(e) => setTaskId(e.target.value)} aria-label={t("任务", "Issue")}>
          <option value="">{t("全部任务", "All issues")}</option>
          {(board?.tasks || []).map((tk) => (
            <option key={tk.id} value={tk.id}>
              {tk.issueKey} · {tk.name}
            </option>
          ))}
        </select>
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
          icon="target"
          title={query || type !== "all" || taskId ? t("没有匹配的资产", "No matching assets") : t("还没有资产", "No assets yet")}
          hint={query || type !== "all" || taskId ? undefined : t("侦察结果会出现在这里。", "Recon results show up here.")}
        />
      ) : (
        <div className="table-wrap">
          <table className="table stack">
            <thead>
              <tr>
                <th>{t("资产", "Asset")}</th>
                <th>{t("类型", "Type")}</th>
                <th>HTTP</th>
                <th>IP / Port</th>
                <th>{t("标题 / 指纹", "Title / tech")}</th>
                <th>{t("来源", "Source")}</th>
                <th>{t("任务", "Issue")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((a) => {
                const tk = taskMap.get(a.taskId);
                const key = tk?.issueKey || a.taskId;
                return (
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
                    <td data-label={t("标题 / 指纹", "Title / tech")}>
                      {a.title && <div className="cell-title">{a.title}</div>}
                      {(a.tech || []).length > 0 && (
                        <div className="pill-row">
                          {(a.tech || []).map((tc) => (
                            <Pill key={tc} tone="accent">
                              {tc}
                            </Pill>
                          ))}
                        </div>
                      )}
                      {!a.title && !(a.tech || []).length && <span className="faint">—</span>}
                    </td>
                    <td className="mono muted" data-label={t("来源", "Source")}>
                      {a.runtimeId || a.viaRuntimeId ? (
                        <NodeBadge runtimeId={a.runtimeId} viaRuntimeId={a.viaRuntimeId} compact />
                      ) : (
                        a.source || "agent"
                      )}
                    </td>
                    <td data-label={t("任务", "Issue")}>
                      <button className="key-link" onClick={() => openIssue(key)}>
                        {tk?.issueKey || a.taskId.slice(0, 8)}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
