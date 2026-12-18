import { useMemo, useState } from "react";
import type { Artifact, Evidence, Finding } from "../types";
import { artifactToItem, evidenceToItem, type VaultItem } from "../lib/evidence";
import { formatBytes, fullTime, shortSha, timeAgo } from "../lib/format";
import { useListQuery, useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { NodeBadge, NodeFilterSelect } from "../components/NodeBadge";
import { Lightbox } from "../components/Overlay";
import { ProofBody, ProofCard, ProofCategoryBadge, ProofKindSummaryPill } from "../components/ProofCard";
import { Code, CopyButton, EmptyState, ErrorState, IconButton, Pill, Segmented, Skeleton } from "../components/ui";

interface FindingsResponse {
  items: Finding[];
  evidence: Evidence[];
  artifacts: Artifact[];
}

type ProofFilter = "all" | "finding_proof" | "control_verified" | "surface_proof" | "archives";
type Since = "any" | "24h" | "7d" | "30d";
const SINCE_MS: Record<Since, number> = { any: 0, "24h": 864e5, "7d": 7 * 864e5, "30d": 30 * 864e5 };

export function EvidenceView() {
  const { t, lang, board, taskMap, query, openIssue } = useWorkspace();
  const [filter, setFilter] = useState<ProofFilter>("all");
  const [taskId, setTaskId] = useState("");
  const [runtimeFilter, setRuntimeFilter] = useState("");
  const [since, setSince] = useState<Since>("any");
  const [openId, setOpenId] = useState("");

  const qs = new URLSearchParams();
  if (query) qs.set("query", query);
  const { data, loading, error, reload } = useListQuery<FindingsResponse>(`/api/v1/findings?${qs}`, true);

  const proofs = useMemo<VaultItem[]>(() => {
    return (data?.evidence || [])
      .map(evidenceToItem)
      .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  }, [data]);

  const archives = useMemo<VaultItem[]>(() => {
    return (data?.artifacts || [])
      .map(artifactToItem)
      .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  }, [data]);

  const findingById = useMemo(() => new Map((data?.items || []).map((f) => [f.id, f])), [data]);

  const matchCommon = (it: VaultItem, q: string, cutoff: number) => {
    if (taskId && it.taskId !== taskId) return false;
    if (runtimeFilter && it.runtimeId !== runtimeFilter && it.viaRuntimeId !== runtimeFilter) return false;
    if (cutoff && Date.parse(it.createdAt) < cutoff) return false;
    if (q) {
      const hay = [
        it.title,
        it.claim,
        it.host,
        it.kind,
        it.tool,
        it.summary,
        it.sha256,
        it.reproCmd,
        it.content,
        ...it.links.map((l) => l.title),
        taskMap.get(it.taskId)?.issueKey,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  };

  const q = query.toLowerCase();
  const cutoff = SINCE_MS[since] ? Date.now() - SINCE_MS[since] : 0;

  const filteredProofs = useMemo(() => {
    return proofs.filter((it) => {
      if (filter !== "all" && filter !== "archives" && it.category !== filter) return false;
      return matchCommon(it, q, cutoff);
    });
  }, [proofs, filter, taskId, runtimeFilter, since, q, cutoff, taskMap]);

  const filteredArchives = useMemo(() => {
    return archives.filter((it) => matchCommon(it, q, cutoff));
  }, [archives, taskId, runtimeFilter, since, q, cutoff, taskMap]);

  const counts = useMemo(
    () => ({
      all: proofs.length,
      finding_proof: proofs.filter((i) => i.category === "finding_proof").length,
      control_verified: proofs.filter((i) => i.category === "control_verified").length,
      surface_proof: proofs.filter((i) => i.category === "surface_proof").length,
      archives: archives.length,
    }),
    [proofs, archives]
  );

  const activeList = filter === "archives" ? filteredArchives : filteredProofs;
  const openIndex = activeList.findIndex((i) => i.id === openId);
  const hasActiveFilter = filter !== "all" || !!taskId || !!runtimeFilter || since !== "any" || !!query;

  return (
    <div className="view">
      <div className="toolbar">
        <Segmented
          label={t("证据分类", "Proof category")}
          value={filter === "archives" ? "all" : filter}
          onChange={(v) => setFilter(v)}
          options={[
            { key: "all", label: <>{t("全部证据", "All proofs")} <span className="seg-count">{counts.all}</span></> },
            { key: "finding_proof", label: <>{t("漏洞实证", "Findings")} <span className="seg-count">{counts.finding_proof}</span></> },
            { key: "control_verified", label: <>{t("门禁已验证", "Controls")} <span className="seg-count">{counts.control_verified}</span></> },
            { key: "surface_proof", label: <>{t("暴露面实证", "Surface")} <span className="seg-count">{counts.surface_proof}</span></> },
          ]}
        />
        <div className="toolbar-group">
          <select className="select" value={taskId} onChange={(e) => setTaskId(e.target.value)} aria-label={t("任务", "Issue")}>
            <option value="">{t("全部任务", "All issues")}</option>
            {(board?.tasks || []).map((tk) => (
              <option key={tk.id} value={tk.id}>
                {tk.issueKey} · {tk.name}
              </option>
            ))}
          </select>
          <NodeFilterSelect value={runtimeFilter} onChange={setRuntimeFilter} />
          <select className="select" value={since} onChange={(e) => setSince(e.target.value as Since)} aria-label={t("时间", "Time")}>
            <option value="any">{t("任意时间", "Any time")}</option>
            <option value="24h">{t("24 小时内", "Last 24h")}</option>
            <option value="7d">{t("7 天内", "Last 7 days")}</option>
            <option value="30d">{t("30 天内", "Last 30 days")}</option>
          </select>
        </div>
        <span className="toolbar-spacer" />
        {counts.archives > 0 && (
          <button
            type="button"
            className={filter === "archives" ? "btn btn-primary btn-sm" : "btn btn-sm"}
            onClick={() => setFilter(filter === "archives" ? "all" : "archives")}
            title={t("查看扫描器冷归档原始输出（与正式证据分离）", "Inspect cold scanner archives (kept separate from formal proofs)")}
          >
            <Icon name="terminal" size={13} />
            <span>
              {t("扫描归档", "Scanner archives")} ({counts.archives})
            </span>
          </button>
        )}
      </div>

      {error ? (
        <ErrorState title={t("加载失败", "Couldn't load")} message={error} onRetry={reload} retryLabel={t("重试", "Retry")} />
      ) : !data && loading ? (
        <div className="pad">
          <Skeleton />
        </div>
      ) : activeList.length === 0 ? (
        <EmptyState
          icon="vault"
          title={
            filter === "archives"
              ? t("暂无扫描归档", "No scanner archives")
              : hasActiveFilter
                ? t("没有匹配的证据", "No matching proofs")
                : t("暂无正式安全证据", "No formal proofs yet")
          }
          hint={
            hasActiveFilter
              ? undefined
              : t(
                  "漏洞实证、多角色越权对比矩阵、已验证的安全门禁排除证明和关键暴露报文都会结构化归档在这里。",
                  "Vulnerability proofs, multi-role auth matrices, verified defensive controls, and key HTTP/command proofs appear here."
                )
          }
          action={
            hasActiveFilter ? (
              <button
                className="btn"
                onClick={() => {
                  setFilter("all");
                  setTaskId("");
                  setRuntimeFilter("");
                  setSince("any");
                }}
              >
                {t("清除筛选", "Clear filters")}
              </button>
            ) : undefined
          }
        />
      ) : filter === "archives" ? (
        <div className="vault-list" role="list">
          {filteredArchives.map((it) => (
            <button key={it.id} role="listitem" className="row vault-row" onClick={() => setOpenId(it.id)}>
              <span className="vault-row-icon">
                <Icon name="terminal" size={15} />
              </span>
              <span className="row-main">
                <span className="row-title">{it.tool || it.title}</span>
                <span className="row-sub">{it.summary?.split("\n")[0] || it.path || ""}</span>
              </span>
              <span className="row-side">
                <NodeBadge runtimeId={it.runtimeId} viaRuntimeId={it.viaRuntimeId} compact />
                <Pill mono>{t("冷归档", "archive")}</Pill>
                <span className="issue-key">{taskMap.get(it.taskId)?.issueKey || ""}</span>
                <span className="faint small hide-sm">{formatBytes(it.size)}</span>
                <span className="faint small">{timeAgo(it.createdAt, lang)}</span>
              </span>
            </button>
          ))}
        </div>
      ) : (
        <div className="proof-feed">
          {filteredProofs.map((it) => (
            <ProofCard
              key={it.id}
              item={it}
              issueKey={taskMap.get(it.taskId)?.issueKey}
              onInspect={() => setOpenId(it.id)}
              onOpenIssue={openIssue}
            />
          ))}
        </div>
      )}

      {openIndex >= 0 && (
        <EvidenceLightbox
          item={activeList[openIndex]}
          index={openIndex}
          total={activeList.length}
          finding={activeList[openIndex].findingId ? findingById.get(activeList[openIndex].findingId!) : undefined}
          onClose={() => setOpenId("")}
          onPrev={openIndex > 0 ? () => setOpenId(activeList[openIndex - 1].id) : undefined}
          onNext={openIndex < activeList.length - 1 ? () => setOpenId(activeList[openIndex + 1].id) : undefined}
          onOpenIssue={(k) => {
            setOpenId("");
            openIssue(k);
          }}
        />
      )}
    </div>
  );
}

function EvidenceLightbox({
  item,
  index,
  total,
  finding,
  onClose,
  onPrev,
  onNext,
  onOpenIssue,
}: {
  item: VaultItem;
  index: number;
  total: number;
  finding?: Finding;
  onClose: () => void;
  onPrev?: () => void;
  onNext?: () => void;
  onOpenIssue: (key: string) => void;
}) {
  const { t, taskMap, artifactSlices, loadArtifactSlice } = useWorkspace();
  const tk = taskMap.get(item.taskId);
  const slice = item.origin === "artifact" ? artifactSlices[item.id] : undefined;

  return (
    <Lightbox label={item.title} onClose={onClose} onPrev={onPrev} onNext={onNext}>
      <div className="lb-head">
        <div className="lb-title">
          {item.origin === "evidence" ? (
            <>
              <ProofCategoryBadge category={item.category} />
              <ProofKindSummaryPill item={item} />
            </>
          ) : (
            <Pill mono>{item.tool || item.kind}</Pill>
          )}
          <NodeBadge runtimeId={item.runtimeId} viaRuntimeId={item.viaRuntimeId} />
          <span className="lb-name">{item.title}</span>
        </div>
        <span className="lb-count mono">
          {index + 1} / {total}
        </span>
        <IconButton icon="chevronLeft" label={t("上一个 (←)", "Previous (←)")} onClick={onPrev} disabled={!onPrev} />
        <IconButton icon="chevronRight" label={t("下一个 (→)", "Next (→)")} onClick={onNext} disabled={!onNext} />
        <IconButton icon="x" label={t("关闭 (Esc)", "Close (Esc)")} onClick={onClose} />
      </div>

      <div className="lb-body">
        <div className="lb-stage">
          {item.origin === "artifact" ? (
            <div className="lb-text">
              {item.summary && <p className="prose">{item.summary}</p>}
              {slice ? (
                <Code label={item.tool} className="lb-code">
                  {slice}
                </Code>
              ) : (
                <button className="btn" onClick={() => void loadArtifactSlice(item.id)}>
                  <Icon name="terminal" size={14} />
                  {t("加载原始输出", "Load raw output")}
                </button>
              )}
            </div>
          ) : (
            <div className="lb-text">
              <ProofBody item={item} maxHeight={420} />
            </div>
          )}
        </div>

        <dl className="lb-meta">
          <div>
            <dt>{t("来源", "Source")}</dt>
            <dd>
              {item.origin === "artifact"
                ? `${t("扫描归档", "Scanner archive")} · ${item.tool}`
                : item.sourceTool || t("结构化安全证据", "Structured proof")}
            </dd>
          </div>
          {item.host && (
            <div>
              <dt>{t("目标主机", "Target host")}</dt>
              <dd className="mono">{item.host}</dd>
            </div>
          )}
          <div>
            <dt>{t("采集时间", "Captured")}</dt>
            <dd>{fullTime(item.createdAt)}</dd>
          </div>
          <div>
            <dt>{t("所属任务", "Issue")}</dt>
            <dd>
              {tk ? (
                <button className="key-link" onClick={() => onOpenIssue(tk.issueKey || tk.id)}>
                  {tk.issueKey}
                </button>
              ) : (
                <span className="mono">{item.taskId.slice(0, 8)}</span>
              )}
              {tk && <span className="lb-meta-sub">{tk.name}</span>}
            </dd>
          </div>
          {finding && (
            <div>
              <dt>{t("关联漏洞", "Finding")}</dt>
              <dd>{finding.title}</dd>
            </div>
          )}
          {item.size != null && (
            <div>
              <dt>{t("大小", "Size")}</dt>
              <dd>{formatBytes(item.size)}</dd>
            </div>
          )}
          {item.sha256 && (
            <div>
              <dt>SHA-256</dt>
              <dd className="lb-sha">
                <span className="mono" title={item.sha256}>
                  {shortSha(item.sha256, 20)}…
                </span>
                <CopyButton text={item.sha256} label={t("复制 SHA-256", "Copy SHA-256")} />
              </dd>
            </div>
          )}
        </dl>
      </div>
    </Lightbox>
  );
}
