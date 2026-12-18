import { useMemo, useState } from "react";
import type { Artifact, Evidence, Finding } from "../types";
import { artifactToItem, evidenceToItem, type VaultItem } from "../lib/evidence";
import { cx, formatBytes, fullTime, shortSha, timeAgo } from "../lib/format";
import { useListQuery, useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { NodeBadge, NodeFilterSelect } from "../components/NodeBadge";
import { Lightbox } from "../components/Overlay";
import { Code, CopyButton, EmptyState, ErrorState, IconButton, Pill, Segmented, Skeleton } from "../components/ui";

interface FindingsResponse {
  items: Finding[];
  evidence: Evidence[];
  artifacts: Artifact[];
}

type Category = "all" | "image" | "text" | "raw";
type Layout = "grid" | "list";
type Since = "any" | "24h" | "7d" | "30d";
const SINCE_MS: Record<Since, number> = { any: 0, "24h": 864e5, "7d": 7 * 864e5, "30d": 30 * 864e5 };
const LAYOUT_KEY = "pwnterm_vault_layout";

function readLayout(): Layout {
  try {
    return localStorage.getItem(LAYOUT_KEY) === "list" ? "list" : "grid";
  } catch {
    return "grid";
  }
}

export function EvidenceView() {
  const { t, lang, board, taskMap, query, openIssue } = useWorkspace();
  const [category, setCategory] = useState<Category>("all");
  const [taskId, setTaskId] = useState("");
  const [runtimeFilter, setRuntimeFilter] = useState("");
  const [kind, setKind] = useState("");
  const [since, setSince] = useState<Since>("any");
  const [layout, setLayoutState] = useState<Layout>(readLayout);
  const [openId, setOpenId] = useState("");

  const setLayout = (l: Layout) => {
    setLayoutState(l);
    try {
      localStorage.setItem(LAYOUT_KEY, l);
    } catch {
      // per-browser convenience only
    }
  };

  const qs = new URLSearchParams();
  if (query) qs.set("query", query);
  const { data, loading, error, reload } = useListQuery<FindingsResponse>(`/api/v1/findings?${qs}`, true);

  const all = useMemo<VaultItem[]>(() => {
    const ev = (data?.evidence || []).map(evidenceToItem);
    const ar = (data?.artifacts || []).map(artifactToItem);
    return [...ev, ...ar].sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  }, [data]);

  const findingById = useMemo(() => new Map((data?.items || []).map((f) => [f.id, f])), [data]);
  const kinds = useMemo(() => Array.from(new Set(all.map((i) => i.kind))).sort(), [all]);

  const items = useMemo(() => {
    const q = query.toLowerCase();
    const cutoff = SINCE_MS[since] ? Date.now() - SINCE_MS[since] : 0;
    return all.filter((it) => {
      if (category === "image" && !it.isImage) return false;
      if (category === "text" && (it.isImage || it.origin !== "evidence")) return false;
      if (category === "raw" && it.origin !== "artifact") return false;
      if (taskId && it.taskId !== taskId) return false;
      if (runtimeFilter && it.runtimeId !== runtimeFilter && it.viaRuntimeId !== runtimeFilter) return false;
      if (kind && it.kind !== kind) return false;
      if (cutoff && Date.parse(it.createdAt) < cutoff) return false;
      if (q) {
        const hay = [it.title, it.kind, it.tool, it.summary, it.sha256, it.path, it.content, taskMap.get(it.taskId)?.issueKey]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [all, category, taskId, runtimeFilter, kind, since, query, taskMap]);

  const counts = useMemo(
    () => ({
      all: all.length,
      image: all.filter((i) => i.isImage).length,
      text: all.filter((i) => !i.isImage && i.origin === "evidence").length,
      raw: all.filter((i) => i.origin === "artifact").length,
    }),
    [all]
  );

  const openIndex = items.findIndex((i) => i.id === openId);
  const filtered = category !== "all" || !!taskId || !!kind || since !== "any" || !!query;

  return (
    <div className="view">
      <div className="toolbar">
        <Segmented
          label={t("类别", "Category")}
          value={category}
          onChange={setCategory}
          options={[
            { key: "all", label: <>{t("全部", "All")} <span className="seg-count">{counts.all}</span></> },
            { key: "image", label: <>{t("图片", "Images")} <span className="seg-count">{counts.image}</span></> },
            { key: "text", label: <>{t("文本", "Text")} <span className="seg-count">{counts.text}</span></> },
            { key: "raw", label: <>{t("原始输出", "Raw output")} <span className="seg-count">{counts.raw}</span></> },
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
          {kinds.length > 1 && (
            <select className="select" value={kind} onChange={(e) => setKind(e.target.value)} aria-label={t("类型", "Kind")}>
              <option value="">{t("全部类型", "All kinds")}</option>
              {kinds.map((k) => (
                <option key={k} value={k}>
                  {k}
                </option>
              ))}
            </select>
          )}
          <select className="select" value={since} onChange={(e) => setSince(e.target.value as Since)} aria-label={t("时间", "Time")}>
            <option value="any">{t("任意时间", "Any time")}</option>
            <option value="24h">{t("24 小时内", "Last 24h")}</option>
            <option value="7d">{t("7 天内", "Last 7 days")}</option>
            <option value="30d">{t("30 天内", "Last 30 days")}</option>
          </select>
        </div>
        <span className="toolbar-spacer" />
        <Segmented
          label={t("布局", "Layout")}
          value={layout}
          onChange={setLayout}
          options={[
            { key: "grid", label: <Icon name="grid" size={14} />, title: t("网格", "Grid") },
            { key: "list", label: <Icon name="list" size={14} />, title: t("列表", "List") },
          ]}
        />
      </div>

      {error ? (
        <ErrorState title={t("加载失败", "Couldn't load")} message={error} onRetry={reload} retryLabel={t("重试", "Retry")} />
      ) : !data && loading ? (
        <div className="pad">
          <Skeleton />
        </div>
      ) : items.length === 0 ? (
        <EmptyState
          icon="vault"
          title={filtered ? t("没有匹配的证据", "No matching evidence") : t("证据库为空", "The vault is empty")}
          hint={filtered ? undefined : t("截图、请求记录和扫描输出会保存在这里。", "Screenshots, captured requests and scanner output are kept here.")}
          action={
            filtered && (category !== "all" || taskId || kind || since !== "any") ? (
              <button
                className="btn"
                onClick={() => {
                  setCategory("all");
                  setTaskId("");
                  setKind("");
                  setSince("any");
                }}
              >
                {t("清除筛选", "Clear filters")}
              </button>
            ) : undefined
          }
        />
      ) : layout === "grid" ? (
        <div className="vault-grid">
          {items.map((it) => (
            <button key={it.id} className="tile" onClick={() => setOpenId(it.id)} aria-label={it.title}>
              <div className={cx("tile-thumb", it.isImage ? "is-image" : "is-text")}>
                <Thumb item={it} />
              </div>
              <div className="tile-body">
                <span className="tile-title">{it.title}</span>
                <span className="tile-meta">
                  <Pill>{it.kind}</Pill>
                  <NodeBadge runtimeId={it.runtimeId} viaRuntimeId={it.viaRuntimeId} compact />
                  <span className="issue-key">{taskMap.get(it.taskId)?.issueKey || ""}</span>
                  <span className="faint">{timeAgo(it.createdAt, lang)}</span>
                </span>
              </div>
            </button>
          ))}
        </div>
      ) : (
        <div className="vault-list" role="list">
          {items.map((it) => {
            const finding = it.findingId ? findingById.get(it.findingId) : undefined;
            return (
              <button key={it.id} role="listitem" className="row vault-row" onClick={() => setOpenId(it.id)}>
                <span className="vault-row-icon">
                  {it.image ? (
                    <img src={it.image} alt="" loading="lazy" />
                  ) : (
                    <Icon name={it.isImage ? "image" : it.origin === "artifact" ? "terminal" : "file"} size={15} />
                  )}
                </span>
                <span className="row-main">
                  <span className="row-title">{it.title}</span>
                  <span className="row-sub">
                    {finding ? finding.title : it.summary || (it.content ? it.content.split("\n")[0] : it.path || "")}
                  </span>
                </span>
                <span className="row-side">
                  <NodeBadge runtimeId={it.runtimeId} viaRuntimeId={it.viaRuntimeId} compact />
                  <Pill>{it.kind}</Pill>
                  <span className="issue-key">{taskMap.get(it.taskId)?.issueKey || ""}</span>
                  <span className="faint small hide-sm">{formatBytes(it.size)}</span>
                  <span className="faint small">{timeAgo(it.createdAt, lang)}</span>
                </span>
              </button>
            );
          })}
        </div>
      )}

      {openIndex >= 0 && (
        <EvidenceLightbox
          item={items[openIndex]}
          index={openIndex}
          total={items.length}
          finding={items[openIndex].findingId ? findingById.get(items[openIndex].findingId!) : undefined}
          onClose={() => setOpenId("")}
          onPrev={openIndex > 0 ? () => setOpenId(items[openIndex - 1].id) : undefined}
          onNext={openIndex < items.length - 1 ? () => setOpenId(items[openIndex + 1].id) : undefined}
          onOpenIssue={(k) => {
            setOpenId("");
            openIssue(k);
          }}
        />
      )}
    </div>
  );
}

function Thumb({ item }: { item: VaultItem }) {
  if (item.image) return <img src={item.image} alt="" loading="lazy" />;
  if (item.isImage)
    return (
      <span className="thumb-placeholder">
        <Icon name="image" size={22} />
      </span>
    );
  const text = item.content || item.summary || item.path || "";
  return (
    <pre className="thumb-text" aria-hidden="true">
      {item.origin === "artifact" ? `$ ${item.tool}\n${text}` : text.split("\n").slice(0, 9).join("\n")}
    </pre>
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
          <Pill>{item.kind}</Pill>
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
          {item.image ? (
            <img className="lb-img" src={item.image} alt={item.title} />
          ) : item.isImage ? (
            <EmptyState
              icon="image"
              title={t("无法预览此图片", "No preview for this image")}
              hint={item.path || t("记录中没有可加载的图片地址。", "The record has no loadable image source.")}
            />
          ) : item.origin === "artifact" ? (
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
          ) : item.content ? (
            <div className="lb-text">
              <Code label={item.kind} className="lb-code">
                {item.content}
              </Code>
            </div>
          ) : (
            <EmptyState icon="file" title={t("没有内容", "No inline content")} hint={item.path} />
          )}
        </div>

        <dl className="lb-meta">
          <div>
            <dt>{t("来源", "Source")}</dt>
            <dd>{item.origin === "artifact" ? `${t("扫描输出", "Scanner output")} · ${item.tool}` : t("证据记录", "Evidence record")}</dd>
          </div>
          <div>
            <dt>{t("时间", "Captured")}</dt>
            <dd>{fullTime(item.createdAt)}</dd>
          </div>
          <div>
            <dt>{t("任务", "Issue")}</dt>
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
              <dt>{t("漏洞", "Finding")}</dt>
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
          {item.path && !item.path.startsWith("data:") && (
            <div>
              <dt>{t("路径", "Path")}</dt>
              <dd className="mono break">{item.path}</dd>
            </div>
          )}
        </dl>
      </div>
    </Lightbox>
  );
}
