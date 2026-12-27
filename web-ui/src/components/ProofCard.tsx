import { useEffect, useState } from "react";
import { apiFetchBlob } from "../api";
import type { EvidenceAnchor, EvidenceCategory } from "../types";
import { formatHTTPRequestWire, formatHTTPResponseWire, type VaultItem } from "../lib/evidence";
import { cx, formatBytes, shortSha, statusTone, timeAgo } from "../lib/format";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "./Icon";
import { NodeBadge } from "./NodeBadge";
import { Code, CopyButton, Pill, SectionLabel, SevBadge, Skeleton, type Tone } from "./ui";

export function ProofCategoryBadge({ category }: { category: EvidenceCategory }) {
  const { t } = useWorkspace();
  if (category === "finding_proof") {
    return <Pill tone="bad">{t("漏洞实证", "Finding proof")}</Pill>;
  }
  if (category === "control_verified") {
    return <Pill tone="ok">{t("门禁已验证", "Control verified")}</Pill>;
  }
  return <Pill tone="accent">{t("暴露面实证", "Surface proof")}</Pill>;
}

export function ProofKindSummaryPill({ item }: { item: VaultItem }) {
  const { t } = useWorkspace();
  if (item.matrix) {
    const n = item.matrix.rows?.length || 0;
    return (
      <Pill mono>
        {item.matrix.method || "HTTP"} · {n} {t("角色对比", "roles")}
      </Pill>
    );
  }
  if (item.http) {
    const code = item.http.statusCode || 0;
    return (
      <Pill tone={code ? statusTone(code) : "neutral"} mono>
        {(item.http.method || "GET").toUpperCase()} {code || ""}
      </Pill>
    );
  }
  if (item.command) {
    return <Pill mono>CMD</Pill>;
  }
  return <Pill mono>{item.kind.toUpperCase()}</Pill>;
}

export function AnchorPill({ anchor }: { anchor: EvidenceAnchor }) {
  const { t } = useWorkspace();
  if (anchor.targetKind === "finding") {
    return (
      <span className="proof-anchor">
        {anchor.severity ? (
          <SevBadge sev={anchor.severity as "critical" | "high" | "medium" | "low" | "info"} />
        ) : (
          <Pill tone="bad">{t("漏洞", "Finding")}</Pill>
        )}
        <span className="proof-anchor-title">{anchor.title || anchor.targetId}</span>
      </span>
    );
  }
  if (anchor.targetKind === "hypothesis") {
    const falsified = anchor.relation === "contradicts" || anchor.status === "falsified";
    const tone: Tone = falsified ? "ok" : anchor.status === "verified" ? "bad" : "neutral";
    const prefix = falsified ? t("已排除假设", "Disproved") : t("关联假设", "Hypothesis");
    return (
      <span className="proof-anchor">
        <Pill tone={tone}>{prefix}</Pill>
        <span className="proof-anchor-title">{anchor.title || anchor.targetId}</span>
      </span>
    );
  }
  return (
    <span className="proof-anchor">
      <Pill>{t("验收项", "Criterion")}</Pill>
      <span className="proof-anchor-title">{anchor.title || anchor.targetId}</span>
    </span>
  );
}

export function ProofCard({
  item,
  issueKey,
  onInspect,
  onOpenIssue,
}: {
  item: VaultItem;
  issueKey?: string;
  onInspect?: () => void;
  onOpenIssue?: (k: string) => void;
}) {
  const { t, lang } = useWorkspace();
  const previewLine = (() => {
    if (item.matrix?.rows?.length) {
      return item.matrix.rows
        .map((r) => `${r.role}: ${r.error ? "ERR" : r.statusCode} (${r.bodyBytes ?? 0}B)`)
        .join("  ·  ");
    }
    if (item.http) {
      const snippet = (item.http.highlight || item.http.responseBody || "").trim().split("\n")[0]?.slice(0, 140);
      return `${item.http.url || item.host || ""}${snippet ? `  →  ${snippet}` : ""}`;
    }
    if (item.command) {
      const out = (item.command.highlight || item.command.output || "").trim().split("\n")[0]?.slice(0, 140);
      return `$ ${item.command.command || ""}${out ? `  →  ${out}` : ""}`;
    }
    return (item.content || item.path || "").trim().split("\n")[0]?.slice(0, 160);
  })();

  return (
    <article className={cx("proof-card", `proof-${item.category}`)}>
      <div className="proof-card-top">
        <ProofCategoryBadge category={item.category} />
        <ProofKindSummaryPill item={item} />
        {item.host && <span className="mono muted small">{item.host}</span>}
        <NodeBadge runtimeId={item.runtimeId} viaRuntimeId={item.viaRuntimeId} compact />
        <span className="spacer" />
        {issueKey && onOpenIssue && (
          <button
            type="button"
            className="key-link"
            onClick={(e) => {
              e.stopPropagation();
              onOpenIssue(issueKey);
            }}
          >
            {issueKey}
          </button>
        )}
        {item.reproCmd && (
          <span className="proof-copy-wrap" onClick={(e) => e.stopPropagation()}>
            <span className="faint small mono">curl</span>
            <CopyButton text={item.reproCmd} label={t("复制复现命令", "Copy repro command")} />
          </span>
        )}
        <span className="faint small">{timeAgo(item.createdAt, lang)}</span>
      </div>

      <button type="button" className="proof-card-main" onClick={onInspect}>
        <div className="proof-card-title">{item.title}</div>
        {item.claim && item.claim !== item.title && <div className="proof-card-claim">{item.claim}</div>}
        {item.links.length > 0 && (
          <div className="proof-anchors">
            {item.links.slice(0, 2).map((a) => (
              <AnchorPill key={`${a.targetKind}:${a.targetId}`} anchor={a} />
            ))}
          </div>
        )}
        {previewLine && <div className="proof-card-preview mono">{previewLine}</div>}
      </button>
    </article>
  );
}

function EvidenceBlobImage({
  evidenceId,
  title,
  size,
  maxHeight = 320,
}: {
  evidenceId: string;
  title: string;
  size?: number;
  maxHeight?: number;
}) {
  const { t } = useWorkspace();
  const [objectUrl, setObjectUrl] = useState("");
  const [loading, setLoading] = useState(true);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    const ctrl = new AbortController();
    let revoked = false;
    let activeUrl = "";
    setLoading(true);
    setFailed(false);
    setObjectUrl("");

    apiFetchBlob(`/api/v1/evidence/${encodeURIComponent(evidenceId)}/media`, {
      signal: ctrl.signal,
    })
      .then((blob) => {
        if (revoked) return;
        activeUrl = URL.createObjectURL(blob);
        setObjectUrl(activeUrl);
      })
      .catch(() => {
        if (revoked || ctrl.signal.aborted) return;
        setFailed(true);
      })
      .finally(() => {
        if (!revoked) setLoading(false);
      });

    return () => {
      revoked = true;
      ctrl.abort();
      if (activeUrl) URL.revokeObjectURL(activeUrl);
    };
  }, [evidenceId]);

  if (loading) {
    return <Skeleton rows={3} />;
  }
  if (failed || !objectUrl) {
    return null;
  }

  return (
    <section className="ev-media-sec">
      <div className="ev-media-head">
        <SectionLabel>{t("抓拍画面预览", "Captured Screenshot")}</SectionLabel>
        <span className="spacer" />
        {size != null && size > 0 && <span className="mono faint small">{formatBytes(size)}</span>}
        <a
          href={objectUrl}
          target="_blank"
          rel="noreferrer"
          className="ev-media-open mono"
          title={t("在新标签页查看原图", "Open full-size image")}
        >
          <Icon name="external" size={11} />
          {t("原图", "Full")}
        </a>
      </div>
      <a href={objectUrl} target="_blank" rel="noreferrer" className="ev-media-frame">
        <img
          className="ev-inline-img"
          src={objectUrl}
          alt={title}
          style={{ maxHeight }}
          loading="lazy"
        />
      </a>
    </section>
  );
}

export function ProofBody({
  item,
  maxHeight = 300,
  hideShaFooter = false,
}: {
  item: VaultItem;
  maxHeight?: number;
  hideShaFooter?: boolean;
}) {
  const { t } = useWorkspace();

  return (
    <div className="proof-detail-stack">
      {item.claim && (
        <div className="proof-claim-box">
          <span className="proof-claim-label">{t("证明结论", "Claim")}</span>
          <p className="proof-claim-text">{item.claim}</p>
        </div>
      )}

      {item.links.length > 0 && (
        <div className="proof-anchors">
          {item.links.map((a) => (
            <AnchorPill key={`${a.targetKind}:${a.targetId}`} anchor={a} />
          ))}
        </div>
      )}

      {item.reproCmd && (
        <section>
          <SectionLabel>{t("最小复现命令", "Minimal Reproduction")}</SectionLabel>
          <Code label="shell" maxHeight={140}>
            {item.reproCmd}
          </Code>
        </section>
      )}

      {item.matrix && item.matrix.rows && item.matrix.rows.length > 0 ? (
        <section>
          <SectionLabel>
            {t("多角色权限对比矩阵", "Multi-Role Authorization Matrix")}
            {item.matrix.url ? <span className="mono muted small"> · {item.matrix.method} {item.matrix.url}</span> : null}
          </SectionLabel>
          <div className="table-wrap">
            <table className="table stack">
              <thead>
                <tr>
                  <th>{t("身份角色", "Role")}</th>
                  <th>HTTP</th>
                  <th>{t("响应字节", "Bytes")}</th>
                  <th>JSON Keys</th>
                  <th>{t("响应摘要", "Response preview")}</th>
                </tr>
              </thead>
              <tbody>
                {item.matrix.rows.map((r) => (
                  <tr key={`${r.role}-${r.trafficId || ""}`}>
                    <td className="mono strong" data-label={t("身份角色", "Role")}>
                      {r.role}
                    </td>
                    <td data-label="HTTP">
                      {r.error ? (
                        <Pill tone="bad" mono>
                          ERR
                        </Pill>
                      ) : (
                        <Pill tone={r.statusCode ? statusTone(r.statusCode) : "neutral"} mono>
                          {r.statusCode || "—"}
                        </Pill>
                      )}
                    </td>
                    <td className="mono muted" data-label={t("响应字节", "Bytes")}>
                      {r.bodyBytes ?? "—"}
                    </td>
                    <td className="mono muted small" data-label="JSON Keys">
                      {r.jsonKeys?.length ? r.jsonKeys.join(", ") : "—"}
                    </td>
                    <td className="mono small break" data-label={t("响应摘要", "Response preview")}>
                      {r.error || r.preview || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : item.http ? (
        <section>
          {item.http.highlight && (
            <div className="proof-highlight">
              <span className="proof-claim-label">{t("关键命中", "Key observation")}</span>
              <code className="mono">{item.http.highlight}</code>
            </div>
          )}
          <SectionLabel>
            {t("原始 HTTP 报文对照", "Captured HTTP Exchange")}
            {item.http.durationMs ? <span className="mono faint small"> · {item.http.durationMs} ms</span> : null}
          </SectionLabel>
          <div className="http-pair">
            <Code label={t("请求 (Request)", "Request")} maxHeight={maxHeight}>
              {formatHTTPRequestWire(item.http)}
            </Code>
            <Code label={t("响应 (Response)", "Response")} maxHeight={maxHeight}>
              {formatHTTPResponseWire(item.http)}
            </Code>
          </div>
        </section>
      ) : item.command ? (
        <section>
          <SectionLabel>{t("命令与输出实证", "Command Execution Proof")}</SectionLabel>
          <Code label={`exit ${item.command.exitCode ?? 0}`} maxHeight={maxHeight}>
            {`${item.command.command ? `$ ${item.command.command}\n` : ""}${item.command.output || item.content || ""}`}
          </Code>
        </section>
      ) : item.image ? (
        <img className="ev-inline-img" src={item.image} alt={item.title} style={{ maxHeight }} loading="lazy" />
      ) : item.isImage && item.origin === "evidence" && (item.sha256 || item.blobRef || item.artifactId) ? (
        <EvidenceBlobImage evidenceId={item.id} title={item.title} size={item.size} maxHeight={maxHeight} />
      ) : item.content ? (
        <Code label={item.kind} maxHeight={maxHeight}>
          {item.content}
        </Code>
      ) : null}

      {!hideShaFooter && item.sha256 && (
        <div className="proof-sha-footer mono faint small">
          <span>SHA-256: {shortSha(item.sha256, 24)}…</span>
          <CopyButton text={item.sha256} label={t("复制 SHA-256", "Copy SHA-256")} />
        </div>
      )}
    </div>
  );
}
