import { useEffect, useMemo, useState } from "react";
import { apiFetch } from "../api";
import type { Evidence, GraphEvidenceDocument } from "../types";
import { evidenceToItem, isTerminalCastSessionId } from "../lib/evidence";
import { formatBytes, fullTime, shortSha, timeAgo } from "../lib/format";
import { normalizeGraphEvidence } from "../lib/normalize";
import { useWorkspace } from "../lib/workspace";
import { AsciinemaPlayer } from "./AsciinemaPlayer";
import { Icon } from "./Icon";
import { NodeBadge } from "./NodeBadge";
import { ProofBody, ProofCategoryBadge } from "./ProofCard";
import { Code, CopyButton, Pill, SectionLabel, Skeleton } from "./ui";

export function GraphEvidencePanel({
  evidenceId,
  defaultExpanded = true,
}: {
  evidenceId: string;
  defaultExpanded?: boolean;
}) {
  const { t, lang } = useWorkspace();
  const [expanded, setExpanded] = useState(defaultExpanded);
  const [doc, setDoc] = useState<GraphEvidenceDocument | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    setDoc(null);
    setError("");
    setLoading(false);
    setExpanded(defaultExpanded);
  }, [evidenceId, defaultExpanded]);

  useEffect(() => {
    if (!expanded || !evidenceId) return;
    const ctrl = new AbortController();
    let cancelled = false;
    setLoading(true);
    setError("");
    apiFetch<GraphEvidenceDocument>(`/api/v1/evidence/${encodeURIComponent(evidenceId)}`, {
      signal: ctrl.signal,
    })
      .then((raw) => {
        if (cancelled) return;
        setDoc(normalizeGraphEvidence(raw));
      })
      .catch((e) => {
        if (cancelled || ctrl.signal.aborted) return;
        setError((e as Error)?.message || "Failed to load evidence packet");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
      ctrl.abort();
    };
  }, [evidenceId, expanded]);

  const activeDoc = doc?.id === evidenceId ? doc : null;

  const vaultItem = useMemo(() => {
    if (!activeDoc) return null;
    const d = activeDoc;
    const ev: Evidence = {
      id: d.id,
      taskId: d.taskId,
      findingId: d.findingId,
      kind: d.kind,
      category: d.category,
      title: d.title,
      claim: d.claim,
      reproCmd: d.reproCmd,
      content: d.payload?.content,
      meta: d.meta,
      links: (d.links || []).map((l) => ({
        targetKind: l.targetKind,
        targetId: l.targetId,
        relation: l.relation,
        title: l.title,
        status: l.status,
        severity: l.severity,
      })),
      host: d.host || d.graph?.targetHost,
      sourceTool: d.sourceTool,
      path: d.path,
      sha256: d.payload?.sha256,
      blobRef: d.payload?.blobRef,
      artifactId: d.payload?.artifactId,
      size: d.payload?.sizeBytes,
      runtimeId: d.graph?.fromRuntime,
      viaRuntimeId: d.graph?.viaRuntime,
      createdAt: d.createdAt,
    };
    return evidenceToItem(ev);
  }, [activeDoc]);

  const truth = activeDoc?.verification?.truth;
  const receipts = activeDoc?.verification?.receipts || [];
  const hasFindingLink =
    !!activeDoc?.findingId || (activeDoc?.links || []).some((l) => l.targetKind === "finding");
  const isSurfaceObservation =
    !truth?.verified &&
    !truth?.contradicted &&
    vaultItem?.category === "surface_proof" &&
    !hasFindingLink &&
    receipts.length === 0;
  const truthState = truth?.contradicted
    ? "is-bad"
    : truth?.verified
      ? "is-verified"
      : isSurfaceObservation
        ? "is-surface"
        : "is-candidate";
  const target = activeDoc?.graph.targetHost
    ? `${activeDoc.graph.targetHost}${activeDoc.graph.targetPort ? `:${activeDoc.graph.targetPort}` : ""}`
    : "";
  const hasTerminalCast = isTerminalCastSessionId(activeDoc?.graph.sessionId);

  const truthReasonText = useMemo(() => {
    const raw = (truth?.reason || "").trim();
    if (isSurfaceObservation) {
      return t(
        "由工具直接抓取并写入内容寻址仓（SHA-256 完整性校验），作为资产存活/页面渲染实证，不计入漏洞结论。",
        "Captured directly into the content-addressed store (SHA-256 verified) as asset/surface proof rather than a vulnerability claim."
      );
    }
    if (!raw) return "";
    if (/has no trusted verification/i.test(raw)) {
      return t(
        "尚未获得确定性真值验证器（Oracle）收据或操作员 pwnterm evidence verify 人工签发。",
        "No deterministic Oracle receipt or operator verification recorded yet."
      );
    }
    return raw;
  }, [truth?.reason, isSurfaceObservation, t]);

  return (
    <div className={`gev-packet ${expanded ? "is-open" : ""} ${truth ? truthState : ""}`}>
      <button
        type="button"
        className="gev-head"
        onClick={() => setExpanded((x) => !x)}
        aria-expanded={expanded}
      >
        <span className="gev-chevron" aria-hidden="true">
          <Icon name="chevronRight" size={13} />
        </span>
        <span className="gev-head-text">
          <span className="gev-title">{activeDoc?.title || evidenceId}</span>
          {activeDoc && (
            <span className="gev-head-sub mono">
              {[activeDoc.sourceTool, target, timeAgo(activeDoc.createdAt, lang)].filter(Boolean).join(" · ")}
            </span>
          )}
        </span>
        {truth ? (
          truth.contradicted ? (
            <Pill tone="bad">{t("已证伪", "Contradicted")}</Pill>
          ) : truth.verified ? (
            <Pill tone="ok">{t("权威实证", "Verified")}</Pill>
          ) : isSurfaceObservation ? (
            <Pill tone="info">{t("观测快照", "Observed")}</Pill>
          ) : (
            <Pill tone="warn">{t("待验证", "Candidate")}</Pill>
          )
        ) : (
          <Pill mono>{evidenceId.slice(0, 12)}</Pill>
        )}
      </button>

      {expanded && (
        <div className="gev-body">
          {loading && !activeDoc ? (
            <Skeleton rows={3} />
          ) : error ? (
            <div className="gev-error small">
              <Icon name="alert" size={13} />
              <span>{error}</span>
            </div>
          ) : activeDoc && vaultItem ? (
            <>
              {/* Provenance: which runtime, through which relay/proxy, reached which target */}
              <div className="gev-provenance">
                <div className="gev-prov-row">
                  <ProofCategoryBadge category={vaultItem.category} />
                  {(activeDoc.graph.identityRoles || []).map((role) => (
                    <Pill key={role} tone="accent" mono>
                      role:{role}
                    </Pill>
                  ))}
                </div>
                <div className="gev-chain" aria-label={t("取证链路", "Capture path")}>
                  <NodeBadge runtimeId={activeDoc.graph.fromRuntime} viaRuntimeId={activeDoc.graph.viaRuntime} compact />
                  {activeDoc.graph.proxyProfile && (
                    <>
                      <span className="gev-chain-arrow" aria-hidden="true">→</span>
                      <span className="gev-chain-step is-proxy mono">
                        <Icon name="plug" size={11} />
                        {activeDoc.graph.proxyProfile}
                      </span>
                    </>
                  )}
                  {target && (
                    <>
                      <span className="gev-chain-arrow" aria-hidden="true">→</span>
                      <span className="gev-chain-step is-target mono">
                        <Icon name="globe" size={11} />
                        {target}
                      </span>
                    </>
                  )}
                </div>
                {activeDoc.payload?.sha256 && (
                  <div className="gev-sha mono" title={activeDoc.payload.sha256}>
                    <span className="gev-sha-k">sha256</span>
                    <span className="gev-sha-v">{shortSha(activeDoc.payload.sha256)}</span>
                    <CopyButton text={activeDoc.payload.sha256} label={t("复制 SHA-256", "Copy SHA-256")} />
                    {activeDoc.payload.sizeBytes > 0 && (
                      <span className="faint">· {formatBytes(activeDoc.payload.sizeBytes)}</span>
                    )}
                  </div>
                )}
              </div>

              {/* Read-time verification truth & oracle receipts */}
              <div className={`gev-truth-box ${truthState}`}>
                <div className="gev-truth-head">
                  <span className="gev-truth-icon" aria-hidden="true">
                    <Icon
                      name={
                        truth?.verified
                          ? "check"
                          : truth?.contradicted
                            ? "x"
                            : isSurfaceObservation
                              ? "globe"
                              : "shield"
                      }
                      size={12}
                    />
                  </span>
                  <div className="gev-truth-text">
                    <strong>
                      {truth?.contradicted
                        ? t("读时权威判定：证据已被排除 / 证伪", "Read-time authority: contradicted")
                        : truth?.verified
                          ? t("读时权威判定：已实证", "Read-time authority: verified")
                          : isSurfaceObservation
                            ? t("观测材料：资产与暴露面原始快照", "Surface observation: raw asset capture")
                            : t("读时权威判定：待验证候选证据", "Read-time authority: unverified candidate")}
                    </strong>
                    {truth?.verified && truth.verifiedBy && <span className="gev-truth-by mono">{truth.verifiedBy}</span>}
                  </div>
                </div>
                {truthReasonText && <p className="gev-truth-reason">{truthReasonText}</p>}

                {receipts.length > 0 && (
                  <ol className="gev-receipts">
                    {receipts.map((rc) => (
                      <li key={rc.id} className="gev-receipt">
                        <div className="gev-receipt-row">
                          <Pill tone={rc.trusted ? "ok" : "neutral"} mono>
                            {rc.verifiedBy}
                          </Pill>
                          <span className="gev-receipt-method mono">{rc.method}</span>
                          <span className="spacer" />
                          <Pill tone={rc.result === "verified" ? "ok" : rc.result === "contradicted" ? "bad" : "warn"} mono>
                            {rc.result}
                          </Pill>
                          <span className="gev-receipt-time" title={fullTime(rc.createdAt)}>
                            {timeAgo(rc.createdAt, lang)}
                          </span>
                        </div>
                        {rc.note && <div className="gev-receipt-note">{rc.note}</div>}
                        {rc.oracleReceipt && (
                          <Code label="oracle receipt" maxHeight={130}>
                            {JSON.stringify(rc.oracleReceipt, null, 2)}
                          </Code>
                        )}
                      </li>
                    ))}
                  </ol>
                )}
              </div>

              {/* Captured HTTP exchange / Auth matrix / Command output / Screenshot preview */}
              <ProofBody item={vaultItem} maxHeight={260} hideShaFooter />

              {/* Embedded PTY cast only when linked to an interactive terminal session (ses_*), not a chat session_* */}
              {hasTerminalCast && activeDoc.graph.sessionId && (
                <section className="gev-cast">
                  <SectionLabel>{t("关联会话终端回放", "Linked session recording")}</SectionLabel>
                  <AsciinemaPlayer key={activeDoc.graph.sessionId} sessionId={activeDoc.graph.sessionId} autoLoad={false} />
                </section>
              )}
            </>
          ) : null}
        </div>
      )}
    </div>
  );
}
