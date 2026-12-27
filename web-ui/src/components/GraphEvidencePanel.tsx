import { useEffect, useMemo, useState } from "react";
import { apiFetch } from "../api";
import type { Evidence, GraphEvidenceDocument } from "../types";
import { evidenceToItem } from "../lib/evidence";
import { fullTime, shortSha, timeAgo } from "../lib/format";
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
      size: d.payload?.sizeBytes,
      runtimeId: d.graph?.fromRuntime,
      viaRuntimeId: d.graph?.viaRuntime,
      createdAt: d.createdAt,
    };
    return evidenceToItem(ev);
  }, [activeDoc]);

  const truth = activeDoc?.verification?.truth;
  const receipts = activeDoc?.verification?.receipts || [];

  return (
    <div className="gev-packet">
      <button
        type="button"
        className="gev-head"
        onClick={() => setExpanded((x) => !x)}
        aria-expanded={expanded}
      >
        <Icon name={expanded ? "chevronDown" : "chevronRight"} size={14} />
        <span className="gev-title">{activeDoc?.title || evidenceId}</span>
        <span className="spacer" />
        {truth ? (
          truth.contradicted ? (
            <Pill tone="bad">{t("已证伪", "Contradicted")}</Pill>
          ) : truth.verified ? (
            <Pill tone="ok">{t("权威实证", "Verified")}</Pill>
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
            <div className="muted small">{error}</div>
          ) : activeDoc && vaultItem ? (
            <>
              {/* Multi-hop provenance anchor */}
              <div className="gev-anchor-bar">
                <ProofCategoryBadge category={vaultItem.category} />
                <NodeBadge runtimeId={activeDoc.graph.fromRuntime} viaRuntimeId={activeDoc.graph.viaRuntime} compact />
                {activeDoc.graph.proxyProfile && (
                  <Pill tone="info" mono>
                    proxy:{activeDoc.graph.proxyProfile}
                  </Pill>
                )}
                {activeDoc.graph.targetHost && (
                  <Pill mono>
                    {activeDoc.graph.targetHost}
                    {activeDoc.graph.targetPort ? `:${activeDoc.graph.targetPort}` : ""}
                  </Pill>
                )}
                {(activeDoc.graph.identityRoles || []).map((role) => (
                  <Pill key={role} tone="accent" mono>
                    role:{role}
                  </Pill>
                ))}
                {activeDoc.payload?.sha256 && (
                  <span className="gev-sha mono faint" title={activeDoc.payload.sha256}>
                    sha256:{shortSha(activeDoc.payload.sha256)}
                    <CopyButton text={activeDoc.payload.sha256} label={t("复制 SHA-256", "Copy SHA-256")} />
                  </span>
                )}
              </div>

              {/* Read-time verification truth & oracle receipts */}
              <div className={`gev-truth-box ${truth?.verified ? "is-verified" : truth?.contradicted ? "is-bad" : "is-candidate"}`}>
                <div className="gev-truth-head">
                  <Icon name={truth?.verified ? "check" : "shield"} size={14} />
                  <strong>
                    {truth?.contradicted
                      ? t("读时权威判定：证据已被排除 / 证伪", "Read-time Authority: Contradicted")
                      : truth?.verified
                        ? t(
                            `读时权威判定：已实证 (${truth.verifiedBy || "trusted"})`,
                            `Read-time Authority: Verified (${truth.verifiedBy || "trusted"})`
                          )
                        : t("读时权威判定：未获确定性 Oracle 或人工签发", "Read-time Authority: Unverified candidate")}
                  </strong>
                </div>
                {truth?.reason && <div className="gev-truth-reason small muted">{truth.reason}</div>}

                {receipts.length > 0 && (
                  <div className="gev-receipts">
                    {receipts.map((rc) => (
                      <div key={rc.id} className="gev-receipt">
                        <div className="gev-receipt-row">
                          <Pill tone={rc.trusted ? "ok" : "neutral"} mono>
                            {rc.verifiedBy}
                          </Pill>
                          <span className="mono small">{rc.method}</span>
                          <Pill tone={rc.result === "verified" ? "ok" : rc.result === "contradicted" ? "bad" : "warn"} mono>
                            {rc.result}
                          </Pill>
                          <span className="spacer" />
                          <span className="faint small" title={fullTime(rc.createdAt)}>
                            {timeAgo(rc.createdAt, lang)}
                          </span>
                        </div>
                        {rc.note && <div className="small muted">{rc.note}</div>}
                        {rc.oracleReceipt && (
                          <Code label="oracle receipt" maxHeight={130}>
                            {JSON.stringify(rc.oracleReceipt, null, 2)}
                          </Code>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Captured HTTP exchange / Auth matrix / Command output */}
              <ProofBody item={vaultItem} maxHeight={240} />

              {/* Embedded PTY cast if this evidence was captured inside an interactive session */}
              {activeDoc.graph.sessionId && (
                <section>
                  <SectionLabel>{t("关联会话终端回放", "Linked Session Recording")}</SectionLabel>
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
