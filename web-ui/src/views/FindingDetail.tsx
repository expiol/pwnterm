import type { Artifact, Evidence, Finding } from "../types";
import { formatBytes, shortSha } from "../lib/format";
import { evidenceToItem } from "../lib/evidence";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { Markdown } from "../components/Markdown";
import { ProofBody, ProofCategoryBadge, ProofKindSummaryPill } from "../components/ProofCard";
import { Code, Pill, SectionLabel, SevBadge } from "../components/ui";

/** Full proof for one finding: narrative, PoC, raw HTTP, evidence and raw scanner output. */
export function FindingDetail({
  finding: f,
  evidence,
  artifacts,
  issueKey,
  headingLevel = 2,
  inFold,
  onViewLineage,
}: {
  finding: Finding;
  evidence: Evidence[];
  artifacts: Artifact[];
  issueKey?: string;
  headingLevel?: 2 | 3;
  /** Rendered inside a fold whose summary already shows severity and title. */
  inFold?: boolean;
  /** Deep-link into the task's exploration graph, focused on this finding. */
  onViewLineage?: (findingId: string) => void;
}) {
  const { t, openIssue, artifactSlices, loadArtifactSlice } = useWorkspace();
  const H = headingLevel === 2 ? "h2" : "h3";

  return (
    <div className="finding">
      <div className="finding-head">
        <div className="finding-badges">
          {!inFold && <SevBadge sev={f.severity} />}
          {f.status && <Pill>{f.status}</Pill>}
          {f.confidence > 0 && <Pill>{Math.round(f.confidence * 100)}% {t("置信", "conf.")}</Pill>}
          {f.cvss ? <Pill mono>CVSS {f.cvss}</Pill> : null}
          {f.cve ? <Pill mono>{f.cve}</Pill> : null}
          {issueKey && (
            <button className="key-link" onClick={() => openIssue(issueKey)}>
              {issueKey}
            </button>
          )}
        </div>
        {!inFold && <H className="finding-title">{f.title}</H>}
        {(f.url || f.target) && <div className="finding-target mono">{f.url || f.target}</div>}
      </div>

      {issueKey && f.id && onViewLineage && (
        <div className="finding-actions">
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => onViewLineage(f.id)}
            title={t(
              "在探索图谱中聚焦此漏洞的来源与下游发现",
              "Focus this finding's ancestry and descendants in the exploration graph"
            )}
          >
            <Icon name="branch" size={13} />
            <span>{t("查看探索路径", "View exploration lineage")}</span>
          </button>
        </div>
      )}

      {f.description && <Prose label={t("详情", "Description")} text={f.description} onIssueClick={openIssue} />}
      {f.impact && <Prose label={t("影响", "Impact")} text={f.impact} onIssueClick={openIssue} />}

      {f.reproduction && (
        <section>
          <SectionLabel>{t("复现 / PoC", "Reproduction")}</SectionLabel>
          <Code label="shell">{f.reproduction}</Code>
        </section>
      )}

      {(f.request || f.response) && (
        <section>
          <SectionLabel>{t("原始 HTTP", "Raw HTTP")}</SectionLabel>
          <div className="http-pair">
            <Code label={t("请求", "Request")} maxHeight={320}>
              {f.request || t("(未捕获)", "(not captured)")}
            </Code>
            <Code label={t("响应", "Response")} maxHeight={320}>
              {f.response || t("(未捕获)", "(not captured)")}
            </Code>
          </div>
        </section>
      )}

      {evidence.length > 0 && (
        <section>
          <SectionLabel>
            {t("关联证据", "Linked Proofs")} <span className="count">{evidence.length}</span>
          </SectionLabel>
          <div className="stack-list">
            {evidence.map((ev) => {
              const item = evidenceToItem(ev);
              return (
                <div key={ev.id} className="ev-row">
                  <div className="ev-row-head">
                    <ProofCategoryBadge category={item.category} />
                    <ProofKindSummaryPill item={item} />
                    <span className="ev-row-title">{ev.title}</span>
                    {ev.sha256 && (
                      <span className="sha mono" title={ev.sha256}>
                        sha256:{shortSha(ev.sha256)}
                      </span>
                    )}
                  </div>
                  <ProofBody item={item} maxHeight={260} />
                </div>
              );
            })}
          </div>
        </section>
      )}

      {artifacts.length > 0 && (
        <section>
          <SectionLabel>
            {t("原始扫描输出", "Raw scanner output")} <span className="count">{artifacts.length}</span>
          </SectionLabel>
          <div className="stack-list">
            {artifacts.slice(0, 8).map((art) => (
              <div key={art.id} className="ev-row">
                <div className="ev-row-head">
                  <Pill mono>{art.toolName}</Pill>
                  <span className="muted mono small">
                    {formatBytes(art.byteSize)} · sha256:{shortSha(art.sha256)}
                  </span>
                  {!artifactSlices[art.id] && (
                    <button className="btn btn-sm ev-row-action" onClick={() => void loadArtifactSlice(art.id)}>
                      <Icon name="terminal" size={13} />
                      {t("查看输出", "View output")}
                    </button>
                  )}
                </div>
                {art.distilledSummary && <div className="muted small">{art.distilledSummary}</div>}
                {artifactSlices[art.id] && <Code maxHeight={320}>{artifactSlices[art.id]}</Code>}
              </div>
            ))}
          </div>
        </section>
      )}

      {f.remediation && <Prose label={t("修复建议", "Remediation")} text={f.remediation} onIssueClick={openIssue} />}
    </div>
  );
}

function Prose({ label, text, onIssueClick }: { label: string; text: string; onIssueClick?: (k: string) => void }) {
  return (
    <section>
      <SectionLabel>{label}</SectionLabel>
      <Markdown text={text} onIssueClick={onIssueClick} />
    </section>
  );
}
