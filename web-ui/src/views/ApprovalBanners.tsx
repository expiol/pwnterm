import type { Approval, PendingApprovalPrompt } from "../types";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { Pill } from "../components/ui";

/** Live y/a/n prompt from the CLI plus frozen high-risk branches waiting for a decision. */
export function ApprovalBanners({ prompt, approvals }: { prompt?: PendingApprovalPrompt; approvals: Approval[] }) {
  const { t, approveCLI, decideApproval } = useWorkspace();
  if (!prompt && approvals.length === 0) return null;
  return (
    <div className="approvals">
      {prompt && (
        <div className="approval" role="alert">
          <Icon name="alert" size={16} className="approval-icon" />
          <div className="approval-main">
            <div className="approval-title">
              {t("CLI 请求执行", "CLI wants to run")} <span className="mono">{prompt.toolName}</span>
              {prompt.issueKey && <span className="issue-key">{prompt.issueKey}</span>}
            </div>
            <div className="approval-reason">{prompt.reason}</div>
            <div className="approval-detail mono">{prompt.detail}</div>
          </div>
          <div className="approval-actions">
            <button className="btn btn-sm btn-ok" onClick={() => void approveCLI(prompt.id, "y")}>
              {t("允许", "Allow")} <kbd className="kbd">y</kbd>
            </button>
            {prompt.allowSessionTool && (
              <button className="btn btn-sm" onClick={() => void approveCLI(prompt.id, "a")}>
                {t("本会话始终允许", "Always this session")} <kbd className="kbd">a</kbd>
              </button>
            )}
            <button className="btn btn-sm btn-danger" onClick={() => void approveCLI(prompt.id, "n")}>
              {t("拒绝", "Deny")} <kbd className="kbd">n</kbd>
            </button>
          </div>
        </div>
      )}
      {approvals.map((apv) => (
        <div key={apv.id} className="approval">
          <Icon name="shield" size={16} className="approval-icon" />
          <div className="approval-main">
            <div className="approval-title">
              <Pill tone="bad" mono>
                {apv.riskLevel}
              </Pill>
              {t("高危分支待批", "High-risk branch")} <span className="mono">{apv.toolName}</span>
            </div>
            <div className="approval-reason">{apv.riskReason}</div>
            <div className="approval-detail mono">{apv.toolInput}</div>
          </div>
          <div className="approval-actions">
            <button className="btn btn-sm btn-ok" onClick={() => void decideApproval(apv, "approved")}>
              {t("批准", "Approve")}
            </button>
            <button className="btn btn-sm btn-danger" onClick={() => void decideApproval(apv, "denied")}>
              {t("拒绝", "Deny")}
            </button>
          </div>
        </div>
      ))}
    </div>
  );
}
