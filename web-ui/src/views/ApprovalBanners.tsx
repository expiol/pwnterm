import { useEffect, useState } from "react";
import type { Approval, PendingApprovalPrompt } from "../types";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { Pill } from "../components/ui";

function tryPrettyObjectJSON(raw?: string): string | null {
  const trimmed = (raw || "").trim();
  if (!trimmed || !trimmed.startsWith("{")) return null;
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      return JSON.stringify(parsed, null, 2);
    }
  } catch {
    // ignore non-JSON detail preview
  }
  return null;
}

/** Build the initial pretty-printed JSON draft when opening Edit & Allow. */
export function seedApprovalEditorJSON(toolName: string, rawToolInput?: string, fallbackDetail?: string): string {
  const fromInput = tryPrettyObjectJSON(rawToolInput);
  if (fromInput !== null) return fromInput;
  const fromDetail = tryPrettyObjectJSON(fallbackDetail);
  if (fromDetail !== null) return fromDetail;

  const detail = (fallbackDetail || "").trim();
  if ((toolName === "Bash" || toolName === "session_open") && detail) {
    return JSON.stringify({ command: detail }, null, 2);
  }
  if ((toolName === "session_send" || toolName === "session_exec") && detail) {
    return JSON.stringify({ input: detail }, null, 2);
  }
  return "{}";
}

export type ModifiedInputValidation =
  | { ok: true; canonical: string }
  | { ok: false; error: "empty" | "not_object" | "invalid_json"; detail?: string };

/** Validate inline-edited JSON tool arguments before submitting modifiedInput. */
export function validateModifiedInputJSON(draft: string): ModifiedInputValidation {
  const trimmed = draft.trim();
  if (!trimmed) {
    return { ok: false, error: "empty" };
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return { ok: false, error: "not_object" };
    }
    return { ok: true, canonical: JSON.stringify(parsed) };
  } catch (err) {
    return { ok: false, error: "invalid_json", detail: (err as Error)?.message };
  }
}

/** Live y/a/n prompt from the CLI plus frozen high-risk branches waiting for a decision. */
export function ApprovalBanners({ prompt, approvals }: { prompt?: PendingApprovalPrompt; approvals: Approval[] }) {
  const { t, approveCLI, decideApproval } = useWorkspace();
  const [editingPromptId, setEditingPromptId] = useState<string | null>(null);
  const [promptDraft, setPromptDraft] = useState("");
  const [promptErr, setPromptErr] = useState("");
  const [promptSubmitting, setPromptSubmitting] = useState(false);

  const [editingApprovalId, setEditingApprovalId] = useState<string | null>(null);
  const [approvalDraft, setApprovalDraft] = useState("");
  const [approvalErr, setApprovalErr] = useState("");
  const [approvalSubmitting, setApprovalSubmitting] = useState(false);

  useEffect(() => {
    if (!prompt || prompt.id !== editingPromptId) {
      setEditingPromptId(null);
      setPromptErr("");
    }
  }, [prompt, editingPromptId]);

  useEffect(() => {
    if (editingApprovalId && !approvals.some((a) => a.id === editingApprovalId)) {
      setEditingApprovalId(null);
      setApprovalErr("");
    }
  }, [approvals, editingApprovalId]);

  if (!prompt && approvals.length === 0) return null;

  const formatValidationErr = (res: Extract<ModifiedInputValidation, { ok: false }>): string => {
    if (res.error === "empty") return t("请输入有效的 JSON 对象参数", "Tool input JSON object cannot be empty");
    if (res.error === "not_object") return t("工具参数必须是 JSON 对象 {...}", "Tool input must be a JSON object {...}");
    return t(`JSON 语法错误：${res.detail || ""}`, `Invalid JSON: ${res.detail || ""}`);
  };

  const openPromptEditor = (p: PendingApprovalPrompt) => {
    if (editingPromptId === p.id) {
      setEditingPromptId(null);
      setPromptErr("");
      return;
    }
    setEditingPromptId(p.id);
    setPromptDraft(seedApprovalEditorJSON(p.toolName, p.toolInput, p.detail));
    setPromptErr("");
  };

  const submitModifiedPrompt = async (p: PendingApprovalPrompt) => {
    const res = validateModifiedInputJSON(promptDraft);
    if (!res.ok) {
      setPromptErr(formatValidationErr(res));
      return;
    }
    setPromptErr("");
    setPromptSubmitting(true);
    try {
      const ok = await approveCLI(p.id, "y", res.canonical);
      if (ok) {
        setEditingPromptId(null);
      }
    } finally {
      setPromptSubmitting(false);
    }
  };

  const openApprovalEditor = (apv: Approval) => {
    if (editingApprovalId === apv.id) {
      setEditingApprovalId(null);
      setApprovalErr("");
      return;
    }
    setEditingApprovalId(apv.id);
    setApprovalDraft(seedApprovalEditorJSON(apv.toolName, apv.toolInput));
    setApprovalErr("");
  };

  const submitModifiedApproval = async (apv: Approval) => {
    const res = validateModifiedInputJSON(approvalDraft);
    if (!res.ok) {
      setApprovalErr(formatValidationErr(res));
      return;
    }
    setApprovalErr("");
    setApprovalSubmitting(true);
    try {
      const ok = await decideApproval(apv, "approved", res.canonical);
      if (ok) {
        setEditingApprovalId(null);
      }
    } finally {
      setApprovalSubmitting(false);
    }
  };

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
            {editingPromptId === prompt.id && (
              <div className="approval-editor">
                <label className="approval-editor-label">
                  {t("编辑 JSON 工具参数（放行前将重新执行安全与路径校验）", "Edit JSON tool input (re-validated by CLI security & path prechecks before execution)")}
                </label>
                <textarea
                  className="input mono approval-editor-textarea"
                  rows={5}
                  value={promptDraft}
                  onChange={(e) => {
                    setPromptDraft(e.target.value);
                    if (promptErr) setPromptErr("");
                  }}
                  spellCheck={false}
                  aria-label={t("编辑工具 JSON 参数", "Edit tool JSON parameters")}
                />
                {promptErr && <div className="approval-editor-error">{promptErr}</div>}
                <div className="approval-editor-actions">
                  <button
                    className="btn btn-sm btn-ok"
                    disabled={promptSubmitting}
                    onClick={() => void submitModifiedPrompt(prompt)}
                  >
                    {t("提交并放行", "Apply & Allow")}
                  </button>
                  <button
                    className="btn btn-sm"
                    disabled={promptSubmitting}
                    onClick={() => {
                      setEditingPromptId(null);
                      setPromptErr("");
                    }}
                  >
                    {t("取消", "Cancel")}
                  </button>
                </div>
              </div>
            )}
          </div>
          <div className="approval-actions">
            <button className="btn btn-sm btn-ok" onClick={() => void approveCLI(prompt.id, "y")}>
              {t("允许", "Allow")} <kbd className="kbd">y</kbd>
            </button>
            <button className="btn btn-sm" onClick={() => openPromptEditor(prompt)}>
              {t("改参放行", "Edit & Allow")}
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
            {editingApprovalId === apv.id && (
              <div className="approval-editor">
                <label className="approval-editor-label">
                  {t("编辑 JSON 工具参数（提交前校验）", "Edit JSON tool input (validated before execution)")}
                </label>
                <textarea
                  className="input mono approval-editor-textarea"
                  rows={5}
                  value={approvalDraft}
                  onChange={(e) => {
                    setApprovalDraft(e.target.value);
                    if (approvalErr) setApprovalErr("");
                  }}
                  spellCheck={false}
                  aria-label={t("编辑审批 JSON 参数", "Edit approval JSON parameters")}
                />
                {approvalErr && <div className="approval-editor-error">{approvalErr}</div>}
                <div className="approval-editor-actions">
                  <button
                    className="btn btn-sm btn-ok"
                    disabled={approvalSubmitting}
                    onClick={() => void submitModifiedApproval(apv)}
                  >
                    {t("提交并批准", "Apply & Approve")}
                  </button>
                  <button
                    className="btn btn-sm"
                    disabled={approvalSubmitting}
                    onClick={() => {
                      setEditingApprovalId(null);
                      setApprovalErr("");
                    }}
                  >
                    {t("取消", "Cancel")}
                  </button>
                </div>
              </div>
            )}
          </div>
          <div className="approval-actions">
            <button className="btn btn-sm btn-ok" onClick={() => void decideApproval(apv, "approved")}>
              {t("批准", "Approve")}
            </button>
            <button className="btn btn-sm" onClick={() => openApprovalEditor(apv)}>
              {t("改参放行", "Edit & Allow")}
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
