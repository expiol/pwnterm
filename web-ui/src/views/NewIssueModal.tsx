import { useState } from "react";
import type { BoardColumn } from "../types";
import { COL_LABELS, COLUMNS } from "../lib/i18n";
import { useWorkspace } from "../lib/workspace";
import { Modal } from "../components/Overlay";
import { Field } from "../components/ui";

export function NewIssueModal({ onClose, initialCol = "todo" }: { onClose: () => void; initialCol?: BoardColumn }) {
  const { t, lang, board, createIssue } = useWorkspace();
  const [name, setName] = useState("");
  const [goal, setGoal] = useState("");
  const [scope, setScope] = useState("");
  const [col, setCol] = useState<BoardColumn>(initialCol);
  const [parent, setParent] = useState("");
  const [runtime, setRuntime] = useState("");
  const [autoRun, setAutoRun] = useState(false);
  const [busy, setBusy] = useState(false);

  const canSubmit = !!(name.trim() || goal.trim());

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canSubmit || busy) return;
    setBusy(true);
    const ok = await createIssue({
      name: name.trim() || goal.trim(),
      goal: goal.trim() || name.trim(),
      scope: scope
        .split(/[,\n]/)
        .map((s) => s.trim())
        .filter(Boolean),
      boardStatus: col,
      parentId: parent.trim(),
      assigneeRuntime: runtime,
      autoRun,
    });
    setBusy(false);
    if (ok) onClose();
  };

  return (
    <Modal title={t("新建任务", "New issue")} onClose={onClose} width={560}>
      <form className="form" onSubmit={submit} id="new-issue-form">
        <input
          className="input input-title"
          placeholder={t("标题", "Issue title")}
          aria-label={t("标题", "Title")}
          value={name}
          onChange={(e) => setName(e.target.value)}
          data-autofocus
        />
        <textarea
          className="textarea"
          rows={3}
          placeholder={t("目标与重点…", "Goal and focus areas…")}
          aria-label={t("目标", "Goal")}
          value={goal}
          onChange={(e) => setGoal(e.target.value)}
        />
        <Field label={t("范围", "Scope")} hint={t("逗号或换行分隔，! 开头表示排除", "Comma or newline separated; prefix ! to exclude")}>
          <input
            className="input mono"
            placeholder="api.acme.example, !*/logout*"
            value={scope}
            onChange={(e) => setScope(e.target.value)}
          />
        </Field>
        <div className="form-grid">
          <Field label={t("状态", "Status")}>
            <select className="select" value={col} onChange={(e) => setCol(e.target.value as BoardColumn)}>
              {COLUMNS.map((c) => (
                <option key={c} value={c}>
                  {COL_LABELS[lang][c]}
                </option>
              ))}
            </select>
          </Field>
          <Field label={t("父任务", "Parent")}>
            <input className="input mono" placeholder="PWN-1" value={parent} onChange={(e) => setParent(e.target.value)} />
          </Field>
          <Field label={t("CLI 节点", "Runtime")}>
            <select className="select" value={runtime} onChange={(e) => setRuntime(e.target.value)}>
              <option value="">{t("默认 CLI", "Default CLI")}</option>
              {(board?.runtimes || []).map((rt) => (
                <option key={rt.id} value={rt.id}>
                  {rt.name} ({rt.status})
                </option>
              ))}
            </select>
          </Field>
        </div>
        <div className="form-foot">
          <label className="check">
            <input type="checkbox" checked={autoRun} onChange={(e) => setAutoRun(e.target.checked)} />
            {t("创建后立即在 CLI 运行", "Start on CLI right away")}
          </label>
          <span className="spacer" />
          <button type="button" className="btn" onClick={onClose}>
            {t("取消", "Cancel")}
          </button>
          <button type="submit" className="btn btn-primary" disabled={!canSubmit || busy}>
            {t("创建", "Create issue")}
          </button>
        </div>
      </form>
    </Modal>
  );
}
