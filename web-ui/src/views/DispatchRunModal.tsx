import { useMemo, useState } from "react";
import { cx } from "../lib/format";
import { isLocalRuntime, isStatelessDrone } from "../lib/console";
import { useWorkspace } from "../lib/workspace";
import { useToast } from "../components/Toast";
import { Icon } from "../components/Icon";
import { roleLabel, RolePill } from "../components/NodeBadge";
import { Modal } from "../components/Overlay";
import { Dot, EmptyState, Pill } from "../components/ui";

/**
 * Explicit dispatch dialog: choose the runtime, see the side effects, and get
 * the runId the daemon reports back. Stateless zero-key drones are labelled as
 * proxied by the local console instead of pretending to run a live CLI.
 */
export function DispatchRunModal({
  issueKey,
  taskId,
  taskName,
  assigneeRuntime,
  onClose,
  onOpenHistory,
}: {
  issueKey: string;
  taskId: string;
  taskName?: string;
  assigneeRuntime?: string;
  onClose: () => void;
  onOpenHistory?: (runId: string) => void;
}) {
  const { t, board, selectedRuntimeId, runIssueOnCLI } = useWorkspace();
  const toast = useToast();
  const online = useMemo(() => (board?.runtimes || []).filter((r) => r.status !== "offline"), [board]);
  const defaultRuntime = useMemo(() => {
    const selected = online.find((r) => r.id === selectedRuntimeId);
    if (selected) return selected.id;
    const assigned = online.find((r) => r.id === assigneeRuntime || r.name === assigneeRuntime);
    if (assigned) return assigned.id;
    return online[0]?.id || "";
  }, [online, selectedRuntimeId, assigneeRuntime]);
  const [runtimeId, setRuntimeId] = useState(defaultRuntime);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<{ runId: string; runtimeId: string; runtimeName: string } | null>(null);

  const chosen = online.find((r) => r.id === runtimeId);
  const chosenLocal = isLocalRuntime(chosen);
  const chosenStateless = isStatelessDrone(chosen);

  const dispatch = async () => {
    if (!runtimeId || busy) return;
    setBusy(true);
    setError("");
    const res = await runIssueOnCLI(issueKey, runtimeId);
    setBusy(false);
    if (!res.ok) {
      setError(res.error);
      return;
    }
    const name = chosen?.name || runtimeId;
    setResult({ runId: res.runId, runtimeId, runtimeName: name });
    toast.success(t(`已派发运行到 @${name}`, `Dispatched run on @${name}`));
  };

  if (result) {
    return (
      <Modal
        title={t("派发运行", "Dispatch run")}
        onClose={onClose}
        width={520}
        footer={
          <>
            {onOpenHistory && (
              <button type="button" className="btn btn-primary" onClick={() => onOpenHistory(result.runId)}>
                <Icon name="list" size={13} />
                {t("查看运行历史", "View run history")}
              </button>
            )}
            <button type="button" className="btn" onClick={onClose}>
              {t("关闭", "Close")}
            </button>
          </>
        }
      >
        <div className="dispatch-success" role="status">
          <div className="dispatch-success-head">
            <Pill tone="ok">{t("已派发", "Dispatched")}</Pill>
            <span className="issue-key">{issueKey}</span>
            {taskName && <span className="strong">{taskName}</span>}
          </div>
          <div className="dispatch-success-row">
            <span className="ctx-label">{t("运行节点", "Runtime")}</span>
            <span className="mono">@{result.runtimeName}</span>
            <Pill>{chosenLocal ? t("本机控制台", "Local console") : t("运行控制台", "Run console")}</Pill>
          </div>
          <div className="dispatch-success-row">
            <span className="ctx-label">{t("运行 ID", "Run ID")}</span>
            {result.runId ? (
              <span className="mono strong break">{result.runId}</span>
            ) : (
              <span className="faint small">
                {t("服务端未返回 runId，请在运行历史中确认是否已开始。", "The server did not return a runId; check run history to confirm it started.")}
              </span>
            )}
          </div>
          <p className="modal-copy">
            {t(
              "任务已进入进行中，负责人已更新为所选运行节点。",
              "The issue moved to In Progress and its assignee was set to the selected runtime."
            )}
          </p>
        </div>
      </Modal>
    );
  }

  return (
    <Modal
      title={t("派发运行", "Dispatch run")}
      onClose={() => {
        if (!busy) onClose();
      }}
      width={600}
      footer={
        <>
          <button type="button" className="btn" disabled={busy} onClick={onClose}>
            {t("取消", "Cancel")}
          </button>
          <button type="button" className="btn btn-primary" disabled={busy || !runtimeId} onClick={() => void dispatch()}>
            <Icon name="play" size={12} />
            {busy ? t("正在派发…", "Dispatching…") : t("派发运行", "Dispatch run")}
          </button>
        </>
      }
    >
      <div className="dispatch-target">
        <span className="issue-key">{issueKey}</span>
        {taskName && <span className="strong"> · {taskName}</span>}
        <span className="faint small mono"> · {taskId}</span>
      </div>
      <p className="modal-copy">
        {t(
          "选择运行节点后，会向该节点派发一次运行。",
          "Choose a runtime and dispatch one run to it."
        )}
      </p>

      {online.length === 0 ? (
        <EmptyState
          compact
          icon="server"
          title={t("没有在线的运行节点", "No online runtimes")}
          hint={t("先在运行节点页接入本机控制台或远程运行节点。", "Connect the local console or a remote runtime on the Runtimes page first.")}
        />
      ) : (
        <fieldset className="dispatch-runtimes">
          <legend className="field-label">{t("运行节点", "Runtime")}</legend>
          {online.map((rt) => {
            const local = isLocalRuntime(rt);
            const stateless = isStatelessDrone(rt);
            const active = runtimeId === rt.id;
            return (
              <label key={rt.id} className={cx("dispatch-runtime", active && "is-active")}>
                <input
                  type="radio"
                  name="dispatch-runtime"
                  value={rt.id}
                  checked={active}
                  onChange={() => setRuntimeId(rt.id)}
                />
                <span className="mono strong">@{rt.name}</span>
                <RolePill role={rt.role} small />
                <Pill tone={local ? "accent" : "neutral"}>{local ? t("本机控制台", "Local console") : t("运行控制台", "Run console")}</Pill>
                {stateless && <Pill tone="warn">{t("无密钥 · 由本机代执行", "No key · proxied by local")}</Pill>}
                <span className="spacer" />
                <Dot tone={rt.status === "busy" ? "warn" : "ok"} />
                <span className="faint small">{roleLabel(rt.role, t)}</span>
              </label>
            );
          })}
        </fieldset>
      )}

      {chosenStateless && (
        <div className="dispatch-note">
          <Icon name="alert" size={13} />
          <span>
            {t(
              "该节点无密钥：不提供独立实时流，运行由本机控制台代执行，输出显示在本机控制台。",
              "This node has no key: it has no standalone live stream; the local console executes and shows the run instead."
            )}
          </span>
        </div>
      )}

      <ul className="confirm-points">
        <li>{t("任务状态将改为“进行中”，负责人设为所选运行节点。", "The issue moves to In Progress and its assignee is set to the selected runtime.")}</li>
        <li>
          {chosenLocal
            ? t("本机控制台会立即开始执行；若当前有运行，可能被追加或中断。", "The local console starts immediately; an active run may be queued into or interrupted.")
            : t("会向该节点派发一次运行；若该节点正在运行，当前运行可能被追加或中断。", "One run is dispatched to that node; if it is busy, the active run may be queued into or interrupted.")}
        </li>
        <li>{t("服务端返回 runId 后可在运行历史中查看 transcript。", "Once the server returns a runId, its transcript is available in run history.")}</li>
      </ul>

      {error && (
        <div className="form-error" role="alert">
          <Icon name="alert" size={13} />
          <span>{error}</span>
        </div>
      )}
    </Modal>
  );
}
