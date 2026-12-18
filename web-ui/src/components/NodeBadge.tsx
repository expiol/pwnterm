import type { NodeRole, RuntimeNode } from "../types";
import { cx } from "../lib/format";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "./Icon";

export function normalizeNodeRole(role?: NodeRole): string {
  const r = (role || "").trim().toLowerCase();
  if (!r) return "worker";
  if (r === "brain" || r === "coordinator" || r === "local") return "brain";
  if (r === "recon" || r === "scanner") return "recon";
  if (r === "verify" || r === "verifier" || r === "attack" || r === "kali") return "verify";
  if (r === "relay" || r === "pivot" || r === "jumpbox" || r === "gateway") return "relay";
  if (r === "oob" || r === "callback") return "oob";
  return r;
}

export function roleLabel(role: NodeRole | undefined, t: (zh: string, en: string) => string): string {
  switch (normalizeNodeRole(role)) {
    case "brain":
      return t("主控", "BRAIN");
    case "recon":
      return t("侦察", "RECON");
    case "verify":
      return t("验证", "VERIFY");
    case "relay":
      return t("跳板", "RELAY");
    case "oob":
      return t("回调", "OOB");
    default:
      return t("节点", "WORKER");
  }
}

export function RolePill({ role, small }: { role?: NodeRole; small?: boolean }) {
  const { t } = useWorkspace();
  const norm = normalizeNodeRole(role);
  return <span className={cx("role-pill", `role-${norm}`, small && "sm")}>{roleLabel(norm, t)}</span>;
}

export function NodeBadge({
  runtimeId,
  viaRuntimeId,
  compact,
}: {
  runtimeId?: string;
  viaRuntimeId?: string;
  compact?: boolean;
}) {
  const { resolveNodeLabel, runtimeMap } = useWorkspace();
  if (!runtimeId && !viaRuntimeId) return null;
  const srcLabel = runtimeId ? resolveNodeLabel(runtimeId) : "";
  const viaLabel = viaRuntimeId ? resolveNodeLabel(viaRuntimeId) : "";
  const srcNode = runtimeId ? runtimeMap.get(runtimeId) : undefined;
  const norm = normalizeNodeRole(srcNode?.role);

  return (
    <span
      className={cx("node-badge mono", `role-${norm}`, compact && "compact")}
      title={[
        srcLabel ? `Node: @${srcLabel}` : "",
        viaLabel ? `Via relay: @${viaLabel}` : "",
        srcNode?.egressIp ? `Egress: ${srcNode.egressIp}` : "",
      ]
        .filter(Boolean)
        .join(" · ")}
    >
      <Icon name="server" size={11} />
      {srcLabel && <span>@{srcLabel}</span>}
      {viaLabel && (
        <span className="node-via">
          {srcLabel ? "→" : "via"} @{viaLabel}
        </span>
      )}
    </span>
  );
}

export function NodeFilterSelect({
  value,
  onChange,
  nodes,
}: {
  value: string;
  onChange: (runtimeId: string) => void;
  nodes?: RuntimeNode[];
}) {
  const { t, board } = useWorkspace();
  const list = nodes || board?.runtimes || [];
  if (list.length <= 1) return null;
  return (
    <select
      className="select"
      value={value}
      onChange={(e) => onChange(e.target.value)}
      aria-label={t("按机器节点筛选", "Filter by node")}
    >
      <option value="">{t("全部机器节点", "All fleet nodes")}</option>
      {list.map((rt) => (
        <option key={rt.id} value={rt.id}>
          @{rt.name} ({roleLabel(rt.role, t)})
        </option>
      ))}
    </select>
  );
}
