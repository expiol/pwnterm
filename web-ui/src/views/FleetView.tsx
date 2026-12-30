import type { RelayAuditRecord, RuntimeNode } from "../types";
import { cx, formatBytes, fullTime, timeAgo } from "../lib/format";
import { isLocalRuntime, isStatelessDrone } from "../lib/console";
import { useListQuery, useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { normalizeNodeRole, roleLabel, RolePill } from "../components/NodeBadge";
import { Dot, EmptyState, Pill, SectionLabel } from "../components/ui";

const ROLE_OPTIONS = ["recon", "verify", "relay", "oob", "worker"] as const;

export function FleetView({
  onConnect,
  onOpenCli,
}: {
  onConnect: () => void;
  onOpenCli: (runtimeId: string) => void;
}) {
  const {
    t,
    lang,
    board,
    pinnedRuntimeIds,
    togglePinRuntime,
    setNodeDefaultRelay,
    setNodeRole,
    removeFleetNode,
    resolveNodeLabel,
  } = useWorkspace();

  const runtimes = board?.runtimes || [];
  const onlineNodes = runtimes.filter((r) => r.status !== "offline");
  const relayNodes = onlineNodes.filter((r) => normalizeNodeRole(r.role) === "relay");
  const allCidrs = Array.from(new Set(onlineNodes.flatMap((r) => r.internalCidrs || [])));

  const { data: auditData } = useListQuery<{ items?: RelayAuditRecord[] }>("/api/v1/fleet/audit?limit=40", true);
  const audits = auditData?.items || [];

  return (
    <div className="view fleet-view">
      <div className="toolbar">
        <div className="fleet-kpis">
          <span className="fleet-kpi">
            <strong>{onlineNodes.length}</strong> / {runtimes.length} {t("在线运行节点", "online runtimes")}
          </span>
          <span className="fleet-kpi">
            <strong>{relayNodes.length}</strong> {t("跳板网关", "relays")}
          </span>
          <span className="fleet-kpi">
            <strong>{allCidrs.length}</strong> {t("可达内网段", "reachable subnets")}
          </span>
        </div>
        <span className="toolbar-spacer" />
        <button className="btn btn-primary" onClick={onConnect}>
          <Icon name="plus" size={14} />
          {t("SSH / Token 接入运行节点", "Connect runtime")}
        </button>
      </div>

      {runtimes.length === 0 ? (
        <EmptyState
          icon="server"
          title={t("尚未接入运行节点", "No runtimes enrolled yet")}
          hint={t(
            "通过 SSH 一键拉起零密钥 pwnterm drone（0 开放端口），或签发可吊销的 pwn_rt_ 凭证接入侦察机、验证机与内网跳板机。本机控制台会自动出现。",
            "Enroll a zero-key pwnterm drone over SSH (0 open ports) or mint a revocable pwn_rt_ token for recon hosts, verifiers, and internal relays. The local console appears automatically."
          )}
          action={
            <button className="btn btn-primary" onClick={onConnect}>
              <Icon name="plug" size={14} />
              {t("接入第一个运行节点", "Connect first runtime")}
            </button>
          }
        />
      ) : (
        <div className="fleet-body">
          <div className="fleet-grid">
            {runtimes.map((rt) => {
              const isLocal = isLocalRuntime(rt);
              const stateless = isStatelessDrone(rt);
              const isPinned = pinnedRuntimeIds.includes(rt.id);
              const candidateRelays = relayNodes.filter((r) => r.id !== rt.id);
              return (
                <article key={rt.id} className={cx("fleet-card", rt.status === "offline" && "is-offline")}>
                  <div className="fleet-card-head">
                    <Dot tone={rt.status === "busy" ? "warn" : rt.status === "online" ? "ok" : "muted"} />
                    <span className="fleet-card-name mono">@{rt.name}</span>
                    {isLocal ? (
                      <RolePill role="brain" />
                    ) : (
                      <select
                        className="fleet-role-select"
                        value={normalizeNodeRole(rt.role)}
                        onChange={(e) => void setNodeRole(rt.id, e.target.value)}
                        aria-label={t("节点角色", "Node role")}
                      >
                        {ROLE_OPTIONS.map((role) => (
                          <option key={role} value={role}>
                            {roleLabel(role, t)}
                          </option>
                        ))}
                      </select>
                    )}
                    <span className="spacer" />
                    <Pill mono>{rt.transport || (isLocal ? "local" : "ws")}</Pill>
                  </div>

                  <div className="fleet-card-sub mono faint">
                    {rt.hostname || rt.id}
                    {rt.osArch ? ` · ${rt.osArch}` : ""}
                    {rt.version ? ` · v${rt.version}` : ""}
                    {rt.latencyMs ? ` · ${rt.latencyMs}ms` : ""}
                  </div>

                  <div className="fleet-meta-grid">
                    <div className="fleet-meta-item">
                      <span className="fleet-meta-label">{t("出口 IP", "Egress IP")}</span>
                      <span className="mono">{rt.egressIp || (isLocal ? t("本机直出 / 代理", "Coordinator") : "—")}</span>
                    </div>
                    <div className="fleet-meta-item">
                      <span className="fleet-meta-label">{t("默认跳板 (via)", "Default relay")}</span>
                      {isLocal && candidateRelays.length === 0 ? (
                        <span className="faint">{t("直连", "Direct")}</span>
                      ) : (
                        <select
                          className="select fleet-via-select"
                          value={rt.defaultVia || ""}
                          onChange={(e) => void setNodeDefaultRelay(rt.id, e.target.value)}
                          aria-label={t("默认跳板", "Default relay")}
                        >
                          <option value="">{t("直连 (Direct)", "Direct")}</option>
                          {onlineNodes
                            .filter((cand) => cand.id !== rt.id)
                            .map((cand) => (
                              <option key={cand.id} value={cand.id}>
                                via @{cand.name} ({roleLabel(cand.role, t)})
                              </option>
                            ))}
                        </select>
                      )}
                    </div>
                  </div>

                  {(rt.internalCidrs || []).length > 0 && (
                    <div className="fleet-chips-block">
                      <span className="fleet-meta-label">{t("可达网段", "Reachable CIDRs")}</span>
                      <div className="pill-row">
                        {(rt.internalCidrs || []).map((cidr) => (
                          <Pill key={cidr} mono tone="accent">
                            {cidr}
                          </Pill>
                        ))}
                      </div>
                    </div>
                  )}

                  {(rt.tools || []).length > 0 && (
                    <div className="fleet-chips-block">
                      <span className="fleet-meta-label">{t("已检测工具", "Detected tools")}</span>
                      <div className="pill-row">
                        {(rt.tools || []).slice(0, 12).map((tool) => (
                          <Pill key={tool} mono>
                            {tool}
                          </Pill>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="fleet-card-foot">
                    {stateless ? (
                      <span
                        className="fleet-proxy-hint"
                        title={t(
                          "该节点无密钥：不提供独立实时流，指令由本机控制台代执行并归档。",
                          "This node has no key: no standalone live stream; the local console executes and archives prompts."
                        )}
                      >
                        <Icon name="alert" size={12} />
                        <span>{t("由本机代执行", "Runs via local console")}</span>
                      </span>
                    ) : rt.status === "offline" ? (
                      <span
                        className="fleet-proxy-hint"
                        title={t(
                          "节点离线：重新连接后才能打开运行控制台。",
                          "This runtime is offline: reconnect before opening its Run Console."
                        )}
                      >
                        <Icon name="alert" size={12} />
                        <span>{t("离线 — 重新连接后可打开运行控制台", "Offline — reconnect to open its console")}</span>
                      </span>
                    ) : (
                      <>
                        <button className="btn btn-sm" onClick={() => onOpenCli(rt.id)}>
                          <Icon name="terminal" size={12} />
                          <span>{isLocal ? t("本机控制台", "Local console") : t("运行控制台", "Run console")}</span>
                        </button>
                        <button
                          className={cx("btn btn-sm", isPinned && "btn-active")}
                          onClick={() => togglePinRuntime(rt.id)}
                          title={t("加入运行控制台多机分屏", "Pin to multi-node split console")}
                        >
                          <Icon name="grid" size={12} />
                          <span>{isPinned ? t("已固定分屏", "Pinned") : t("分屏监控", "Pin split")}</span>
                        </button>
                      </>
                    )}
                    <span className="spacer" />
                    <span className="faint small" title={fullTime(rt.lastSeenAt)}>
                      {timeAgo(rt.lastSeenAt, lang)}
                    </span>
                    {!isLocal && (
                      <button
                        className="btn btn-sm btn-danger"
                        onClick={() => void removeFleetNode(rt.id)}
                        title={t("断开连接并立即吊销该节点凭证", "Disconnect & revoke runtime token")}
                      >
                        <Icon name="x" size={12} />
                        <span>{t("吊销", "Revoke")}</span>
                      </button>
                    )}
                  </div>
                </article>
              );
            })}
          </div>

          {audits.length > 0 && (
            <section className="fleet-audit-section">
              <SectionLabel>{t("跨节点流量转发与 RoE 边界审计 (Relay Audit)", "Cross-Node Relay & RoE Scope Audit")}</SectionLabel>
              <div className="table-wrap">
                <table className="table stack">
                  <thead>
                    <tr>
                      <th>{t("路径", "Route")}</th>
                      <th>{t("目标", "Target")}</th>
                      <th>{t("RoE 判定", "Verdict")}</th>
                      <th>{t("流量", "Traffic")}</th>
                      <th>{t("耗时", "Latency")}</th>
                      <th>{t("时间", "Time")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {audits.map((a) => (
                      <tr key={a.id}>
                        <td className="mono" data-label={t("路径", "Route")}>
                          @{resolveNodeLabel(a.srcRuntimeId || "brain")} → @{resolveNodeLabel(a.viaRuntimeId)}
                        </td>
                        <td className="mono strong" data-label={t("目标", "Target")}>
                          {a.target}
                        </td>
                        <td data-label={t("RoE 判定", "Verdict")}>
                          <Pill tone={a.outcome === "denied" ? "bad" : a.outcome === "allowed" || a.outcome === "closed" ? "ok" : "warn"}>
                            {a.outcome}
                          </Pill>
                          {a.reason && <span className="faint small"> · {a.reason}</span>}
                        </td>
                        <td className="mono muted" data-label={t("流量", "Traffic")}>
                          ↑{formatBytes(a.bytesTx || 0)} ↓{formatBytes(a.bytesRx || 0)}
                        </td>
                        <td className="mono muted" data-label={t("耗时", "Latency")}>
                          {a.durationMs || 0}ms
                        </td>
                        <td className="faint small" data-label={t("时间", "Time")}>
                          {timeAgo(a.createdAt, lang)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </div>
      )}
    </div>
  );
}
