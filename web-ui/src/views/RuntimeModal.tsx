import { useEffect, useState } from "react";
import { apiFetch } from "../api";
import type { RuntimeToken } from "../types";
import { timeAgo } from "../lib/format";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { roleLabel } from "../components/NodeBadge";
import { Modal } from "../components/Overlay";
import { Code, Field, Pill, SectionLabel, Segmented } from "../components/ui";

type ConnectTab = "ssh" | "token";
const ROLES = ["recon", "verify", "relay", "oob", "worker"] as const;

export function RuntimeModal({ onClose }: { onClose: () => void }) {
  const { t, lang, board, act, enrollSSHNode } = useWorkspace();
  const [tab, setTab] = useState<ConnectTab>("ssh");

  // SSH zero-port enrollment form
  const [sshTarget, setSshTarget] = useState("");
  const [sshPort, setSshPort] = useState("22");
  const [sshName, setSshName] = useState("");
  const [sshRole, setSshRole] = useState<string>("recon");
  const [sshKey, setSshKey] = useState("");
  const [sshVia, setSshVia] = useState("");
  const [ephemeral, setEphemeral] = useState(false);

  // Token pairing form
  const [tokens, setTokens] = useState<RuntimeToken[]>([]);
  const [tokenName, setTokenName] = useState("recon-vps");
  const [tokenRole, setTokenRole] = useState<string>("recon");
  const [droneCmd, setDroneCmd] = useState("");
  const [cliCmd, setCliCmd] = useState("");
  const [busy, setBusy] = useState(false);

  const onlineNodes = (board?.runtimes || []).filter((r) => r.status !== "offline");

  useEffect(() => {
    apiFetch<{ tokens: RuntimeToken[] }>("/api/v1/runtimes")
      .then((res) => setTokens(res.tokens || []))
      .catch(() => {});
  }, []);

  const submitSSH = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sshTarget.trim()) return;
    setBusy(true);
    const node = await enrollSSHNode({
      target: sshTarget.trim(),
      port: Number(sshPort) > 0 ? Number(sshPort) : 22,
      name: sshName.trim() || undefined,
      role: sshRole,
      identityFile: sshKey.trim() || undefined,
      defaultVia: sshVia || undefined,
      ephemeral,
    });
    setBusy(false);
    if (node) onClose();
  };

  const mint = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    await act(async () => {
      const res = await apiFetch<{
        connectCommand?: string;
        droneCommand?: string;
        token?: string;
        runtimeId?: string;
        meta?: RuntimeToken;
      }>("/api/v1/fleet/nodes", {
        method: "POST",
        body: JSON.stringify({
          action: "mint_token",
          name: tokenName.trim() || "fleet-drone",
          role: tokenRole,
        }),
      }).catch(async () => {
        // Fallback to /api/v1/runtimes/tokens if older endpoint is active
        return apiFetch<{ connectCommand: string; meta: RuntimeToken }>("/api/v1/runtimes/tokens", {
          method: "POST",
          body: JSON.stringify({ name: tokenName.trim() || "cli-runtime" }),
        });
      });
      if ("droneCommand" in res && res.droneCommand) {
        setDroneCmd(res.droneCommand);
      }
      if (res.connectCommand) {
        setCliCmd(res.connectCommand);
      }
      if (res.meta) {
        setTokens((prev) => [res.meta!, ...prev]);
      }
    });
    setBusy(false);
  };

  return (
    <Modal
      title={t("接入机群节点", "Connect a Fleet Machine")}
      onClose={onClose}
      width={600}
      footer={
        <button className="btn" onClick={onClose}>
          {t("关闭", "Close")}
        </button>
      }
    >
      <div className="modal-tabs-row">
        <Segmented
          label={t("接入方式", "Enrollment mode")}
          value={tab}
          onChange={setTab}
          options={[
            { key: "ssh", label: t("SSH 一键拉起 (0 开放端口)", "One-click SSH (0 open ports)") },
            { key: "token", label: t("签发 pwn_rt_ 凭证接入", "Token Pairing (pwn_rt_)") },
          ]}
        />
      </div>

      {tab === "ssh" ? (
        <form className="stack-form" onSubmit={submitSSH}>
          <p className="modal-copy">
            {t(
              "主控机通过 SSH 直连远程机器拉起无状态 `pwnterm drone --stdio`：远端不落盘任何大模型 API Key 与数据库，也不监听任何 TCP 端口。",
              "Spawns a stateless `pwnterm drone --stdio` over SSH: zero LLM API keys or databases on the remote machine, and zero listening TCP ports."
            )}
          </p>
          <div className="form-grid">
            <Field label={t("SSH 目标 (user@host)", "SSH target (user@host)")}>
              <input
                className="input mono"
                placeholder="root@198.51.100.12"
                value={sshTarget}
                onChange={(e) => setSshTarget(e.target.value)}
                required
                data-autofocus
              />
            </Field>
            <Field label={t("SSH 端口", "SSH port")}>
              <input className="input mono" type="number" min={1} max={65535} value={sshPort} onChange={(e) => setSshPort(e.target.value)} />
            </Field>
            <Field label={t("节点代号 (用于 @点名)", "Node alias (for @mention)")}>
              <input className="input mono" placeholder="recon-vps" value={sshName} onChange={(e) => setSshName(e.target.value)} />
            </Field>
            <Field label={t("机器角色", "Functional role")}>
              <select className="select" value={sshRole} onChange={(e) => setSshRole(e.target.value)}>
                {ROLES.map((r) => (
                  <option key={r} value={r}>
                    {roleLabel(r, t)} ({r})
                  </option>
                ))}
              </select>
            </Field>
            <Field label={t("SSH 私钥路径 (可选)", "SSH key path (optional)")}>
              <input className="input mono" placeholder="~/.ssh/id_ed25519" value={sshKey} onChange={(e) => setSshKey(e.target.value)} />
            </Field>
            <Field label={t("默认借道跳板 (可选)", "Default relay via (optional)")}>
              <select className="select" value={sshVia} onChange={(e) => setSshVia(e.target.value)}>
                <option value="">{t("直连 (Direct)", "Direct")}</option>
                {onlineNodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    via @{n.name}
                  </option>
                ))}
              </select>
            </Field>
          </div>
          <label className="check-row">
            <input type="checkbox" checked={ephemeral} onChange={(e) => setEphemeral(e.target.checked)} />
            <span>
              {t(
                "无痕临时模式 (上传二进制至 /tmp 并在断开时清理)",
                "Ephemeral mode (stage binary in /tmp and remove on disconnect)"
              )}
            </span>
          </label>
          <div className="row-end">
            <button type="submit" className="btn btn-primary" disabled={busy || !sshTarget.trim()}>
              <Icon name="plug" size={14} />
              {busy ? t("正在通过 SSH 探测并接入…", "Connecting via SSH…") : t("一键接入机器", "Enroll SSH Machine")}
            </button>
          </div>
        </form>
      ) : (
        <>
          <p className="modal-copy">
            {t(
              "签发可随时一键吊销的 pwn_rt_ 凭证。在目标机器运行单行命令即可反向接入当前控制台（内存读入凭证，不泄露在 ps aux）。",
              "Mint a revocable pwn_rt_ token. Run the one-liner on any machine to dial back outbound with the token read via stdin."
            )}
          </p>
          <form className="row-form" onSubmit={mint}>
            <Field label={t("节点名称", "Node name")}>
              <input className="input mono" placeholder="dmz-relay" value={tokenName} onChange={(e) => setTokenName(e.target.value)} />
            </Field>
            <Field label={t("角色", "Role")}>
              <select className="select" value={tokenRole} onChange={(e) => setTokenRole(e.target.value)}>
                {ROLES.map((r) => (
                  <option key={r} value={r}>
                    {roleLabel(r, t)}
                  </option>
                ))}
              </select>
            </Field>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              <Icon name="key" size={14} />
              {t("生成凭证", "Mint Token")}
            </button>
          </form>
          {droneCmd && <Code label={t("零密钥 Drone 接入命令 (推荐)", "Zero-Key Drone One-Liner (Recommended)")}>{droneCmd}</Code>}
          {cliCmd && <Code label={t("完整 CLI 接入命令", "Full CLI Runtime Command")}>{cliCmd}</Code>}
          {tokens.length > 0 && (
            <section>
              <SectionLabel>{t("已签发凭证", "Issued Tokens")}</SectionLabel>
              <ul className="token-list">
                {tokens.map((tk) => (
                  <li key={tk.id}>
                    <span className="token-name">{tk.name}</span>
                    <span className="mono faint">{tk.tokenPrefix}…</span>
                    <span className="spacer" />
                    <span className="faint small">{tk.lastUsedAt ? timeAgo(tk.lastUsedAt, lang) : ""}</span>
                    <Pill tone={tk.revoked ? "bad" : "ok"}>{tk.revoked ? t("已吊销", "revoked") : t("有效", "active")}</Pill>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </>
      )}
    </Modal>
  );
}
