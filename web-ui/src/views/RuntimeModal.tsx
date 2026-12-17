import { useEffect, useState } from "react";
import { apiFetch } from "../api";
import type { RuntimeToken } from "../types";
import { timeAgo } from "../lib/format";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { Modal } from "../components/Overlay";
import { Code, Field, Pill, SectionLabel } from "../components/ui";

export function RuntimeModal({ onClose }: { onClose: () => void }) {
  const { t, lang, act } = useWorkspace();
  const [tokens, setTokens] = useState<RuntimeToken[]>([]);
  const [name, setName] = useState("laptop-cli");
  const [cmd, setCmd] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    apiFetch<{ tokens: RuntimeToken[] }>("/api/v1/runtimes")
      .then((res) => setTokens(res.tokens || []))
      .catch(() => {
        // the list is informational; minting still works
      });
  }, []);

  const mint = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    await act(async () => {
      const res = await apiFetch<{ connectCommand: string; meta: RuntimeToken }>("/api/v1/runtimes/tokens", {
        method: "POST",
        body: JSON.stringify({ name: name.trim() || "cli-runtime" }),
      });
      setCmd(res.connectCommand);
      setTokens((prev) => [res.meta, ...prev]);
    });
    setBusy(false);
  };

  return (
    <Modal
      title={t("接入 CLI 节点", "Connect a CLI runtime")}
      onClose={onClose}
      width={560}
      footer={
        <button className="btn" onClick={onClose}>
          {t("完成", "Done")}
        </button>
      }
    >
      <p className="modal-copy">
        {t(
          "生成可吊销的 pwn_rt_ 凭证，在任意机器的 pwnterm 中运行接入命令。连接为出站方向，无需开放端口。",
          "Mint a revocable pwn_rt_ token, then run the command inside pwnterm on any machine. The connection is outbound, so no ports need opening."
        )}
      </p>
      <form className="row-form" onSubmit={mint}>
        <Field label={t("节点名称", "Runtime name")}>
          <input className="input" placeholder="macbook-pro" value={name} onChange={(e) => setName(e.target.value)} data-autofocus />
        </Field>
        <button type="submit" className="btn btn-primary" disabled={busy}>
          <Icon name="key" size={14} />
          {t("生成命令", "Generate")}
        </button>
      </form>
      {cmd && <Code label={t("在 pwnterm 中运行", "Run inside pwnterm")}>{cmd}</Code>}
      {tokens.length > 0 && (
        <section>
          <SectionLabel>{t("已签发凭证", "Tokens")}</SectionLabel>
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
    </Modal>
  );
}
