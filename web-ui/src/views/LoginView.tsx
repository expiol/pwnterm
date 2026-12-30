import { useState } from "react";
import { getSavedHubUrl } from "../api";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { LanguageSelect } from "../components/LanguageSelect";
import { Field, Segmented } from "../components/ui";

export function LoginView() {
  const { t, passwordSupported, bootError, login } = useWorkspace();
  const [mode, setMode] = useState<"password" | "token">(passwordSupported ? "password" : "token");
  const [endpoint, setEndpoint] = useState(getSavedHubUrl);
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [token, setToken] = useState("");
  const [err, setErr] = useState(bootError);
  const [busy, setBusy] = useState(false);
  const [showEndpoint, setShowEndpoint] = useState(!!getSavedHubUrl());

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    setBusy(true);
    const payload: Record<string, string> =
      mode === "password" ? { username: username.trim(), password } : { token: token.trim() };
    const msg = await login(endpoint, payload);
    setBusy(false);
    if (msg) setErr(msg);
    else {
      setPassword("");
      setToken("");
    }
  };

  return (
    <div className="login">
      <form className="login-card" onSubmit={submit} aria-labelledby="login-title">
        <div className="login-brand">
          <span className="brand-mark" aria-hidden="true">
            &gt;_
          </span>
          <h1 id="login-title">PwnTerm</h1>
        </div>
        <p className="login-sub">{t("登录本机 /remote 工作区或自托管 Hub。", "Sign in to your local workspace or hub.")}</p>

        {passwordSupported && (
          <Segmented
            label={t("登录方式", "Sign-in method")}
            value={mode}
            onChange={setMode}
            options={[
              { key: "password", label: t("密码", "Password") },
              { key: "token", label: t("访问密钥", "Token") },
            ]}
          />
        )}

        {mode === "password" ? (
          <>
            <Field label={t("用户名", "Username")}>
              <input className="input" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} />
            </Field>
            <Field label={t("密码", "Password")}>
              <input
                className="input"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                data-autofocus
              />
            </Field>
          </>
        ) : (
          <Field
            label={t("访问密钥", "Access token")}
            hint={t(
              "来自 /remote 或 pwnterm hub；支持 ap_... 或旧版 64 位 hex token",
              "From /remote or pwnterm hub; ap_... or a legacy 64-char hex token"
            )}
          >
            <input
              className="input mono"
              type="password"
              placeholder="ap_… / 64-hex"
              autoComplete="off"
              value={token}
              onChange={(e) => setToken(e.target.value)}
            />
          </Field>
        )}

        {showEndpoint ? (
          <Field label={t("Hub 地址", "Hub URL")} hint={t("同源部署留空", "Leave blank if same origin")}>
            <input
              className="input mono"
              placeholder="https://hub.example"
              value={endpoint}
              onChange={(e) => setEndpoint(e.target.value)}
            />
          </Field>
        ) : (
          <button type="button" className="link-btn" onClick={() => setShowEndpoint(true)}>
            {t("连接远程 Hub…", "Use a remote hub…")}
          </button>
        )}

        {err && (
          <div className="form-error" role="alert">
            <Icon name="alert" size={14} />
            {err}
          </div>
        )}

        <button type="submit" className="btn btn-primary btn-block" disabled={busy}>
          <Icon name="lock" size={14} />
          {busy ? t("验证中…", "Signing in…") : t("解锁工作区", "Unlock workspace")}
        </button>
      </form>
      <div className="login-lang-wrap">
        <LanguageSelect direction="up" />
      </div>
    </div>
  );
}
