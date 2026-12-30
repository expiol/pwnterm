import { compactNumber, cx } from "../lib/format";
import type { ThemeMode } from "../lib/theme";
import { useWorkspace } from "../lib/workspace";
import type { UpdateStatus } from "../types";
import { Icon, type IconName } from "../components/Icon";
import { RolePill } from "../components/NodeBadge";
import { Dot, IconButton } from "../components/ui";

export function describeSidebarUpdateButton(
  t: (zh: string, en: string) => string,
  updateStatus: UpdateStatus | null,
  checkingUpdate: boolean,
  updating: boolean,
): { icon: IconName; spin: boolean; hasUpdate: boolean; label: string; title: string } {
  const hasUpdate = !!updateStatus?.updateAvailable && !!updateStatus?.latestVersion;
  const spin = checkingUpdate || updating;
  const icon: IconName = hasUpdate && !spin ? "download" : "refresh";
  let label = t("检查更新", "Updates");
  if (checkingUpdate) {
    label = t("检查中…", "Checking…");
  } else if (updating) {
    label = t("更新中…", "Updating…");
  } else if (hasUpdate) {
    label = t("有新版本", "Update");
  }
  const title = hasUpdate
    ? t(
        `发现新版本 v${updateStatus?.latestVersion}（当前 v${updateStatus?.currentVersion || "—"} · 点击重新检查）`,
        `New version v${updateStatus?.latestVersion} available (current v${updateStatus?.currentVersion || "—"} · click to re-check)`,
      )
    : updateStatus?.currentVersion
      ? t(
          `当前 v${updateStatus.currentVersion} · 点击检查更新`,
          `Current v${updateStatus.currentVersion} · Check for updates`,
        )
      : t("检查更新", "Check for updates");
  return { icon, spin, hasUpdate, label, title };
}

export type NavKey =
  | "board"
  | "topology"
  | "assets"
  | "findings"
  | "evidence"
  | "cli"
  | "browser"
  | "fleet"
  | "traffic";

export function Sidebar({
  nav,
  onNav,
  open,
  onClose,
  onNewIssue,
  onConnect,
  theme,
  onCycleTheme,
}: {
  nav: NavKey;
  onNav: (k: NavKey) => void;
  open: boolean;
  onClose: () => void;
  onNewIssue: () => void;
  onConnect: () => void;
  theme: ThemeMode;
  onCycleTheme: () => void;
}) {
  const {
    t,
    board,
    wsLive,
    activeSnap,
    selectedRuntimeId,
    setSelectedRuntimeId,
    logout,
    updateStatus,
    checkingUpdate,
    updating,
    checkForUpdates,
  } = useWorkspace();
  const dash = board?.dashboard;
  const egress = board?.egress;
  const runtimes = board?.runtimes || [];
  const onlineRuntimes = runtimes.filter((r) => r.status !== "offline").length;

  const items: Array<{ key: NavKey; icon: IconName; label: string; count?: number; alert?: boolean }> = [
    { key: "board", icon: "board", label: t("任务看板", "Issues"), count: dash?.tasks },
    {
      key: "topology",
      icon: "topology",
      label: t("攻击拓扑", "Attack topology"),
      alert: (dash?.critical || 0) + (dash?.high || 0) > 0,
    },
    { key: "assets", icon: "target", label: t("攻击面", "Attack surface"), count: dash?.assets },
    {
      key: "findings",
      icon: "shield",
      label: t("漏洞", "Findings"),
      count: dash?.findings,
      alert: (dash?.critical || 0) + (dash?.high || 0) > 0,
    },
    { key: "evidence", icon: "vault", label: t("证据库", "Evidence vault"), count: dash?.evidence },
    {
      key: "cli",
      icon: "terminal",
      label: t("运行控制台", "Run Console"),
      count: board ? onlineRuntimes || (activeSnap ? 1 : 0) : undefined,
      alert: !!activeSnap?.pendingPrompt || (board?.pendingApprovals?.length || 0) > 0,
    },
    { key: "browser", icon: "globe", label: t("浏览器", "Browser") },
    {
      key: "fleet",
      icon: "server",
      label: t("运行节点", "Runtimes"),
      count: runtimes.length > 0 ? onlineRuntimes : undefined,
    },
    { key: "traffic", icon: "traffic", label: t("HTTP 流量", "HTTP traffic"), count: dash?.traffic },
  ];

  const themeIcon: IconName = theme === "light" ? "sun" : theme === "dark" ? "moon" : "monitor";
  const themeLabel =
    theme === "light" ? t("浅色", "Light") : theme === "dark" ? t("深色", "Dark") : t("跟随系统", "System");
  const updateBtn = describeSidebarUpdateButton(t, updateStatus, checkingUpdate, updating);

  return (
    <>
      <div className={cx("scrim", open && "open")} onClick={onClose} aria-hidden="true" />
      <aside className={cx("sidebar", open && "open")} aria-label={t("导航", "Navigation")}>
        <div className="sb-brand">
          <span className="brand-mark" aria-hidden="true">
            &gt;_
          </span>
          <span className="brand-name">PwnTerm</span>
          <span
            className={cx("live-dot", wsLive && "on")}
            role="status"
            title={wsLive ? t("实时连接", "Live") : t("重连中", "Reconnecting")}
            aria-label={wsLive ? t("实时连接", "Live") : t("重连中", "Reconnecting")}
          />
          <IconButton icon="x" label={t("关闭菜单", "Close menu")} className="sb-close" onClick={onClose} />
        </div>

        <button className="btn sb-new" onClick={onNewIssue}>
          <Icon name="plus" size={15} />
          {t("新建任务", "New issue")}
          <kbd className="kbd">C</kbd>
        </button>

        <nav className="sb-section" aria-label={t("工作区", "Workspace")}>
          <div className="sb-label">{t("工作区", "Workspace")}</div>
          {items.map((it) => (
            <button
              key={it.key}
              className={cx("sb-item", nav === it.key && "active")}
              aria-current={nav === it.key ? "page" : undefined}
              onClick={() => onNav(it.key)}
            >
              <Icon name={it.icon} size={15} />
              <span className="sb-item-label">{it.label}</span>
              {it.alert && <span className="sb-alert" aria-label={t("需处理", "Needs attention")} />}
              {it.count != null && <span className="sb-count">{compactNumber(it.count)}</span>}
            </button>
          ))}
        </nav>

        <div className="sb-section">
          <div className="sb-label">
            <span>{t("运行节点", "Runtimes")}</span>
            <IconButton icon="plus" size={13} className="sm" label={t("接入运行节点", "Connect a runtime")} onClick={onConnect} />
          </div>
          {runtimes.length === 0 && (
            <button className="sb-item muted" onClick={onConnect}>
              <Icon name="plug" size={15} />
              <span className="sb-item-label">{t("接入运行节点", "Connect runtime")}</span>
            </button>
          )}
          {runtimes.map((rt) => (
            <button
              key={rt.id}
              className={cx("sb-item", nav === "cli" && selectedRuntimeId === rt.id && "active")}
              onClick={() => {
                setSelectedRuntimeId(rt.id);
                onNav("cli");
              }}
              title={[rt.hostname, rt.osArch, rt.egressIp ? `egress ${rt.egressIp}` : "", (rt.internalCidrs || []).join(", ")]
                .filter(Boolean)
                .join(" · ")}
            >
              <Dot tone={rt.status === "busy" ? "warn" : rt.status === "online" ? "ok" : "muted"} />
              <span className="sb-item-label mono">@{rt.name}</span>
              <RolePill role={rt.role} small />
            </button>
          ))}
        </div>

        <div className="sb-foot">
          {egress && (
            <div className="egress" title={egress.listenAddr}>
              <div className="egress-row">
                <span className="egress-label">Egress</span>
                {egress.upstream?.locked ? (
                  <span className="pill tone-bad">Locked</span>
                ) : egress.upstream?.enabled ? (
                  <span className="pill tone-ok">Pinned</span>
                ) : (
                  <span className="pill tone-neutral">Direct</span>
                )}
              </div>
              <div className="egress-detail mono">
                {egress.upstream?.locked
                  ? egress.upstream.lockReason || "Proxy kill-switch engaged"
                  : egress.upstream?.enabled
                    ? egress.upstream.url
                    : `${egress.allowedRequests ?? 0} ok · ${egress.blockedRequests ?? 0} blocked`}
              </div>
            </div>
          )}
          <div className="sb-tools">
            <button className="sb-tool" onClick={onCycleTheme} title={t("主题", "Theme")}>
              <Icon name={themeIcon} size={14} />
              <span>{themeLabel}</span>
            </button>
            <button
              type="button"
              className={cx("sb-tool", updateBtn.hasUpdate && "has-update")}
              disabled={checkingUpdate || updating}
              onClick={() => void checkForUpdates()}
              title={updateBtn.title}
            >
              <Icon name={updateBtn.icon} size={14} className={updateBtn.spin ? "spin" : undefined} />
              <span>{updateBtn.label}</span>
            </button>
            <button className="sb-tool" onClick={() => void logout()} title={t("锁定工作区", "Lock workspace")}>
              <Icon name="lock" size={14} />
              <span>{t("锁定", "Lock")}</span>
            </button>
          </div>
        </div>
      </aside>
    </>
  );
}
