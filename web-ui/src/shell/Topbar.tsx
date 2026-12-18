import { forwardRef } from "react";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { LanguageSelect } from "../components/LanguageSelect";
import { IconButton } from "../components/ui";

export const Topbar = forwardRef<
  HTMLInputElement,
  { title: string; onMenu: () => void; onGoCli: () => void; searchPlaceholder: string }
>(function Topbar({ title, onMenu, onGoCli, searchPlaceholder }, searchRef) {
  const {
    t,
    board,
    activeSnap,
    search,
    setSearch,
    refreshEverything,
    updateStatus,
    updating,
    updateProgress,
    applySystemUpdate,
    dismissedUpdate,
    dismissUpdate,
  } = useWorkspace();
  const pending = board?.pendingApprovals?.length || 0;
  const prompt = activeSnap?.pendingPrompt;
  const showUpdate =
    updating ||
    (!!updateStatus?.updateAvailable &&
      !!updateStatus?.latestVersion &&
      updateStatus.latestVersion !== dismissedUpdate);
  const canAutoApply = updateStatus?.updateEnabled !== false;
  const updateURL =
    updateStatus?.url && /^https:\/\//i.test(updateStatus.url)
      ? updateStatus.url
      : "https://github.com/expiol/pwnterm/releases";

  let updateLabel = t(`一键更新 v${updateStatus?.latestVersion}`, `Update to v${updateStatus?.latestVersion}`);
  if (updating) {
    const pct = updateProgress?.percent != null && updateProgress.percent > 0 ? ` ${updateProgress.percent}%` : "";
    if (updateProgress?.stage === "restarting") {
      updateLabel = t("正在重启更新…", "Restarting…");
    } else if (updateProgress?.stage === "downloading_web" || updateProgress?.stage === "downloading_web_ui") {
      updateLabel = t(`更新界面${pct}…`, `Updating UI${pct}…`);
    } else {
      updateLabel = t(`下载更新${pct}…`, `Updating${pct}…`);
    }
  }

  return (
    <header className="topbar">
      <IconButton icon="menu" label={t("菜单", "Menu")} className="topbar-menu" onClick={onMenu} />
      <h1 className="topbar-title">{title}</h1>

      <div className="topbar-alerts">
        {prompt && (
          <button className="alert-chip" onClick={onGoCli} title={prompt.detail}>
            <Icon name="alert" size={13} />
            <span className="mono">{prompt.toolName}</span>
            <span className="alert-chip-extra">{t("等待确认", "awaiting y/N/a")}</span>
          </button>
        )}
        {pending > 0 && (
          <button className="alert-chip" onClick={onGoCli}>
            <Icon name="shield" size={13} />
            {pending}
            <span className="alert-chip-extra">{t("项待批", pending === 1 ? "approval" : "approvals")}</span>
          </button>
        )}
        {showUpdate && (
          <span
            className="update-chip"
            title={
              canAutoApply
                ? t("点击自动下载校验并重启切换至最新版本", "Click to download, verify SHA-256, and auto-restart into the new release")
                : t("查看新版本发布页", "Open release page")
            }
          >
            {canAutoApply ? (
              <button
                type="button"
                className="update-chip-btn"
                disabled={updating}
                onClick={() => void applySystemUpdate()}
              >
                <Icon name={updating ? "refresh" : "download"} size={13} className={updating ? "spin" : undefined} />
                <span>{updateLabel}</span>
              </button>
            ) : (
              <a className="update-chip-link" href={updateURL} target="_blank" rel="noopener noreferrer">
                <Icon name="download" size={13} />
                <span>{t("新版本", "Update")} v{updateStatus?.latestVersion}</span>
              </a>
            )}
            {!updating && (
              <button
                type="button"
                className="update-chip-dismiss"
                onClick={dismissUpdate}
                aria-label={t("忽略此版本", "Dismiss this version")}
                title={t("忽略此版本", "Dismiss this version")}
              >
                <Icon name="x" size={11} />
              </button>
            )}
          </span>
        )}
      </div>

      <div className="search">
        <Icon name="search" size={14} />
        <input
          ref={searchRef}
          type="search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder={searchPlaceholder}
          aria-label={t("搜索", "Search")}
        />
        {!search && <kbd className="kbd">/</kbd>}
      </div>
      <LanguageSelect direction="down" className="topbar-lang" />
      <IconButton icon="refresh" label={t("刷新", "Refresh")} onClick={() => void refreshEverything()} />
    </header>
  );
});
