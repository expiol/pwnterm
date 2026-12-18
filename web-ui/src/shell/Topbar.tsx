import { forwardRef } from "react";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { IconButton } from "../components/ui";

export const Topbar = forwardRef<
  HTMLInputElement,
  { title: string; onMenu: () => void; onGoCli: () => void; searchPlaceholder: string }
>(function Topbar({ title, onMenu, onGoCli, searchPlaceholder }, searchRef) {
  const { t, board, activeSnap, search, setSearch, refreshEverything, updateStatus, dismissedUpdate, dismissUpdate } = useWorkspace();
  const pending = board?.pendingApprovals?.length || 0;
  const prompt = activeSnap?.pendingPrompt;
  const showUpdate =
    !!updateStatus?.updateAvailable &&
    !!updateStatus?.latestVersion &&
    updateStatus.latestVersion !== dismissedUpdate;
  const updateURL =
    updateStatus?.url && /^https:\/\//i.test(updateStatus.url)
      ? updateStatus.url
      : "https://github.com/expiol/pwnterm/releases";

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
          <span className="update-chip" title={t("发现可选的新版本；不会自动更新", "Optional update available; PwnTerm never updates automatically")}>
            <a className="update-chip-link" href={updateURL} target="_blank" rel="noopener noreferrer">
              <Icon name="download" size={13} />
              <span>{t("新版本", "Update")} v{updateStatus?.latestVersion}</span>
            </a>
            <button
              type="button"
              className="update-chip-dismiss"
              onClick={dismissUpdate}
              aria-label={t("忽略此版本", "Dismiss this version")}
              title={t("忽略此版本", "Dismiss this version")}
            >
              <Icon name="x" size={11} />
            </button>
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
      <IconButton icon="refresh" label={t("刷新", "Refresh")} onClick={() => void refreshEverything()} />
    </header>
  );
});
