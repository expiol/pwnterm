import { forwardRef } from "react";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { IconButton } from "../components/ui";

export const Topbar = forwardRef<
  HTMLInputElement,
  { title: string; onMenu: () => void; onGoCli: () => void; searchPlaceholder: string }
>(function Topbar({ title, onMenu, onGoCli, searchPlaceholder }, searchRef) {
  const { t, board, activeSnap, search, setSearch, refreshEverything } = useWorkspace();
  const pending = board?.pendingApprovals?.length || 0;
  const prompt = activeSnap?.pendingPrompt;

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
