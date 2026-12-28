import { describe, expect, it } from "vitest";
import { describeSidebarUpdateButton } from "./Sidebar";

describe("Sidebar bottom-left Check Update button state", () => {
  const zh = (z: string, _e: string) => z;
  const en = (_z: string, e: string) => e;

  it("renders idle Check Update state when up to date", () => {
    const state = describeSidebarUpdateButton(
      zh,
      { currentVersion: "3.9.0", latestVersion: "3.9.0", updateAvailable: false },
      false,
      false,
    );
    expect(state).toEqual({
      icon: "refresh",
      spin: false,
      hasUpdate: false,
      label: "检查更新",
      title: "当前 v3.9.0 · 点击检查更新",
    });
  });

  it("renders spinning Checking state while a manual refresh is in flight", () => {
    const state = describeSidebarUpdateButton(en, { currentVersion: "3.9.0", updateAvailable: false }, true, false);
    expect(state.icon).toBe("refresh");
    expect(state.spin).toBe(true);
    expect(state.label).toBe("Checking…");
  });

  it("highlights available update with download icon when a newer version exists", () => {
    const state = describeSidebarUpdateButton(
      zh,
      { currentVersion: "3.9.0", latestVersion: "3.9.1", updateAvailable: true },
      false,
      false,
    );
    expect(state.icon).toBe("download");
    expect(state.spin).toBe(false);
    expect(state.hasUpdate).toBe(true);
    expect(state.label).toBe("有新版本");
    expect(state.title).toContain("v3.9.1");
  });
});
