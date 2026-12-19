import { describe, expect, it } from "vitest";
import {
  BROWSER_FRAME_INTERVAL_MS,
  BROWSER_SESSIONS_INTERVAL_MS,
  browserControlActive,
  browserControlPath,
  browserFramePath,
  browserInputPath,
  browserSessionLabel,
  browserSessionOrigin,
  browserSessionRemote,
  normalizeBrowserSessions,
  reconcileBrowserSelection,
} from "./browser";

describe("browser live view helpers", () => {
  it("refreshes frames about once per second while keeping the session list slower", () => {
    expect(BROWSER_FRAME_INTERVAL_MS).toBe(1000);
    expect(BROWSER_SESSIONS_INTERVAL_MS).toBeGreaterThanOrEqual(BROWSER_FRAME_INTERVAL_MS);
  });

  it("normalizes session payloads defensively and drops malformed/duplicate entries", () => {
    expect(normalizeBrowserSessions(null)).toEqual([]);
    expect(normalizeBrowserSessions({ sessions: "nope" })).toEqual([]);
    expect(normalizeBrowserSessions({})).toEqual([]);
    expect(
      normalizeBrowserSessions({
        sessions: [
          { id: " br_1 ", url: " https://example.test/ ", title: " Example " },
          { id: "br_1", url: "https://duplicate.test/", title: "Duplicate" },
          { id: "br_2" },
          { id: "", url: "https://no-id.test/" },
          null,
          "br_3",
          { id: 42, url: "https://bad-id.test/" },
        ],
      }),
    ).toEqual([
      { id: "br_1", url: "https://example.test/", title: "Example" },
      { id: "br_2", url: "", title: "" },
    ]);
  });

  it("normalizes additive remote session metadata and keeps local sessions unchanged", () => {
    const sessions = normalizeBrowserSessions({
      sessions: [
        { id: "br_local", url: "https://local.test/", title: "Local" },
        {
          id: "br_remote",
          url: "https://remote.test/",
          title: "Remote",
          remote: true,
          node: " worker-a ",
          via: " relay-a ",
          task_id: " tsk_1 ",
          runtime_id: " rt_worker ",
          profile: " default ",
          headed: false,
          control: "operator",
        },
        { id: "br_bad", remote: "yes", node: 42, via: "", task_id: "  ", headed: "no" },
      ],
    });
    expect(sessions[0]).toEqual({ id: "br_local", url: "https://local.test/", title: "Local" });
    expect(sessions[1].remote).toBe(true);
    expect(sessions[1].node).toBe("worker-a");
    expect(sessions[1].via).toBe("relay-a");
    expect(sessions[1].task_id).toBe("tsk_1");
    expect(sessions[1].runtime_id).toBe("rt_worker");
    expect(sessions[1].profile).toBe("default");
    expect(sessions[1].headed).toBe(false);
    expect(sessions[1].control).toBe("operator");
    expect(sessions[2]).toEqual({ id: "br_bad", url: "", title: "" });
    expect(browserSessionRemote(sessions[0])).toBe(false);
    expect(browserSessionRemote(sessions[1])).toBe(true);
    expect(browserSessionOrigin(sessions[0])).toBe("");
    expect(browserSessionOrigin(sessions[1])).toBe("worker-a · via relay-a");
    expect(browserSessionOrigin({ id: "br_x", url: "", title: "", remote: true })).toBe("remote");
    expect(browserSessionOrigin(null)).toBe("");
  });

  it("keeps a still-live selection and falls back to the first remaining session", () => {
    const sessions = [
      { id: "br_1", url: "https://one.test/", title: "One" },
      { id: "br_2", url: "https://two.test/", title: "Two" },
    ];
    expect(reconcileBrowserSelection(sessions, "br_2")).toBe("br_2");
    // Closed session: selection moves to the first live one instead of dangling.
    expect(reconcileBrowserSelection(sessions, "br_gone")).toBe("br_1");
    expect(reconcileBrowserSelection(sessions, "")).toBe("br_1");
    expect(reconcileBrowserSelection([], "br_2")).toBe("");
  });

  it("builds an encoded frame path from the session id only", () => {
    expect(browserFramePath("br_1700000000000_1")).toBe("/api/v1/browser/sessions/br_1700000000000_1/frame");
    expect(browserFramePath(" br_a/b ")).toBe("/api/v1/browser/sessions/br_a%2Fb/frame");
    expect(browserFramePath("")).toBe("");
    expect(browserFramePath("   ")).toBe("");
  });

  it("preserves optional operator control state and builds control/input paths", () => {
    const sessions = normalizeBrowserSessions({
      sessions: [
        { id: "br_1", url: "https://one.test/", title: "One", control: "operator", control_until: "2026-12-19T01:00:00Z" },
        { id: "br_2", url: "", title: "", control: 42 },
      ],
    });
    expect(sessions[0].control).toBe("operator");
    expect(sessions[0].control_until).toBe("2026-12-19T01:00:00Z");
    expect(sessions[1].control).toBeUndefined();
    expect(browserControlActive(sessions[0])).toBe(true);
    expect(browserControlActive(sessions[1])).toBe(false);
    expect(browserControlPath("br_1")).toBe("/api/v1/browser/sessions/br_1/control");
    expect(browserInputPath(" br_a/b ")).toBe("/api/v1/browser/sessions/br_a%2Fb/input");
    expect(browserControlPath("")).toBe("");
    expect(browserInputPath("   ")).toBe("");
  });

  it("labels sessions by title, then URL, then id", () => {
    expect(browserSessionLabel({ id: "br_1", url: "https://example.test/", title: "Example" })).toBe("Example");
    expect(browserSessionLabel({ id: "br_1", url: "https://example.test/", title: "" })).toBe("https://example.test/");
    expect(browserSessionLabel({ id: "br_1", url: "", title: "" })).toBe("br_1");
  });
});
