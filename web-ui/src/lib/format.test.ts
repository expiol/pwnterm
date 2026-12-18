import { afterEach, describe, expect, it, vi } from "vitest";
import { compactNumber, cx, formatBytes, shortSha, statusTone, timeAgo } from "./format";

describe("timeAgo", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("returns a dash for missing or unparseable timestamps", () => {
    expect(timeAgo(undefined, "en")).toBe("—");
    expect(timeAgo("not-a-timestamp", "en")).toBe("—");
  });

  it("formats recent timestamps in English and Chinese", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
    expect(timeAgo("2025-12-31T23:59:50Z", "en")).toBe("just now");
    expect(timeAgo("2025-12-31T23:59:50Z", "zh")).toBe("刚刚");
    expect(timeAgo("2025-12-31T23:55:00Z", "en")).toBe("5m ago");
    expect(timeAgo("2025-12-31T23:55:00Z", "zh")).toBe("5 分钟前");
    expect(timeAgo("2025-12-31T22:00:00Z", "en")).toBe("2h ago");
    expect(timeAgo("2025-12-29T00:00:00Z", "zh")).toBe("3 天前");
  });

  it("clamps future timestamps to just now", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
    expect(timeAgo("2026-01-01T01:00:00Z", "en")).toBe("just now");
  });
});

describe("formatBytes", () => {
  it("formats byte counts at the unit boundaries", () => {
    expect(formatBytes(undefined)).toBe("—");
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1023)).toBe("1023 B");
    expect(formatBytes(1024)).toBe("1.0 KB");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(1024 * 1024)).toBe("1.0 MB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.0 MB");
  });
});

describe("shortSha", () => {
  it("truncates to the requested length and tolerates missing input", () => {
    expect(shortSha(undefined)).toBe("");
    expect(shortSha("abc")).toBe("abc");
    expect(shortSha("abcdef1234567890")).toBe("abcdef123456");
    expect(shortSha("abcdef1234567890", 7)).toBe("abcdef1");
  });
});

describe("compactNumber", () => {
  it("keeps small values and compacts thousands and millions", () => {
    expect(compactNumber(0)).toBe("0");
    expect(compactNumber(999)).toBe("999");
    expect(compactNumber(1000)).toBe("1.0k");
    expect(compactNumber(10000)).toBe("10k");
    expect(compactNumber(1_500_000)).toBe("1.5M");
  });
});

describe("statusTone", () => {
  it("maps HTTP status classes to pill tones", () => {
    expect(statusTone(undefined)).toBe("neutral");
    expect(statusTone(0)).toBe("neutral");
    expect(statusTone(200)).toBe("ok");
    expect(statusTone(204)).toBe("ok");
    expect(statusTone(302)).toBe("neutral");
    expect(statusTone(404)).toBe("warn");
    expect(statusTone(499)).toBe("warn");
    expect(statusTone(500)).toBe("bad");
    expect(statusTone(503)).toBe("bad");
  });
});

describe("cx", () => {
  it("joins truthy class names and drops falsy values", () => {
    expect(cx("a", false, null, undefined, "b")).toBe("a b");
    expect(cx()).toBe("");
  });
});
