import { describe, expect, it } from "vitest";
import {
  BROWSER_RECORDING_DEFAULT_LIMITS,
  BROWSER_RECORDING_DURATION_LIMIT_MS,
  BROWSER_RECORDING_FRAME_LIMIT,
  BROWSER_RECORDING_INTERVAL_MS,
  BROWSER_RECORDING_REDUCED_STEP_MS,
  browserRecordingClampPosition,
  browserRecordingClock,
  browserRecordingEventOutside,
  browserRecordingEventPosition,
  browserRecordingFramePath,
  browserRecordingNearestFrame,
  browserRecordingOffsetMs,
  browserRecordingPath,
  browserRecordingPositionAt,
  browserRecordingSpanMs,
  browserRecordingStep,
  normalizeBrowserRecording,
} from "./browser";
import type { BrowserRecordingFrame } from "../types";

const FRAMES: BrowserRecordingFrame[] = [
  { index: 4, time_ms: 0, at: "2026-12-19T01:00:00.000Z" },
  { index: 5, time_ms: 250, at: "2026-12-19T01:00:00.250Z" },
  { index: 6, time_ms: 1000, at: "2026-12-19T01:00:01.000Z" },
  { index: 7, time_ms: 1250, at: "2026-12-19T01:00:01.250Z" },
];

describe("browser recording paths", () => {
  it("builds encoded session-scoped recording paths from ids only", () => {
    expect(browserRecordingPath(" br_1700000000000_1 ")).toBe("/api/v1/browser/sessions/br_1700000000000_1/recording");
    expect(browserRecordingPath("br_a/b")).toBe("/api/v1/browser/sessions/br_a%2Fb/recording");
    expect(browserRecordingPath("")).toBe("");
    expect(browserRecordingPath("   ")).toBe("");
    // No path input: only non-negative integer frame indexes produce a path.
    expect(browserRecordingFramePath("br_1", 0)).toBe("/api/v1/browser/sessions/br_1/recording/0");
    expect(browserRecordingFramePath("br_1", 17)).toBe("/api/v1/browser/sessions/br_1/recording/17");
    expect(browserRecordingFramePath("", 0)).toBe("");
    expect(browserRecordingFramePath("br_1", -1)).toBe("");
    expect(browserRecordingFramePath("br_1", 1.5)).toBe("");
    expect(browserRecordingFramePath("br_1", Number.NaN)).toBe("");
    expect(browserRecordingFramePath("br_1", Number.POSITIVE_INFINITY)).toBe("");
  });

  it("mirrors the daemon defaults and polling cadence", () => {
    expect(BROWSER_RECORDING_FRAME_LIMIT).toBe(300);
    expect(BROWSER_RECORDING_DURATION_LIMIT_MS).toBe(5 * 60 * 1000);
    expect(BROWSER_RECORDING_DEFAULT_LIMITS.max_frames).toBe(BROWSER_RECORDING_FRAME_LIMIT);
    expect(BROWSER_RECORDING_DEFAULT_LIMITS.max_duration_ms).toBe(BROWSER_RECORDING_DURATION_LIMIT_MS);
    expect(BROWSER_RECORDING_INTERVAL_MS).toBeGreaterThanOrEqual(1000);
    expect(BROWSER_RECORDING_REDUCED_STEP_MS).toBeGreaterThanOrEqual(500);
  });
});

describe("normalizeBrowserRecording", () => {
  it("returns an unavailable empty recording for malformed envelopes", () => {
    for (const raw of [null, undefined, "nope", 42, {}, { available: "yes", frames: "nope" }]) {
      const got = normalizeBrowserRecording(raw);
      expect(got.available).toBe(false);
      expect(got.frames).toEqual([]);
      expect(got.frame_count).toBe(0);
      expect(got.duration_ms).toBe(0);
      expect(got.dropped).toBe(0);
      expect(got.limits).toEqual(BROWSER_RECORDING_DEFAULT_LIMITS);
    }
    expect(normalizeBrowserRecording(null).remote).toBeUndefined();
    expect(normalizeBrowserRecording(null).reason).toBeUndefined();
  });

  it("keeps valid frames, drops malformed/duplicate rows and copies optional metadata", () => {
    const raw = {
      session_id: " br_1 ",
      available: true,
      frame_count: 99,
      duration_ms: 500,
      frames: [
        { index: 0, time_ms: 0, at: "2026-12-19T01:00:00.000Z", bytes: 1000, tab_id: " tab-1 " },
        { index: 1, time_ms: 500, at: "2026-12-19T01:00:00.500Z", bytes: 1200, tab_id: "tab-2" },
        { index: 0, time_ms: 900, at: "2026-12-19T01:00:00.900Z" }, // duplicate index
        { index: -1, time_ms: 0, at: "2026-12-19T01:00:00.000Z" }, // negative index
        { index: 2.5, time_ms: 0, at: "2026-12-19T01:00:00.000Z" }, // non-integer index
        { index: 2, time_ms: -5, at: "not-a-date" }, // unparseable absolute time
        { index: 3, time_ms: 0, at: "" }, // missing absolute time
        null,
        "nope",
        { index: 3, time_ms: 700, at: "2026-12-19T01:00:01.000Z", bytes: -1 },
        { index: 9, time_ms: "fast", at: "2026-12-19T01:00:01.500Z" }, // bad relative time
      ],
      dropped: 3,
      bytes: 2700,
      limits: { max_frames: 5, max_duration_ms: 60000, max_bytes: 1000000, jpeg_quality: 70 },
    };
    const got = normalizeBrowserRecording(raw);
    expect(got.session_id).toBe("br_1");
    expect(got.available).toBe(true);
    expect(got.frames).toEqual([
      { index: 0, time_ms: 0, at: "2026-12-19T01:00:00.000Z", bytes: 1000, tab_id: "tab-1" },
      { index: 1, time_ms: 500, at: "2026-12-19T01:00:00.500Z", bytes: 1200, tab_id: "tab-2" },
      { index: 3, time_ms: 700, at: "2026-12-19T01:00:01.000Z" },
      // A malformed time_ms is reconstructed monotonically from the absolute stamps.
      { index: 9, time_ms: 1200, at: "2026-12-19T01:00:01.500Z" },
    ]);
    expect(got.frame_count).toBe(4);
    expect(got.duration_ms).toBe(1200);
    expect(got.dropped).toBe(3);
    expect(got.bytes).toBe(2700);
    expect(got.limits.max_frames).toBe(5);
    expect(got.limits.max_duration_ms).toBe(60000);
    expect(got.limits.max_bytes).toBe(1000000);
    expect(got.limits.jpeg_quality).toBe(70);
    expect(got.limits.max_frame_bytes).toBe(BROWSER_RECORDING_DEFAULT_LIMITS.max_frame_bytes);
    expect(got.limits.every_nth_frame).toBe(1);
  });

  it("normalizes the remote no-recording manifest honestly and without frames", () => {
    const got = normalizeBrowserRecording({
      session_id: "br_remote",
      available: false,
      remote: true,
      reason: " screen recording is not available for remote browser sessions ",
      frame_count: 0,
      duration_ms: 0,
      frames: [],
      dropped: 0,
      limits: { max_frames: 300, max_duration_ms: 300000, max_bytes: 20971520 },
    });
    expect(got.available).toBe(false);
    expect(got.remote).toBe(true);
    expect(got.reason).toContain("remote");
    expect(got.frames).toEqual([]);
    expect(got.frame_count).toBe(0);
  });

  it("bounds the frame list to the newest limit while preserving oldest-first server order", () => {
    const many = Array.from({ length: BROWSER_RECORDING_FRAME_LIMIT + 50 }, (_, i) => ({
      index: i,
      time_ms: i * 10,
      at: new Date(Date.UTC(2026, 11, 19, 1, 0, 0) + i * 10).toISOString(),
    }));
    const got = normalizeBrowserRecording({ available: true, frames: many, duration_ms: 0 });
    expect(got.frames).toHaveLength(BROWSER_RECORDING_FRAME_LIMIT);
    expect(got.frame_count).toBe(BROWSER_RECORDING_FRAME_LIMIT);
    expect(got.frames[0].index).toBe(50);
    expect(got.frames[got.frames.length - 1].index).toBe(BROWSER_RECORDING_FRAME_LIMIT + 49);
    // duration_ms is recomputed when the server omitted/invalidated it.
    expect(got.duration_ms).toBe((BROWSER_RECORDING_FRAME_LIMIT - 1) * 10);
  });
});

describe("browser recording playback helpers", () => {
  it("clamps positions, computes span and zero-based recorded offsets", () => {
    expect(browserRecordingClampPosition(FRAMES, -3)).toBe(0);
    expect(browserRecordingClampPosition(FRAMES, 99)).toBe(3);
    expect(browserRecordingClampPosition(FRAMES, Number.NaN)).toBe(0);
    expect(browserRecordingClampPosition([], 0)).toBe(-1);
    expect(browserRecordingSpanMs(FRAMES)).toBe(1250);
    expect(browserRecordingSpanMs([])).toBe(0);
    expect(browserRecordingOffsetMs(FRAMES, 0)).toBe(0);
    expect(browserRecordingOffsetMs(FRAMES, 2)).toBe(1000);
    expect(browserRecordingOffsetMs(FRAMES, 99)).toBe(1250);
    expect(browserRecordingOffsetMs([], 0)).toBe(0);
    // After ring eviction the manifest's first time_ms is non-zero; playback
    // offsets still start at zero relative to the oldest retained frame.
    const evicted = FRAMES.map((f, i) => ({ ...f, time_ms: 5000 + i * 250 }));
    expect(browserRecordingSpanMs(evicted)).toBe(750);
    expect(browserRecordingOffsetMs(evicted, 0)).toBe(0);
    expect(browserRecordingOffsetMs(evicted, 3)).toBe(750);
  });

  it("maps a recorded playback offset to the frame visible at that time", () => {
    expect(browserRecordingPositionAt(FRAMES, -100)).toBe(0);
    expect(browserRecordingPositionAt(FRAMES, 0)).toBe(0);
    expect(browserRecordingPositionAt(FRAMES, 249)).toBe(0);
    expect(browserRecordingPositionAt(FRAMES, 250)).toBe(1);
    expect(browserRecordingPositionAt(FRAMES, 999)).toBe(1);
    expect(browserRecordingPositionAt(FRAMES, 1000)).toBe(2);
    expect(browserRecordingPositionAt(FRAMES, 1249)).toBe(2);
    expect(browserRecordingPositionAt(FRAMES, 1250)).toBe(3);
    expect(browserRecordingPositionAt(FRAMES, 99999)).toBe(3);
    expect(browserRecordingPositionAt([], 0)).toBe(-1);
    // Offsets are relative to the oldest retained frame even after eviction.
    const evicted = FRAMES.map((f, i) => ({ ...f, time_ms: 5000 + i * 250 }));
    expect(browserRecordingPositionAt(evicted, 0)).toBe(0);
    expect(browserRecordingPositionAt(evicted, 250)).toBe(1);
    expect(browserRecordingPositionAt(evicted, 750)).toBe(3);
  });

  it("maps timeline event timestamps to the nearest recorded frame by absolute time", () => {
    expect(browserRecordingNearestFrame(FRAMES, "2026-12-19T01:00:00.010Z")).toBe(0);
    expect(browserRecordingNearestFrame(FRAMES, "2026-12-19T01:00:00.260Z")).toBe(1);
    // Ties prefer the earlier frame.
    expect(browserRecordingNearestFrame(FRAMES, "2026-12-19T01:00:00.625Z")).toBe(1);
    expect(browserRecordingNearestFrame(FRAMES, "2026-12-19T01:00:01.100Z")).toBe(2);
    expect(browserRecordingNearestFrame(FRAMES, "2026-12-19T01:00:01.249Z")).toBe(3);
    // Event before the recording starts / after the latest frame clamps to the ends.
    expect(browserRecordingNearestFrame(FRAMES, "2026-12-18T23:59:59.000Z")).toBe(0);
    expect(browserRecordingNearestFrame(FRAMES, "2026-12-19T01:05:00.000Z")).toBe(3);
    // Epoch milliseconds are accepted too.
    expect(browserRecordingNearestFrame(FRAMES, Date.parse("2026-12-19T01:00:01.000Z"))).toBe(2);
    expect(browserRecordingNearestFrame(FRAMES, "not-a-time")).toBe(-1);
    expect(browserRecordingNearestFrame([], "2026-12-19T01:00:00Z")).toBe(-1);
  });

  it("maps timeline events (object or time string) and reports out-of-window times", () => {
    const event = { time: "2026-12-19T01:00:00.260Z" };
    expect(browserRecordingEventPosition(FRAMES, event)).toBe(1);
    expect(browserRecordingEventPosition(FRAMES, "2026-12-19T01:00:01.100Z")).toBe(2);
    expect(browserRecordingEventPosition(FRAMES, null)).toBe(-1);
    expect(browserRecordingEventPosition([], event)).toBe(-1);

    // A small tolerance keeps navigate/click events next to their frame in-window.
    expect(browserRecordingEventOutside(FRAMES, "2026-12-19T01:00:00.000Z")).toBe(false);
    expect(browserRecordingEventOutside(FRAMES, "2026-12-19T00:59:59.000Z")).toBe(false);
    expect(browserRecordingEventOutside(FRAMES, "2026-12-19T00:59:57.500Z")).toBe(true);
    expect(browserRecordingEventOutside(FRAMES, "2026-12-19T01:00:03.500Z")).toBe(true);
    expect(browserRecordingEventOutside(FRAMES, "2026-12-19T01:00:01.250Z", 0)).toBe(false);
    expect(browserRecordingEventOutside(FRAMES, "bad-time")).toBe(false);
    expect(browserRecordingEventOutside([], "2026-12-19T01:00:00Z")).toBe(false);
  });

  it("steps frame positions with clamping at both ends", () => {
    expect(browserRecordingStep(FRAMES, 1, -1)).toBe(0);
    expect(browserRecordingStep(FRAMES, 0, -1)).toBe(0);
    expect(browserRecordingStep(FRAMES, 1, 1)).toBe(2);
    expect(browserRecordingStep(FRAMES, 3, 1)).toBe(3);
    expect(browserRecordingStep(FRAMES, 2, 0)).toBe(2);
    expect(browserRecordingStep(FRAMES, -5, 1)).toBe(1);
    expect(browserRecordingStep(FRAMES, 99, -1)).toBe(2);
    expect(browserRecordingStep([], 0, 1)).toBe(-1);
  });

  it("formats playback clocks as m:ss and degrades on invalid input", () => {
    expect(browserRecordingClock(0)).toBe("0:00");
    expect(browserRecordingClock(999)).toBe("0:00");
    expect(browserRecordingClock(1000)).toBe("0:01");
    expect(browserRecordingClock(1250)).toBe("0:01");
    expect(browserRecordingClock(65000)).toBe("1:05");
    expect(browserRecordingClock(3599999)).toBe("59:59");
    expect(browserRecordingClock(-1)).toBe("0:00");
    expect(browserRecordingClock(Number.NaN)).toBe("0:00");
  });
});
