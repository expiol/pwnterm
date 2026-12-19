import { describe, expect, it } from "vitest";
import type { BrowserEvent } from "../types";
import {
  BROWSER_ANNOTATION_TEXT_LIMIT,
  BROWSER_ANNOTATIONS_LIMIT,
  BROWSER_EVENTS_LIMIT,
  browserAnnotationDeletePath,
  browserAnnotationPin,
  browserAnnotationsPath,
  browserEventClock,
  browserEventScreenshotPath,
  browserEventStep,
  browserEventTimestamp,
  browserEventsPath,
  browserFramePoint,
  browserNormalizedCoordinate,
  browserReplayState,
  normalizeBrowserAnnotations,
  normalizeBrowserEvents,
} from "./browser";

const ev = (id: string, partial: Partial<BrowserEvent> = {}): BrowserEvent => ({
  id,
  time: "2026-12-19T01:02:03Z",
  type: "snapshot",
  summary: "captured snapshot",
  ...partial,
});

describe("browser annotation and timeline paths", () => {
  it("builds encoded session-scoped paths and never builds a path from an empty id", () => {
    expect(browserAnnotationsPath("br_1700000000000_1")).toBe("/api/v1/browser/sessions/br_1700000000000_1/annotations");
    expect(browserAnnotationsPath(" br_a/b ")).toBe("/api/v1/browser/sessions/br_a%2Fb/annotations");
    expect(browserAnnotationsPath("")).toBe("");
    expect(browserAnnotationsPath("   ")).toBe("");

    expect(browserAnnotationDeletePath("br_1", "ann_1700000000000_1")).toBe(
      "/api/v1/browser/sessions/br_1/annotations/ann_1700000000000_1"
    );
    expect(browserAnnotationDeletePath(" br_1 ", " ann_2 ")).toBe("/api/v1/browser/sessions/br_1/annotations/ann_2");
    expect(browserAnnotationDeletePath("br_1", "ann_a/b")).toBe("/api/v1/browser/sessions/br_1/annotations/ann_a%2Fb");
    expect(browserAnnotationDeletePath("", "ann_2")).toBe("");
    expect(browserAnnotationDeletePath("br_1", "  ")).toBe("");

    expect(browserEventsPath("br_1")).toBe("/api/v1/browser/sessions/br_1/events");
    expect(browserEventsPath(" br_a/b ")).toBe("/api/v1/browser/sessions/br_a%2Fb/events");
    expect(browserEventsPath("")).toBe("");

    expect(browserEventScreenshotPath("br_1", "evt_2")).toBe(
      "/api/v1/browser/sessions/br_1/events/evt_2/screenshot"
    );
    expect(browserEventScreenshotPath(" br_1 ", " evt_2 ")).toBe(
      "/api/v1/browser/sessions/br_1/events/evt_2/screenshot"
    );
    expect(browserEventScreenshotPath("br_a/b", "evt_2")).toBe(
      "/api/v1/browser/sessions/br_a%2Fb/events/evt_2/screenshot"
    );
    expect(browserEventScreenshotPath("br_1", "evt_2/extra")).toBe(
      "/api/v1/browser/sessions/br_1/events/evt_2%2Fextra/screenshot"
    );
    expect(browserEventScreenshotPath("", "evt_2")).toBe("");
    expect(browserEventScreenshotPath("br_1", "  ")).toBe("");
  });
});

describe("normalizeBrowserAnnotations", () => {
  it("returns an empty array for malformed envelopes", () => {
    expect(normalizeBrowserAnnotations(null)).toEqual([]);
    expect(normalizeBrowserAnnotations({ annotations: "nope" })).toEqual([]);
    expect(normalizeBrowserAnnotations({})).toEqual([]);
  });

  it("keeps valid notes, drops malformed/duplicate entries and invalid or partial coordinates", () => {
    expect(
      normalizeBrowserAnnotations({
        annotations: [
          {
            id: " ann_1 ",
            text: "  check the login form  ",
            x: 0.25,
            y: 0.75,
            url: " https://example.test/ ",
            title: " Example ",
            author: "operator",
            created_at: "2026-12-19T01:02:03Z",
          },
          { id: "ann_1", text: "duplicate id" },
          { id: "ann_2", text: "no position" },
          { id: "ann_3", text: "zero coords", x: 0, y: 1 },
          { id: "ann_4", text: "x only", x: 0.5 },
          { id: "ann_5", text: "out of range", x: 1.5, y: 0.5 },
          { id: "ann_6", text: "nan", x: Number.NaN, y: 0.5 },
          { id: "", text: "no id" },
          { id: "ann_7", text: "   " },
          null,
          "ann_8",
          42,
        ],
      })
    ).toEqual([
      {
        id: "ann_1",
        text: "check the login form",
        x: 0.25,
        y: 0.75,
        url: "https://example.test/",
        title: "Example",
        author: "operator",
        created_at: "2026-12-19T01:02:03Z",
      },
      { id: "ann_2", text: "no position" },
      { id: "ann_3", text: "zero coords", x: 0, y: 1 },
      { id: "ann_4", text: "x only" },
      { id: "ann_5", text: "out of range" },
      { id: "ann_6", text: "nan" },
    ]);
  });

  it("bounds annotation text and the number of notes", () => {
    const long = normalizeBrowserAnnotations({ annotations: [{ id: "ann_1", text: "x".repeat(BROWSER_ANNOTATION_TEXT_LIMIT + 50) }] });
    expect(long[0].text.length).toBe(BROWSER_ANNOTATION_TEXT_LIMIT);
    const many = Array.from({ length: BROWSER_ANNOTATIONS_LIMIT + 10 }, (_, i) => ({ id: `ann_${i}`, text: `note ${i}` }));
    const got = normalizeBrowserAnnotations({ annotations: many });
    expect(got.length).toBe(BROWSER_ANNOTATIONS_LIMIT);
    expect(got[0].id).toBe("ann_0");
  });

  it("validates normalized coordinates", () => {
    expect(browserNormalizedCoordinate(0)).toBe(0);
    expect(browserNormalizedCoordinate(1)).toBe(1);
    expect(browserNormalizedCoordinate(0.5)).toBe(0.5);
    expect(browserNormalizedCoordinate(-0.01)).toBeNull();
    expect(browserNormalizedCoordinate(1.01)).toBeNull();
    expect(browserNormalizedCoordinate(Number.NaN)).toBeNull();
    expect(browserNormalizedCoordinate(Number.POSITIVE_INFINITY)).toBeNull();
    expect(browserNormalizedCoordinate("0.5")).toBeNull();
    expect(browserNormalizedCoordinate(null)).toBeNull();
  });
});

describe("normalizeBrowserEvents", () => {
  it("returns an empty array for malformed envelopes", () => {
    expect(normalizeBrowserEvents(null)).toEqual([]);
    expect(normalizeBrowserEvents({ events: "nope" })).toEqual([]);
    expect(normalizeBrowserEvents({})).toEqual([]);
  });

  it("preserves server order, drops malformed/duplicate ids, copies optional refs and validates coordinates", () => {
    const got = normalizeBrowserEvents({
      events: [
        {
          id: " evt_1 ",
          time: "2026-12-19T01:02:03Z",
          type: " click ",
          actor: "operator",
          summary: " clicked at 0.500, 0.500 ",
          url: "https://example.test/",
          title: "Example",
          tab_id: "tab-1",
          x: 0.5,
          y: 0.5,
        },
        { id: "evt_1", type: "snapshot", summary: "duplicate" },
        { id: "evt_2", time: "2026-12-19T01:02:04Z", type: "screenshot", summary: "captured", artifact_id: "art_1", evidence_id: "ev_1", sha256: "abc" },
        { id: "evt_3", type: "annotation", summary: "note", annotation_id: "ann_1", x: 2, y: 0.5 },
        { id: "", type: "snapshot", summary: "no id" },
        { id: "evt_4", type: "", summary: "no type" },
        { id: "evt_5", type: "snapshot" },
        null,
        "evt_6",
      ],
    });
    expect(got).toEqual([
      {
        id: "evt_1",
        time: "2026-12-19T01:02:03Z",
        type: "click",
        actor: "operator",
        summary: "clicked at 0.500, 0.500",
        url: "https://example.test/",
        title: "Example",
        tab_id: "tab-1",
        x: 0.5,
        y: 0.5,
      },
      {
        id: "evt_2",
        time: "2026-12-19T01:02:04Z",
        type: "screenshot",
        summary: "captured",
        artifact_id: "art_1",
        evidence_id: "ev_1",
        sha256: "abc",
      },
      { id: "evt_3", time: "", type: "annotation", summary: "note", annotation_id: "ann_1" },
      { id: "evt_5", time: "", type: "snapshot", summary: "" },
    ]);
  });

  it("keeps only the newest bounded slice of a huge event list", () => {
    const many = Array.from({ length: BROWSER_EVENTS_LIMIT + 25 }, (_, i) => ev(`evt_${i}`, { summary: `event ${i}` }));
    const got = normalizeBrowserEvents({ events: many });
    expect(got.length).toBe(BROWSER_EVENTS_LIMIT);
    expect(got[0].id).toBe("evt_25");
    expect(got[got.length - 1].id).toBe(`evt_${BROWSER_EVENTS_LIMIT + 24}`);
  });
});

describe("browserFramePoint", () => {
  const rect = { left: 100, top: 50, width: 200, height: 100 };

  it("normalizes a click inside the rendered frame", () => {
    expect(browserFramePoint(rect, 150, 75)).toEqual({ x: 0.25, y: 0.25 });
    expect(browserFramePoint(rect, 300, 150)).toEqual({ x: 1, y: 1 });
    expect(browserFramePoint(rect, 100, 50)).toEqual({ x: 0, y: 0 });
  });

  it("clamps clicks outside the frame to 0..1", () => {
    expect(browserFramePoint(rect, -200, -200)).toEqual({ x: 0, y: 0 });
    expect(browserFramePoint(rect, 9999, 9999)).toEqual({ x: 1, y: 1 });
    expect(browserFramePoint(rect, 100, 9999)).toEqual({ x: 0, y: 1 });
  });

  it("returns null for a degenerate frame or non-finite input", () => {
    expect(browserFramePoint({ left: 0, top: 0, width: 0, height: 100 }, 10, 10)).toBeNull();
    expect(browserFramePoint({ left: 0, top: 0, width: 100, height: 0 }, 10, 10)).toBeNull();
    expect(browserFramePoint(null, 10, 10)).toBeNull();
    expect(browserFramePoint(undefined, 10, 10)).toBeNull();
    expect(browserFramePoint(rect, Number.NaN, 10)).toBeNull();
    expect(browserFramePoint(rect, 10, Number.POSITIVE_INFINITY)).toBeNull();
  });
});

describe("browserAnnotationPin", () => {
  it("positions a pin in percentages of the frame", () => {
    expect(browserAnnotationPin({ x: 0, y: 1 })).toEqual({ left: "0%", top: "100%" });
    expect(browserAnnotationPin({ x: 0.25, y: 0.5 })).toEqual({ left: "25%", top: "50%" });
    expect(browserAnnotationPin({ x: 0.3333, y: 0.6667 })).toEqual({ left: "33.33%", top: "66.67%" });
  });

  it("returns null for unanchored or invalid coordinates", () => {
    expect(browserAnnotationPin({ x: 0.5 })).toBeNull();
    expect(browserAnnotationPin({})).toBeNull();
    expect(browserAnnotationPin({ x: 1.2, y: 0.5 })).toBeNull();
    expect(browserAnnotationPin(null)).toBeNull();
  });
});

describe("browser timeline time labels", () => {
  it("formats a valid RFC3339 timestamp and degrades on invalid input", () => {
    const clock = browserEventClock("2026-12-19T01:02:03Z", "en");
    expect(clock).not.toBe("");
    expect(clock).not.toContain("2026");
    expect(browserEventClock("not-a-time", "en")).toBe("");
    expect(browserEventClock("", "zh")).toBe("");

    const stamp = browserEventTimestamp("2026-12-19T01:02:03Z", "en");
    expect(stamp).not.toBe("");
    expect(browserEventTimestamp("not-a-time", "en")).toBe("not-a-time");
  });
});

describe("browserReplayState", () => {
  const events: BrowserEvent[] = [
    ev("e1", { type: "open", url: "https://one.test/", tab_id: "tab-1" }),
    ev("e2", { type: "snapshot", title: "One" }),
    ev("e3", { type: "navigate", url: "https://two.test/" }),
    ev("e4", { type: "snapshot", title: "Two" }),
    ev("e5", { type: "annotation", url: "https://two.test/", title: "Two", annotation_id: "ann_1" }),
    ev("e6", { type: "new_tab", url: "https://three.test/", title: "Three", tab_id: "tab-2" }),
    ev("e7", { type: "click", tab_id: "tab-2" }),
  ];

  it("folds URL/title/tab state up to the selected step", () => {
    expect(browserReplayState(events, 0)).toMatchObject({ index: 0, count: 7, url: "https://one.test/", title: "", tabId: "tab-1" });
    expect(browserReplayState(events, 1)).toMatchObject({ url: "https://one.test/", title: "One", tabId: "tab-1" });
    // Navigating resets the stale title from the previous document.
    expect(browserReplayState(events, 2)).toMatchObject({ url: "https://two.test/", title: "", tabId: "tab-1" });
    expect(browserReplayState(events, 3)).toMatchObject({ url: "https://two.test/", title: "Two" });
    // Annotation events carry their own snapshot and annotation id.
    expect(browserReplayState(events, 4)).toMatchObject({ url: "https://two.test/", title: "Two", annotationId: "ann_1", actor: "" });
    // A tab switch resets the cached URL/title before applying the new tab's.
    expect(browserReplayState(events, 5)).toMatchObject({ url: "https://three.test/", title: "Three", tabId: "tab-2", annotationId: "" });
    expect(browserReplayState(events, 6)).toMatchObject({ url: "https://three.test/", title: "Three", tabId: "tab-2", type: "click" });
  });

  it("clamps out-of-range indexes and handles an empty timeline", () => {
    expect(browserReplayState(events, 999).index).toBe(6);
    expect(browserReplayState(events, -5)).toMatchObject({ index: 0, url: "https://one.test/" });
    expect(browserReplayState(events, Number.NaN).index).toBe(6);
    expect(browserReplayState([], 3)).toEqual({
      index: -1,
      count: 0,
      url: "",
      title: "",
      tabId: "",
      annotationId: "",
      actor: "",
      type: "",
    });
  });
});

describe("browserEventStep", () => {
  const events = [ev("a"), ev("b"), ev("c")];

  it("steps to the previous/next event and clamps at the ends", () => {
    expect(browserEventStep(events, "b", -1)).toBe("a");
    expect(browserEventStep(events, "b", 1)).toBe("c");
    expect(browserEventStep(events, "a", -1)).toBe("a");
    expect(browserEventStep(events, "c", 1)).toBe("c");
    expect(browserEventStep(events, "b", 0)).toBe("b");
  });

  it("starts from the newest event when nothing or an unknown event is selected", () => {
    expect(browserEventStep(events, "", -1)).toBe("b");
    expect(browserEventStep(events, "", 1)).toBe("c");
    expect(browserEventStep(events, "gone", -1)).toBe("b");
    expect(browserEventStep(events, "gone", 1)).toBe("c");
    expect(browserEventStep([], "a", 1)).toBe("");
  });
});
