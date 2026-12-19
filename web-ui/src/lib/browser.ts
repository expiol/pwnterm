import type { BrowserAnnotation, BrowserEvent, BrowserSession } from "../types";

/** How often the read-only Browser view re-captures the selected viewport. */
export const BROWSER_FRAME_INTERVAL_MS = 1000;
/** How often the Browser view refreshes the list of live sessions. */
export const BROWSER_SESSIONS_INTERVAL_MS = 3000;
/** How often the Browser view refreshes operator notes and the action timeline. */
export const BROWSER_TIMELINE_INTERVAL_MS = 3000;

/** Mirrors browser.MaxAnnotationsPerSession on the daemon. */
export const BROWSER_ANNOTATIONS_LIMIT = 200;
/** Mirrors browser.MaxEventsPerSession on the daemon. */
export const BROWSER_EVENTS_LIMIT = 500;
/** Mirrors browser.MaxAnnotationTextLen on the daemon. */
export const BROWSER_ANNOTATION_TEXT_LIMIT = 4096;

/**
 * Defensively normalizes the `/api/v1/browser/sessions` payload. The viewer is
 * read-only and must degrade cleanly if a daemon returns an unexpected shape.
 */
export function normalizeBrowserSessions(raw: unknown): BrowserSession[] {
  const list = raw && typeof raw === "object" ? (raw as { sessions?: unknown }).sessions : undefined;
  if (!Array.isArray(list)) return [];
  const out: BrowserSession[] = [];
  const seen = new Set<string>();
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    const id = typeof rec.id === "string" ? rec.id.trim() : "";
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const session: BrowserSession = {
      id,
      url: typeof rec.url === "string" ? rec.url.trim() : "",
      title: typeof rec.title === "string" ? rec.title.trim() : "",
    };
    if (typeof rec.control === "string" && rec.control.trim()) {
      session.control = rec.control.trim();
    }
    if (typeof rec.control_until === "string" && rec.control_until.trim()) {
      session.control_until = rec.control_until.trim();
    }
    // Additive remote-session metadata; older daemons omit it and local
    // sessions keep the exact shape they had before.
    if (rec.remote === true) session.remote = true;
    if (typeof rec.node === "string" && rec.node.trim()) session.node = rec.node.trim();
    if (typeof rec.via === "string" && rec.via.trim()) session.via = rec.via.trim();
    if (typeof rec.task_id === "string" && rec.task_id.trim()) session.task_id = rec.task_id.trim();
    if (typeof rec.runtime_id === "string" && rec.runtime_id.trim()) session.runtime_id = rec.runtime_id.trim();
    if (typeof rec.profile === "string" && rec.profile.trim()) session.profile = rec.profile.trim();
    if (typeof rec.headed === "boolean") session.headed = rec.headed;
    out.push(session);
  }
  return out;
}

/** Keeps the current selection while it is live, otherwise falls back to the first session. */
export function reconcileBrowserSelection(sessions: BrowserSession[], currentId: string): string {
  if (currentId && sessions.some((s) => s.id === currentId)) return currentId;
  return sessions.length > 0 ? sessions[0].id : "";
}

/** Builds the auth-guarded frame path; empty ids never produce a request path. */
export function browserFramePath(id: string): string {
  const clean = id.trim();
  if (!clean) return "";
  return `/api/v1/browser/sessions/${encodeURIComponent(clean)}/frame`;
}

/** Human-friendly session label: title, then URL, then the opaque session id. */
export function browserSessionLabel(session: BrowserSession): string {
  return session.title || session.url || session.id;
}

/**
 * Short origin label for a remote session: node, optional relay via, or a
 * generic "remote" when a daemon reported remote:true without node details.
 * Returns "" for a local session so callers can render it only when present.
 */
export function browserSessionOrigin(session: BrowserSession | null | undefined): string {
  if (!session || session.remote !== true) return "";
  const parts: string[] = [];
  if (session.node) parts.push(session.node);
  if (session.via) parts.push(`via ${session.via}`);
  return parts.length > 0 ? parts.join(" · ") : "remote";
}

/** True when the session is a remote Fleet browser session. */
export function browserSessionRemote(session: BrowserSession | null | undefined): boolean {
  return !!session && session.remote === true;
}

/** Builds the auth-guarded operator-control path from the session id only. */
export function browserControlPath(id: string): string {
  const clean = id.trim();
  if (!clean) return "";
  return `/api/v1/browser/sessions/${encodeURIComponent(clean)}/control`;
}

/** Builds the auth-guarded operator-input path from the session id only. */
export function browserInputPath(id: string): string {
  const clean = id.trim();
  if (!clean) return "";
  return `/api/v1/browser/sessions/${encodeURIComponent(clean)}/input`;
}

/** True when an operator takeover lease is currently reported for the session. */
export function browserControlActive(session: BrowserSession | null | undefined): boolean {
  return !!session && session.control === "operator";
}

/** Builds the auth-guarded annotations path from the session id only. */
export function browserAnnotationsPath(id: string): string {
  const clean = id.trim();
  if (!clean) return "";
  return `/api/v1/browser/sessions/${encodeURIComponent(clean)}/annotations`;
}

/** Builds the auth-guarded path for deleting one annotation (both ids encoded). */
export function browserAnnotationDeletePath(id: string, annotationId: string): string {
  const base = browserAnnotationsPath(id);
  const clean = annotationId.trim();
  if (!base || !clean) return "";
  return `${base}/${encodeURIComponent(clean)}`;
}

/** Builds the auth-guarded action-timeline path from the session id only. */
export function browserEventsPath(id: string): string {
  const clean = id.trim();
  if (!clean) return "";
  return `/api/v1/browser/sessions/${encodeURIComponent(clean)}/events`;
}

/**
 * Builds the auth-guarded path to the already-persisted screenshot artifact of
 * one screenshot event. Empty ids never produce a request path.
 */
export function browserEventScreenshotPath(id: string, eventId: string): string {
  const cleanSession = id.trim();
  const cleanEvent = eventId.trim();
  if (!cleanSession || !cleanEvent) return "";
  return `/api/v1/browser/sessions/${encodeURIComponent(cleanSession)}/events/${encodeURIComponent(cleanEvent)}/screenshot`;
}

function finiteNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

/** Accepts only a finite normalized coordinate in 0..1; anything else is null. */
export function browserNormalizedCoordinate(value: unknown): number | null {
  const n = finiteNumber(value);
  return n !== null && n >= 0 && n <= 1 ? n : null;
}

/**
 * Defensively normalizes `GET .../annotations`. Malformed entries are dropped;
 * invalid or half-present coordinates are dropped (the note itself is kept);
 * ids are deduplicated and text is bounded to the daemon limit.
 */
export function normalizeBrowserAnnotations(raw: unknown): BrowserAnnotation[] {
  const list = raw && typeof raw === "object" ? (raw as { annotations?: unknown }).annotations : undefined;
  if (!Array.isArray(list)) return [];
  const out: BrowserAnnotation[] = [];
  const seen = new Set<string>();
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    const id = typeof rec.id === "string" ? rec.id.trim() : "";
    const text = typeof rec.text === "string" ? rec.text.trim() : "";
    if (!id || !text || seen.has(id)) continue;
    seen.add(id);
    const annotation: BrowserAnnotation = {
      id,
      text: text.slice(0, BROWSER_ANNOTATION_TEXT_LIMIT),
    };
    const x = browserNormalizedCoordinate(rec.x);
    const y = browserNormalizedCoordinate(rec.y);
    if (x !== null && y !== null) {
      annotation.x = x;
      annotation.y = y;
    }
    if (typeof rec.url === "string" && rec.url.trim()) annotation.url = rec.url.trim();
    if (typeof rec.title === "string" && rec.title.trim()) annotation.title = rec.title.trim();
    if (typeof rec.author === "string" && rec.author.trim()) annotation.author = rec.author.trim();
    if (typeof rec.created_at === "string" && rec.created_at.trim()) annotation.created_at = rec.created_at.trim();
    out.push(annotation);
    if (out.length >= BROWSER_ANNOTATIONS_LIMIT) break;
  }
  return out;
}

/**
 * Defensively normalizes `GET .../events` (oldest first). Malformed entries are
 * dropped, ids deduplicated, invalid coordinates removed and the array bounded
 * to the newest BROWSER_EVENTS_LIMIT entries. Server order is preserved because
 * replay state depends on it.
 */
export function normalizeBrowserEvents(raw: unknown): BrowserEvent[] {
  const list = raw && typeof raw === "object" ? (raw as { events?: unknown }).events : undefined;
  if (!Array.isArray(list)) return [];
  const out: BrowserEvent[] = [];
  const seen = new Set<string>();
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    const id = typeof rec.id === "string" ? rec.id.trim() : "";
    const type = typeof rec.type === "string" ? rec.type.trim() : "";
    if (!id || !type || seen.has(id)) continue;
    seen.add(id);
    const event: BrowserEvent = {
      id,
      type,
      time: typeof rec.time === "string" ? rec.time.trim() : "",
      summary: typeof rec.summary === "string" ? rec.summary.trim() : "",
    };
    if (typeof rec.actor === "string" && rec.actor.trim()) event.actor = rec.actor.trim();
    if (typeof rec.url === "string" && rec.url.trim()) event.url = rec.url.trim();
    if (typeof rec.title === "string" && rec.title.trim()) event.title = rec.title.trim();
    if (typeof rec.tab_id === "string" && rec.tab_id.trim()) event.tab_id = rec.tab_id.trim();
    if (typeof rec.annotation_id === "string" && rec.annotation_id.trim()) event.annotation_id = rec.annotation_id.trim();
    if (typeof rec.artifact_id === "string" && rec.artifact_id.trim()) event.artifact_id = rec.artifact_id.trim();
    if (typeof rec.evidence_id === "string" && rec.evidence_id.trim()) event.evidence_id = rec.evidence_id.trim();
    if (typeof rec.sha256 === "string" && rec.sha256.trim()) event.sha256 = rec.sha256.trim();
    const x = browserNormalizedCoordinate(rec.x);
    const y = browserNormalizedCoordinate(rec.y);
    if (x !== null && y !== null) {
      event.x = x;
      event.y = y;
    }
    out.push(event);
  }
  if (out.length > BROWSER_EVENTS_LIMIT) return out.slice(out.length - BROWSER_EVENTS_LIMIT);
  return out;
}

/** A normalized viewport point (0..1) used for annotation pins. */
export interface BrowserPoint {
  x: number;
  y: number;
}

/**
 * Converts a pointer event's client coordinates into clamped normalized
 * viewport coordinates relative to the rendered frame rectangle. Returns null
 * for a degenerate rectangle (frame not laid out) or non-finite input.
 */
export function browserFramePoint(
  rect: { left: number; top: number; width: number; height: number } | null | undefined,
  clientX: number,
  clientY: number
): BrowserPoint | null {
  if (!rect) return null;
  const left = finiteNumber(rect.left);
  const top = finiteNumber(rect.top);
  const width = finiteNumber(rect.width);
  const height = finiteNumber(rect.height);
  if (left === null || top === null || width === null || height === null || width <= 0 || height <= 0) return null;
  if (!Number.isFinite(clientX) || !Number.isFinite(clientY)) return null;
  return {
    x: Math.min(1, Math.max(0, (clientX - left) / width)),
    y: Math.min(1, Math.max(0, (clientY - top) / height)),
  };
}

/** CSS percentages positioning a numbered pin over the frame, or null when unanchored. */
export function browserAnnotationPin(
  annotation: Pick<BrowserAnnotation, "x" | "y"> | null | undefined
): { left: string; top: string } | null {
  const x = browserNormalizedCoordinate(annotation?.x);
  const y = browserNormalizedCoordinate(annotation?.y);
  if (x === null || y === null) return null;
  const pct = (value: number) => `${Math.round(value * 10000) / 100}%`;
  return { left: pct(x), top: pct(y) };
}

/** Time-of-day label for a timeline row, in the operator's locale. */
export function browserEventClock(time: string, lang: string): string {
  const ms = Date.parse(time);
  if (!Number.isFinite(ms)) return "";
  try {
    return new Date(ms).toLocaleTimeString(lang === "zh" ? "zh-CN" : "en-US", { hour12: false });
  } catch {
    return "";
  }
}

/** Full timestamp for the selected event detail. */
export function browserEventTimestamp(time: string, lang: string): string {
  const ms = Date.parse(time);
  if (!Number.isFinite(ms)) return time || "";
  try {
    return new Date(ms).toLocaleString(lang === "zh" ? "zh-CN" : "en-US", { hour12: false });
  } catch {
    return time;
  }
}

/** Accumulated session state at a selected timeline step (replay = event state). */
export interface BrowserReplayState {
  /** Clamped zero-based index of the selected event, or -1 for no events. */
  index: number;
  count: number;
  url: string;
  title: string;
  tabId: string;
  annotationId: string;
  actor: string;
  type: string;
}

/**
 * Reconstructs the visible session state (URL/title/tab) at a timeline step by
 * folding events oldest-first. A tab or URL change resets the cached title so a
 * stale title from the previous page is never carried into the new state.
 */
export function browserReplayState(events: BrowserEvent[], index: number): BrowserReplayState {
  const count = events.length;
  if (count === 0) {
    return { index: -1, count: 0, url: "", title: "", tabId: "", annotationId: "", actor: "", type: "" };
  }
  const requested = Number.isFinite(index) ? Math.trunc(index) : count - 1;
  const clamped = Math.min(count - 1, Math.max(0, requested));
  let url = "";
  let title = "";
  let tabId = "";
  for (let i = 0; i <= clamped; i++) {
    const ev = events[i];
    if (ev.tab_id && ev.tab_id !== tabId) {
      tabId = ev.tab_id;
      url = "";
      title = "";
    }
    if (ev.url && ev.url !== url) {
      url = ev.url;
      title = "";
    }
    if (ev.title) title = ev.title;
  }
  const selected = events[clamped];
  return {
    index: clamped,
    count,
    url,
    title,
    tabId,
    annotationId: selected.annotation_id || "",
    actor: selected.actor || "",
    type: selected.type,
  };
}

/**
 * Returns the id of the event reached by stepping `delta` (-1 previous, +1
 * next) from the selected event. When nothing (or an unknown event) is
 * selected, stepping starts from the newest event.
 */
export function browserEventStep(events: BrowserEvent[], selectedId: string, delta: number): string {
  const count = events.length;
  if (count === 0) return "";
  let index = selectedId ? events.findIndex((e) => e.id === selectedId) : -1;
  if (index < 0) index = count - 1;
  const step = delta < 0 ? -1 : delta > 0 ? 1 : 0;
  return events[Math.min(count - 1, Math.max(0, index + step))].id;
}
