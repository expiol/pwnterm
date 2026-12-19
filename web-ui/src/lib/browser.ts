import type { BrowserSession } from "../types";

/** How often the read-only Browser view re-captures the selected viewport. */
export const BROWSER_FRAME_INTERVAL_MS = 1000;
/** How often the Browser view refreshes the list of live sessions. */
export const BROWSER_SESSIONS_INTERVAL_MS = 3000;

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
