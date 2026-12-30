/** Query-string helpers for Run Console deep links (runtime/task/session/run). */
export interface ConsoleUrlState {
  runtime: string;
  task: string;
  session: string;
  run: string;
}

function paramsOf(search: string): URLSearchParams {
  return new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
}

export function readConsoleUrl(search: string): ConsoleUrlState {
  const params = paramsOf(search);
  return {
    runtime: (params.get("runtime") || "").trim(),
    task: (params.get("task") || "").trim(),
    session: (params.get("session") || "").trim(),
    run: (params.get("run") || "").trim(),
  };
}

export function hasConsoleUrl(state: ConsoleUrlState): boolean {
  return !!(state.runtime || state.task || state.session || state.run);
}

/** Merge/remove query params while preserving unrelated ones (and other views' params). */
export function patchSearchParams(search: string, patch: Record<string, string | undefined>): string {
  const params = paramsOf(search);
  for (const [key, value] of Object.entries(patch)) {
    const clean = (value || "").trim();
    if (clean) params.set(key, clean);
    else params.delete(key);
  }
  const query = params.toString();
  return query ? `?${query}` : "";
}

export function readViewParam(search: string): string {
  return (paramsOf(search).get("view") || "").trim();
}
