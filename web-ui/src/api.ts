const TRANSIENT_API_BASE_KEY = "pwnterm_api_base";
const SAVED_HUB_URL_KEY = "pwnterm_hub_url";

function cleanBase(raw: string | null | undefined): string {
  return (raw || "").trim().replace(/\/+$/, "");
}

export function getApiBase(): string {
  try {
    const transient = cleanBase(sessionStorage.getItem(TRANSIENT_API_BASE_KEY));
    if (transient) return transient;
  } catch {
    // ignore storage errors
  }
  return getSavedHubUrl();
}

export function setApiBase(url: string): void {
  const cleaned = cleanBase(url);
  try {
    if (cleaned) sessionStorage.setItem(TRANSIENT_API_BASE_KEY, cleaned);
    else sessionStorage.removeItem(TRANSIENT_API_BASE_KEY);
  } catch {
    // ignore storage errors
  }
}

export function getSavedHubUrl(): string {
  try {
    return cleanBase(localStorage.getItem(SAVED_HUB_URL_KEY));
  } catch {
    return "";
  }
}

export function setSavedHubUrl(url: string): void {
  const cleaned = cleanBase(url);
  try {
    if (cleaned) localStorage.setItem(SAVED_HUB_URL_KEY, cleaned);
    else localStorage.removeItem(SAVED_HUB_URL_KEY);
  } catch {
    // ignore storage errors
  }
  setApiBase(cleaned);
}

/**
 * Clears any stale per-tab `pwnterm_api_base` left over from an earlier port or
 * session when the user has not explicitly configured a remote Hub URL, or when
 * a one-click `#t=` / same-origin loopback page is opened on a new port.
 */
export function resetTransientApiBaseIfSameOrigin(): void {
  const hasHashToken =
    typeof window !== "undefined" &&
    !!window.location?.hash &&
    (/(?:^|[#&])(t|token)=/.test(window.location.hash));
  if (hasHashToken) {
    setSavedHubUrl("");
    setApiBase("");
    return;
  }
  const saved = getSavedHubUrl();
  if (!saved) {
    setApiBase("");
    return;
  }
  // If saved Hub URL points to a local loopback port different from the page's
  // own loopback port, prefer the current page's origin to avoid cross-port 403s.
  if (typeof window !== "undefined" && window.location?.hostname) {
    try {
      const u = new URL(saved);
      const isLoop = (h: string) => h === "127.0.0.1" || h === "localhost" || h === "[::1]" || h === "::1";
      if (isLoop(u.hostname.toLowerCase()) && isLoop(window.location.hostname.toLowerCase())) {
        if (u.port !== window.location.port) {
          setSavedHubUrl("");
          setApiBase("");
        }
      }
    } catch {
      // ignore invalid saved URL
    }
  }
}

export class AuthError extends Error {
  constructor(msg: string) {
    super(msg);
    this.name = "AuthError";
  }
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers || {});
  if (!headers.has("Content-Type") && init.body) {
    headers.set("Content-Type", "application/json");
  }
  const res = await fetch(getApiBase() + path, {
    ...init,
    credentials: "include",
    headers,
  });
  if (res.status === 401) {
    throw new AuthError("Authentication required");
  }
  if (!res.ok) {
    const raw = await res.text();
    let msg = raw;
    try {
      const parsed = JSON.parse(raw);
      if (parsed && parsed.error) msg = parsed.error;
    } catch {
      // ignore
    }
    throw new Error(msg || `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

export async function exchangeHashTokenIfPresent(): Promise<boolean> {
  if (!window.location.hash || window.location.hash.length <= 1) {
    return false;
  }
  const params = new URLSearchParams(window.location.hash.slice(1));
  const tok = (params.get("t") || params.get("token") || "").trim();
  if (!tok) return false;
  window.history.replaceState(null, "", window.location.pathname + window.location.search);
  const res = await fetch(getApiBase() + "/api/v1/auth/login", {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: tok }),
  });
  return res.ok;
}
