const TRANSIENT_API_BASE_KEY = "pwnterm_api_base";
const SAVED_HUB_URL_KEY = "pwnterm_hub_url";

let activeCsrfToken = "";

export function getCsrfToken(): string {
  return activeCsrfToken;
}

export function setCsrfToken(token: string | null | undefined): void {
  activeCsrfToken = (token || "").trim();
}

function isMutatingMethod(method?: string): boolean {
  const m = (method || "GET").toUpperCase();
  return m === "POST" || m === "PUT" || m === "PATCH" || m === "DELETE";
}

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
 * Clears any stale per-tab `pwnterm_api_base` (and legacy 1.x `localStorage["pwnterm_api_base"]`)
 * left over from an earlier port or session when the user has not explicitly configured
 * a remote Hub URL, or when a local loopback page is opened on a new port.
 */
export function resetTransientApiBaseIfSameOrigin(): void {
  try {
    localStorage.removeItem(TRANSIENT_API_BASE_KEY);
    sessionStorage.removeItem("ap_api_base");
  } catch {
    // ignore storage errors
  }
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

async function refreshCsrfTokenOnce(): Promise<string> {
  try {
    const res = await fetch(getApiBase() + "/api/v1/auth/status", { credentials: "include" });
    if (res.ok) {
      const st = (await res.json()) as { csrfToken?: string };
      if (st?.csrfToken) {
        setCsrfToken(st.csrfToken);
        return activeCsrfToken;
      }
    }
  } catch {
    // ignore
  }
  return "";
}

async function errorFromResponse(res: Response): Promise<Error> {
  if (res.status === 401) {
    return new AuthError("Authentication required");
  }
  const raw = await res.text();
  let msg = raw;
  try {
    const parsed = JSON.parse(raw);
    if (parsed && parsed.error) msg = parsed.error;
  } catch {
    // ignore
  }
  return new Error(msg || `HTTP ${res.status}`);
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const mutating = isMutatingMethod(init.method);
  const buildHeaders = () => {
    const h = new Headers(init.headers || {});
    if (!h.has("Content-Type") && init.body) {
      h.set("Content-Type", "application/json");
    }
    if (mutating) {
      h.set("X-PwnTerm-UI", "1");
      if (activeCsrfToken) {
        h.set("X-PwnTerm-CSRF", activeCsrfToken);
      }
    }
    return h;
  };

  let res = await fetch(getApiBase() + path, {
    ...init,
    credentials: "include",
    headers: buildHeaders(),
  });

  // Auto-recover once if a mutating request lacked a cached CSRF token or hit a
  // rotated token right after a daemon hot-restart.
  if (res.status === 403 && mutating && path !== "/api/v1/auth/login") {
    const tok = await refreshCsrfTokenOnce();
    if (tok) {
      res = await fetch(getApiBase() + path, {
        ...init,
        credentials: "include",
        headers: buildHeaders(),
      });
    }
  }

  if (res.status === 401 || !res.ok) {
    throw await errorFromResponse(res);
  }
  const data = (await res.json()) as T;
  if (data && typeof data === "object" && "csrfToken" in (data as Record<string, unknown>)) {
    const tok = (data as Record<string, unknown>).csrfToken;
    if (typeof tok === "string" && tok) {
      setCsrfToken(tok);
    }
  }
  return data;
}

/**
 * Fetches a binary endpoint with the same API-base, credentials and error
 * semantics as apiFetch. Used for authenticated browser frames, which must not
 * be loaded through a bare, unauthenticated <img src>.
 */
export async function apiFetchBlob(path: string, init: RequestInit = {}): Promise<Blob> {
  const res = await fetch(getApiBase() + path, {
    ...init,
    credentials: "include",
    headers: new Headers(init.headers || {}),
  });
  if (res.status === 401 || !res.ok) {
    throw await errorFromResponse(res);
  }
  return res.blob();
}

/**
 * Fetches an authenticated UTF-8 text stream (such as asciinema v2 `.cast`
 * terminal recordings at `/api/v1/sessions/{id}/cast`).
 */
export async function apiFetchText(path: string, init: RequestInit = {}): Promise<string> {
  const res = await fetch(getApiBase() + path, {
    ...init,
    credentials: "include",
    headers: new Headers(init.headers || {}),
  });
  if (res.status === 401 || !res.ok) {
    throw await errorFromResponse(res);
  }
  return res.text();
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
    headers: { "Content-Type": "application/json", "X-PwnTerm-UI": "1" },
    body: JSON.stringify({ token: tok }),
  });
  if (res.ok) {
    try {
      const body = (await res.json()) as { csrfToken?: string };
      if (body?.csrfToken) setCsrfToken(body.csrfToken);
    } catch {
      // ignore
    }
  }
  return res.ok;
}
