export function getApiBase(): string {
  return (sessionStorage.getItem("pwnterm_api_base") || "").replace(/\/+$/, "");
}

export function setApiBase(url: string): void {
  sessionStorage.setItem("pwnterm_api_base", url.trim().replace(/\/+$/, ""));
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
