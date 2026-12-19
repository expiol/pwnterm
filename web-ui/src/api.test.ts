import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  apiFetch,
  apiFetchBlob,
  AuthError,
  exchangeHashTokenIfPresent,
  getApiBase,
  getCsrfToken,
  getSavedHubUrl,
  resetTransientApiBaseIfSameOrigin,
  setApiBase,
  setCsrfToken,
  setSavedHubUrl,
} from "./api";
import { LANG_LABELS, loadLang, persistLang } from "./lib/i18n";

function memoryStorage(): Storage {
  const data = new Map<string, string>();
  return {
    get length() {
      return data.size;
    },
    clear: () => {
      data.clear();
    },
    getItem: (key: string) => data.get(key) ?? null,
    key: (index: number) => Array.from(data.keys())[index] ?? null,
    removeItem: (key: string) => {
      data.delete(key);
    },
    setItem: (key: string, value: string) => {
      data.set(key, value);
    },
  };
}

function stubWindow(hash: string, origin = "http://127.0.0.1:8787", hostname = "127.0.0.1", port = "8787") {
  const replaceState = vi.fn();
  vi.stubGlobal("window", {
    location: { hash, pathname: "/remote", search: "?tab=board", origin, hostname, port, protocol: "http:" },
    history: { replaceState },
  });
  return replaceState;
}

beforeEach(() => {
  vi.stubGlobal("sessionStorage", memoryStorage());
  vi.stubGlobal("localStorage", memoryStorage());
  setCsrfToken("");
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("API base URL helpers", () => {
  it("defaults to same-origin when unset", () => {
    expect(getApiBase()).toBe("");
  });

  it("trims whitespace and strips trailing slashes on set", () => {
    setApiBase("  https://hub.example.test///  ");
    expect(getApiBase()).toBe("https://hub.example.test");
    setApiBase("/proxy/");
    expect(getApiBase()).toBe("/proxy");
    setApiBase("");
    expect(getApiBase()).toBe("");
  });

  it("strips any trailing slashes present in stored values", () => {
    sessionStorage.setItem("pwnterm_api_base", "https://hub.example.test//");
    expect(getApiBase()).toBe("https://hub.example.test");
  });

  it("clears stale cross-port loopback sessionStorage on local boot while preserving explicit remote Hub URLs", () => {
    stubWindow("", "http://127.0.0.1:54321", "127.0.0.1", "54321");
    sessionStorage.setItem("pwnterm_api_base", "http://localhost:8787");
    resetTransientApiBaseIfSameOrigin();
    expect(getApiBase()).toBe("");

    // Even if localStorage had an old local port, boot on another local port ignores & clears it.
    setSavedHubUrl("http://127.0.0.1:8787/");
    resetTransientApiBaseIfSameOrigin();
    expect(getApiBase()).toBe("");
    expect(getSavedHubUrl()).toBe("");

    // Explicit remote HTTPS Hub URL is restored cleanly.
    setSavedHubUrl("https://hub.example.test/");
    sessionStorage.removeItem("pwnterm_api_base");
    resetTransientApiBaseIfSameOrigin();
    expect(getSavedHubUrl()).toBe("https://hub.example.test");
    expect(getApiBase()).toBe("https://hub.example.test");
  });
});

describe("Language preference helpers", () => {
  it("persists and loads active language labels cleanly", () => {
    expect(LANG_LABELS.zh).toBe("简体中文");
    expect(LANG_LABELS.en).toBe("English");
    persistLang("en");
    expect(loadLang()).toBe("en");
    persistLang("zh");
    expect(loadLang()).toBe("zh");
  });
});

describe("apiFetch", () => {
  it("prefixes the API base, sends credentials and JSON content type, and parses JSON", async () => {
    setApiBase("https://hub.example.test/");
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push({ url: String(input), init });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });

    const result = await apiFetch<{ ok: boolean }>("/api/v1/ping", {
      method: "POST",
      body: JSON.stringify({ hello: "world" }),
    });

    expect(result).toEqual({ ok: true });
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe("https://hub.example.test/api/v1/ping");
    expect(calls[0].init?.method).toBe("POST");
    expect(calls[0].init?.credentials).toBe("include");
    expect(new Headers(calls[0].init?.headers).get("Content-Type")).toBe("application/json");
    expect(new Headers(calls[0].init?.headers).get("X-PwnTerm-UI")).toBe("1");
  });

  it("captures csrfToken from auth status and auto-recovers once on 403 CSRF rejection", async () => {
    const calls: Array<{ url: string; headers: Headers }> = [];
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      calls.push({ url, headers });
      if (url === "/api/v1/auth/status") {
        return new Response(JSON.stringify({ authenticated: true, csrfToken: "csrf_hmac_123" }), { status: 200 });
      }
      if (headers.get("X-PwnTerm-CSRF") === "csrf_hmac_123") {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response(JSON.stringify({ error: "cross-origin state-changing request rejected" }), { status: 403 });
    });

    const res = await apiFetch<{ ok: boolean }>("/api/v1/cli/prompt", {
      method: "POST",
      body: JSON.stringify({ prompt: "你好" }),
    });
    expect(res).toEqual({ ok: true });
    expect(getCsrfToken()).toBe("csrf_hmac_123");
    expect(calls.map((c) => c.url)).toEqual(["/api/v1/cli/prompt", "/api/v1/auth/status", "/api/v1/cli/prompt"]);
    expect(calls[2].headers.get("X-PwnTerm-CSRF")).toBe("csrf_hmac_123");
  });

  it("does not invent a content type for bodyless GET requests", async () => {
    const calls: Array<{ init?: RequestInit }> = [];
    vi.stubGlobal("fetch", async (_input: RequestInfo | URL, init?: RequestInit) => {
      calls.push({ init });
      return new Response("{}", { status: 200 });
    });
    await apiFetch("/api/v1/state");
    expect(new Headers(calls[0].init?.headers).has("Content-Type")).toBe(false);
  });

  it("maps 401 responses to AuthError", async () => {
    vi.stubGlobal("fetch", async () => new Response("", { status: 401 }));
    await expect(apiFetch("/api/v1/state")).rejects.toBeInstanceOf(AuthError);
    await expect(apiFetch("/api/v1/state")).rejects.toThrow("Authentication required");
  });

  it("surfaces a JSON error field from failed responses", async () => {
    vi.stubGlobal(
      "fetch",
      async () => new Response(JSON.stringify({ error: "issue not found" }), { status: 404 }),
    );
    await expect(apiFetch("/api/v1/boards/x")).rejects.toThrow("issue not found");
  });

  it("falls back to raw body text, then the HTTP status, for failed responses", async () => {
    vi.stubGlobal("fetch", async () => new Response("upstream unavailable", { status: 502 }));
    await expect(apiFetch("/api/v1/update")).rejects.toThrow("upstream unavailable");

    vi.stubGlobal("fetch", async () => new Response("", { status: 500 }));
    await expect(apiFetch("/api/v1/update")).rejects.toThrow("HTTP 500");
  });
});

describe("apiFetchBlob", () => {
  it("fetches a binary frame with the configured API base and credentials", async () => {
    setApiBase("https://hub.example.test/");
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push({ url: String(input), init });
      return new Response(new Uint8Array([0x89, 0x50, 0x4e, 0x47]), {
        status: 200,
        headers: { "Content-Type": "image/png" },
      });
    });

    const blob = await apiFetchBlob("/api/v1/browser/sessions/br_1/frame", {
      signal: new AbortController().signal,
    });

    expect(blob).toBeInstanceOf(Blob);
    expect(blob.type).toBe("image/png");
    expect(blob.size).toBe(4);
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe("https://hub.example.test/api/v1/browser/sessions/br_1/frame");
    expect(calls[0].init?.credentials).toBe("include");
    expect(calls[0].init?.signal).toBeInstanceOf(AbortSignal);
  });

  it("maps 401 to AuthError and surfaces JSON errors for failed frames", async () => {
    vi.stubGlobal("fetch", async () => new Response("", { status: 401 }));
    await expect(apiFetchBlob("/api/v1/browser/sessions/br_1/frame")).rejects.toBeInstanceOf(AuthError);

    vi.stubGlobal(
      "fetch",
      async () =>
        new Response(JSON.stringify({ error: "browser session not found" }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        }),
    );
    await expect(apiFetchBlob("/api/v1/browser/sessions/br_1/frame")).rejects.toThrow("browser session not found");
  });
});

describe("exchangeHashTokenIfPresent", () => {
  it("exchanges a fragment token, clears the fragment, and reports success", async () => {
    const replaceState = stubWindow("#t=secret-token");
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push({ url: String(input), init });
      return new Response("{}", { status: 200 });
    });

    await expect(exchangeHashTokenIfPresent()).resolves.toBe(true);

    expect(replaceState).toHaveBeenCalledWith(null, "", "/remote?tab=board");
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe("/api/v1/auth/login");
    expect(calls[0].init?.method).toBe("POST");
    expect(calls[0].init?.credentials).toBe("include");
    expect(JSON.parse(String(calls[0].init?.body))).toEqual({ token: "secret-token" });
  });

  it("accepts the token= query alias and uses the configured API base", async () => {
    setApiBase("https://hub.example.test");
    stubWindow("#token=alias-token&tab=board");
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push({ url: String(input), init });
      return new Response("", { status: 401 });
    });

    await expect(exchangeHashTokenIfPresent()).resolves.toBe(false);
    expect(calls[0].url).toBe("https://hub.example.test/api/v1/auth/login");
    expect(JSON.parse(String(calls[0].init?.body))).toEqual({ token: "alias-token" });
  });

  it("ignores fragments without a token and leaves them untouched", async () => {
    const replaceState = stubWindow("#tab=evidence");
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    await expect(exchangeHashTokenIfPresent()).resolves.toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(replaceState).not.toHaveBeenCalled();
  });

  it("does nothing when the URL has no fragment", async () => {
    stubWindow("");
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    await expect(exchangeHashTokenIfPresent()).resolves.toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
