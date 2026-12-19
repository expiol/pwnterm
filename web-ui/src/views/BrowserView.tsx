import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { FormEvent, MouseEvent as ReactMouseEvent } from "react";
import { apiFetch, apiFetchBlob, AuthError } from "../api";
import {
  BROWSER_FRAME_INTERVAL_MS,
  BROWSER_SESSIONS_INTERVAL_MS,
  browserControlActive,
  browserControlPath,
  browserFramePath,
  browserInputPath,
  browserSessionLabel,
  normalizeBrowserSessions,
  reconcileBrowserSelection,
} from "../lib/browser";
import { cx } from "../lib/format";
import { useWorkspace } from "../lib/workspace";
import type { BrowserSession } from "../types";
import { Icon } from "../components/Icon";
import { EmptyState, ErrorState, Pill, Skeleton } from "../components/ui";

const TAKEOVER_KEYS = [
  { key: "Enter", label: "Enter" },
  { key: "Tab", label: "Tab" },
  { key: "Escape", label: "Esc" },
  { key: "Backspace", label: "⌫" },
  { key: "ArrowUp", label: "↑" },
  { key: "ArrowDown", label: "↓" },
  { key: "ArrowLeft", label: "←" },
  { key: "ArrowRight", label: "→" },
] as const;

function clockLabel(ms: number, lang: string): string {
  try {
    return new Date(ms).toLocaleTimeString(lang === "zh" ? "zh-CN" : "en-US", { hour12: false });
  } catch {
    return "";
  }
}

/**
 * Live view of the controlled browser sessions running in this PwnTerm
 * process. Frames are fetched through the authenticated API helper as blobs
 * (never a bare <img src>) and refreshed about once per second while the tab is
 * visible. An operator can take an expiring control lease, then click the
 * frame and send text/special keys; the agent browser tool is blocked while the
 * lease is active.
 */
export function BrowserView() {
  const { t, lang, handleError, query } = useWorkspace();

  const [visible, setVisible] = useState(
    () => typeof document === "undefined" || document.visibilityState !== "hidden"
  );
  const [sessions, setSessions] = useState<BrowserSession[]>([]);
  const [listLoaded, setListLoaded] = useState(false);
  const [listError, setListError] = useState("");
  const [listNonce, setListNonce] = useState(0);
  const [selectedId, setSelectedId] = useState("");
  const [mobileDetail, setMobileDetail] = useState(false);
  const [paused, setPaused] = useState(false);
  const [frameSrc, setFrameSrc] = useState("");
  const [frameError, setFrameError] = useState("");
  const [lastFrameAt, setLastFrameAt] = useState(0);
  const [controlBusy, setControlBusy] = useState(false);
  const [inputBusy, setInputBusy] = useState(false);
  const [inputError, setInputError] = useState("");
  const [textInput, setTextInput] = useState("");

  const filteredSessions = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return sessions;
    return sessions.filter((s) => `${s.title}\n${s.url}\n${s.id}`.toLowerCase().includes(q));
  }, [sessions, query]);

  const selected = filteredSessions.find((s) => s.id === selectedId) || null;
  const controlled = browserControlActive(selected);

  const mountedRef = useRef(true);
  const selectedIdRef = useRef(selectedId);
  selectedIdRef.current = selectedId;
  const frameUrlRef = useRef("");
  const manualAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Pause polling while the tab is hidden; resume automatically when it returns.
  useEffect(() => {
    if (typeof document === "undefined") return;
    const onVisibility = () => setVisible(document.visibilityState !== "hidden");
    onVisibility();
    document.addEventListener("visibilitychange", onVisibility);
    return () => document.removeEventListener("visibilitychange", onVisibility);
  }, []);

  // Session list: load immediately, then refresh while the view is visible.
  useEffect(() => {
    if (!visible) return;
    let cancelled = false;
    let stopped = false;
    let timer: number | undefined;
    let controller: AbortController | null = null;

    const load = async () => {
      controller = new AbortController();
      try {
        const raw = await apiFetch<unknown>("/api/v1/browser/sessions", { signal: controller.signal });
        if (cancelled) return;
        const next = normalizeBrowserSessions(raw);
        setSessions(next);
        setSelectedId((current) => reconcileBrowserSelection(next, current));
        setListError("");
      } catch (e) {
        if (cancelled || (e as Error)?.name === "AbortError") return;
        if (e instanceof AuthError) {
          stopped = true;
          handleError(e);
          return;
        }
        setListError((e as Error)?.message || "Request failed");
      } finally {
        if (!cancelled) {
          setListLoaded(true);
          if (!stopped) timer = window.setTimeout(() => void load(), BROWSER_SESSIONS_INTERVAL_MS);
        }
      }
    };
    void load();
    return () => {
      cancelled = true;
      controller?.abort();
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [visible, listNonce, handleError]);

  // Switching sessions must never show the previous session's viewport. The
  // cleanup also releases the blob URL on unmount.
  useEffect(() => {
    setFrameSrc("");
    setFrameError("");
    setInputError("");
    setTextInput("");
    setLastFrameAt(0);
    manualAbortRef.current?.abort();
    manualAbortRef.current = null;
    return () => {
      if (frameUrlRef.current) {
        URL.revokeObjectURL(frameUrlRef.current);
        frameUrlRef.current = "";
      }
    };
  }, [selectedId]);

  // Keep the selection inside the current (possibly filtered) list.
  useEffect(() => {
    setSelectedId((current) => reconcileBrowserSelection(filteredSessions, current));
  }, [filteredSessions]);

  const fetchFrame = useCallback(
    async (sessionId: string, signal: AbortSignal): Promise<void> => {
      const path = browserFramePath(sessionId);
      if (!path) return;
      try {
        const blob = await apiFetchBlob(path, { signal });
        if (signal.aborted || !mountedRef.current || selectedIdRef.current !== sessionId) return;
        if (blob.size === 0) {
          throw new Error(t("浏览器返回了空画面", "The browser returned an empty frame"));
        }
        const next = URL.createObjectURL(blob);
        const prev = frameUrlRef.current;
        frameUrlRef.current = next;
        setFrameSrc(next);
        if (prev) URL.revokeObjectURL(prev);
        setFrameError("");
        setLastFrameAt(Date.now());
      } catch (e) {
        if (signal.aborted || !mountedRef.current || (e as Error)?.name === "AbortError") return;
        if (selectedIdRef.current !== sessionId) return;
        if (e instanceof AuthError) {
          handleError(e);
          return;
        }
        setFrameError((e as Error)?.message || t("画面捕获失败", "Failed to capture frame"));
      }
    },
    [handleError, t]
  );

  // Auto-refresh: one in-flight capture at a time, about once per second.
  useEffect(() => {
    if (!selectedId || !visible || paused) return;
    let cancelled = false;
    let timer: number | undefined;
    let controller: AbortController | null = null;

    const loop = async () => {
      const startedAt = Date.now();
      controller = new AbortController();
      await fetchFrame(selectedId, controller.signal);
      if (cancelled) return;
      const wait = Math.max(0, BROWSER_FRAME_INTERVAL_MS - (Date.now() - startedAt));
      timer = window.setTimeout(() => void loop(), wait);
    };
    void loop();
    return () => {
      cancelled = true;
      controller?.abort();
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [selectedId, visible, paused, fetchFrame]);

  // While paused, still capture one fresh frame on session selection / pause.
  useEffect(() => {
    if (!selectedId || !visible || !paused) return;
    const controller = new AbortController();
    void fetchFrame(selectedId, controller.signal);
    return () => controller.abort();
  }, [selectedId, visible, paused, fetchFrame]);

  const refreshFrame = useCallback(() => {
    if (!selectedId) return;
    manualAbortRef.current?.abort();
    const controller = new AbortController();
    manualAbortRef.current = controller;
    setFrameError("");
    void fetchFrame(selectedId, controller.signal);
  }, [selectedId, fetchFrame]);

  const handleControl = useCallback(
    async (action: "take" | "release") => {
      if (!selectedId) return;
      setControlBusy(true);
      setInputError("");
      try {
        await apiFetch<unknown>(browserControlPath(selectedId), {
          method: "POST",
          body: JSON.stringify({ action, ...(action === "take" ? { ttl_seconds: 120 } : {}) }),
        });
        setListNonce((n) => n + 1);
      } catch (e) {
        if (e instanceof AuthError) {
          handleError(e);
          return;
        }
        setInputError((e as Error)?.message || t("接管请求失败", "Control request failed"));
        setListNonce((n) => n + 1);
      } finally {
        setControlBusy(false);
      }
    },
    [selectedId, handleError, t]
  );

  const sendInput = useCallback(
    async (payload: Record<string, unknown>) => {
      if (!selectedId || !controlled) return;
      setInputBusy(true);
      setInputError("");
      try {
        await apiFetch<unknown>(browserInputPath(selectedId), {
          method: "POST",
          body: JSON.stringify(payload),
        });
        // Capture one fresh viewport shortly after the action is applied.
        window.setTimeout(() => refreshFrame(), 120);
      } catch (e) {
        if (e instanceof AuthError) {
          handleError(e);
          return;
        }
        setInputError((e as Error)?.message || t("输入发送失败", "Input failed"));
        setListNonce((n) => n + 1);
      } finally {
        setInputBusy(false);
      }
    },
    [selectedId, controlled, refreshFrame, handleError, t]
  );

  const submitText = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const text = textInput;
    if (!controlled || inputBusy || text.length === 0) return;
    setTextInput("");
    void sendInput({ type: "text", text });
  };

  const onFrameClick = (e: ReactMouseEvent<HTMLImageElement>) => {
    if (!controlled || inputBusy) return;
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const x = Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width));
    const y = Math.min(1, Math.max(0, (e.clientY - rect.top) / rect.height));
    void sendInput({ type: "click", x, y });
  };

  const retryList = () => {
    setListError("");
    setListLoaded(false);
    setListNonce((n) => n + 1);
  };

  if (!listLoaded && !listError) {
    return (
      <div className="pad">
        <Skeleton />
      </div>
    );
  }
  if (listError && sessions.length === 0) {
    return (
      <ErrorState
        title={t("无法加载浏览器会话", "Couldn't load browser sessions")}
        message={listError}
        onRetry={retryList}
        retryLabel={t("重试", "Retry")}
      />
    );
  }
  if (sessions.length === 0) {
    return (
      <EmptyState
        icon="globe"
        title={t("暂无受控浏览器会话", "No controlled browser sessions")}
        hint={t(
          "当 Agent 通过 browser 工具打开网页时，这里会显示实时画面。打开会话后可接管控制并输入文本、按键或点击页面。",
          "When an agent opens a page with the browser tool, a live view appears here. After opening a session you can take control and send text, keys or clicks."
        )}
        action={
          <button className="btn" onClick={retryList}>
            <Icon name="refresh" size={14} />
            {t("刷新列表", "Refresh list")}
          </button>
        }
      />
    );
  }
  if (filteredSessions.length === 0) {
    return (
      <EmptyState
        icon="search"
        title={t("没有匹配的会话", "No matching sessions")}
        hint={t(
          "调整搜索关键词，或清空搜索查看全部受控浏览器会话。",
          "Adjust the search or clear it to see every controlled browser session."
        )}
      />
    );
  }

  return (
    <div className="view browser-view">
      <div className="toolbar">
        <Pill tone={controlled ? "warn" : "accent"}>
          {controlled ? t("人工接管中", "Operator control") : t("实时视图", "Live view")}
        </Pill>
        <span className="faint small browser-readonly-hint">
          {controlled
            ? t("点击画面、输入文本或按键；Agent 的 browser 操作已暂停", "Click the frame, send text or keys; agent browser actions are paused")
            : t("可接管后点击/输入，Agent 操作会被阻止", "Take control to click or type; agent browser actions then pause")}
        </span>
        <span className="toolbar-spacer" />
        {selectedId && (
          <button
            className="btn"
            onClick={() => void handleControl(controlled ? "release" : "take")}
            disabled={controlBusy || inputBusy}
          >
            <Icon name={controlled ? "lock" : "user"} size={13} />
            {controlBusy
              ? t("处理中…", "Working…")
              : controlled
                ? t("释放接管", "Release control")
                : t("接管控制", "Take control")}
          </button>
        )}
        {paused ? <Pill tone="warn">{t("已暂停", "Paused")}</Pill> : <Pill tone="ok">{t("实时刷新 1s", "Live · 1s")}</Pill>}
        <span className="toolbar-count">
          {filteredSessions.length}
          {filteredSessions.length !== sessions.length ? ` / ${sessions.length}` : ""} {t("个会话", "sessions")}
        </span>
        <button className="btn" onClick={() => setPaused((p) => !p)} aria-pressed={paused} disabled={!selectedId}>
          <Icon name={paused ? "play" : "stop"} size={13} />
          {paused ? t("继续刷新", "Resume") : t("暂停刷新", "Pause")}
        </button>
        <button className="btn" onClick={refreshFrame} disabled={!selectedId}>
          <Icon name="refresh" size={13} />
          {t("立即刷新", "Refresh now")}
        </button>
      </div>

      {listError && (
        <div className="browser-inline-error" role="alert">
          <Icon name="alert" size={14} />
          <span className="mono">{listError}</span>
          <button className="btn" onClick={retryList}>
            {t("重试", "Retry")}
          </button>
        </div>
      )}
      {inputError && (
        <div className="browser-inline-error" role="alert">
          <Icon name="alert" size={14} />
          <span>{t("操作失败：", "Action failed: ")}</span>
          <span className="mono">{inputError}</span>
        </div>
      )}

      <div className={cx("split browser-split", mobileDetail && "show-detail")}>
        <div className="split-list" role="listbox" aria-label={t("浏览器会话", "Browser sessions")}>
          {filteredSessions.map((s) => (
            <button
              key={s.id}
              role="option"
              aria-selected={s.id === selectedId}
              className={cx("row browser-row", s.id === selectedId && "selected")}
              onClick={() => {
                setSelectedId(s.id);
                setMobileDetail(true);
              }}
            >
              <span className="browser-row-icon" aria-hidden="true">
                <Icon name="globe" size={15} />
              </span>
              <span className="row-main">
                <span className="row-title">{s.title || t("（无标题）", "(untitled)")}</span>
                <span className="row-sub mono">{s.url || s.id}</span>
              </span>
            </button>
          ))}
        </div>

        <div className="split-detail browser-detail">
          <button className="back-btn" onClick={() => setMobileDetail(false)}>
            <Icon name="chevronLeft" size={15} />
            {t("返回会话列表", "All sessions")}
          </button>

          {selected ? (
            <>
              <div className="browser-head">
                <div className="browser-head-main">
                  <h2 className="browser-title">{browserSessionLabel(selected)}</h2>
                  <div className="browser-url mono" title={selected.url || selected.id}>
                    {selected.url || "—"}
                  </div>
                  <div className="browser-id mono faint small">{selected.id}</div>
                </div>
                <div className="browser-head-side">
                  <Pill mono>{paused ? t("已暂停", "Paused") : t("实时", "Live")}</Pill>
                  {lastFrameAt > 0 && (
                    <span className="faint small">
                      {t("更新于", "Updated")} {clockLabel(lastFrameAt, lang)}
                    </span>
                  )}
                </div>
              </div>

              {frameError && (
                <div className="browser-inline-error" role="alert">
                  <Icon name="alert" size={14} />
                  <span>{t("画面捕获失败：", "Frame capture failed: ")}</span>
                  <span className="mono">{frameError}</span>
                  <button className="btn" onClick={refreshFrame}>
                    <Icon name="refresh" size={13} />
                    {t("重试", "Retry")}
                  </button>
                </div>
              )}

              <div
                className="browser-viewport"
                role="region"
                aria-label={
                  controlled
                    ? t("受控浏览器实时画面（人工接管中）", "Live viewport of the controlled browser (operator control)")
                    : t("受控浏览器实时画面", "Live viewport of the controlled browser")
                }
                aria-busy={!frameSrc && !frameError}
              >
                {frameSrc ? (
                  <img
                    className={cx("browser-frame", controlled && "takeover")}
                    src={frameSrc}
                    alt={
                      controlled
                        ? t("浏览器实时画面（点击接管）", "Live browser viewport (click to take control)")
                        : t("浏览器实时画面", "Live browser viewport")
                    }
                    draggable={false}
                    onClick={controlled ? onFrameClick : undefined}
                    title={controlled ? t("点击发送鼠标点击", "Click to send a mouse click") : undefined}
                  />
                ) : frameError ? (
                  <div className="browser-frame-wait">
                    <Icon name="alert" size={22} />
                    <span>{t("暂时无法显示画面，请重试。", "No frame to display right now. Try again.")}</span>
                  </div>
                ) : (
                  <div className="browser-frame-wait" role="status">
                    <span className="browser-frame-spinner" aria-hidden="true" />
                    <span>{t("正在获取实时画面…", "Capturing live frame…")}</span>
                  </div>
                )}
              </div>

              {controlled && (
                <div className="browser-takeover">
                  <form className="browser-takeover-form" onSubmit={submitText}>
                    <input
                      className="input mono"
                      value={textInput}
                      onChange={(e) => setTextInput(e.target.value)}
                      placeholder={t("输入要发送到聚焦元素的文本…", "Text to type into the focused element…")}
                      aria-label={t("发送到浏览器的文本", "Text to send to the browser")}
                      autoComplete="off"
                      spellCheck={false}
                      disabled={inputBusy}
                    />
                    <button className="btn" type="submit" disabled={inputBusy || textInput.length === 0}>
                      <Icon name="send" size={13} />
                      {t("发送文本", "Send text")}
                    </button>
                  </form>
                  <div className="browser-takeover-keys">
                    {TAKEOVER_KEYS.map((item) => (
                      <button
                        key={item.key}
                        type="button"
                        className="btn"
                        disabled={inputBusy}
                        onClick={() => void sendInput({ type: "key", key: item.key })}
                      >
                        {item.label}
                      </button>
                    ))}
                    <span className="browser-takeover-sep" aria-hidden="true" />
                    <button
                      type="button"
                      className="btn"
                      disabled={inputBusy}
                      onClick={() => void sendInput({ type: "scroll", delta_y: -600 })}
                    >
                      {t("上滚", "Scroll ↑")}
                    </button>
                    <button
                      type="button"
                      className="btn"
                      disabled={inputBusy}
                      onClick={() => void sendInput({ type: "scroll", delta_y: 600 })}
                    >
                      {t("下滚", "Scroll ↓")}
                    </button>
                  </div>
                </div>
              )}

              <p className="faint small browser-footnote">
                {controlled
                  ? t(
                      "人工接管中：点击画面、输入文本或按键会直接作用于目标浏览器。接管期间 Agent 的 browser 工具会被拒绝；释放接管或 2 分钟 lease 到期后恢复。",
                      "Operator control: clicks, text and keys go directly to the target browser. Agent browser tools are refused while you hold the lease; releasing it or letting the 2-minute lease expire restores agent access."
                    )
                  : t(
                      "实时视图：约每秒截取当前视口。接管需显式点击上方按钮；lease 到期或释放后恢复 Agent 操作。",
                      "Live view: the viewport is captured about once per second. Take control explicitly with the button above; agent access resumes on release or lease expiry."
                    )}
              </p>
            </>
          ) : (
            <Skeleton rows={5} />
          )}
        </div>
      </div>
    </div>
  );
}
