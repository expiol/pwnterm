import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { FormEvent, MouseEvent as ReactMouseEvent } from "react";
import { apiFetch, apiFetchBlob, AuthError } from "../api";
import {
  BROWSER_ANNOTATIONS_LIMIT,
  BROWSER_ANNOTATION_TEXT_LIMIT,
  BROWSER_FRAME_INTERVAL_MS,
  BROWSER_SESSIONS_INTERVAL_MS,
  BROWSER_TIMELINE_INTERVAL_MS,
  browserAnnotationDeletePath,
  browserAnnotationPin,
  browserAnnotationsPath,
  browserControlActive,
  browserControlPath,
  browserEventClock,
  browserEventScreenshotPath,
  browserEventStep,
  browserEventTimestamp,
  browserEventsPath,
  browserFramePath,
  browserFramePoint,
  browserInputPath,
  browserReplayState,
  browserSessionLabel,
  browserSessionOrigin,
  browserSessionRemote,
  normalizeBrowserAnnotations,
  normalizeBrowserEvents,
  normalizeBrowserSessions,
  reconcileBrowserSelection,
} from "../lib/browser";
import { cx } from "../lib/format";
import { useWorkspace } from "../lib/workspace";
import type { BrowserAnnotation, BrowserEvent, BrowserSession } from "../types";
import { Icon } from "../components/Icon";
import { BrowserRecordingPlayer } from "../components/BrowserRecordingPlayer";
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

/** Single-line, bounded text used for accessible pin/event labels. */
function previewText(text: string, max = 80): string {
  const flat = text.replace(/\s+/g, " ").trim();
  return flat.length > max ? flat.slice(0, max) + "…" : flat;
}

/**
 * Live view of the controlled browser sessions running in this PwnTerm
 * process. Frames are fetched through the authenticated API helper as blobs
 * (never a bare <img src>) and refreshed about once per second while the tab is
 * visible. An operator can take an expiring control lease, then click the
 * frame and send text/special keys; the agent browser tool is blocked while the
 * lease is active.
 *
 * On top of the live view the operator can attach in-memory notes to a
 * session: turn on annotate mode and click the frame to anchor a note at
 * normalized viewport coordinates (in that mode frame clicks are NOT sent to
 * the page), or add an unanchored note from the form. Notes are shown as
 * numbered pins over the viewport and as a list with delete buttons. The same
 * workspace shows the bounded action/annotation timeline with prev/next
 * stepping and the session state at the selected step. Local sessions also
 * record CDP screencast frames into a bounded in-memory ring; the replay area
 * renders a lightweight player for them (remote sessions are not recorded and
 * show an explicit no-recording hint).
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

  // Annotations + timeline state (in-memory, session-scoped).
  const [annotations, setAnnotations] = useState<BrowserAnnotation[]>([]);
  const [events, setEvents] = useState<BrowserEvent[]>([]);
  const [timelineError, setTimelineError] = useState("");
  const [timelineNonce, setTimelineNonce] = useState(0);
  const [selectedEventId, setSelectedEventId] = useState("");
  const [selectedAnnotationId, setSelectedAnnotationId] = useState("");
  const [annotateMode, setAnnotateMode] = useState(false);
  const [pendingPoint, setPendingPoint] = useState<{ x: number; y: number } | null>(null);
  const [noteText, setNoteText] = useState("");
  const [noteBusy, setNoteBusy] = useState(false);
  const [noteError, setNoteError] = useState("");
  const [noteStatus, setNoteStatus] = useState("");
  const [thumbSrc, setThumbSrc] = useState("");
  const [thumbError, setThumbError] = useState("");

  const filteredSessions = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return sessions;
    return sessions.filter((s) =>
      `${s.title}\n${s.url}\n${s.id}\n${s.node ?? ""}\n${s.via ?? ""}\n${s.task_id ?? ""}`.toLowerCase().includes(q)
    );
  }, [sessions, query]);

  const selected = filteredSessions.find((s) => s.id === selectedId) || null;
  const controlled = browserControlActive(selected);

  const mountedRef = useRef(true);
  const selectedIdRef = useRef(selectedId);
  selectedIdRef.current = selectedId;
  const frameUrlRef = useRef("");
  const manualAbortRef = useRef<AbortController | null>(null);
  const noteInputRef = useRef<HTMLTextAreaElement | null>(null);
  const noteListRef = useRef<HTMLOListElement | null>(null);
  const eventListRef = useRef<HTMLOListElement | null>(null);
  const thumbUrlRef = useRef("");

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (thumbUrlRef.current) {
        URL.revokeObjectURL(thumbUrlRef.current);
        thumbUrlRef.current = "";
      }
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

  // Switching sessions must never show the previous session's viewport, notes,
  // timeline or annotate state. The cleanup also releases the blob URL.
  useEffect(() => {
    setFrameSrc("");
    setFrameError("");
    setInputError("");
    setTextInput("");
    setLastFrameAt(0);
    setAnnotations([]);
    setEvents([]);
    setTimelineError("");
    setSelectedEventId("");
    setSelectedAnnotationId("");
    setAnnotateMode(false);
    setPendingPoint(null);
    setNoteText("");
    setNoteError("");
    setNoteStatus("");
    if (thumbUrlRef.current) {
      URL.revokeObjectURL(thumbUrlRef.current);
      thumbUrlRef.current = "";
    }
    setThumbSrc("");
    setThumbError("");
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

  // Operator notes + action timeline: load on selection and refresh about every
  // 3 seconds while visible (so agent-side browser actions show up too).
  useEffect(() => {
    if (!selectedId || !visible) return;
    let cancelled = false;
    let stopped = false;
    let timer: number | undefined;
    let controller: AbortController | null = null;

    const load = async () => {
      controller = new AbortController();
      try {
        const [annRaw, eventRaw] = await Promise.all([
          apiFetch<unknown>(browserAnnotationsPath(selectedId), { signal: controller.signal }),
          apiFetch<unknown>(browserEventsPath(selectedId), { signal: controller.signal }),
        ]);
        if (cancelled || selectedIdRef.current !== selectedId) return;
        setAnnotations(normalizeBrowserAnnotations(annRaw));
        setEvents(normalizeBrowserEvents(eventRaw));
        setTimelineError("");
      } catch (e) {
        if (cancelled || (e as Error)?.name === "AbortError") return;
        if (e instanceof AuthError) {
          stopped = true;
          handleError(e);
          return;
        }
        if (selectedIdRef.current !== selectedId) return;
        setTimelineError((e as Error)?.message || t("时间线加载失败", "Failed to load the timeline"));
      } finally {
        if (!cancelled && !stopped) {
          timer = window.setTimeout(() => void load(), BROWSER_TIMELINE_INTERVAL_MS);
        }
      }
    };
    void load();
    return () => {
      cancelled = true;
      controller?.abort();
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [selectedId, visible, timelineNonce, handleError, t]);

  const refreshFrame = useCallback(() => {
    if (!selectedId) return;
    manualAbortRef.current?.abort();
    const controller = new AbortController();
    manualAbortRef.current = controller;
    setFrameError("");
    void fetchFrame(selectedId, controller.signal);
  }, [selectedId, fetchFrame]);

  const refreshTimeline = useCallback(() => {
    setTimelineNonce((n) => n + 1);
  }, []);

  const selectedEventIndex = selectedEventId ? events.findIndex((e) => e.id === selectedEventId) : -1;
  const activeEventIndex = selectedEventIndex >= 0 ? selectedEventIndex : events.length - 1;
  const activeEvent = activeEventIndex >= 0 ? events[activeEventIndex] : null;
  const replayState = useMemo(() => browserReplayState(events, activeEventIndex), [events, activeEventIndex]);
  const replayAnnotation = useMemo(
    () => (replayState.annotationId ? annotations.find((a) => a.id === replayState.annotationId) || null : null),
    [annotations, replayState.annotationId]
  );
  const screenshotEventId =
    activeEvent && activeEvent.type === "screenshot" && activeEvent.artifact_id ? activeEvent.id : "";
  // The daemon limit is 4096 UTF-8 bytes; JS maxLength counts UTF-16 units, so
  // surface the byte count too and block oversized notes before the request.
  const noteByteLength = useMemo(() => {
    try {
      return new TextEncoder().encode(noteText).length;
    } catch {
      return noteText.length;
    }
  }, [noteText]);

  // Load the already-captured screenshot artifact referenced by the selected
  // screenshot event, if any. This never captures a new frame and never invents
  // storage: a screenshot without a persisted artifact simply shows its summary.
  useEffect(() => {
    if (thumbUrlRef.current) {
      URL.revokeObjectURL(thumbUrlRef.current);
      thumbUrlRef.current = "";
    }
    setThumbSrc("");
    setThumbError("");
    if (!selectedId || !screenshotEventId || !visible) return;
    const path = browserEventScreenshotPath(selectedId, screenshotEventId);
    if (!path) return;
    let cancelled = false;
    const controller = new AbortController();
    (async () => {
      try {
        const blob = await apiFetchBlob(path, { signal: controller.signal });
        if (cancelled || !mountedRef.current || selectedIdRef.current !== selectedId) return;
        if (blob.size === 0) {
          throw new Error(t("截图 artifact 为空", "The screenshot artifact is empty"));
        }
        const url = URL.createObjectURL(blob);
        if (thumbUrlRef.current) URL.revokeObjectURL(thumbUrlRef.current);
        thumbUrlRef.current = url;
        setThumbSrc(url);
      } catch (e) {
        if (cancelled || (e as Error)?.name === "AbortError") return;
        if (e instanceof AuthError) {
          handleError(e);
          return;
        }
        if (selectedIdRef.current !== selectedId) return;
        setThumbError((e as Error)?.message || t("截图缩略图不可用", "Screenshot thumbnail unavailable"));
      }
    })();
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [selectedId, screenshotEventId, visible, handleError, t]);

  // Keep the selected event / selected note visible while stepping or clicking pins.
  useEffect(() => {
    const list = eventListRef.current;
    if (!list || !selectedEventId) return;
    for (const child of Array.from(list.children)) {
      if ((child as HTMLElement).dataset.eventId === selectedEventId) {
        (child as HTMLElement).scrollIntoView({ block: "nearest" });
        break;
      }
    }
  }, [selectedEventId, events.length]);

  useEffect(() => {
    const list = noteListRef.current;
    if (!list || !selectedAnnotationId) return;
    for (const child of Array.from(list.children)) {
      if ((child as HTMLElement).dataset.annotationId === selectedAnnotationId) {
        (child as HTMLElement).scrollIntoView({ block: "nearest" });
        break;
      }
    }
  }, [selectedAnnotationId, annotations.length]);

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
        setTimelineNonce((n) => n + 1);
      } catch (e) {
        if (e instanceof AuthError) {
          handleError(e);
          return;
        }
        setInputError((e as Error)?.message || t("接管请求失败", "Control request failed"));
        setListNonce((n) => n + 1);
        setTimelineNonce((n) => n + 1);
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
        // Capture one fresh viewport and timeline row shortly after the action.
        window.setTimeout(() => refreshFrame(), 120);
        setTimelineNonce((n) => n + 1);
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

  const toggleAnnotate = () => {
    const next = !annotateMode;
    setAnnotateMode(next);
    setNoteError("");
    setNoteStatus("");
    if (!next) setPendingPoint(null);
  };

  // Annotate mode intercepts frame clicks before the takeover-click path: a
  // click only places a note anchor and is never sent to the page.
  const onFrameClick = (e: ReactMouseEvent<HTMLImageElement>) => {
    if (annotateMode) {
      const point = browserFramePoint(e.currentTarget.getBoundingClientRect(), e.clientX, e.clientY);
      if (!point) return;
      setPendingPoint(point);
      setNoteError("");
      setNoteStatus("");
      window.requestAnimationFrame(() => noteInputRef.current?.focus());
      return;
    }
    if (!controlled || inputBusy) return;
    const point = browserFramePoint(e.currentTarget.getBoundingClientRect(), e.clientX, e.clientY);
    if (!point) return;
    void sendInput({ type: "click", x: point.x, y: point.y });
  };

  const submitNote = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!selectedId || noteBusy) return;
    const text = noteText.trim();
    if (!text) {
      setNoteError(t("请输入批注内容。", "Enter note text first."));
      return;
    }
    if (noteByteLength > BROWSER_ANNOTATION_TEXT_LIMIT) {
      setNoteError(t("批注过长：最多 4096 字节。", "The note is too long: at most 4096 bytes."));
      return;
    }
    const sessionAtSubmit = selectedId;
    setNoteBusy(true);
    setNoteError("");
    setNoteStatus("");
    try {
      const payload: Record<string, unknown> = { text };
      if (pendingPoint) {
        payload.x = pendingPoint.x;
        payload.y = pendingPoint.y;
      }
      await apiFetch<unknown>(browserAnnotationsPath(sessionAtSubmit), {
        method: "POST",
        body: JSON.stringify(payload),
      });
      if (selectedIdRef.current !== sessionAtSubmit) return;
      setNoteText("");
      setPendingPoint(null);
      setAnnotateMode(false);
      setNoteStatus(t("批注已添加。", "Note added."));
      setTimelineNonce((n) => n + 1);
    } catch (e) {
      if (e instanceof AuthError) {
        handleError(e);
        return;
      }
      setNoteError((e as Error)?.message || t("添加批注失败", "Failed to add the note"));
    } finally {
      setNoteBusy(false);
    }
  };

  const deleteNote = async (annotation: BrowserAnnotation) => {
    if (!selectedId || noteBusy) return;
    const sessionAtDelete = selectedId;
    setNoteBusy(true);
    setNoteError("");
    setNoteStatus("");
    try {
      await apiFetch<unknown>(browserAnnotationDeletePath(sessionAtDelete, annotation.id), { method: "DELETE" });
      if (selectedIdRef.current !== sessionAtDelete) return;
      setSelectedAnnotationId((current) => (current === annotation.id ? "" : current));
      setNoteStatus(t("批注已删除。", "Note deleted."));
      setTimelineNonce((n) => n + 1);
    } catch (e) {
      if (e instanceof AuthError) {
        handleError(e);
        return;
      }
      setNoteError((e as Error)?.message || t("删除批注失败", "Failed to delete the note"));
    } finally {
      setNoteBusy(false);
    }
  };

  const stepEvent = (delta: number) => {
    if (events.length === 0) return;
    setSelectedEventId(browserEventStep(events, selectedEventId, delta));
  };

  const eventTypeLabel = (type: string): string => {
    switch (type) {
      case "open":
        return t("打开", "Open");
      case "navigate":
        return t("导航", "Navigate");
      case "snapshot":
        return t("快照", "Snapshot");
      case "wait":
        return t("等待", "Wait");
      case "click":
        return t("点击", "Click");
      case "type":
        return t("输入", "Type");
      case "scroll":
        return t("滚动", "Scroll");
      case "evaluate":
        return t("脚本", "Evaluate");
      case "storage":
        return t("存储", "Storage");
      case "dom":
        return t("DOM", "DOM");
      case "screenshot":
        return t("截图", "Screenshot");
      case "tabs":
        return t("标签页", "Tabs");
      case "new_tab":
        return t("新标签页", "New tab");
      case "switch_tab":
        return t("切换标签页", "Switch tab");
      case "close_tab":
        return t("关闭标签页", "Close tab");
      case "cookies":
        return t("Cookie 列表", "Cookies");
      case "cookie_set":
        return t("设置 Cookie", "Set cookie");
      case "cookie_delete":
        return t("删除 Cookie", "Delete cookie");
      case "key":
        return t("按键", "Key");
      case "annotation":
        return t("批注", "Note");
      case "annotation_delete":
        return t("删除批注", "Note deleted");
      case "control":
        return t("接管", "Control");
      default:
        return type;
    }
  };

  const actorLabel = (actor?: string): string => {
    if (!actor) return "";
    if (actor === "operator") return t("人工", "operator");
    if (actor === "agent") return t("Agent", "agent");
    return actor;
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
        <button
          className="btn"
          onClick={toggleAnnotate}
          aria-pressed={annotateMode}
          disabled={!selectedId || !frameSrc}
          title={
            annotateMode
              ? t("退出批注模式", "Stop annotating")
              : t("开启后点击画面放置批注", "Turn on, then click the viewport to place a note")
          }
        >
          <Icon name="target" size={13} />
          {annotateMode ? t("退出批注", "Stop annotate") : t("批注模式", "Annotate")}
        </button>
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
                {browserSessionRemote(s) && (
                  <span
                    className="row-sub browser-remote-origin mono"
                    aria-label={t("远程会话节点", "Remote session node")}
                  >
                    {browserSessionOrigin(s)}
                  </span>
                )}
              </span>
              {browserSessionRemote(s) && (
                <span className="row-side browser-row-side">
                  <Pill tone="accent" mono title={t("运行在远程运行节点上", "Running on a remote runtime")}>
                    {t("远程", "Remote")}
                  </Pill>
                </span>
              )}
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
                  <h2 className="browser-title">
                    {browserSessionLabel(selected)}
                    {browserSessionRemote(selected) && (
                      <Pill tone="accent" mono className="browser-remote-badge">
                        {t("远程", "Remote")}
                      </Pill>
                    )}
                  </h2>
                  <div className="browser-url mono" title={selected.url || selected.id}>
                    {selected.url || "—"}
                  </div>
                  <div className="browser-id mono faint small">{selected.id}</div>
                  {browserSessionRemote(selected) && (
                    <div
                      className="browser-remote-meta mono faint small"
                      aria-label={t("远程会话详情：节点与任务", "Remote session details: node and task")}
                    >
                      <span>
                        {t("节点", "Node")}: {selected.node || "—"}
                      </span>
                      {selected.via && (
                        <span>
                          {t("经中继", "via")}: {selected.via}
                        </span>
                      )}
                      {selected.task_id && (
                        <span>
                          {t("任务", "Task")}: {selected.task_id}
                        </span>
                      )}
                    </div>
                  )}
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

              {annotateMode && (
                <div className="browser-annotate-banner" role="status">
                  <Icon name="target" size={14} />
                  <span>
                    {t(
                      "批注模式：点击画面放置批注；此模式下点击不会发送到页面。",
                      "Annotate mode: click the viewport to place a note; clicks are not sent to the page."
                    )}
                  </span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      setAnnotateMode(false);
                      setPendingPoint(null);
                    }}
                  >
                    {t("退出批注", "Exit annotate")}
                  </button>
                </div>
              )}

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
                className={cx("browser-viewport", annotateMode && "annotating")}
                role="region"
                aria-label={
                  annotateMode
                    ? t("受控浏览器实时画面（批注模式，点击不会发送到页面）", "Live viewport of the controlled browser (annotate mode; clicks are not sent to the page)")
                    : controlled
                      ? t("受控浏览器实时画面（人工接管中）", "Live viewport of the controlled browser (operator control)")
                      : t("受控浏览器实时画面", "Live viewport of the controlled browser")
                }
                aria-busy={!frameSrc && !frameError}
              >
                {frameSrc ? (
                  <div className="browser-stage">
                    <img
                      className={cx(
                        "browser-frame",
                        annotateMode ? "annotating" : controlled && "takeover"
                      )}
                      src={frameSrc}
                      alt={
                        annotateMode
                          ? t("浏览器实时画面（批注模式）", "Live browser viewport (annotate mode)")
                          : controlled
                            ? t("浏览器实时画面（点击接管）", "Live browser viewport (click to take control)")
                            : t("浏览器实时画面", "Live browser viewport")
                      }
                      draggable={false}
                      onClick={annotateMode || controlled ? onFrameClick : undefined}
                      title={
                        annotateMode
                          ? t("点击在画面上放置批注（不会发送到页面）", "Click to place a note on the viewport (not sent to the page)")
                          : controlled
                            ? t("点击发送鼠标点击", "Click to send a mouse click")
                            : undefined
                      }
                    />
                    {annotations.length > 0 && (
                      <div className="browser-pins" role="group" aria-label={t("画面上的批注标记", "Annotation markers on the viewport")}>
                        {annotations.map((ann, index) => {
                          const pin = browserAnnotationPin(ann);
                          if (!pin) return null;
                          const active = ann.id === selectedAnnotationId || ann.id === replayState.annotationId;
                          return (
                            <button
                              key={ann.id}
                              type="button"
                              className={cx("browser-pin", active && "selected")}
                              style={pin}
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedAnnotationId(ann.id);
                              }}
                              aria-label={t(
                                `批注 ${index + 1}：${previewText(ann.text)}`,
                                `Note ${index + 1}: ${previewText(ann.text)}`
                              )}
                              aria-pressed={active}
                              title={ann.text}
                            >
                              {index + 1}
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </div>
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

              <BrowserRecordingPlayer
                key={selectedId}
                sessionId={selectedId}
                remote={browserSessionRemote(selected)}
                visible={visible}
                event={activeEvent}
                syncEventId={selectedEventId}
              />

              <div className="browser-replay-grid">
                <section className="browser-panel browser-notes" aria-labelledby="browser-notes-title">
                  <div className="browser-panel-head">
                    <h3 id="browser-notes-title" className="browser-panel-title">
                      <Icon name="message" size={14} />
                      {t("批注", "Annotations")}
                      <span className="count">{annotations.length}</span>
                    </h3>
                    <span className="faint small mono">
                      {annotations.length}/{BROWSER_ANNOTATIONS_LIMIT}
                    </span>
                  </div>
                  <p className="faint small browser-panel-hint">
                    {annotateMode
                      ? t(
                          "点击画面放置带位置的批注，然后在下方输入文字；也可直接添加不含位置的批注。",
                          "Click the viewport to anchor a note, then type below; you can also add an unanchored note."
                        )
                      : t(
                          "开启“批注模式”后点击画面可定位批注；也可直接添加不定位的批注。批注仅保存在内存中，会话关闭即清空。",
                          "Turn on annotate mode to click a spot on the viewport, or add an unanchored note below. Notes are in-memory and cleared when the session closes."
                        )}
                  </p>
                  {pendingPoint && (
                    <div className="browser-note-anchor">
                      <Icon name="target" size={13} />
                      <span>
                        {t("位置", "Position")}:{" "}
                        <span className="mono">
                          {Math.round(pendingPoint.x * 100)}% / {Math.round(pendingPoint.y * 100)}%
                        </span>
                      </span>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setPendingPoint(null)}
                        disabled={noteBusy}
                      >
                        {t("移除位置", "Remove position")}
                      </button>
                    </div>
                  )}
                  <form className="browser-note-form" onSubmit={submitNote}>
                    <textarea
                      ref={noteInputRef}
                      className="textarea browser-note-input"
                      value={noteText}
                      onChange={(e) => {
                        setNoteText(e.target.value);
                        setNoteError("");
                        setNoteStatus("");
                      }}
                      placeholder={
                        pendingPoint
                          ? t("在此输入定位批注…", "Type the anchored note here…")
                          : t("添加批注（可先开启批注模式并点击画面定位）…", "Add a note (or turn on annotate mode and click the viewport to anchor it)…")
                      }
                      aria-label={t("批注内容", "Annotation text")}
                      maxLength={BROWSER_ANNOTATION_TEXT_LIMIT}
                      rows={2}
                      disabled={noteBusy}
                      autoComplete="off"
                      spellCheck={false}
                    />
                    <div className="browser-note-actions">
                      <span className={cx("faint small mono", noteByteLength > BROWSER_ANNOTATION_TEXT_LIMIT && "browser-note-over")}>
                        {noteByteLength}/{BROWSER_ANNOTATION_TEXT_LIMIT}
                      </span>
                      {noteByteLength > BROWSER_ANNOTATION_TEXT_LIMIT && (
                        <span className="small browser-note-over" role="alert">
                          {t("超出 4096 字节上限", "Over the 4096-byte limit")}
                        </span>
                      )}
                      <span className="toolbar-spacer" />
                      <button
                        className="btn btn-primary"
                        type="submit"
                        disabled={
                          noteBusy || noteText.trim().length === 0 || noteByteLength > BROWSER_ANNOTATION_TEXT_LIMIT
                        }
                      >
                        <Icon name="plus" size={13} />
                        {noteBusy
                          ? t("处理中…", "Working…")
                          : pendingPoint
                            ? t("添加定位批注", "Add anchored note")
                            : t("添加批注", "Add note")}
                      </button>
                    </div>
                  </form>
                  {noteError && (
                    <div className="browser-inline-error browser-panel-error" role="alert">
                      <Icon name="alert" size={14} />
                      <span className="mono">{noteError}</span>
                    </div>
                  )}
                  {noteStatus && (
                    <div className="browser-panel-status" role="status">
                      {noteStatus}
                    </div>
                  )}
                  {annotations.length === 0 ? (
                    <p className="faint small browser-panel-empty">
                      {t("还没有批注。", "No annotations yet.")}
                    </p>
                  ) : (
                    <ol className="browser-note-list" ref={noteListRef} aria-label={t("批注列表", "Annotation list")}>
                      {annotations.map((ann, index) => {
                        const active = ann.id === selectedAnnotationId || ann.id === replayState.annotationId;
                        const pin = browserAnnotationPin(ann);
                        return (
                          <li
                            key={ann.id}
                            className={cx("browser-note-item", active && "selected")}
                            data-annotation-id={ann.id}
                          >
                            <button
                              type="button"
                              className="browser-note-main"
                              onClick={() => setSelectedAnnotationId(ann.id)}
                              aria-pressed={active}
                              aria-label={t(`查看批注 ${index + 1}`, `View note ${index + 1}`)}
                            >
                              <span className="browser-note-index" aria-hidden="true">
                                {index + 1}
                              </span>
                              <span className="browser-note-body">
                                <span className="browser-note-text">{ann.text}</span>
                                <span className="faint small browser-note-meta">
                                  {ann.author || "operator"}
                                  {ann.created_at ? ` · ${browserEventClock(ann.created_at, lang)}` : ""}
                                  {pin
                                    ? ` · ${t("位置", "at")} ${Math.round((ann.x || 0) * 100)}% / ${Math.round((ann.y || 0) * 100)}%`
                                    : ""}
                                </span>
                                {(ann.title || ann.url) && (
                                  <span className="faint small browser-note-url mono" title={ann.url || ann.title}>
                                    {ann.title || ann.url}
                                  </span>
                                )}
                              </span>
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm browser-note-delete"
                              onClick={() => void deleteNote(ann)}
                              disabled={noteBusy}
                              aria-label={t(`删除批注 ${index + 1}`, `Delete note ${index + 1}`)}
                              title={t("删除批注", "Delete note")}
                            >
                              <Icon name="x" size={13} />
                            </button>
                          </li>
                        );
                      })}
                    </ol>
                  )}
                </section>

                <section className="browser-panel browser-timeline" aria-labelledby="browser-timeline-title">
                  <div className="browser-panel-head">
                    <h3 id="browser-timeline-title" className="browser-panel-title">
                      <Icon name="list" size={14} />
                      {t("操作时间线", "Action timeline")}
                      <span className="count">{events.length}</span>
                    </h3>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={refreshTimeline}
                      disabled={!selectedId}
                      aria-label={t("刷新时间线", "Refresh timeline")}
                    >
                      <Icon name="refresh" size={12} />
                      {t("刷新", "Refresh")}
                    </button>
                  </div>
                  <p className="faint small browser-panel-hint">
                    {t(
                      "回放 = 动作与批注时间线。本地会话上方还有内存录屏帧回放；远程会话不录屏。选择事件会把录屏对齐到最接近的帧。",
                      "Replay = the action/annotation timeline. Local sessions also have the in-memory screencast player above; remote sessions are not recorded. Selecting an event aligns the recording to the nearest frame."
                    )}
                  </p>
                  {timelineError && (
                    <div className="browser-inline-error browser-panel-error" role="alert">
                      <Icon name="alert" size={14} />
                      <span className="mono">{timelineError}</span>
                      <button type="button" className="btn btn-sm" onClick={refreshTimeline}>
                        {t("重试", "Retry")}
                      </button>
                    </div>
                  )}
                  {events.length === 0 ? (
                    <p className="faint small browser-panel-empty">
                      {t(
                        "还没有事件。Agent 的 browser 操作、人工输入、接管与批注都会按时间记录在这里。",
                        "No events yet. Agent browser actions, operator input, control changes and annotations are recorded here in order."
                      )}
                    </p>
                  ) : (
                    <>
                      <div
                        className="browser-replay-controls"
                        role="group"
                        aria-label={t("时间线回放步进", "Timeline replay steps")}
                      >
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => stepEvent(-1)}
                          disabled={activeEventIndex <= 0}
                          aria-label={t("上一个事件", "Previous event")}
                          title={t("上一个事件", "Previous event")}
                        >
                          <Icon name="chevronLeft" size={13} />
                        </button>
                        <span className="mono small browser-replay-position" aria-live="polite">
                          {activeEventIndex + 1} / {events.length}
                        </span>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => stepEvent(1)}
                          disabled={activeEventIndex >= events.length - 1}
                          aria-label={t("下一个事件", "Next event")}
                          title={t("下一个事件", "Next event")}
                        >
                          <Icon name="chevronRight" size={13} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setSelectedEventId(events[events.length - 1].id)}
                          disabled={activeEventIndex >= events.length - 1}
                        >
                          {t("跳到最新", "Latest")}
                        </button>
                      </div>
                      <div className="browser-replay-body">
                        <ol className="browser-event-list" ref={eventListRef} aria-label={t("事件时间线", "Event timeline")}>
                          {events.map((item, index) => {
                            const active = index === activeEventIndex;
                            return (
                              <li key={item.id} data-event-id={item.id}>
                                <button
                                  type="button"
                                  className={cx("browser-event", active && "selected")}
                                  onClick={() => setSelectedEventId(item.id)}
                                  aria-pressed={active}
                                  aria-label={t(
                                    `${index + 1}. ${eventTypeLabel(item.type)}：${item.summary}`,
                                    `${index + 1}. ${eventTypeLabel(item.type)}: ${item.summary}`
                                  )}
                                >
                                  <span className="mono faint small browser-event-time">
                                    {browserEventClock(item.time, lang) || "—"}
                                  </span>
                                  <span className={cx("browser-event-type", `type-${item.type}`)}>
                                    {eventTypeLabel(item.type)}
                                  </span>
                                  {item.actor && (
                                    <span className="faint small browser-event-actor">{actorLabel(item.actor)}</span>
                                  )}
                                  <span className="browser-event-summary">{item.summary || "—"}</span>
                                </button>
                              </li>
                            );
                          })}
                        </ol>
                        {activeEvent && (
                          <div
                            className="browser-event-detail"
                            role="region"
                            aria-label={t("选中事件详情", "Selected event detail")}
                            aria-live="polite"
                          >
                            <div className="browser-event-detail-head">
                              <Pill tone="accent">{eventTypeLabel(activeEvent.type)}</Pill>
                              <span className="faint small mono">
                                {browserEventTimestamp(activeEvent.time, lang) || "—"}
                              </span>
                              {activeEvent.actor && (
                                <span className="faint small">{actorLabel(activeEvent.actor)}</span>
                              )}
                            </div>
                            <p className="browser-event-detail-summary">{activeEvent.summary || "—"}</p>
                            <dl className="browser-event-props">
                              {replayState.url && (
                                <div>
                                  <dt>{t("页面", "Page")}</dt>
                                  <dd className="mono">{replayState.url}</dd>
                                </div>
                              )}
                              {replayState.title && (
                                <div>
                                  <dt>{t("标题", "Title")}</dt>
                                  <dd>{replayState.title}</dd>
                                </div>
                              )}
                              {replayState.tabId && (
                                <div>
                                  <dt>{t("标签页", "Tab")}</dt>
                                  <dd className="mono">{replayState.tabId}</dd>
                                </div>
                              )}
                              {typeof activeEvent.x === "number" && typeof activeEvent.y === "number" && (
                                <div>
                                  <dt>{t("坐标", "Position")}</dt>
                                  <dd className="mono">
                                    {Math.round(activeEvent.x * 100)}% / {Math.round(activeEvent.y * 100)}%
                                  </dd>
                                </div>
                              )}
                              {activeEvent.annotation_id && (
                                <div>
                                  <dt>{t("批注", "Note")}</dt>
                                  <dd className="mono">{activeEvent.annotation_id}</dd>
                                </div>
                              )}
                              {activeEvent.artifact_id && (
                                <div>
                                  <dt>Artifact</dt>
                                  <dd className="mono">{activeEvent.artifact_id}</dd>
                                </div>
                              )}
                              {activeEvent.evidence_id && (
                                <div>
                                  <dt>Evidence</dt>
                                  <dd className="mono">{activeEvent.evidence_id}</dd>
                                </div>
                              )}
                              {activeEvent.sha256 && (
                                <div>
                                  <dt>SHA-256</dt>
                                  <dd className="mono break">{activeEvent.sha256}</dd>
                                </div>
                              )}
                            </dl>
                            {screenshotEventId && (
                              <div className="browser-event-thumb-wrap">
                                {thumbSrc ? (
                                  <img
                                    className="browser-event-thumb"
                                    src={thumbSrc}
                                    alt={t("选中截图事件的已保存截图", "Saved screenshot for the selected event")}
                                  />
                                ) : thumbError ? (
                                  <span className="faint small" role="status">
                                    {t("截图缩略图不可用：", "Screenshot thumbnail unavailable: ")}
                                    {thumbError}
                                  </span>
                                ) : (
                                  <span className="faint small" role="status">
                                    {t("正在加载已保存的截图…", "Loading the saved screenshot…")}
                                  </span>
                                )}
                              </div>
                            )}
                            {replayAnnotation && (
                              <blockquote className="browser-event-note">
                                <span className="faint small">{t("批注内容", "Note text")}</span>
                                <p>{replayAnnotation.text}</p>
                              </blockquote>
                            )}
                            {activeEvent.type === "screenshot" && (
                              <p className="faint small browser-panel-hint browser-event-shot-hint">
                                {activeEvent.artifact_id
                                  ? t(
                                      "截图来自已保存的 artifact，不会重新截图；本地会话的录屏回放在上方。",
                                      "The screenshot comes from the saved artifact and no new capture is made; the local screencast replay is above."
                                    )
                                  : t(
                                      "本次截图未绑定任务 artifact（仅本地临时文件），此处只显示事件摘要。",
                                      "This screenshot has no task artifact (local temp file only), so only the event summary is shown here."
                                    )}
                              </p>
                            )}
                          </div>
                        )}
                      </div>
                    </>
                  )}
                </section>
              </div>

              <p className="faint small browser-footnote">
                {controlled
                  ? t(
                      "人工接管中：点击画面、输入文本或按键会直接作用于目标浏览器。接管期间 Agent 的 browser 工具会被拒绝；释放接管或 2 分钟 lease 到期后恢复。",
                      "Operator control: clicks, text and keys go directly to the target browser. Agent browser tools are refused while you hold the lease; releasing it or letting the 2-minute lease expire restores agent access."
                    )
                  : t(
                      "实时视图：约每秒截取当前视口。接管需显式点击上方按钮；lease 到期或释放后恢复 Agent 操作。",
                      "Live view: the viewport is captured about once per second. Take control explicitly with the button above; agent access resumes on release or lease expiry."
                    )}{" "}
                {t(
                  "批注、操作时间线与本地录屏帧仅保存在内存中，会话关闭即清空；录屏为内存帧回放（无音频、不可下载），远程会话不录屏。",
                  "Annotations, the action timeline and local recording frames are in-memory and cleared when the session closes; the screencast is in-memory frame replay (no audio, not downloadable) and remote sessions are not recorded."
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
