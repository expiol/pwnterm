import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiFetch, apiFetchBlob, AuthError } from "../api";
import {
  BROWSER_RECORDING_INTERVAL_MS,
  BROWSER_RECORDING_REDUCED_STEP_MS,
  browserEventTimestamp,
  browserRecordingClampPosition,
  browserRecordingClock,
  browserRecordingEventOutside,
  browserRecordingEventPosition,
  browserRecordingFramePath,
  browserRecordingOffsetMs,
  browserRecordingPath,
  browserRecordingPositionAt,
  browserRecordingSpanMs,
  browserRecordingStep,
  normalizeBrowserRecording,
} from "../lib/browser";
import { useWorkspace } from "../lib/workspace";
import type { BrowserEvent, BrowserRecording, BrowserRecordingFrame } from "../types";
import { Icon } from "./Icon";

/** Object URLs kept for already-fetched frames (bounded, revoked on unmount). */
const FRAME_CACHE_LIMIT = 16;
const EMPTY_FRAMES: BrowserRecordingFrame[] = [];

export interface BrowserRecordingPlayerProps {
  sessionId: string;
  /** True for a remote Fleet session: recording is not available and not proxied. */
  remote: boolean;
  /** Poll the manifest only while the Browser view is visible. */
  visible: boolean;
  /** The timeline event shown in the detail pane (selected event, or the latest). */
  event: BrowserEvent | null;
  /** Non-empty only when the operator explicitly selected a timeline event. */
  syncEventId: string;
}

/**
 * Lightweight local-session screencast replay.
 *
 * Frames are captured by the daemon with CDP Page.startScreencast into a
 * bounded in-memory ring and served as authenticated JPEG endpoints. This
 * component polls the manifest, fetches the current frame through apiFetchBlob
 * (object URLs, never a bare <img src>), and lets the operator play/pause,
 * scrub, step frame-by-frame, and jump to the timeline event at the nearest
 * recorded frame time. Nothing autoplays and no CSS motion is used; when the
 * operator prefers reduced motion, Play advances one frame at a readable fixed
 * interval instead of the recorded burst timing. Remote sessions show an
 * honest "recording not available" state. Object URLs are revoked on unmount
 * and the player pauses while the tab is hidden.
 */
export function BrowserRecordingPlayer({
  sessionId,
  remote,
  visible,
  event,
  syncEventId,
}: BrowserRecordingPlayerProps) {
  const { t, lang, handleError } = useWorkspace();

  const [recording, setRecording] = useState<BrowserRecording | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [nonce, setNonce] = useState(0);
  const [position, setPosition] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [imageUrl, setImageUrl] = useState("");
  const [imageError, setImageError] = useState("");
  const [imageLoading, setImageLoading] = useState(false);
  const [reducedMotion, setReducedMotion] = useState(false);

  const frames = recording ? recording.frames : EMPTY_FRAMES;
  const boundedPosition = browserRecordingClampPosition(frames, position);
  const currentFrame = boundedPosition >= 0 ? frames[boundedPosition] : null;
  const nextFrame = boundedPosition >= 0 && boundedPosition + 1 < frames.length ? frames[boundedPosition + 1] : null;
  const currentIndex = currentFrame ? currentFrame.index : -1;
  const nextIndex = nextFrame ? nextFrame.index : -1;
  const spanMs = useMemo(() => browserRecordingSpanMs(frames), [frames]);
  const currentOffsetMs = browserRecordingOffsetMs(frames, boundedPosition);
  const pageVisible = visible;

  const mountedRef = useRef(true);
  const imageIndexRef = useRef(-1);
  const framesRef = useRef(frames);
  framesRef.current = frames;
  const positionRef = useRef(0);
  positionRef.current = boundedPosition < 0 ? 0 : boundedPosition;
  const reducedRef = useRef(false);
  reducedRef.current = reducedMotion;
  const pendingSyncRef = useRef("");

  const frameCacheRef = useRef<Map<number, string>>(new Map());
  const inflightRef = useRef<Map<number, Promise<string>>>(new Map());
  const abortRef = useRef<AbortController | null>(null);

  // ---- manifest polling (local sessions only) -----------------------------
  useEffect(() => {
    if (remote || !sessionId || !pageVisible) return;
    let cancelled = false;
    let stopped = false;
    let timer: number | undefined;
    let controller: AbortController | null = null;

    const load = async () => {
      controller = new AbortController();
      try {
        const raw = await apiFetch<unknown>(browserRecordingPath(sessionId), { signal: controller.signal });
        if (cancelled) return;
        setRecording(normalizeBrowserRecording(raw));
        setError("");
        setLoading(false);
      } catch (e) {
        if (cancelled || (e as Error)?.name === "AbortError") return;
        if (e instanceof AuthError) {
          stopped = true;
          handleError(e);
          return;
        }
        setError((e as Error)?.message || t("录屏加载失败", "Failed to load the recording"));
        setLoading(false);
      } finally {
        if (!cancelled && !stopped) {
          timer = window.setTimeout(() => void load(), BROWSER_RECORDING_INTERVAL_MS);
        }
      }
    };
    void load();
    return () => {
      cancelled = true;
      controller?.abort();
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [sessionId, remote, pageVisible, nonce, handleError, t]);

  // ---- reduced-motion preference -----------------------------------------
  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const apply = () => setReducedMotion(mq.matches);
    apply();
    mq.addEventListener?.("change", apply);
    return () => mq.removeEventListener?.("change", apply);
  }, []);

  // ---- never play while the tab is hidden ---------------------------------
  useEffect(() => {
    if (!pageVisible) setPlaying(false);
  }, [pageVisible]);

  // ---- keep position inside the current (possibly trimmed) frame list ------
  useEffect(() => {
    if (frames.length === 0) {
      setPosition(0);
      return;
    }
    setPosition((p) => Math.min(frames.length - 1, Math.max(0, p)));
  }, [frames.length]);

  // ---- URL object lifecycle ------------------------------------------------
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      abortRef.current?.abort();
      abortRef.current = null;
      for (const url of frameCacheRef.current.values()) URL.revokeObjectURL(url);
      frameCacheRef.current.clear();
      inflightRef.current.clear();
    };
  }, []);

  const loadFrame = useCallback(
    async (index: number): Promise<string> => {
      const cached = frameCacheRef.current.get(index);
      if (cached) return cached;
      const inflight = inflightRef.current.get(index);
      if (inflight) return inflight;
      const path = browserRecordingFramePath(sessionId, index);
      if (!path) throw new Error(t("无效的录屏帧", "Invalid recording frame"));
      if (!abortRef.current) abortRef.current = new AbortController();
      const signal = abortRef.current.signal;
      const promise = (async () => {
        const blob = await apiFetchBlob(path, { signal });
        if (blob.size === 0) throw new Error(t("录屏帧为空", "The recording frame is empty"));
        const url = URL.createObjectURL(blob);
        frameCacheRef.current.set(index, url);
        // Bound the object-URL cache; Map preserves insertion order so the
        // oldest entry is evicted (and revoked) first.
        while (frameCacheRef.current.size > FRAME_CACHE_LIMIT) {
          const oldestKey = frameCacheRef.current.keys().next().value as number | undefined;
          if (oldestKey === undefined || oldestKey === index) break;
          const oldUrl = frameCacheRef.current.get(oldestKey);
          frameCacheRef.current.delete(oldestKey);
          if (oldUrl) URL.revokeObjectURL(oldUrl);
        }
        return url;
      })();
      inflightRef.current.set(index, promise);
      try {
        return await promise;
      } finally {
        inflightRef.current.delete(index);
      }
    },
    [sessionId, t]
  );

  // ---- load the current frame (and prefetch the next one) -----------------
  useEffect(() => {
    imageIndexRef.current = currentIndex;
    setImageError("");
    if (currentIndex < 0) {
      setImageUrl("");
      setImageLoading(false);
      return;
    }
    const cached = frameCacheRef.current.get(currentIndex);
    if (cached) {
      setImageUrl(cached);
      setImageLoading(false);
      return;
    }
    let cancelled = false;
    setImageLoading(true);
    (async () => {
      try {
        const url = await loadFrame(currentIndex);
        if (cancelled || !mountedRef.current || imageIndexRef.current !== currentIndex) return;
        setImageUrl(url);
        setImageLoading(false);
        if (nextIndex >= 0) void loadFrame(nextIndex).catch(() => undefined);
      } catch (e) {
        if (cancelled || !mountedRef.current || imageIndexRef.current !== currentIndex) return;
        if ((e as Error)?.name === "AbortError") return;
        if (e instanceof AuthError) {
          handleError(e);
          return;
        }
        setImageError((e as Error)?.message || t("录屏帧加载失败", "Failed to load the recording frame"));
        setImageLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [currentIndex, nextIndex, loadFrame, handleError, t]);

  // ---- playback clock ------------------------------------------------------
  useEffect(() => {
    if (!playing) return;
    const initialFrames = framesRef.current;
    if (initialFrames.length < 2) {
      setPlaying(false);
      return;
    }
    const startPos = browserRecordingClampPosition(initialFrames, positionRef.current);
    const startOffset = browserRecordingOffsetMs(initialFrames, startPos);
    const startedAt = performance.now();
    let raf = 0;
    const tick = (now: number) => {
      const list = framesRef.current;
      if (list.length === 0) {
        setPlaying(false);
        return;
      }
      const elapsed = Math.max(0, now - startedAt);
      let nextPos: number;
      if (reducedRef.current) {
        // Reduced motion: step through frames at a fixed readable interval
        // instead of flashing through the recorded burst timing.
        nextPos = Math.min(list.length - 1, startPos + Math.floor(elapsed / BROWSER_RECORDING_REDUCED_STEP_MS));
      } else {
        // Follow the recorded inter-frame timing: a frame stays on screen
        // until the next recorded frame's relative timestamp is reached.
        nextPos = browserRecordingPositionAt(list, startOffset + elapsed);
      }
      if (nextPos !== positionRef.current) {
        positionRef.current = nextPos;
        setPosition(nextPos);
      }
      if (nextPos >= list.length - 1) {
        setPlaying(false);
        return;
      }
      raf = window.requestAnimationFrame(tick);
    };
    raf = window.requestAnimationFrame(tick);
    return () => window.cancelAnimationFrame(raf);
  }, [playing]);

  // ---- timeline sync: explicit event selection seeks to the nearest frame ---
  useEffect(() => {
    if (!syncEventId) {
      pendingSyncRef.current = "";
      return;
    }
    pendingSyncRef.current = syncEventId;
    if (!event || frames.length === 0) return;
    const pos = browserRecordingEventPosition(frames, event);
    if (pos >= 0) {
      setPlaying(false);
      setPosition(pos);
      pendingSyncRef.current = "";
    }
    // Only an explicit selection change (or the frames arriving afterwards)
    // may move the playhead; manifest polling must not disturb the operator.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [syncEventId]);

  useEffect(() => {
    const pending = pendingSyncRef.current;
    if (!pending || pending !== syncEventId || !event || frames.length === 0) return;
    const pos = browserRecordingEventPosition(frames, event);
    if (pos >= 0) {
      setPlaying(false);
      setPosition(pos);
      pendingSyncRef.current = "";
    }
  }, [frames, syncEventId, event]);

  // ---- controls ------------------------------------------------------------
  const seek = useCallback(
    (next: number) => {
      if (frames.length === 0) return;
      setPlaying(false);
      setPosition(browserRecordingClampPosition(frames, next));
    },
    [frames]
  );

  const stepBy = useCallback(
    (delta: number) => {
      if (frames.length === 0) return;
      setPlaying(false);
      setPosition(browserRecordingStep(frames, positionRef.current, delta));
    },
    [frames]
  );

  const togglePlay = useCallback(() => {
    if (frames.length < 2) return;
    if (playing) {
      setPlaying(false);
      return;
    }
    if (positionRef.current >= frames.length - 1) {
      positionRef.current = 0;
      setPosition(0);
    }
    setPlaying(true);
  }, [frames.length, playing]);

  const alignToEvent = useCallback(() => {
    if (!event || frames.length === 0) return;
    const pos = browserRecordingEventPosition(frames, event);
    if (pos >= 0) {
      setPlaying(false);
      setPosition(pos);
    }
  }, [event, frames]);

  const eventOutside = useMemo(
    () => (event && frames.length > 0 ? browserRecordingEventOutside(frames, event.time) : false),
    [event, frames]
  );
  const eventFramePosition = useMemo(() => (event ? browserRecordingEventPosition(frames, event) : -1), [event, frames]);

  // ---- render --------------------------------------------------------------
  const frameAlt =
    boundedPosition >= 0 && frames.length > 0
      ? t(`录屏回放第 ${boundedPosition + 1} 帧，共 ${frames.length} 帧`, `Recorded replay frame ${boundedPosition + 1} of ${frames.length}`)
      : t("录屏回放画面", "Recorded screencast frame");

  const title = (
    <div className="browser-panel-head">
      <h3 id="browser-recording-title" className="browser-panel-title">
        <Icon name="image" size={14} />
        {t("录屏回放", "Screencast replay")}
        {frames.length > 0 && <span className="count">{frames.length}</span>}
      </h3>
      {recording && recording.available && (
        <span className="faint small mono browser-recording-bounds">
          {t("最多", "up to")} {recording.limits.max_frames} {t("帧", "frames")}
          {recording.dropped > 0
            ? ` · ${t(`已丢弃 ${recording.dropped} 帧`, `${recording.dropped} dropped`)}`
            : ""}
        </span>
      )}
    </div>
  );

  if (remote) {
    return (
      <section className="browser-panel browser-recording-panel" aria-labelledby="browser-recording-title">
        {title}
        <p className="faint small browser-panel-hint browser-recording-unavailable" role="status">
          {t(
            "远程会话不支持录屏回放（录制不可用）：页面运行在远程运行节点上，本地不录制、不缓存也不代理视频帧。",
            "Recording is not available for remote sessions: the page runs on a remote runtime, so no frames are recorded, cached or proxied locally."
          )}
        </p>
      </section>
    );
  }

  if (!recording && loading) {
    return (
      <section className="browser-panel browser-recording-panel" aria-labelledby="browser-recording-title">
        {title}
        <p className="faint small browser-recording-empty" role="status">
          {t("正在加载录屏…", "Loading recording…")}
        </p>
      </section>
    );
  }

  if (!recording && error) {
    return (
      <section className="browser-panel browser-recording-panel" aria-labelledby="browser-recording-title">
        {title}
        <div className="browser-inline-error browser-panel-error" role="alert">
          <Icon name="alert" size={14} />
          <span>{t("录屏加载失败：", "Failed to load the recording: ")}</span>
          <span className="mono">{error}</span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              setError("");
              setLoading(true);
              setNonce((n) => n + 1);
            }}
          >
            {t("重试", "Retry")}
          </button>
        </div>
      </section>
    );
  }

  if (!recording) {
    return (
      <section className="browser-panel browser-recording-panel" aria-labelledby="browser-recording-title">
        {title}
        <p className="faint small browser-recording-empty" role="status">
          {t("无录屏数据。", "No recording data.")}
        </p>
      </section>
    );
  }

  if (!recording.available) {
    return (
      <section className="browser-panel browser-recording-panel" aria-labelledby="browser-recording-title">
        {title}
        <p className="faint small browser-panel-hint browser-recording-unavailable" role="status">
          {t("录屏回放不可用：", "Recording replay unavailable: ")}
          {recording.reason || t("此会话未开启录屏。", "recording is not enabled for this session.")}
        </p>
      </section>
    );
  }

  if (frames.length === 0) {
    return (
      <section className="browser-panel browser-recording-panel" aria-labelledby="browser-recording-title">
        {title}
        <p className="faint small browser-recording-empty" role="status">
          {t(
            "录屏已开启，正在等待第一帧画面。导航、点击或输入后会出现可回放的帧。",
            "Recording is on and waiting for the first frame. Frames appear after navigation, clicks or typing."
          )}
        </p>
      </section>
    );
  }

  return (
    <section className="browser-panel browser-recording-panel" aria-labelledby="browser-recording-title">
      {title}
      <p className="faint small browser-panel-hint">
        {t(
          "本地会话自动录屏（内存环形缓冲，仅当前标签页）：按录制时间播放，可逐帧步进或对齐到选中事件。无音频、不可下载，会话关闭即清空。",
          "Local sessions record automatically into an in-memory ring (active tab only): play at recorded timing, step frame-by-frame, or jump to the selected event. No audio, not downloadable, cleared when the session closes."
        )}
      </p>
      {error && (
        <div className="browser-inline-error browser-panel-error" role="alert">
          <Icon name="alert" size={14} />
          <span className="mono">{error}</span>
        </div>
      )}
      <div className="browser-recording-body">
        <div className="browser-recording-stage" aria-busy={imageLoading}>
          {imageUrl ? (
            <img
              className="browser-recording-frame"
              src={imageUrl}
              alt={frameAlt}
              draggable={false}
              onError={() => setImageError(t("录屏帧无法显示。", "The recording frame could not be displayed."))}
            />
          ) : imageError ? (
            <div className="browser-recording-placeholder" role="alert">
              <Icon name="alert" size={20} />
              <span>{imageError}</span>
            </div>
          ) : (
            <div className="browser-recording-placeholder" role="status">
              <span className="browser-frame-spinner" aria-hidden="true" />
              <span>{t("正在加载录屏帧…", "Loading recording frame…")}</span>
            </div>
          )}
        </div>
        {imageError && imageUrl && (
          <p className="faint small browser-recording-image-error" role="alert">
            {imageError}
          </p>
        )}
        <div className="browser-recording-controls">
          <div className="browser-recording-transport" role="group" aria-label={t("录屏回放控制", "Recording playback controls")}>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => stepBy(-1)}
              disabled={boundedPosition <= 0}
              aria-label={t("上一帧", "Previous frame")}
              title={t("上一帧", "Previous frame")}
            >
              <Icon name="chevronLeft" size={13} />
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={togglePlay}
              disabled={frames.length < 2}
              aria-label={playing ? t("暂停录屏回放", "Pause recording replay") : t("播放录屏", "Play recording")}
              aria-pressed={playing}
              title={playing ? t("暂停", "Pause") : t("播放", "Play")}
            >
              <Icon name={playing ? "pause" : "play"} size={13} />
              {playing ? t("暂停", "Pause") : t("播放", "Play")}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => stepBy(1)}
              disabled={boundedPosition < 0 || boundedPosition >= frames.length - 1}
              aria-label={t("下一帧", "Next frame")}
              title={t("下一帧", "Next frame")}
            >
              <Icon name="chevronRight" size={13} />
            </button>
            <span className="mono small browser-recording-counter" aria-live="polite">
              {t(`第 ${boundedPosition + 1} / ${frames.length} 帧`, `Frame ${boundedPosition + 1} / ${frames.length}`)}
            </span>
            <span className="mono small browser-recording-clock">
              {browserRecordingClock(currentOffsetMs)} / {browserRecordingClock(spanMs)}
            </span>
            <span className="toolbar-spacer" />
            <button
              type="button"
              className="btn btn-sm"
              onClick={alignToEvent}
              disabled={!event}
              aria-label={t("对齐到选中事件时间", "Jump to the selected event time")}
              title={
                event
                  ? t("跳到与选中事件时间最接近的录屏帧", "Jump to the recorded frame nearest the selected event time")
                  : t("先在时间线中选择一个事件", "Select a timeline event first")
              }
            >
              <Icon name="target" size={12} />
              {t("对齐到事件", "Jump to event")}
            </button>
          </div>
          <input
            type="range"
            className="browser-recording-slider"
            min={0}
            max={Math.max(0, frames.length - 1)}
            step={1}
            value={boundedPosition < 0 ? 0 : boundedPosition}
            onChange={(e) => seek(Number(e.target.value))}
            disabled={frames.length < 2}
            aria-label={t("录屏帧进度", "Recording frame scrubber")}
            aria-valuetext={t(
              `第 ${boundedPosition + 1} 帧，共 ${frames.length} 帧，${browserRecordingClock(currentOffsetMs)}`,
              `Frame ${boundedPosition + 1} of ${frames.length}, ${browserRecordingClock(currentOffsetMs)}`
            )}
          />
          {event && (
            <p className="faint small browser-recording-event-hint" role="status">
              {eventFramePosition >= 0
                ? t(
                    `当前事件时间对应第 ${eventFramePosition + 1} 帧。`,
                    `The current event time maps to frame ${eventFramePosition + 1}.`
                  )
                : t("当前事件时间没有可对应的录屏帧。", "The current event time has no matching recording frame.")}
              {eventOutside
                ? t(
                    " 事件时间超出保留的录屏窗口，显示的是最接近的帧。",
                    " The event is outside the retained recording window, so the nearest frame is shown."
                  )
                : ""}
            </p>
          )}
          <p className="faint small browser-recording-meta">
            {t("采集时间", "Captured")}: {browserEventTimestamp(frames[0].at, lang)}
            {recording.bytes !== undefined ? ` · ${Math.max(1, Math.round(recording.bytes / 1024))} KB` : ""}
            {reducedMotion
              ? t(" · 已启用减少动态效果：播放时按固定节奏逐帧显示。", " · Reduced motion is on: Play steps frames at a fixed pace.")
              : ""}
          </p>
        </div>
      </div>
    </section>
  );
}
