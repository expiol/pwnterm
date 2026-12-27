import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiFetchText } from "../api";
import { formatCastClock, parseAsciicast, renderAnsiFrames } from "../lib/asciinema";
import { cx } from "../lib/format";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "./Icon";

export function AsciinemaPlayer({
  sessionId,
  title,
  autoLoad = true,
}: {
  sessionId: string;
  title?: string;
  autoLoad?: boolean;
}) {
  const { t } = useWorkspace();
  const [rawCast, setRawCast] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<1 | 2 | 4>(1);
  const [fullMode, setFullMode] = useState(true);
  const [currentTime, setCurrentTime] = useState(0);
  const currentTimeRef = useRef(0);
  const reqSeqRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const screenRef = useRef<HTMLDivElement>(null);

  const loadCast = useCallback(async (targetSessionId: string) => {
    if (!targetSessionId) return;
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    const reqId = ++reqSeqRef.current;

    setLoading(true);
    setError("");
    try {
      const txt = await apiFetchText(`/api/v1/sessions/${encodeURIComponent(targetSessionId)}/cast`, {
        signal: ctrl.signal,
      });
      if (reqId !== reqSeqRef.current) return;
      setRawCast(txt);
      const parsed = parseAsciicast(txt);
      currentTimeRef.current = parsed.duration;
      setCurrentTime(parsed.duration);
      setPlaying(false);
    } catch (e) {
      if (reqId !== reqSeqRef.current || ctrl.signal.aborted) return;
      setError((e as Error)?.message || "Failed to load asciicast");
    } finally {
      if (reqId === reqSeqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    reqSeqRef.current++;
    abortRef.current?.abort();
    abortRef.current = null;
    setRawCast(null);
    setLoading(false);
    setError("");
    setPlaying(false);
    currentTimeRef.current = 0;
    setCurrentTime(0);
    if (autoLoad && sessionId) {
      void loadCast(sessionId);
    }
    return () => {
      abortRef.current?.abort();
    };
  }, [sessionId, autoLoad, loadCast]);

  const parsed = useMemo(() => parseAsciicast(rawCast || ""), [rawCast]);

  useEffect(() => {
    if (!playing) return;
    if (parsed.duration <= 0) {
      setPlaying(false);
      return;
    }
    let rafId = 0;
    let lastTs = performance.now();
    const step = (now: number) => {
      const dt = ((now - lastTs) / 1000) * speed;
      lastTs = now;
      const next = currentTimeRef.current + dt;
      if (next >= parsed.duration) {
        currentTimeRef.current = parsed.duration;
        setCurrentTime(parsed.duration);
        setPlaying(false);
        return;
      }
      currentTimeRef.current = next;
      setCurrentTime(next);
      rafId = requestAnimationFrame(step);
    };
    rafId = requestAnimationFrame(step);
    return () => cancelAnimationFrame(rafId);
  }, [playing, speed, parsed.duration]);

  const effectiveTime = fullMode ? parsed.duration : currentTime;
  const lines = useMemo(
    () => renderAnsiFrames(parsed.frames, effectiveTime, 350),
    [parsed.frames, effectiveTime]
  );

  useEffect(() => {
    if (playing && screenRef.current) {
      screenRef.current.scrollTop = screenRef.current.scrollHeight;
    }
  }, [lines, playing]);

  const canReplay = parsed.frames.length > 0 && parsed.duration > 0;

  const togglePlay = () => {
    if (!canReplay) return;
    setFullMode(false);
    if (!playing && currentTimeRef.current >= parsed.duration - 0.02) {
      currentTimeRef.current = 0;
      setCurrentTime(0);
    }
    setPlaying((p) => !p);
  };

  const downloadCast = () => {
    if (!rawCast) return;
    const blob = new Blob([rawCast], { type: "application/x-asciicast;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${sessionId}.cast`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const progress = parsed.duration > 0 ? Math.min(1, effectiveTime / parsed.duration) : 0;
  const headTitle = title || parsed.header.title || parsed.header.command || sessionId;

  if (!rawCast && !loading && !error) {
    return (
      <div className="cast-card is-idle" data-session-id={sessionId}>
        <div className="cast-head">
          <span className="cast-dots" aria-hidden="true">
            <i />
            <i />
            <i />
          </span>
          <span className="cast-title mono">{title || sessionId}</span>
        </div>
        <button type="button" className="cast-load" onClick={() => void loadCast(sessionId)}>
          <span className="cast-load-icon" aria-hidden="true">
            <Icon name="play" size={14} />
          </span>
          <span className="cast-load-text">
            <strong>{t("加载终端录像", "Load terminal recording")}</strong>
            <span className="mono">{sessionId}.cast</span>
          </span>
        </button>
      </div>
    );
  }

  const lastIndex = lines.length - 1;

  return (
    <div className={cx("cast-card", playing && "is-playing")} data-session-id={sessionId}>
      <div className="cast-head">
        <span className="cast-dots" aria-hidden="true">
          <i />
          <i />
          <i />
        </span>
        <span className="cast-title mono" title={headTitle}>
          {headTitle}
        </span>
        <span className="spacer" />
        {playing && (
          <span className="cast-rec mono" aria-hidden="true">
            <i />
            {t("回放中", "PLAYING")}
          </span>
        )}
        <span className="cast-size mono">
          {parsed.header.width}×{parsed.header.height}
        </span>
        {rawCast && (
          <button
            type="button"
            className="cast-icon-btn"
            title={t("下载 .cast 录像", "Download .cast recording")}
            aria-label={t("下载 .cast 录像", "Download .cast recording")}
            onClick={downloadCast}
          >
            <Icon name="download" size={13} />
          </button>
        )}
      </div>

      {loading ? (
        <div className="cast-status">
          <span className="cast-spinner" aria-hidden="true" />
          <span>{t("正在读取 asciinema 录像…", "Loading asciinema recording…")}</span>
        </div>
      ) : error ? (
        <div className="cast-status is-error">
          <span>
            {t("暂无已录制的终端帧", "No recorded terminal frames yet")}
            <span className="cast-status-detail mono"> · {error}</span>
          </span>
          <button type="button" className="cast-chip" onClick={() => void loadCast(sessionId)}>
            {t("重试", "Retry")}
          </button>
        </div>
      ) : (
        <>
          <div ref={screenRef} className="cast-screen mono" role="log" aria-label={t("终端回放画面", "Terminal replay")}>
            {lines.length === 0 || (lines.length === 1 && lines[0].spans.length === 0) ? (
              <span className="cast-empty">{t("(空终端帧)", "(empty terminal stream)")}</span>
            ) : (
              lines.map((ln, li) => (
                <div key={ln.index} className="cast-line">
                  {ln.spans.length === 0
                    ? "\u00a0"
                    : ln.spans.map((sp, i) => (
                        <span
                          key={i}
                          style={{
                            color: sp.fg,
                            backgroundColor: sp.bg,
                            fontWeight: sp.bold ? 600 : undefined,
                            opacity: sp.dim ? 0.72 : undefined,
                          }}
                        >
                          {sp.text}
                        </span>
                      ))}
                  {!fullMode && li === lastIndex && <span className="cast-cursor" aria-hidden="true" />}
                </div>
              ))
            )}
          </div>

          <div className="cast-controls" style={{ "--cast-p": `${(progress * 100).toFixed(2)}%` } as React.CSSProperties}>
            <button
              type="button"
              className="cast-play"
              onClick={togglePlay}
              disabled={!canReplay}
              aria-label={playing ? t("暂停", "Pause") : t("回放", "Play")}
              title={playing ? t("暂停", "Pause") : t("从头回放", "Replay")}
            >
              <Icon name={playing ? "pause" : "play"} size={12} />
            </button>
            <input
              type="range"
              className="cast-scrubber"
              min={0}
              max={Math.max(0.01, parsed.duration)}
              step={0.02}
              disabled={!canReplay}
              value={effectiveTime}
              aria-label={t("回放进度", "Playback progress")}
              onChange={(e) => {
                setPlaying(false);
                setFullMode(false);
                const next = Number(e.target.value);
                currentTimeRef.current = next;
                setCurrentTime(next);
              }}
            />
            <span className="cast-clock mono">
              {formatCastClock(effectiveTime)}
              <span className="cast-clock-total"> / {formatCastClock(parsed.duration)}</span>
            </span>
            <button
              type="button"
              className="cast-chip mono"
              onClick={() => setSpeed((s) => (s === 1 ? 2 : s === 2 ? 4 : 1))}
              title={t("倍速", "Playback speed")}
            >
              {speed}×
            </button>
            <button
              type="button"
              className={cx("cast-chip", fullMode && "active")}
              aria-pressed={fullMode}
              title={t("直接显示完整输出", "Show the full output at once")}
              onClick={() => {
                setPlaying(false);
                setFullMode((f) => !f);
              }}
            >
              {t("完整输出", "Full")}
            </button>
          </div>
        </>
      )}
    </div>
  );
}
