import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiFetchText } from "../api";
import { formatCastClock, parseAsciicast, renderAnsiFrames } from "../lib/asciinema";
import { cx } from "../lib/format";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "./Icon";
import { Pill } from "./ui";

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

  if (!rawCast && !loading && !error) {
    return (
      <div className="cast-placeholder">
        <button type="button" className="btn btn-sm" onClick={() => void loadCast(sessionId)}>
          <Icon name="terminal" size={13} />
          <span>{t(`加载终端录像 (${sessionId})`, `Load terminal cast (${sessionId})`)}</span>
        </button>
      </div>
    );
  }

  return (
    <div className="cast-card" data-session-id={sessionId}>
      <div className="cast-head">
        <span className="cast-dots" aria-hidden="true">
          <i />
          <i />
          <i />
        </span>
        <span className="cast-title mono">
          {title || parsed.header.title || parsed.header.command || sessionId}
        </span>
        <span className="spacer" />
        <Pill mono>
          {parsed.header.width}×{parsed.header.height}
        </Pill>
        {rawCast && (
          <button
            type="button"
            className="icon-btn sm"
            title={t("下载 .cast 录像", "Download .cast recording")}
            aria-label={t("下载 .cast 录像", "Download .cast recording")}
            onClick={downloadCast}
          >
            <Icon name="download" size={13} />
          </button>
        )}
      </div>

      {loading ? (
        <div className="cast-status muted small">{t("正在读取 asciinema 录像…", "Loading asciinema recording…")}</div>
      ) : error ? (
        <div className="cast-status muted small">
          <span>{t("暂无已录制的终端帧", "No recorded terminal frames yet")} ({error})</span>
          <button type="button" className="btn btn-sm" onClick={() => void loadCast(sessionId)}>
            {t("重试", "Retry")}
          </button>
        </div>
      ) : (
        <>
          <div ref={screenRef} className="cast-screen mono" role="log" aria-label={t("终端回放画面", "Terminal replay")}>
            {lines.length === 0 || (lines.length === 1 && lines[0].spans.length === 0) ? (
              <span className="faint">{t("(空终端帧)", "(empty terminal stream)")}</span>
            ) : (
              lines.map((ln) => (
                <div key={ln.index} className="cast-line">
                  {ln.spans.length === 0 ? (
                    "\u00a0"
                  ) : (
                    ln.spans.map((sp, i) => (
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
                    ))
                  )}
                </div>
              ))
            )}
          </div>

          <div className="cast-controls">
            <button
              type="button"
              className="btn btn-sm"
              onClick={togglePlay}
              disabled={!canReplay}
              aria-label={playing ? t("暂停", "Pause") : t("回放", "Play")}
            >
              <Icon name={playing ? "pause" : "play"} size={12} />
              <span>{playing ? t("暂停", "Pause") : t("回放", "Replay")}</span>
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
              {formatCastClock(effectiveTime)} / {formatCastClock(parsed.duration)}
            </span>
            <button
              type="button"
              className="cast-chip mono"
              onClick={() => setSpeed((s) => (s === 1 ? 2 : s === 2 ? 4 : 1))}
              title={t("倍速", "Playback speed")}
            >
              {speed}x
            </button>
            <button
              type="button"
              className={cx("cast-chip", fullMode && "active")}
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
