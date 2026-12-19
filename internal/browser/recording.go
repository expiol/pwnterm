package browser

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// Local browser session screen recording (screencast replay).
//
// Every local session automatically records its active tab with CDP
// Page.startScreencast (JPEG frames). Frames are kept in memory in a bounded
// ring for the lifetime of the session and are cleared by Session.Close / the
// process exiting; they are never written to disk and no HTTP endpoint accepts
// a URL, path or selector. Remote Fleet sessions are NOT recorded: their page
// lives on a drone and the coordinator only receives live frames/actions, so
// recording is explicitly unavailable for them (see the daemon's
// .../recording manifest handler and the Web player).
//
// Only the active tab is recorded. Switching tabs stops the screencast on the
// old target, starts it on the new one and keeps the same session ring, so a
// replay can show navigation across tabs; frames carry the tab id they came
// from. Page.startScreencast events are acknowledged on the exact target that
// produced them (Page.screencastFrameAck is routed per tab session), in a
// separate goroutine/stream so the event handler never blocks the target's
// CDP message loop, actions, dialogs, or teardown.

const (
	// RecordingEnv disables automatic local recording when set to 0/false/off/
	// no. Any other value (including unset) leaves recording enabled.
	RecordingEnv = "PWNTERM_BROWSER_RECORDING"

	// MaxRecordingFrames bounds the per-session in-memory frame ring. The
	// oldest frame is evicted when a new frame arrives at the cap.
	MaxRecordingFrames = 300
	// MaxRecordingDuration bounds the span between the oldest and newest
	// retained frame. Older frames are evicted when the span would exceed it.
	MaxRecordingDuration = 5 * time.Minute
	// MaxRecordingBytes bounds the total size of retained JPEG frames.
	MaxRecordingBytes = 20 << 20
	// MaxRecordingFrameBytes bounds a single accepted JPEG frame.
	MaxRecordingFrameBytes = 2 << 20

	// DefaultRecordingJPEGQuality is the CDP screencast JPEG quality (0..100).
	DefaultRecordingJPEGQuality = 60
	// DefaultRecordingMaxWidth and DefaultRecordingMaxHeight cap the captured
	// viewport size so frames stay small enough for the in-memory ring.
	DefaultRecordingMaxWidth  = 1280
	DefaultRecordingMaxHeight = 900

	// recordingStreamBuffer is the number of decoded-later frame events the
	// per-tab stream may queue. The listener only does a non-blocking send; if
	// the buffer is ever full the payload is dropped (and counted) but the
	// frame is still acknowledged so Chrome's screencast never stalls.
	recordingStreamBuffer = 64
	// recordingAckTimeout bounds one Page.screencastFrameAck command.
	recordingAckTimeout = 2 * time.Second
	// recordingControlTimeout bounds Page.startScreencast/stopScreencast.
	recordingControlTimeout = 2 * time.Second
	// recordingStopWait bounds waiting for a stream goroutine at teardown.
	recordingStopWait = 2 * time.Second
)

var (
	// ErrRecordingFrameNotFound is returned when the requested frame index is
	// not in the live session's retained ring (evicted, never recorded, or a
	// non-monotonic index).
	ErrRecordingFrameNotFound = errors.New("browser recording frame not found")
	// ErrRecordingUnavailable is returned by RecordingFrame when recording is
	// disabled, not configured, or cleared because the session closed.
	ErrRecordingUnavailable = errors.New("browser recording not available")
)

// RecordingConfig controls local session screencast recording. A nil
// Config.Recording uses DefaultRecordingConfig; the zero value of each field
// also falls back to the default. PWNTERM_BROWSER_RECORDING=0 (or false/off/no)
// disables recording regardless of the struct.
type RecordingConfig struct {
	// Disabled turns automatic local recording off for this manager.
	Disabled bool
	// MaxFrames bounds the retained frame count.
	MaxFrames int
	// MaxDuration bounds the time span between the oldest and newest frame.
	MaxDuration time.Duration
	// MaxBytes bounds the total retained JPEG bytes.
	MaxBytes int64
	// MaxFrameBytes bounds one accepted JPEG frame.
	MaxFrameBytes int
	// JPEGQuality is the Page.startScreencast quality (0..100).
	JPEGQuality int
	// MaxWidth and MaxHeight cap the screencast capture size.
	MaxWidth  int
	MaxHeight int
	// EveryNthFrame forwards Page.startScreencast's everyNthFrame; 1 captures
	// every frame Chrome emits.
	EveryNthFrame int
}

// DefaultRecordingConfig returns the built-in recording bounds.
func DefaultRecordingConfig() RecordingConfig {
	return RecordingConfig{
		MaxFrames:     MaxRecordingFrames,
		MaxDuration:   MaxRecordingDuration,
		MaxBytes:      MaxRecordingBytes,
		MaxFrameBytes: MaxRecordingFrameBytes,
		JPEGQuality:   DefaultRecordingJPEGQuality,
		MaxWidth:      DefaultRecordingMaxWidth,
		MaxHeight:     DefaultRecordingMaxHeight,
		EveryNthFrame: 1,
	}
}

// recordingDisabledByEnv reports whether PWNTERM_BROWSER_RECORDING explicitly
// disables recording. An unset/empty/affirmative value keeps it enabled.
func recordingDisabledByEnv() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(RecordingEnv))) {
	case "0", "false", "off", "no", "disabled":
		return true
	default:
		return false
	}
}

// normalizeRecordingConfig folds explicit overrides into the defaults, applies
// the environment kill switch and clamps values to safe ranges. It never
// inspects or modifies browser state.
func normalizeRecordingConfig(in *RecordingConfig) RecordingConfig {
	cfg := DefaultRecordingConfig()
	if in != nil {
		cfg.Disabled = in.Disabled
		if in.MaxFrames > 0 {
			cfg.MaxFrames = in.MaxFrames
		}
		if in.MaxDuration > 0 {
			cfg.MaxDuration = in.MaxDuration
		}
		if in.MaxBytes > 0 {
			cfg.MaxBytes = in.MaxBytes
		}
		if in.MaxFrameBytes > 0 {
			cfg.MaxFrameBytes = in.MaxFrameBytes
		}
		if in.JPEGQuality > 0 {
			cfg.JPEGQuality = in.JPEGQuality
		}
		if in.MaxWidth > 0 {
			cfg.MaxWidth = in.MaxWidth
		}
		if in.MaxHeight > 0 {
			cfg.MaxHeight = in.MaxHeight
		}
		if in.EveryNthFrame > 0 {
			cfg.EveryNthFrame = in.EveryNthFrame
		}
	}
	if recordingDisabledByEnv() {
		cfg.Disabled = true
	}
	// Defensive clamps so a bad config can never turn the ring unbounded or
	// ask Chrome for impossible parameters.
	if cfg.MaxFrames > 5000 {
		cfg.MaxFrames = 5000
	}
	if cfg.MaxDuration > time.Hour {
		cfg.MaxDuration = time.Hour
	}
	if cfg.MaxBytes > 256<<20 {
		cfg.MaxBytes = 256 << 20
	}
	if cfg.MaxBytes < 1 {
		cfg.MaxBytes = 1
	}
	if int64(cfg.MaxFrameBytes) > cfg.MaxBytes {
		cfg.MaxFrameBytes = int(cfg.MaxBytes)
	}
	if cfg.MaxFrameBytes < 1 {
		cfg.MaxFrameBytes = 1
	}
	if cfg.JPEGQuality > 100 {
		cfg.JPEGQuality = 100
	}
	if cfg.MaxWidth > 4096 {
		cfg.MaxWidth = 4096
	}
	if cfg.MaxHeight > 4096 {
		cfg.MaxHeight = 4096
	}
	if cfg.EveryNthFrame > 60 {
		cfg.EveryNthFrame = 60
	}
	return cfg
}

// RecordingLimits is the manifest's read-only copy of the ring bounds. The
// values are informational: clients cannot change them.
type RecordingLimits struct {
	MaxFrames     int   `json:"max_frames"`
	MaxDurationMS int64 `json:"max_duration_ms"`
	MaxBytes      int64 `json:"max_bytes"`
	MaxFrameBytes int   `json:"max_frame_bytes"`
	JPEGQuality   int   `json:"jpeg_quality"`
	MaxWidth      int   `json:"max_width"`
	MaxHeight     int   `json:"max_height"`
	EveryNthFrame int   `json:"every_nth_frame"`
}

func recordingLimitsFrom(cfg RecordingConfig) RecordingLimits {
	return RecordingLimits{
		MaxFrames:     cfg.MaxFrames,
		MaxDurationMS: cfg.MaxDuration.Milliseconds(),
		MaxBytes:      cfg.MaxBytes,
		MaxFrameBytes: cfg.MaxFrameBytes,
		JPEGQuality:   cfg.JPEGQuality,
		MaxWidth:      cfg.MaxWidth,
		MaxHeight:     cfg.MaxHeight,
		EveryNthFrame: cfg.EveryNthFrame,
	}
}

// RecordingFrameInfo describes one retained frame in the recording manifest.
// Index is a session-stable monotonic frame number (it does not change when
// older frames are evicted); TimeMS is relative to the oldest frame currently
// retained and At is the absolute UTC capture time, so a timeline event time
// can be mapped to the nearest frame by absolute time.
type RecordingFrameInfo struct {
	Index  int       `json:"index"`
	TimeMS int64     `json:"time_ms"`
	At     time.Time `json:"at"`
	Bytes  int       `json:"bytes,omitempty"`
	TabID  string    `json:"tab_id,omitempty"`
}

// RecordingManifest is the bounded, read-only description of a session's
// in-memory screencast recording.
//
// Available is true for a local session where recording is enabled (even
// before the first frame arrives). Remote sessions, disabled recording and
// closed sessions report Available=false with a human-readable Reason. Frames
// is always a JSON array, oldest first, and is never null. Dropped counts
// frames discarded because of ring bounds, a full stream queue, invalid
// payloads or per-frame size limits.
type RecordingManifest struct {
	SessionID  string               `json:"session_id,omitempty"`
	Available  bool                 `json:"available"`
	Remote     bool                 `json:"remote,omitempty"`
	Reason     string               `json:"reason,omitempty"`
	FrameCount int                  `json:"frame_count"`
	DurationMS int64                `json:"duration_ms"`
	Frames     []RecordingFrameInfo `json:"frames"`
	Dropped    int                  `json:"dropped"`
	Bytes      int64                `json:"bytes"`
	Limits     RecordingLimits      `json:"limits"`
}

// RecordingUnavailableManifest builds the clean unavailable shape for cases
// that have no local recorder (for example a remote Fleet session). Frames is
// an empty array (never null) and Limits still mirrors the local defaults so
// clients can render the same controls.
func RecordingUnavailableManifest(sessionID string, remote bool, reason string) RecordingManifest {
	return RecordingManifest{
		SessionID: sessionID,
		Available: false,
		Remote:    remote,
		Reason:    reason,
		Frames:    []RecordingFrameInfo{},
		Limits:    recordingLimitsFrom(DefaultRecordingConfig()),
	}
}

type recordedFrame struct {
	index int
	at    time.Time
	data  []byte
	tabID string
}

// recorder is the per-session screencast store. It is created by Launch (even
// when disabled so the manifest can explain why) and never shared between
// sessions.
type recorder struct {
	cfg RecordingConfig

	mu         sync.Mutex
	frames     []recordedFrame
	nextIndex  int
	dropped    int
	totalBytes int64
	stopped    bool
	active     *recStream
	lastError  string
}

func newRecorder(cfg RecordingConfig) *recorder {
	return &recorder{cfg: cfg}
}

// recStream is one active tab's screencast: a buffered queue drained by one
// goroutine that decodes/stores each frame and acknowledges it on the tab's
// own CDP target. The listener only enqueues (never blocks).
type recStream struct {
	tab       *Tab
	ctx       context.Context
	cancel    context.CancelFunc
	ch        chan *page.EventScreencastFrame
	done      chan struct{} // closed when the frame-draining goroutine exits
	startDone chan struct{} // closed when the startScreencast goroutine exits
	stopOnce  sync.Once
	stopped   atomic.Bool
}

func newRecStream(tab *Tab) *recStream {
	ctx, cancel := context.WithCancel(tab.ctx)
	return &recStream{
		tab:       tab,
		ctx:       ctx,
		cancel:    cancel,
		ch:        make(chan *page.EventScreencastFrame, recordingStreamBuffer),
		done:      make(chan struct{}),
		startDone: make(chan struct{}),
	}
}

// onScreencastFrame is called from the tab event listener. It must not block:
// the frame is queued for the tab's stream goroutine when it is the active
// recorded tab; otherwise it is acknowledged asynchronously so Chrome's
// screencast does not stall after a tab switch or teardown.
func (s *Session) onScreencastFrame(tab *Tab, ev *page.EventScreencastFrame) {
	if s == nil || s.rec == nil || tab == nil || ev == nil {
		return
	}
	s.rec.onFrame(tab, ev)
}

func (r *recorder) onFrame(tab *Tab, ev *page.EventScreencastFrame) {
	if r == nil || tab == nil || ev == nil {
		return
	}
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		// The session is closing; the browser target is going away, so there
		// is nothing useful to acknowledge.
		return
	}
	st := r.active
	r.mu.Unlock()

	if st != nil && st.tab == tab && !st.stopped.Load() {
		cp := *ev
		select {
		case st.ch <- &cp:
			return
		default:
			// The queue is full: count the dropped frame but still
			// acknowledge below so the screencast keeps flowing.
			r.noteDropped(1)
		}
	}
	// A straggler from a tab that was just switched away from/closed, or an
	// overflowed queue: acknowledge on the target that produced the frame
	// without recording it. Chromium waits for an ack before sending the next
	// frame, so dropping this would silently stop the new stream.
	r.ackAsync(tab, ev.SessionID)
}

func (r *recorder) noteDropped(n int) {
	if r == nil || n <= 0 {
		return
	}
	r.mu.Lock()
	if !r.stopped {
		r.dropped += n
	}
	r.mu.Unlock()
}

func (r *recorder) ackAsync(tab *Tab, sessionID int64) {
	go func() {
		if tab == nil || tab.ctx == nil || tab.ctx.Err() != nil {
			return
		}
		r.ackFrame(tab.ctx, tab, sessionID)
	}()
}

// ackFrame sends Page.screencastFrameAck to the target that produced the
// frame. ctx bounds the command (and is cancelled by stream teardown or the
// session/tab context).
func (r *recorder) ackFrame(ctx context.Context, tab *Tab, sessionID int64) {
	if r == nil || tab == nil || tab.ctx == nil || ctx == nil {
		return
	}
	if tab.ctx.Err() != nil || ctx.Err() != nil {
		return
	}
	c := chromedp.FromContext(tab.ctx)
	if c == nil || c.Target == nil {
		return
	}
	actx, cancel := context.WithTimeout(ctx, recordingAckTimeout)
	defer cancel()
	_ = page.ScreencastFrameAck(sessionID).Do(cdp.WithExecutor(actx, c.Target))
}

// jpegFrameLooksValid accepts only the JPEG signature Chrome emits for
// Page.startScreencast format=jpeg. Frames are stored/served as image/jpeg, so
// anything else is dropped rather than persisted.
func jpegFrameLooksValid(raw []byte) bool {
	return len(raw) >= 4 && raw[0] == 0xff && raw[1] == 0xd8 && raw[2] == 0xff
}

func frameTimestamp(ev *page.EventScreencastFrame) time.Time {
	if ev != nil && ev.Metadata != nil && ev.Metadata.Timestamp != nil {
		if t := ev.Metadata.Timestamp.Time(); !t.IsZero() && t.Year() > 2000 {
			return t.UTC()
		}
	}
	return time.Now().UTC()
}

// storeFrame decodes, validates and appends one frame to the bounded ring. It
// is called by the stream goroutine, never by the event listener.
func (r *recorder) storeFrame(st *recStream, ev *page.EventScreencastFrame) {
	if r == nil || st == nil || ev == nil {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(ev.Data)
	if err != nil || !jpegFrameLooksValid(raw) {
		r.noteDropped(1)
		return
	}
	at := frameTimestamp(ev)
	tabID := ""
	if st.tab != nil {
		tabID = st.tab.ID
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped || r.cfg.Disabled || r.active != st {
		return
	}
	if len(raw) > r.cfg.MaxFrameBytes || int64(len(raw)) > r.cfg.MaxBytes {
		r.dropped++
		return
	}
	// Keep capture times monotonic even if the CDP clock steps backwards; the
	// manifest's relative times must stay non-decreasing.
	if n := len(r.frames); n > 0 && at.Before(r.frames[n-1].at) {
		at = r.frames[n-1].at
	}
	for len(r.frames) > 0 {
		tooMany := len(r.frames) >= r.cfg.MaxFrames
		tooBig := r.totalBytes+int64(len(raw)) > r.cfg.MaxBytes
		tooOld := at.Sub(r.frames[0].at) > r.cfg.MaxDuration
		if !tooMany && !tooBig && !tooOld {
			break
		}
		r.evictOldestLocked()
	}
	idx := r.nextIndex
	r.nextIndex++
	r.frames = append(r.frames, recordedFrame{index: idx, at: at, data: raw, tabID: tabID})
	r.totalBytes += int64(len(raw))
	r.lastError = ""
}

// evictOldestLocked drops the oldest retained frame and counts it. Callers
// hold r.mu.
func (r *recorder) evictOldestLocked() {
	if len(r.frames) == 0 {
		return
	}
	r.totalBytes -= int64(len(r.frames[0].data))
	r.frames[0].data = nil // let GC reclaim the JPEG
	r.frames = r.frames[1:]
	r.dropped++
}

// switchTo makes tab the recorded tab: any previous tab's screencast is
// stopped and a new stream is started on tab. It does not take Session.mu and
// never touches page state beyond Page.startScreencast/stopScreencast.
func (r *recorder) switchTo(tab *Tab) {
	if r == nil {
		return
	}
	if tab == nil {
		// No tab to record (for example after a failed new-tab navigation with
		// no previous tab): stop the old stream but keep the recorder usable.
		r.stopActive()
		return
	}
	if tab.ctx == nil {
		return
	}
	r.mu.Lock()
	if r.stopped || r.cfg.Disabled {
		r.mu.Unlock()
		return
	}
	old := r.active
	r.active = nil
	r.mu.Unlock()
	if old != nil {
		r.stopStream(old)
	}

	st := newRecStream(tab)
	r.mu.Lock()
	if r.stopped || r.cfg.Disabled || r.active != nil {
		r.mu.Unlock()
		st.cancel()
		return
	}
	r.active = st
	r.mu.Unlock()

	go r.runStream(st)
	go func() {
		defer close(st.startDone)
		r.startScreencast(st)
	}()
}

// startScreencast asks Chrome to begin sending JPEG frames for the stream's
// tab. Best-effort: a failure is recorded and the stream shuts down without
// breaking the session.
func (r *recorder) startScreencast(st *recStream) {
	if st == nil || st.tab == nil || st.tab.ctx == nil {
		return
	}
	c := chromedp.FromContext(st.tab.ctx)
	if c == nil || c.Target == nil {
		r.noteError(errors.New("no CDP target for screencast"))
		st.cancel()
		return
	}
	ctx, cancel := context.WithTimeout(st.ctx, recordingControlTimeout)
	defer cancel()
	params := page.StartScreencast().
		WithFormat(page.ScreencastFormatJpeg).
		WithQuality(int64(r.cfg.JPEGQuality)).
		WithMaxWidth(int64(r.cfg.MaxWidth)).
		WithMaxHeight(int64(r.cfg.MaxHeight)).
		WithEveryNthFrame(int64(r.cfg.EveryNthFrame))
	if err := params.Do(cdp.WithExecutor(ctx, c.Target)); err != nil {
		if !st.stopped.Load() {
			r.noteError(err)
		}
		st.cancel()
	}
}

func (r *recorder) noteError(err error) {
	if r == nil || err == nil {
		return
	}
	r.mu.Lock()
	if !r.stopped && r.lastError == "" {
		r.lastError = err.Error()
	}
	r.mu.Unlock()
}

// runStream drains one tab's screencast queue: store the frame, then
// acknowledge it on the same target. It exits on stream cancellation
// (tab switch, tab close, session close) so no goroutine is left behind.
func (r *recorder) runStream(st *recStream) {
	defer close(st.done)
	defer func() {
		r.mu.Lock()
		if r.active == st {
			r.active = nil
		}
		r.mu.Unlock()
	}()
	for {
		select {
		case <-st.ctx.Done():
			return
		case ev := <-st.ch:
			if ev == nil {
				continue
			}
			if st.stopped.Load() {
				return
			}
			r.storeFrame(st, ev)
			r.ackFrame(st.ctx, st.tab, ev.SessionID)
		}
	}
}

// stopStream stops Chrome's screencast for st, cancels its queue/goroutine and
// waits (bounded) for the goroutine to exit. It is idempotent and safe to call
// concurrently from a tab switch and Session.Close.
func (r *recorder) stopStream(st *recStream) {
	if r == nil || st == nil {
		return
	}
	st.stopOnce.Do(func() {
		st.stopped.Store(true)
		r.mu.Lock()
		if r.active == st {
			r.active = nil
		}
		r.mu.Unlock()
		r.sendStopScreencast(st)
		st.cancel()
	})
	// Wait (bounded) for both the frame-draining goroutine and the in-flight
	// startScreencast command to finish, so a rapid tab switch cannot leave a
	// delayed StartScreencast racing an old tab after its StopScreencast.
	deadline := time.NewTimer(recordingStopWait)
	defer deadline.Stop()
	for _, ch := range []<-chan struct{}{st.done, st.startDone} {
		select {
		case <-ch:
		case <-deadline.C:
			return
		}
	}
}

func (r *recorder) sendStopScreencast(st *recStream) {
	if st == nil || st.tab == nil || st.tab.ctx == nil || st.tab.ctx.Err() != nil {
		return
	}
	c := chromedp.FromContext(st.tab.ctx)
	if c == nil || c.Target == nil {
		return
	}
	ctx, cancel := context.WithTimeout(st.tab.ctx, recordingControlTimeout)
	defer cancel()
	_ = page.StopScreencast().Do(cdp.WithExecutor(ctx, c.Target))
}

// stopActive stops the current stream (if any) and leaves the recorder ready
// for another tab.
func (r *recorder) stopActive() {
	if r == nil {
		return
	}
	r.mu.Lock()
	st := r.active
	r.active = nil
	r.mu.Unlock()
	if st != nil {
		r.stopStream(st)
	}
}

// close stops the active screencast, waits for its goroutine and drops every
// recorded frame. It is called by Session.Close after closed is set, so no new
// frames can be recorded afterwards.
func (r *recorder) close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return
	}
	r.stopped = true
	st := r.active
	r.active = nil
	for i := range r.frames {
		r.frames[i].data = nil
	}
	r.frames = nil
	r.totalBytes = 0
	r.dropped = 0
	r.mu.Unlock()
	if st != nil {
		r.stopStream(st)
	}
}

func (r *recorder) manifest(sessionID string) RecordingManifest {
	if r == nil {
		return RecordingUnavailableManifest(sessionID, false, "screen recording is not configured for this session")
	}
	m := RecordingManifest{
		SessionID:  sessionID,
		Available:  true,
		Frames:     make([]RecordingFrameInfo, 0),
		Limits:     recordingLimitsFrom(r.cfg),
		FrameCount: 0,
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		m.Available = false
		m.Reason = "browser session closed"
		return m
	}
	if r.cfg.Disabled {
		m.Available = false
		m.Reason = "screen recording is disabled for local browser sessions"
		m.Limits = recordingLimitsFrom(r.cfg)
		return m
	}
	if r.lastError != "" && len(r.frames) == 0 {
		// Never echo the raw engine error: it may mention local paths.
		m.Available = false
		m.Reason = "screen recording could not start for this session"
		return m
	}
	m.Dropped = r.dropped
	m.Bytes = r.totalBytes
	if len(r.frames) > 0 {
		base := r.frames[0].at
		m.Frames = make([]RecordingFrameInfo, 0, len(r.frames))
		for i := range r.frames {
			f := &r.frames[i]
			m.Frames = append(m.Frames, RecordingFrameInfo{
				Index:  f.index,
				TimeMS: f.at.Sub(base).Milliseconds(),
				At:     f.at.UTC(),
				Bytes:  len(f.data),
				TabID:  f.tabID,
			})
		}
		m.FrameCount = len(m.Frames)
		m.DurationMS = m.Frames[len(m.Frames)-1].TimeMS
	}
	return m
}

func (r *recorder) frame(index int) ([]byte, error) {
	if r == nil {
		return nil, ErrRecordingUnavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped || r.cfg.Disabled {
		return nil, ErrRecordingUnavailable
	}
	for i := range r.frames {
		if r.frames[i].index == index {
			return append([]byte(nil), r.frames[i].data...), nil
		}
	}
	return nil, fmt.Errorf("%w: %d", ErrRecordingFrameNotFound, index)
}

// RecordingManifest returns the bounded manifest of local session screencast
// frames. A disabled/closed/unconfigured session reports available=false with
// a reason and an empty frames array; it never errors so clients can render a
// clean no-recording state.
func (s *Session) RecordingManifest() RecordingManifest {
	if s == nil {
		return RecordingUnavailableManifest("", false, "browser session is not available")
	}
	if s.rec == nil {
		return RecordingUnavailableManifest(s.ID, false, "screen recording is not configured for this session")
	}
	return s.rec.manifest(s.ID)
}

// RecordingFrame returns a copy of the JPEG bytes for one retained frame
// index. The index is validated against the in-memory ring only; no path,
// URL or file system input exists.
func (s *Session) RecordingFrame(index int) ([]byte, error) {
	if s == nil {
		return nil, ErrSessionClosed
	}
	if s.rec == nil {
		return nil, ErrRecordingUnavailable
	}
	return s.rec.frame(index)
}

// closeRecording stops screencast capture and clears retained frames. It is
// part of Session.Close.
func (s *Session) closeRecording() {
	if s == nil || s.rec == nil {
		return
	}
	s.rec.close()
}

// switchRecordingTo updates the recorded tab after the session's active tab
// changed. It is a no-op for disabled recorders.
func (s *Session) switchRecordingTo(tab *Tab) {
	if s == nil || s.rec == nil {
		return
	}
	s.rec.switchTo(tab)
}
