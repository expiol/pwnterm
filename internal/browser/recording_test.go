package browser

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/page"
)

func jpegTestBytes(size int, seed byte) []byte {
	if size < 4 {
		size = 4
	}
	b := make([]byte, size)
	for i := range b {
		b[i] = seed + byte(i%251)
	}
	b[0], b[1], b[2] = 0xff, 0xd8, 0xff
	return b
}

func screencastTestEvent(data []byte, at time.Time) *page.EventScreencastFrame {
	ev := &page.EventScreencastFrame{
		Data:      base64.StdEncoding.EncodeToString(data),
		SessionID: 1,
	}
	if !at.IsZero() {
		ts := cdp.TimeSinceEpoch(at)
		ev.Metadata = &page.ScreencastFrameMetadata{Timestamp: &ts}
	}
	return ev
}

func newSyntheticRecorder(cfg *RecordingConfig) (*recorder, *recStream) {
	r := newRecorder(normalizeRecordingConfig(cfg))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	close(done)
	startDone := make(chan struct{})
	close(startDone)
	st := &recStream{
		tab:       &Tab{ID: "tab-1", ctx: context.Background()},
		ctx:       ctx,
		cancel:    cancel,
		ch:        make(chan *page.EventScreencastFrame, 1),
		done:      done,
		startDone: startDone,
	}
	r.active = st
	return r, st
}

func TestRecordingRingFrameCountAndDurationBounds(t *testing.T) {
	base := time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC)
	r, st := newSyntheticRecorder(&RecordingConfig{MaxFrames: 3, MaxDuration: time.Hour, MaxBytes: 1 << 20})
	var datas [][]byte
	for i := 0; i < 5; i++ {
		data := jpegTestBytes(40, byte(i*7))
		datas = append(datas, data)
		r.storeFrame(st, screencastTestEvent(data, base.Add(time.Duration(i*10)*time.Millisecond)))
	}
	m := r.manifest("br_rec_ring")
	if !m.Available || m.SessionID != "br_rec_ring" {
		t.Fatalf("manifest = %+v, want available with session id", m)
	}
	if m.FrameCount != 3 || len(m.Frames) != 3 {
		t.Fatalf("frame count = %d/%d, want 3 (max frames 3)", m.FrameCount, len(m.Frames))
	}
	if m.Dropped != 2 {
		t.Fatalf("dropped = %d, want 2 evicted frames", m.Dropped)
	}
	if m.DurationMS != 20 {
		t.Fatalf("duration_ms = %d, want 20", m.DurationMS)
	}
	wantIndexes := []int{2, 3, 4}
	wantTimes := []int64{0, 10, 20}
	for i, f := range m.Frames {
		if f.Index != wantIndexes[i] {
			t.Fatalf("frames[%d].index = %d, want %d (indices stay stable across eviction)", i, f.Index, wantIndexes[i])
		}
		if f.TimeMS != wantTimes[i] {
			t.Fatalf("frames[%d].time_ms = %d, want %d", i, f.TimeMS, wantTimes[i])
		}
		wantAt := base.Add(time.Duration((i+2)*10) * time.Millisecond)
		if !f.At.Equal(wantAt) || f.At.Location() != time.UTC {
			t.Fatalf("frames[%d].at = %v, want UTC %v", i, f.At, wantAt)
		}
		if f.Bytes != 40 || f.TabID != "tab-1" {
			t.Fatalf("frames[%d] bytes/tab = %d/%q, want 40/tab-1", i, f.Bytes, f.TabID)
		}
	}
	if m.Limits.MaxFrames != 3 || m.Limits.MaxBytes != 1<<20 {
		t.Fatalf("limits = %+v, want the configured ring bounds", m.Limits)
	}

	// Evicted and never-assigned indexes are not found; retained frames return a copy.
	if _, err := r.frame(0); !errors.Is(err, ErrRecordingFrameNotFound) {
		t.Fatalf("frame(evicted 0) error = %v, want ErrRecordingFrameNotFound", err)
	}
	if _, err := r.frame(99); !errors.Is(err, ErrRecordingFrameNotFound) {
		t.Fatalf("frame(99) error = %v, want ErrRecordingFrameNotFound", err)
	}
	got, err := r.frame(2)
	if err != nil || !bytes.Equal(got, datas[2]) {
		t.Fatalf("frame(2) = (%d bytes, %v), want stored frame", len(got), err)
	}
	got[0] = 0
	again, err := r.frame(2)
	if err != nil || again[0] != 0xff {
		t.Fatalf("frame snapshot was aliased: %v / first byte %#x", err, again[0])
	}

	// Duration bound: a new frame more than MaxDuration after the oldest evicts
	// all older frames, and relative times restart from the retained first frame.
	r2, st2 := newSyntheticRecorder(&RecordingConfig{MaxFrames: 10, MaxDuration: 50 * time.Millisecond, MaxBytes: 1 << 20})
	for i, off := range []time.Duration{0, 20 * time.Millisecond, 80 * time.Millisecond} {
		r2.storeFrame(st2, screencastTestEvent(jpegTestBytes(30, byte(i)), base.Add(off)))
	}
	m2 := r2.manifest("br_rec_dur")
	if m2.FrameCount != 1 || m2.Dropped != 2 || m2.Frames[0].Index != 2 || m2.Frames[0].TimeMS != 0 || m2.DurationMS != 0 {
		t.Fatalf("duration-bounded manifest = %+v, want only index 2 with 2 evicted", m2)
	}
}

func TestRecordingByteAndValidationBounds(t *testing.T) {
	base := time.Date(2026, 12, 19, 2, 0, 0, 0, time.UTC)
	r, st := newSyntheticRecorder(&RecordingConfig{MaxFrames: 10, MaxDuration: time.Hour, MaxBytes: 100, MaxFrameBytes: 60})
	push := func(size int, seed byte, off time.Duration) {
		r.storeFrame(st, screencastTestEvent(jpegTestBytes(size, seed), base.Add(off)))
	}
	push(40, 1, 0)
	push(40, 2, 10*time.Millisecond)
	if m := r.manifest("br_rec_bytes"); m.FrameCount != 2 || m.Bytes != 80 || m.Dropped != 0 {
		t.Fatalf("manifest after two frames = %+v", m)
	}
	// 80 + 40 > 100: the oldest frame is evicted to stay inside MaxBytes.
	push(40, 3, 20*time.Millisecond)
	m := r.manifest("br_rec_bytes")
	if m.FrameCount != 2 || m.Bytes != 80 || m.Dropped != 1 {
		t.Fatalf("manifest after byte eviction = %+v, want 2 frames/80 bytes/1 dropped", m)
	}
	if m.Frames[0].Index != 1 || m.Frames[1].Index != 2 {
		t.Fatalf("frame indexes after byte eviction = %+v, want [1 2]", m.Frames)
	}
	// Per-frame size limit, malformed payloads and oversize frames are dropped
	// without touching the ring.
	push(70, 4, 30*time.Millisecond)
	r.storeFrame(st, &page.EventScreencastFrame{Data: base64.StdEncoding.EncodeToString([]byte("not a jpeg")), SessionID: 2})
	r.storeFrame(st, &page.EventScreencastFrame{Data: "%%%not-base64%%%", SessionID: 3})
	push(101, 5, 40*time.Millisecond)
	m = r.manifest("br_rec_bytes")
	if m.FrameCount != 2 || m.Bytes != 80 || m.Dropped != 5 {
		t.Fatalf("manifest after invalid/oversize frames = %+v, want 2 frames/80 bytes/5 dropped", m)
	}
	// A frame whose CDP timestamp steps backwards keeps relative times monotonic.
	r2, st2 := newSyntheticRecorder(&RecordingConfig{MaxFrames: 10, MaxDuration: time.Hour, MaxBytes: 1 << 20})
	r2.storeFrame(st2, screencastTestEvent(jpegTestBytes(20, 1), base))
	r2.storeFrame(st2, screencastTestEvent(jpegTestBytes(20, 2), base.Add(20*time.Millisecond)))
	r2.storeFrame(st2, screencastTestEvent(jpegTestBytes(20, 3), base.Add(-time.Hour)))
	m2 := r2.manifest("br_rec_mono")
	if len(m2.Frames) != 3 {
		t.Fatalf("monotonic manifest frames = %+v", m2.Frames)
	}
	for i := 1; i < len(m2.Frames); i++ {
		if m2.Frames[i].TimeMS < m2.Frames[i-1].TimeMS {
			t.Fatalf("relative times not monotonic: %+v", m2.Frames)
		}
	}
	if m2.DurationMS != m2.Frames[len(m2.Frames)-1].TimeMS {
		t.Fatalf("duration_ms = %d, want last frame time %d", m2.DurationMS, m2.Frames[len(m2.Frames)-1].TimeMS)
	}
}

func TestRecordingConfigDefaultsAndEnvDisable(t *testing.T) {
	t.Setenv(RecordingEnv, "")
	cfg := normalizeRecordingConfig(nil)
	def := DefaultRecordingConfig()
	if cfg.Disabled || cfg.MaxFrames != MaxRecordingFrames || cfg.MaxDuration != MaxRecordingDuration ||
		cfg.MaxBytes != MaxRecordingBytes || cfg.MaxFrameBytes != MaxRecordingFrameBytes || cfg.JPEGQuality != DefaultRecordingJPEGQuality ||
		cfg.MaxWidth != DefaultRecordingMaxWidth || cfg.MaxHeight != DefaultRecordingMaxHeight || cfg.EveryNthFrame != 1 {
		t.Fatalf("default recording config = %+v, want built-in defaults", cfg)
	}
	if def != cfg {
		t.Fatalf("DefaultRecordingConfig = %+v, want %+v", def, cfg)
	}

	for _, value := range []string{"0", "false", "off", "no", " OFF "} {
		t.Setenv(RecordingEnv, value)
		if !normalizeRecordingConfig(nil).Disabled {
			t.Fatalf("env %s=%q must disable recording", RecordingEnv, value)
		}
		mgr := NewManager(Config{})
		if mgr.Config().Recording == nil || !mgr.Config().Recording.Disabled {
			t.Fatalf("manager with env %s=%q must report recording disabled", RecordingEnv, value)
		}
	}
	t.Setenv(RecordingEnv, "1")
	if normalizeRecordingConfig(&RecordingConfig{Disabled: true}).Disabled != true {
		t.Fatalf("explicit RecordingConfig.Disabled must still win when env is enabled")
	}
	// Non-zero overrides are kept and cross-field clamps applied.
	cfg = normalizeRecordingConfig(&RecordingConfig{MaxFrames: 5, MaxBytes: 1000, MaxFrameBytes: 5000, JPEGQuality: 200, EveryNthFrame: 99, MaxWidth: 99999})
	if cfg.MaxFrames != 5 || cfg.MaxBytes != 1000 || cfg.MaxFrameBytes != 1000 || cfg.JPEGQuality != 100 ||
		cfg.EveryNthFrame != 60 || cfg.MaxWidth != 4096 {
		t.Fatalf("clamped config = %+v", cfg)
	}
	mgr := NewManager(Config{Recording: &RecordingConfig{Disabled: true}})
	if mgr.Config().Recording == nil || !mgr.Config().Recording.Disabled {
		t.Fatalf("manager did not keep explicit disabled recording config")
	}
}

func TestRecordingManifestUnavailableShapes(t *testing.T) {
	var nilSession *Session
	assertEmptyFrames := func(t *testing.T, m RecordingManifest) {
		t.Helper()
		if m.Available {
			t.Fatalf("manifest = %+v, want available=false", m)
		}
		if m.Frames == nil || len(m.Frames) != 0 {
			t.Fatalf("manifest frames = %#v, want non-nil empty slice", m.Frames)
		}
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatalf("marshal manifest: %v", err)
		}
		if !strings.Contains(string(raw), `"frames":[]`) {
			t.Fatalf("manifest JSON = %s, want frames:[]", raw)
		}
		if m.Limits.MaxFrames != MaxRecordingFrames || m.Limits.MaxDurationMS != MaxRecordingDuration.Milliseconds() ||
			m.Limits.MaxBytes != MaxRecordingBytes {
			t.Fatalf("manifest limits = %+v, want built-in defaults", m.Limits)
		}
	}
	m := nilSession.RecordingManifest()
	assertEmptyFrames(t, m)
	if m.Reason == "" {
		t.Fatalf("nil session manifest reason is empty")
	}

	bare := newBareAnnotationSession("br_rec_bare")
	assertEmptyFrames(t, bare.RecordingManifest())
	if _, err := bare.RecordingFrame(0); !errors.Is(err, ErrRecordingUnavailable) {
		t.Fatalf("bare RecordingFrame error = %v, want ErrRecordingUnavailable", err)
	}

	disabled := newBareAnnotationSession("br_rec_disabled")
	disabled.rec = newRecorder(normalizeRecordingConfig(&RecordingConfig{Disabled: true}))
	m = disabled.RecordingManifest()
	assertEmptyFrames(t, m)
	if !strings.Contains(m.Reason, "disabled") {
		t.Fatalf("disabled reason = %q, want it to mention disabled", m.Reason)
	}
	if _, err := disabled.RecordingFrame(0); !errors.Is(err, ErrRecordingUnavailable) {
		t.Fatalf("disabled RecordingFrame error = %v, want ErrRecordingUnavailable", err)
	}

	// An enabled recorder with no frames yet is available with an empty array.
	enabled := newBareAnnotationSession("br_rec_enabled")
	enabled.rec = newRecorder(normalizeRecordingConfig(nil))
	m = enabled.RecordingManifest()
	if !m.Available || m.FrameCount != 0 || m.Frames == nil || len(m.Frames) != 0 {
		t.Fatalf("enabled empty manifest = %+v", m)
	}
	if _, err := enabled.RecordingFrame(0); !errors.Is(err, ErrRecordingFrameNotFound) {
		t.Fatalf("enabled empty RecordingFrame error = %v, want ErrRecordingFrameNotFound", err)
	}

	// Close clears retained frames and makes the recorder unavailable even for a
	// caller still holding the Session pointer.
	r, st := newSyntheticRecorder(nil)
	r.storeFrame(st, screencastTestEvent(jpegTestBytes(50, 1), time.Now().UTC()))
	if m := r.manifest("br_rec_close"); m.FrameCount != 1 || !m.Available {
		t.Fatalf("pre-close manifest = %+v", m)
	}
	r.close()
	r.close() // idempotent
	m = r.manifest("br_rec_close")
	assertEmptyFrames(t, m)
	if m.FrameCount != 0 || m.Dropped != 0 {
		t.Fatalf("post-close manifest = %+v, want cleared counts", m)
	}
	if _, err := r.frame(0); !errors.Is(err, ErrRecordingUnavailable) {
		t.Fatalf("post-close frame error = %v, want ErrRecordingUnavailable", err)
	}
	// A closed recorder must not accept new frames.
	r.storeFrame(st, screencastTestEvent(jpegTestBytes(50, 2), time.Now().UTC()))
	if m := r.manifest("br_rec_close"); m.FrameCount != 0 {
		t.Fatalf("closed recorder recorded a frame: %+v", m)
	}
}

// ---- real Chrome tests ----------------------------------------------------

const recordingTestPage = `<!doctype html>
<html><head><title>Recording Test</title></head>
<body style="background:#ffffff">
<h1 id="h">Record me</h1>
<button id="btn" onclick="document.getElementById('h').textContent='clicked'; document.body.style.background='#dbeafe'">Click me</button>
<input id="name" />
<button id="alert" onclick="alert('recording dialog')">Alert</button>
<div style="height:400px"></div>
</body></html>`

func requireRecordingChrome(t *testing.T) string {
	t.Helper()
	chrome := requireBrowserChrome(t)
	return chrome
}

func recordingTestConfig(t *testing.T, chrome string, rec *RecordingConfig) Config {
	t.Helper()
	cfg := browserTestConfig(t, chrome)
	cfg.Recording = rec
	return cfg
}

func waitForRecordingManifest(t *testing.T, sess *Session, timeout time.Duration, what string, cond func(RecordingManifest) bool) RecordingManifest {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last RecordingManifest
	for {
		last = sess.RecordingManifest()
		if cond(last) {
			return last
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; last manifest = %+v", what, last)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func countTabFrames(m RecordingManifest, tabID string) int {
	n := 0
	for _, f := range m.Frames {
		if f.TabID == tabID {
			n++
		}
	}
	return n
}

func nearestRecordingFrameByTime(frames []RecordingFrameInfo, at time.Time) (RecordingFrameInfo, bool) {
	best := -1
	var bestDiff time.Duration
	for i := range frames {
		d := frames[i].At.Sub(at)
		if d < 0 {
			d = -d
		}
		if best < 0 || d < bestDiff {
			best, bestDiff = i, d
		}
	}
	if best < 0 {
		return RecordingFrameInfo{}, false
	}
	return frames[best], true
}

func waitGoroutinesAtMost(t *testing.T, limit int, timeout time.Duration, what string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		n := runtime.NumGoroutine()
		if n <= limit {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("%s: %d goroutines remain, want <= %d\n%s", what, n, limit, buf)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestRecordingRealChromeCapturesNavigateClickType is the end-to-end capture
// test: a real headless Chrome session records JPEG frames for navigation,
// click and typing, exposes relative + absolute frame times and maps timeline
// event times to the nearest frame, and clears everything on Close.
func TestRecordingRealChromeCapturesNavigateClickType(t *testing.T) {
	chrome := requireRecordingChrome(t)
	pageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, recordingTestPage)
	}))
	defer pageSrv.Close()

	baselineGoroutines := runtime.NumGoroutine()
	recCfg := &RecordingConfig{MaxFrames: 120, MaxDuration: 2 * time.Minute, MaxBytes: 16 << 20, MaxFrameBytes: 2 << 20}
	mgr := NewManager(recordingTestConfig(t, chrome, recCfg))
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}

	initial := waitForRecordingManifest(t, sess, 10*time.Second, "the first recording frame", func(m RecordingManifest) bool {
		return m.FrameCount >= 1
	})
	if !initial.Available {
		t.Fatalf("initial manifest not available: %+v", initial)
	}
	if initial.Limits.MaxFrames != 120 || initial.Limits.MaxDurationMS != (2*time.Minute).Milliseconds() ||
		initial.Limits.MaxBytes != 16<<20 || initial.Limits.MaxFrameBytes != 2<<20 {
		t.Fatalf("manifest limits = %+v, want the configured values", initial.Limits)
	}

	start := time.Now().UTC()
	before := initial.FrameCount
	if !sess.RecordEvent(EventInput{Type: EventNavigate, Summary: "navigate to recording test page"}) {
		t.Fatal("RecordEvent(navigate) returned false")
	}
	if err := sess.Navigate(pageSrv.URL + "/"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	afterNav := waitForRecordingManifest(t, sess, 10*time.Second, "a frame after navigate", func(m RecordingManifest) bool {
		return m.FrameCount > before
	})

	navCount := afterNav.FrameCount
	if !sess.RecordEvent(EventInput{Type: EventClick, Summary: "click #btn"}) {
		t.Fatal("RecordEvent(click) returned false")
	}
	if err := sess.ClickSelector("#btn"); err != nil {
		t.Fatalf("ClickSelector: %v", err)
	}
	afterClick := waitForRecordingManifest(t, sess, 10*time.Second, "a frame after click", func(m RecordingManifest) bool {
		return m.FrameCount > navCount
	})

	clickCount := afterClick.FrameCount
	if !sess.RecordEvent(EventInput{Type: EventTypeText, Summary: "type into #name"}) {
		t.Fatal("RecordEvent(type) returned false")
	}
	if err := sess.TypeSelector("#name", "hello recording"); err != nil {
		t.Fatalf("TypeSelector: %v", err)
	}
	final := waitForRecordingManifest(t, sess, 12*time.Second, "a frame after typing", func(m RecordingManifest) bool {
		return m.FrameCount > clickCount
	})

	if final.FrameCount < 4 {
		t.Fatalf("frame count = %d, want at least 4 (initial + navigate + click + type)", final.FrameCount)
	}
	if final.FrameCount > 120 || final.Bytes > 16<<20 {
		t.Fatalf("recording exceeded its bounds: frames=%d bytes=%d", final.FrameCount, final.Bytes)
	}
	prevMS := int64(-1)
	prevAt := time.Time{}
	for i, f := range final.Frames {
		if i == 0 && f.TimeMS != 0 {
			t.Fatalf("first retained frame time_ms = %d, want 0 (relative to oldest retained)", f.TimeMS)
		}
		if f.TimeMS < prevMS {
			t.Fatalf("frame times not monotonic: %+v", final.Frames)
		}
		if !f.At.After(prevAt.Add(-time.Millisecond)) {
			t.Fatalf("frame absolute times not monotonic: %+v", final.Frames)
		}
		if f.At.Location() != time.UTC {
			t.Fatalf("frame at %v is not UTC", f.At)
		}
		if f.At.Before(start.Add(-5*time.Second)) || f.At.After(time.Now().Add(5*time.Second)) {
			t.Fatalf("frame at %v is not the current wall clock (start %v)", f.At, start)
		}
		if f.Bytes <= 0 || f.Bytes > 2<<20 || f.Index < 0 {
			t.Fatalf("frame metadata out of bounds: %+v", f)
		}
		prevMS, prevAt = f.TimeMS, f.At
	}
	if final.DurationMS != final.Frames[len(final.Frames)-1].TimeMS {
		t.Fatalf("duration_ms = %d, want last frame time %d", final.DurationMS, final.Frames[len(final.Frames)-1].TimeMS)
	}
	if final.Dropped != 0 {
		t.Fatalf("dropped = %d, want 0 under the 120-frame/default limits", final.Dropped)
	}

	// Every retained frame is a real JPEG and the recording is not just repeated
	// copies of the same blank page: navigate/click/type each change the image.
	seen := map[string]struct{}{}
	for _, f := range final.Frames {
		jpg, err := sess.RecordingFrame(f.Index)
		if err != nil {
			t.Fatalf("RecordingFrame(%d): %v", f.Index, err)
		}
		if !jpegFrameLooksValid(jpg) || len(jpg) != f.Bytes {
			t.Fatalf("frame %d is not the expected JPEG: len=%d meta=%d head=%x", f.Index, len(jpg), f.Bytes, jpg[:min(4, len(jpg))])
		}
		seen[string(jpg)] = struct{}{}
	}
	if len(seen) < 3 {
		t.Fatalf("only %d distinct frame images across navigate/click/type, want >= 3", len(seen))
	}

	// Timeline event timestamps map to the nearest frame by absolute time.
	events := sess.Events()
	if len(events) != 3 {
		t.Fatalf("events = %d, want 3 recorded action events", len(events))
	}
	for _, ev := range events {
		frame, ok := nearestRecordingFrameByTime(final.Frames, ev.Time)
		if !ok {
			t.Fatalf("no recording frame for event %s", ev.Type)
		}
		diff := frame.At.Sub(ev.Time)
		if diff < 0 {
			diff = -diff
		}
		if diff > 3*time.Second {
			t.Fatalf("event %s at %v maps to frame at %v (%s away), want <= 3s", ev.Type, ev.Time, frame.At, diff)
		}
	}

	// Close clears retained frames immediately, even for callers holding Session.
	peak := runtime.NumGoroutine()
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, ok := mgr.Get(sess.ID); ok {
		t.Fatal("closed session is still registered in the manager")
	}
	closed := sess.RecordingManifest()
	if closed.Available || closed.FrameCount != 0 || len(closed.Frames) != 0 {
		t.Fatalf("post-close manifest = %+v, want cleared/unavailable", closed)
	}
	if _, err := sess.RecordingFrame(final.Frames[0].Index); !errors.Is(err, ErrRecordingUnavailable) {
		t.Fatalf("post-close RecordingFrame error = %v, want ErrRecordingUnavailable", err)
	}
	// Our recorder goroutines and Chrome's per-session goroutines exit; allow a
	// little scheduler slack for Chrome's own helper goroutines.
	if peak > baselineGoroutines {
		waitGoroutinesAtMost(t, baselineGoroutines+8, 8*time.Second, "after recording session close")
	}
}

// TestRecordingRealChromeRingBounds verifies the real capture path stops at
// the configured frame cap and reports evictions instead of growing forever.
func TestRecordingRealChromeRingBounds(t *testing.T) {
	chrome := requireRecordingChrome(t)
	pageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, recordingTestPage)
	}))
	defer pageSrv.Close()

	mgr := NewManager(recordingTestConfig(t, chrome, &RecordingConfig{MaxFrames: 3, MaxDuration: 2 * time.Minute, MaxBytes: 8 << 20}))
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if err := sess.Navigate(pageSrv.URL + "/"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	waitForRecordingManifest(t, sess, 10*time.Second, "the first page frame", func(m RecordingManifest) bool {
		return m.FrameCount >= 1
	})

	// Trigger repeated visual changes until the 3-frame ring evicts at least one.
	var m RecordingManifest
	deadline := time.Now().Add(20 * time.Second)
	for i := 0; i < 40 && time.Now().Before(deadline); i++ {
		expr := fmt.Sprintf("document.body && (document.body.style.background='rgb(%d,%d,%d)', true)", (i*37)%255, (i*73)%255, (i*113)%255)
		var out any
		if err := sess.Evaluate(expr, &out); err != nil {
			t.Fatalf("Evaluate visual change %d: %v", i, err)
		}
		time.Sleep(120 * time.Millisecond)
		m = sess.RecordingManifest()
		if m.Dropped > 0 && m.FrameCount == 3 {
			break
		}
	}
	if m.FrameCount != 3 {
		t.Fatalf("frame_count = %d, want the 3-frame ring cap; manifest = %+v", m.FrameCount, m)
	}
	if m.Dropped == 0 {
		t.Fatalf("dropped = 0, want evicted-frame count after exceeding the ring cap: %+v", m)
	}
	if m.Limits.MaxFrames != 3 {
		t.Fatalf("limits.max_frames = %d, want 3", m.Limits.MaxFrames)
	}
	last := m.Frames[len(m.Frames)-1]
	if last.TimeMS != m.DurationMS {
		t.Fatalf("duration_ms = %d, want last frame time %d", m.DurationMS, last.TimeMS)
	}
	if m.Frames[0].Index < 1 {
		t.Fatalf("first retained index = %d, want an evicted prefix (dropped=%d)", m.Frames[0].Index, m.Dropped)
	}
	// The evicted frame index is gone from the bounded ring.
	evicted := m.Frames[0].Index - 1
	if _, err := sess.RecordingFrame(evicted); !errors.Is(err, ErrRecordingFrameNotFound) {
		t.Fatalf("RecordingFrame(evicted %d) error = %v, want ErrRecordingFrameNotFound", evicted, err)
	}
	// The newest indexes are retained and return valid JPEGs.
	for _, f := range m.Frames {
		jpg, err := sess.RecordingFrame(f.Index)
		if err != nil || !jpegFrameLooksValid(jpg) {
			t.Fatalf("retained frame %d: len=%d err=%v", f.Index, len(jpg), err)
		}
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestRecordingRealChromeTabsAndConcurrentTeardown exercises recording across
// tab switches/close, concurrent actions and Session.Close with the race
// detector, and checks recorder goroutines finish.
func TestRecordingRealChromeTabsAndConcurrentTeardown(t *testing.T) {
	chrome := requireRecordingChrome(t)
	pageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/second" {
			_, _ = io.WriteString(w, `<!doctype html><html><head><title>Second Tab</title></head><body><h1 id="h">Second</h1><button id="btn" onclick="document.getElementById('h').textContent='two'">Two</button></body></html>`)
			return
		}
		_, _ = io.WriteString(w, recordingTestPage)
	}))
	defer pageSrv.Close()

	baselineGoroutines := runtime.NumGoroutine()
	mgr := NewManager(recordingTestConfig(t, chrome, &RecordingConfig{MaxFrames: 120, MaxDuration: 2 * time.Minute, MaxBytes: 16 << 20}))
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if err := sess.Navigate(pageSrv.URL + "/"); err != nil {
		t.Fatalf("Navigate tab-1: %v", err)
	}
	waitForRecordingManifest(t, sess, 10*time.Second, "a tab-1 frame", func(m RecordingManifest) bool {
		return countTabFrames(m, "tab-1") >= 1
	})

	two, err := sess.NewTab(pageSrv.URL + "/second")
	if err != nil {
		t.Fatalf("NewTab: %v", err)
	}
	if two.ID != "tab-2" {
		t.Fatalf("new tab id = %q, want tab-2", two.ID)
	}
	waitForRecordingManifest(t, sess, 10*time.Second, "a tab-2 frame after NewTab", func(m RecordingManifest) bool {
		return countTabFrames(m, "tab-2") >= 1
	})

	if err := sess.SwitchTab("tab-1"); err != nil {
		t.Fatalf("SwitchTab(tab-1): %v", err)
	}
	m := sess.RecordingManifest()
	beforeOne := countTabFrames(m, "tab-1")
	waitForRecordingManifest(t, sess, 10*time.Second, "a fresh tab-1 frame after SwitchTab", func(m RecordingManifest) bool {
		return countTabFrames(m, "tab-1") > beforeOne
	})

	// Switch back to tab-2 and close the ACTIVE tab: recording must move to the
	// surviving tab-1 (stopping tab-2's stream before its target closes).
	if err := sess.SwitchTab("tab-2"); err != nil {
		t.Fatalf("SwitchTab(tab-2): %v", err)
	}
	m = sess.RecordingManifest()
	beforeTwo := countTabFrames(m, "tab-2")
	waitForRecordingManifest(t, sess, 10*time.Second, "a fresh tab-2 frame after SwitchTab", func(m RecordingManifest) bool {
		return countTabFrames(m, "tab-2") > beforeTwo
	})
	if err := sess.CloseTab("tab-2"); err != nil {
		t.Fatalf("CloseTab(tab-2): %v", err)
	}
	if got := sess.ActiveTabID(); got != "tab-1" {
		t.Fatalf("active tab after close = %q, want tab-1", got)
	}
	m = sess.RecordingManifest()
	beforeOne = countTabFrames(m, "tab-1")
	var out any
	if err := sess.Evaluate("document.body.style.background='#fef3c7'", &out); err != nil {
		t.Fatalf("Evaluate after CloseTab: %v", err)
	}
	waitForRecordingManifest(t, sess, 10*time.Second, "a tab-1 frame after closing the active tab", func(m RecordingManifest) bool {
		return countTabFrames(m, "tab-1") > beforeOne
	})
	m = sess.RecordingManifest()
	if countTabFrames(m, "tab-2") == 0 {
		t.Fatalf("tab-2 frames were lost when its target closed: %+v", m.Frames)
	}

	// Concurrent actions, tab switches and teardown must not race, block Close
	// indefinitely or leave recorder goroutines behind.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 12; i++ {
			var v any
			_ = sess.Evaluate(fmt.Sprintf("document.body && (document.body.style.opacity='%d', true)", 50+i), &v)
			_ = sess.Tabs()
			time.Sleep(15 * time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 8; i++ {
			_ = sess.SwitchTab("tab-1")
			time.Sleep(10 * time.Millisecond)
		}
	}()
	time.Sleep(80 * time.Millisecond)
	closeStart := time.Now()
	if err := sess.Close(); err != nil {
		t.Fatalf("Close during concurrent actions: %v", err)
	}
	if d := time.Since(closeStart); d > 10*time.Second {
		t.Fatalf("Close took %s during concurrent actions, want bounded teardown", d)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("concurrent action goroutines did not finish after Close")
	}
	closed := sess.RecordingManifest()
	if closed.Available || closed.FrameCount != 0 || len(closed.Frames) != 0 {
		t.Fatalf("post-close manifest = %+v, want cleared/unavailable", closed)
	}
	waitGoroutinesAtMost(t, baselineGoroutines+8, 8*time.Second, "after concurrent teardown")
}

// TestRecordingRealChromeDialogDoesNotStall makes sure an auto-dismissed JS
// dialog does not deadlock the screencast ack/recording pipeline.
func TestRecordingRealChromeDialogDoesNotStall(t *testing.T) {
	chrome := requireRecordingChrome(t)
	pageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, recordingTestPage)
	}))
	defer pageSrv.Close()

	mgr := NewManager(recordingTestConfig(t, chrome, &RecordingConfig{MaxFrames: 80, MaxDuration: 2 * time.Minute, MaxBytes: 16 << 20}))
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if err := sess.Navigate(pageSrv.URL + "/"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	beforeDialog := waitForRecordingManifest(t, sess, 10*time.Second, "a frame before the dialog", func(m RecordingManifest) bool {
		return m.FrameCount >= 1
	})

	// Auto-dismiss is on by default: the click triggers alert() and the dialog
	// is dismissed on its own goroutine.
	if err := sess.ClickSelector("#alert"); err != nil {
		t.Fatalf("ClickSelector(#alert): %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	// Recording must keep working after the dialog: a click that visibly changes
	// the page still produces a new frame.
	if err := sess.ClickSelector("#btn"); err != nil {
		t.Fatalf("ClickSelector(#btn) after dialog: %v", err)
	}
	after := waitForRecordingManifest(t, sess, 12*time.Second, "a frame after the dialog + click", func(m RecordingManifest) bool {
		return m.FrameCount > beforeDialog.FrameCount
	})
	if after.FrameCount == 0 {
		t.Fatalf("no frames after dialog: %+v", after)
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestRecordingEnvDisableRealChrome checks the environment kill switch end to
// end: no screencast starts and manifest/frame report unavailable.
func TestRecordingEnvDisableRealChrome(t *testing.T) {
	chrome := requireRecordingChrome(t)
	t.Setenv(RecordingEnv, "0")
	mgr := NewManager(browserTestConfig(t, chrome))
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if err := sess.Navigate("about:blank"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	time.Sleep(600 * time.Millisecond)
	m := sess.RecordingManifest()
	if m.Available || m.FrameCount != 0 || len(m.Frames) != 0 {
		t.Fatalf("manifest with recording disabled = %+v, want unavailable/empty", m)
	}
	if !strings.Contains(m.Reason, "disabled") {
		t.Fatalf("disabled reason = %q", m.Reason)
	}
	if _, err := sess.RecordingFrame(0); !errors.Is(err, ErrRecordingUnavailable) {
		t.Fatalf("RecordingFrame with disabled recording = %v, want ErrRecordingUnavailable", err)
	}
	// Recording disabled must not break the live screenshot path.
	shot, err := sess.Screenshot(false)
	if err != nil || len(shot) == 0 {
		t.Fatalf("Screenshot with recording disabled: len=%d err=%v", len(shot), err)
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
