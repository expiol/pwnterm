package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
)

func waitDaemonRecording(t *testing.T, sess *browser.Session, timeout time.Duration, what string, cond func(browser.RecordingManifest) bool) browser.RecordingManifest {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last browser.RecordingManifest
	for {
		last = sess.RecordingManifest()
		if cond(last) {
			return last
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; manifest = %+v", what, last)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestBrowserRecordingEndpointsAuthAndGuards covers the recording routes
// without Chrome: auth before lookup, clean 503 when no engine is wired, JSON
// 404/405 shapes and the shared Origin/JSON edge guards.
func TestBrowserRecordingEndpointsAuthAndGuards(t *testing.T) {
	// Unconfigured server: auth is enforced first, then a clean JSON 503.
	srv, _, client, tok := newHardeningServer(t, nil)
	base := srv.URL()
	bearer := browserBearer(tok)
	recordingPaths := []string{
		"/api/v1/browser/sessions/br_missing/recording",
		"/api/v1/browser/sessions/br_missing/recording/0",
	}
	for _, path := range recordingPaths {
		resp, body := doJSON(t, client, http.MethodGet, base+path, "", nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s = %d (%s), want 401", path, resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("unauthenticated GET %s content-type = %q, want JSON", path, ct)
		}
	}
	for _, path := range recordingPaths {
		resp, body := doJSON(t, client, http.MethodGet, base+path, "", bearer)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("GET %s with nil browser manager = %d (%s), want 503", path, resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("GET %s content-type = %q, want JSON", path, ct)
		}
	}

	// Wired but empty manager: unknown ids and bad indexes are JSON 404s; no
	// image bytes, no redirect, no path interpretation.
	mgr := browser.NewManager(browser.Config{})
	srv, _, client, tok = newHardeningServer(t, func(cfg *Config) { cfg.Browser = mgr })
	base = srv.URL()
	bearer = browserBearer(tok)
	jsonAuth := browserJSONAuth(tok)
	notFoundPaths := []string{
		"/api/v1/browser/sessions/br_missing/recording",
		"/api/v1/browser/sessions/br_missing/recording/0",
		"/api/v1/browser/sessions/br_missing/recording/-1",
		"/api/v1/browser/sessions/br_missing/recording/1.5",
		"/api/v1/browser/sessions/br_missing/recording/abc",
		"/api/v1/browser/sessions/br_missing/recording/",
		"/api/v1/browser/sessions/br_missing/recording/0/extra",
		"/api/v1/browser/sessions/br_missing/recording/../frame",
		"/api/v1/browser/sessions/br_missing/recording/99999999999999999999",
		"/api/v1/browser/sessions/br..x/recording",
		"/api/v1/browser/sessions/%20/recording",
	}
	for _, path := range notFoundPaths {
		resp, body := doJSON(t, client, http.MethodGet, base+path, "", bearer)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s = %d (%s), want 404", path, resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("GET %s content-type = %q, want JSON", path, ct)
		}
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "image/") {
			t.Fatalf("GET %s must not return image bytes", path)
		}
		if loc := resp.Header.Get("Location"); loc != "" {
			t.Fatalf("GET %s Location = %q, want no redirect", path, loc)
		}
		if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
			t.Fatalf("GET %s Cache-Control = %q, want no-store", path, cc)
		}
	}

	// Recording routes are GET-only; the manifest and frame route return 405
	// with an Allow header (and no-store) for state-changing methods.
	for _, path := range []string{
		"/api/v1/browser/sessions/br_missing/recording",
		"/api/v1/browser/sessions/br_missing/recording/0",
	} {
		for _, method := range []string{http.MethodPost, http.MethodDelete, http.MethodPut} {
			resp, body := doJSON(t, client, method, base+path, "{}", jsonAuth)
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s = %d (%s), want 405", method, path, resp.StatusCode, body)
			}
			if allow := resp.Header.Get("Allow"); allow != http.MethodGet {
				t.Fatalf("%s %s Allow = %q, want GET", method, path, allow)
			}
			if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
				t.Fatalf("%s %s Cache-Control = %q, want no-store", method, path, cc)
			}
		}
	}

	// The state-changing JSON edge guard runs before the handler, so a
	// non-JSON POST is rejected by the shared guard even though the recording
	// route itself is GET-only. Bearer auth bypasses Origin/CSRF by design.
	recPath := base + "/api/v1/browser/sessions/br_missing/recording"
	textPlain := map[string]string{"Authorization": "Bearer " + tok, "Content-Type": "text/plain"}
	resp, body := doJSON(t, client, http.MethodPost, recPath, "{}", textPlain)
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("non-JSON POST recording = %d (%s), want 415", resp.StatusCode, body)
	}

	// Cookie-authenticated browser CSRF: a cross-site Origin or cross-site
	// fetch is rejected before the GET-only route can answer 405.
	loginResp, loginBody := doJSON(t, client, http.MethodPost, base+"/api/v1/auth/login", `{"token":"`+tok+`"}`, map[string]string{"Content-Type": "application/json"})
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login for CSRF test = %d (%s), want 200", loginResp.StatusCode, loginBody)
	}
	evilOrigin := map[string]string{"Content-Type": "application/json", "Origin": "https://evil.example"}
	resp, body = doJSON(t, client, http.MethodPost, recPath, "{}", evilOrigin)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cookie POST recording with evil Origin = %d (%s), want 403", resp.StatusCode, body)
	}
	resp, body = doJSON(t, client, http.MethodPost, recPath, "{}", map[string]string{"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cookie cross-site POST recording = %d (%s), want 403", resp.StatusCode, body)
	}
}

// TestBrowserRemoteSessionRecordingUnavailable checks that remote Fleet
// sessions report an honest no-recording manifest and never proxy frames.
func TestBrowserRemoteSessionRecordingUnavailable(t *testing.T) {
	mgr := browser.NewManager(browser.Config{})
	registerRemoteWebTestSession(t, mgr, "br_remote_rec_1", "task-1", "worker-a", "relay-a")
	srv, _, client, tok := newHardeningServer(t, func(cfg *Config) { cfg.Browser = mgr })
	base := srv.URL()
	bearer := browserBearer(tok)
	manifestPath := base + "/api/v1/browser/sessions/br_remote_rec_1/recording"

	// Auth still applies before the remote lookup.
	resp, _ := doJSON(t, client, http.MethodGet, manifestPath, "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated remote recording manifest = %d, want 401", resp.StatusCode)
	}
	resp, body := doJSON(t, client, http.MethodGet, manifestPath, "", bearer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("remote recording manifest = %d (%s), want 200", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("remote manifest content-type = %q, want JSON", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("remote manifest Cache-Control = %q, want no-store", cc)
	}
	var manifest browser.RecordingManifest
	if err := json.Unmarshal([]byte(body), &manifest); err != nil {
		t.Fatalf("decode remote manifest: %v (%s)", err, body)
	}
	if manifest.Available || !manifest.Remote {
		t.Fatalf("remote manifest = %+v, want available=false remote=true", manifest)
	}
	if !strings.Contains(strings.ToLower(manifest.Reason), "remote") {
		t.Fatalf("remote manifest reason = %q, want it to mention remote sessions", manifest.Reason)
	}
	if manifest.FrameCount != 0 || manifest.Frames == nil || len(manifest.Frames) != 0 || manifest.Dropped != 0 {
		t.Fatalf("remote manifest frames = %+v, want empty array and no counts", manifest)
	}
	if manifest.SessionID != "br_remote_rec_1" {
		t.Fatalf("remote manifest session id = %q, want br_remote_rec_1", manifest.SessionID)
	}
	if manifest.Limits.MaxFrames != browser.MaxRecordingFrames || manifest.Limits.MaxDurationMS != browser.MaxRecordingDuration.Milliseconds() ||
		manifest.Limits.MaxBytes != browser.MaxRecordingBytes {
		t.Fatalf("remote manifest limits = %+v, want default limits for the UI", manifest.Limits)
	}

	// Remote frame requests are clean JSON 404s: no image bytes, no proxy to
	// the drone, no-store and no path inputs.
	for _, suffix := range []string{"/0", "/123", "/-1", "/abc"} {
		path := manifestPath + suffix
		resp, body := doJSON(t, client, http.MethodGet, path, "", bearer)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("remote GET %s = %d (%s), want 404", suffix, resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("remote GET %s content-type = %q, want JSON", suffix, ct)
		}
		if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
			t.Fatalf("remote GET %s Cache-Control = %q, want no-store", suffix, cc)
		}
	}
}

// TestBrowserRecordingLocalSessionEndpoints is the real-Chrome endpoint test:
// manifest shape, image/jpeg bytes, no-store/nosniff, auth and bounded
// indexes, plus cleanup when the session closes.
func TestBrowserRecordingLocalSessionEndpoints(t *testing.T) {
	chrome := browser.FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not installed; skipping browser recording endpoint test")
	}
	pageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><html><head><title>Recording API</title></head><body><h1 id="h">Recording API</h1><button id="btn" onclick="document.getElementById('h').textContent='clicked'; document.body.style.background='#dbeafe'">Go</button></body></html>`)
	}))
	defer pageSrv.Close()

	mgr := browser.NewManager(browser.Config{
		ChromePath:  chrome,
		Headless:    true,
		UserDataDir: filepath.Join(t.TempDir(), "chrome-profile"),
		Timeout:     60 * time.Second,
		Recording:   &browser.RecordingConfig{MaxFrames: 60, MaxDuration: 2 * time.Minute, MaxBytes: 8 << 20},
	})
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("launch browser: %v", err)
	}
	if err := sess.Navigate(pageSrv.URL + "/"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	waitDaemonRecording(t, sess, 10*time.Second, "the first page frame", func(m browser.RecordingManifest) bool {
		return m.FrameCount >= 1
	})
	if err := sess.ClickSelector("#btn"); err != nil {
		t.Fatalf("click: %v", err)
	}
	waitDaemonRecording(t, sess, 10*time.Second, "a frame after the click", func(m browser.RecordingManifest) bool {
		return m.FrameCount >= 2
	})

	srv, _, client, tok := newHardeningServer(t, func(cfg *Config) { cfg.Browser = mgr })
	base := srv.URL()
	bearer := browserBearer(tok)
	manifestPath := base + "/api/v1/browser/sessions/" + sess.ID + "/recording"

	// Auth is enforced before the recording lookup.
	for _, path := range []string{manifestPath, manifestPath + "/0"} {
		resp, _ := doJSON(t, client, http.MethodGet, path, "", nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s = %d, want 401", path, resp.StatusCode)
		}
	}

	// Manifest: JSON, no-store, bounded shape with relative + absolute times.
	resp, body := doJSON(t, client, http.MethodGet, manifestPath+"?path=/etc/passwd&url=file:///etc/hosts", "", bearer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET recording manifest = %d (%s), want 200", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("manifest content-type = %q, want JSON", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("manifest Cache-Control = %q, want no-store", cc)
	}
	var got browser.RecordingManifest
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("decode recording manifest: %v (%s)", err, body)
	}
	if !got.Available || got.Remote || got.SessionID != sess.ID {
		t.Fatalf("manifest = %+v, want available local session %q", got, sess.ID)
	}
	if got.FrameCount != len(got.Frames) || got.FrameCount < 2 || got.FrameCount > 60 {
		t.Fatalf("manifest frame_count = %d (len %d), want 2..60", got.FrameCount, len(got.Frames))
	}
	if got.Limits.MaxFrames != 60 || got.Limits.MaxDurationMS != (2*time.Minute).Milliseconds() || got.Limits.MaxBytes != 8<<20 {
		t.Fatalf("manifest limits = %+v, want configured bounds", got.Limits)
	}
	if got.DurationMS != got.Frames[len(got.Frames)-1].TimeMS {
		t.Fatalf("duration_ms = %d, want last frame time_ms %d", got.DurationMS, got.Frames[len(got.Frames)-1].TimeMS)
	}
	prevMS := int64(-1)
	for i, f := range got.Frames {
		if i == 0 && f.TimeMS != 0 {
			t.Fatalf("first frame time_ms = %d, want 0", f.TimeMS)
		}
		if f.TimeMS < prevMS || f.TimeMS < 0 {
			t.Fatalf("frames not ordered by relative time: %+v", got.Frames)
		}
		if f.At.IsZero() || f.At.Location() != time.UTC {
			t.Fatalf("frame at = %v, want UTC absolute time", f.At)
		}
		if time.Since(f.At) > 5*time.Minute || f.At.After(time.Now().Add(5*time.Second)) {
			t.Fatalf("frame at = %v, want a current wall-clock timestamp", f.At)
		}
		prevMS = f.TimeMS
	}

	// Frame endpoint: exact JPEG bytes with image/jpeg, no-store, nosniff,
	// Content-Length and no path interpretation. Query strings are ignored.
	first := got.Frames[0]
	stored, err := sess.RecordingFrame(first.Index)
	if err != nil {
		t.Fatalf("RecordingFrame(%d): %v", first.Index, err)
	}
	framePath := manifestPath + "/" + itoa(first.Index)
	frameResp, frameBody := doJSON(t, client, http.MethodGet, framePath+"?path=/etc/passwd&file=../../secret", "", bearer)
	if frameResp.StatusCode != http.StatusOK {
		t.Fatalf("GET recording frame = %d, want 200", frameResp.StatusCode)
	}
	if ct := frameResp.Header.Get("Content-Type"); ct != "image/jpeg" {
		t.Fatalf("frame content-type = %q, want image/jpeg", ct)
	}
	if cc := frameResp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("frame Cache-Control = %q, want no-store", cc)
	}
	if xcto := frameResp.Header.Get("X-Content-Type-Options"); xcto != "nosniff" {
		t.Fatalf("frame X-Content-Type-Options = %q, want nosniff", xcto)
	}
	if cl := frameResp.Header.Get("Content-Length"); cl == "" || cl != itoa(len(frameBody)) {
		t.Fatalf("frame Content-Length = %q, want %d", cl, len(frameBody))
	}
	frameBytes := []byte(frameBody)
	if !bytes.HasPrefix(frameBytes, []byte{0xff, 0xd8, 0xff}) {
		t.Fatalf("frame is not a JPEG: % x", frameBytes[:min(8, len(frameBytes))])
	}
	if !bytes.Equal(frameBytes, stored) {
		t.Fatalf("served frame differs from the in-memory recording frame (served %d, stored %d bytes)", len(frameBytes), len(stored))
	}
	// Every retained frame is individually addressable by its stable index.
	last := got.Frames[len(got.Frames)-1]
	lastResp, lastBody := doJSON(t, client, http.MethodGet, manifestPath+"/"+itoa(last.Index), "", bearer)
	if lastResp.StatusCode != http.StatusOK || lastResp.Header.Get("Content-Type") != "image/jpeg" || !bytes.HasPrefix([]byte(lastBody), []byte{0xff, 0xd8, 0xff}) {
		t.Fatalf("last frame GET = %d %q len=%d", lastResp.StatusCode, lastResp.Header.Get("Content-Type"), len(lastBody))
	}

	// Bounded indexes: unknown, oversized, negative, decimal, non-numeric and
	// extra path segments are JSON 404s, never image bytes or redirects.
	for _, suffix := range []string{
		"/" + itoa(last.Index+1),
		"/999999999",
		"/-1",
		"/1.5",
		"/abc",
		"/",
		"/0/extra",
		"/99999999999999999999",
	} {
		resp, body := doJSON(t, client, http.MethodGet, manifestPath+suffix, "", bearer)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET recording%s = %d (%s), want 404", suffix, resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("GET recording%s content-type = %q, want JSON", suffix, ct)
		}
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "image/") {
			t.Fatalf("GET recording%s must not return image bytes", suffix)
		}
		if loc := resp.Header.Get("Location"); loc != "" {
			t.Fatalf("GET recording%s Location = %q, want no redirect", suffix, loc)
		}
		if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
			t.Fatalf("GET recording%s Cache-Control = %q, want no-store", suffix, cc)
		}
	}

	// Unknown session ids are clean JSON 404s for both routes.
	for _, path := range []string{
		base + "/api/v1/browser/sessions/br_missing/recording",
		base + "/api/v1/browser/sessions/br_missing/recording/0",
	} {
		resp, body := doJSON(t, client, http.MethodGet, path, "", bearer)
		if resp.StatusCode != http.StatusNotFound || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
			t.Fatalf("GET unknown session %s = %d (%q %s), want JSON 404", path, resp.StatusCode, resp.Header.Get("Content-Type"), body)
		}
	}

	// Closing the session clears the recording and turns both endpoints into
	// 404s (the manager forgets the session; no frame bytes are served).
	if err := sess.Close(); err != nil {
		t.Fatalf("close session: %v", err)
	}
	if m := sess.RecordingManifest(); m.Available || m.FrameCount != 0 || len(m.Frames) != 0 {
		t.Fatalf("post-close manifest = %+v, want cleared/unavailable", m)
	}
	for _, path := range []string{manifestPath, framePath} {
		resp, body := doJSON(t, client, http.MethodGet, path, "", bearer)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s after close = %d (%s), want 404", path, resp.StatusCode, body)
		}
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "image/") {
			t.Fatalf("GET %s after close returned image bytes", path)
		}
	}
}

// TestBrowserRecordingDisabledSessionManifest checks the daemon-level
// no-recording state for a local session where recording is disabled: the
// manifest is an honest available=false JSON document and frame lookups are
// JSON 404s (no image bytes).
func TestBrowserRecordingDisabledSessionManifest(t *testing.T) {
	chrome := browser.FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not installed; skipping disabled-recording endpoint test")
	}
	mgr := browser.NewManager(browser.Config{
		ChromePath:  chrome,
		Headless:    true,
		UserDataDir: filepath.Join(t.TempDir(), "chrome-profile"),
		Timeout:     60 * time.Second,
		Recording:   &browser.RecordingConfig{Disabled: true},
	})
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("launch browser: %v", err)
	}
	time.Sleep(500 * time.Millisecond)

	srv, _, client, tok := newHardeningServer(t, func(cfg *Config) { cfg.Browser = mgr })
	base := srv.URL()
	bearer := browserBearer(tok)
	manifestPath := base + "/api/v1/browser/sessions/" + sess.ID + "/recording"

	resp, body := doJSON(t, client, http.MethodGet, manifestPath, "", bearer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disabled recording manifest = %d (%s), want 200", resp.StatusCode, body)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("disabled manifest Cache-Control = %q, want no-store", cc)
	}
	var manifest browser.RecordingManifest
	if err := json.Unmarshal([]byte(body), &manifest); err != nil {
		t.Fatalf("decode disabled manifest: %v (%s)", err, body)
	}
	if manifest.Available || manifest.FrameCount != 0 || len(manifest.Frames) != 0 || manifest.Dropped != 0 {
		t.Fatalf("disabled manifest = %+v, want unavailable/empty", manifest)
	}
	if !strings.Contains(manifest.Reason, "disabled") {
		t.Fatalf("disabled manifest reason = %q, want it to mention disabled", manifest.Reason)
	}
	if !strings.Contains(body, `"frames":[]`) {
		t.Fatalf("disabled manifest JSON = %s, want an empty frames array", body)
	}
	resp, body = doJSON(t, client, http.MethodGet, manifestPath+"/0", "", bearer)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("frame GET with recording disabled = %d (%s), want 404", resp.StatusCode, body)
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "image/") {
		t.Fatalf("frame GET with recording disabled returned image bytes")
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func itoa(n int) string {
	return strconv.Itoa(n)
}
