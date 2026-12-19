package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
)

func browserBearer(tok string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + tok}
}

func decodeBrowserSessions(t *testing.T, body string) []browserSessionView {
	t.Helper()
	var payload struct {
		Sessions []browserSessionView `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("decode sessions payload %q: %v", body, err)
	}
	if payload.Sessions == nil {
		t.Fatalf("sessions must be a JSON array, got %q", body)
	}
	return payload.Sessions
}

func TestBrowserEndpointsRequireAuthAndReturn503WhenUnconfigured(t *testing.T) {
	srv, _, client, tok := newHardeningServer(t, nil)
	base := srv.URL()
	bearer := browserBearer(tok)

	// Auth is enforced before any browser lookup, including when Browser is nil.
	for _, path := range []string{"/api/v1/browser/sessions", "/api/v1/browser/sessions/br_missing/frame"} {
		resp, body := doJSON(t, client, http.MethodGet, base+path, "", nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s = %d (%s), want 401", path, resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("unauthenticated GET %s content-type = %q, want JSON", path, ct)
		}
	}

	// Without a wired browser manager both endpoints return a clean JSON 503.
	for _, path := range []string{"/api/v1/browser/sessions", "/api/v1/browser/sessions/br_missing/frame"} {
		resp, body := doJSON(t, client, http.MethodGet, base+path, "", bearer)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("GET %s with nil browser manager = %d (%s), want 503", path, resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("GET %s content-type = %q, want JSON", path, ct)
		}
		var payload struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal([]byte(body), &payload); err != nil || payload.Error == "" {
			t.Fatalf("GET %s body = %q, want a JSON error message", path, body)
		}
	}

	// These routes are strictly GET-only.
	for _, path := range []string{"/api/v1/browser/sessions", "/api/v1/browser/sessions/br_missing/frame"} {
		resp, body := doJSON(t, client, http.MethodPost, base+path, "{}", map[string]string{
			"Authorization": "Bearer " + tok,
			"Content-Type":  "application/json",
		})
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s = %d (%s), want 405", path, resp.StatusCode, body)
		}
		if allow := resp.Header.Get("Allow"); allow != http.MethodGet {
			t.Fatalf("POST %s Allow = %q, want GET", path, allow)
		}
	}
}

func TestBrowserEndpointsWithEmptyManagerListAndUnknownSession(t *testing.T) {
	mgr := browser.NewManager(browser.Config{})
	srv, _, client, tok := newHardeningServer(t, func(cfg *Config) { cfg.Browser = mgr })
	base := srv.URL()
	bearer := browserBearer(tok)

	// A configured but empty manager lists no sessions (JSON [] not null) and
	// ignores target-like query strings.
	for _, path := range []string{
		"/api/v1/browser/sessions",
		"/api/v1/browser/sessions?url=file:///etc/passwd",
		"/api/v1/browser/sessions?target=http://evil.example/",
	} {
		resp, body := doJSON(t, client, http.MethodGet, base+path, "", bearer)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d (%s), want 200", path, resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("GET %s content-type = %q, want JSON", path, ct)
		}
		if got := decodeBrowserSessions(t, body); len(got) != 0 {
			t.Fatalf("GET %s sessions = %+v, want empty", path, got)
		}
	}

	// Unknown ids and any route other than the exact .../{id}/frame shape are
	// JSON 404s; they never redirect and never return image bytes.
	for _, path := range []string{
		"/api/v1/browser/sessions/br_does_not_exist/frame",
		"/api/v1/browser/sessions/br_does_not_exist/frame?url=file:///etc/passwd",
		"/api/v1/browser/sessions/br_does_not_exist",
		"/api/v1/browser/sessions/br_does_not_exist/other",
		"/api/v1/browser/sessions/br_does_not_exist/frame/extra",
		"/api/v1/browser/sessions/%20/frame",
		"/api/v1/browser/sessions/br..x/frame",
		"/api/v1/browser/sessions/",
	} {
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
	}
}

func TestBrowserSessionViewsSortAndShape(t *testing.T) {
	views := browserSessionViews([]*browser.Session{
		nil,
		{ID: "br_2"},
		{ID: "br_1"},
	})
	raw, err := json.Marshal(map[string]any{"sessions": views})
	if err != nil {
		t.Fatalf("marshal views: %v", err)
	}
	want := `{"sessions":[{"id":"br_1","url":"","title":""},{"id":"br_2","url":"","title":""}]}`
	if string(raw) != want {
		t.Fatalf("sessions payload = %s, want %s", raw, want)
	}
	if got := browserSessionViews(nil); len(got) != 0 {
		t.Fatalf("nil sessions = %+v, want empty", got)
	}
}

func TestBrowserLiveViewFrameEndpoint(t *testing.T) {
	chrome := browser.FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not installed; skipping browser live view test")
	}

	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><html><head><title>Live View OK</title></head><body><h1>PwnTerm live view</h1></body></html>`)
	}))
	defer page.Close()

	mgr := browser.NewManager(browser.Config{
		ChromePath:  chrome,
		Headless:    true,
		UserDataDir: filepath.Join(t.TempDir(), "chrome-profile"),
		Timeout:     60 * time.Second,
	})
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("launch browser: %v", err)
	}
	if err := sess.Navigate(page.URL + "/"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if _, err := sess.Snapshot(); err != nil {
		t.Fatalf("snapshot: %v", err)
	}

	srv, _, client, tok := newHardeningServer(t, func(cfg *Config) { cfg.Browser = mgr })
	base := srv.URL()
	bearer := browserBearer(tok)

	resp, body := doJSON(t, client, http.MethodGet, base+"/api/v1/browser/sessions", "", bearer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET sessions = %d (%s), want 200", resp.StatusCode, body)
	}
	sessions := decodeBrowserSessions(t, body)
	if len(sessions) != 1 {
		t.Fatalf("sessions = %+v, want exactly the live session", sessions)
	}
	got := sessions[0]
	if got.ID != sess.ID || got.URL != page.URL+"/" || got.Title != "Live View OK" {
		t.Fatalf("session view = %+v, want id=%q url=%q title=%q", got, sess.ID, page.URL+"/", "Live View OK")
	}

	// The frame route accepts only the session id; a URL query must not change
	// the captured target.
	framePath := "/api/v1/browser/sessions/" + sess.ID + "/frame"
	frameResp, frameBody := doJSON(t, client, http.MethodGet, base+framePath+"?url=http://evil.example/", "", bearer)
	if frameResp.StatusCode != http.StatusOK {
		t.Fatalf("GET frame = %d (%s), want 200", frameResp.StatusCode, frameBody)
	}
	if ct := frameResp.Header.Get("Content-Type"); ct != "image/png" {
		t.Fatalf("frame content-type = %q, want image/png", ct)
	}
	if cc := frameResp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("frame Cache-Control = %q, want no-store", cc)
	}
	frame := []byte(frameBody)
	if !bytes.HasPrefix(frame, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		t.Fatalf("frame is not a PNG: % x", frame[:min(16, len(frame))])
	}
	if len(frame) < 100 {
		t.Fatalf("frame PNG length = %d, want a real viewport capture", len(frame))
	}

	// The live frame is still auth-guarded.
	unauth, _ := doJSON(t, client, http.MethodGet, base+framePath, "", nil)
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET frame = %d, want 401", unauth.StatusCode)
	}

	// Closing the session removes it from the list and turns its frame into 404.
	if err := sess.Close(); err != nil {
		t.Fatalf("close session: %v", err)
	}
	resp, body = doJSON(t, client, http.MethodGet, base+"/api/v1/browser/sessions", "", bearer)
	if resp.StatusCode != http.StatusOK || len(decodeBrowserSessions(t, body)) != 0 {
		t.Fatalf("sessions after close = %d (%s), want empty 200", resp.StatusCode, body)
	}
	closedResp, closedBody := doJSON(t, client, http.MethodGet, base+framePath, "", bearer)
	if closedResp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET frame after close = %d (%s), want 404", closedResp.StatusCode, closedBody)
	}
}
