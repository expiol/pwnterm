package browser

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/platform"
)

const browserTestPage = `<!doctype html>
<html><head><title>Browser Engine OK</title></head>
<body>
<h1>Hello PwnTerm</h1>
<p id="status">waiting</p>
<button id="btn" onclick="document.getElementById('status').textContent='clicked'">Click me</button>
<input id="name" />
</body></html>`

func browserTestConfig(t *testing.T, chrome string) Config {
	t.Helper()
	return Config{
		ChromePath:  chrome,
		Headless:    true,
		UserDataDir: filepath.Join(t.TempDir(), "chrome-profile"),
		Timeout:     60 * time.Second,
	}
}

func requireBrowserChrome(t *testing.T) string {
	t.Helper()
	chrome := FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not installed; skipping browser engine test")
	}
	return chrome
}

func TestSessionNavigateSnapshotScreenshotAndInteraction(t *testing.T) {
	chrome := requireBrowserChrome(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(browserTestPage))
	}))
	defer srv.Close()

	mgr := NewManager(browserTestConfig(t, chrome))
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}

	if err := sess.Navigate(srv.URL + "/"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	// Navigate records the requested URL immediately; the title is unknown
	// until a Snapshot observes the new document.
	if gotURL, gotTitle := sess.Meta(); gotURL != srv.URL+"/" || gotTitle != "" {
		t.Fatalf("Meta after Navigate = (%q, %q), want (%q, %q)", gotURL, gotTitle, srv.URL+"/", "")
	}
	snap, err := sess.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Title != "Browser Engine OK" || !strings.Contains(snap.Text, "Hello PwnTerm") {
		t.Fatalf("snapshot = %+v", snap)
	}
	if gotURL, gotTitle := sess.Meta(); gotURL != snap.URL || gotTitle != "Browser Engine OK" {
		t.Fatalf("Meta after Snapshot = (%q, %q), want (%q, %q)", gotURL, gotTitle, snap.URL, "Browser Engine OK")
	}
	if snap.AXNodes == 0 || !strings.Contains(snap.AXText, "Hello PwnTerm") {
		t.Fatalf("accessibility snapshot missing page content: nodes=%d ax=%q", snap.AXNodes, snap.AXText)
	}

	shot, err := sess.Screenshot(false)
	if err != nil {
		t.Fatalf("Screenshot: %v", err)
	}
	if !bytes.HasPrefix(shot, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		t.Fatalf("screenshot is not PNG: % x", shot[:min(16, len(shot))])
	}
	full, err := sess.Screenshot(true)
	if err != nil || len(full) == 0 {
		t.Fatalf("FullScreenshot: len=%d err=%v", len(full), err)
	}

	if err := sess.ClickSelector("#btn"); err != nil {
		t.Fatalf("ClickSelector: %v", err)
	}
	// The click handler runs synchronously in the page; allow the renderer a
	// short turn to apply the DOM change.
	deadline := time.Now().Add(2 * time.Second)
	var status string
	for {
		if err := sess.Evaluate(`document.getElementById('status').innerText`, &status); err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if status == "clicked" || time.Now().After(deadline) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if status != "clicked" {
		t.Fatalf("click did not update status, got %q", status)
	}

	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := sess.Navigate(srv.URL + "/"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("navigate after close = %v, want ErrSessionClosed", err)
	}
}

func TestSessionMetaDefaultsAndNilSafe(t *testing.T) {
	s := &Session{ID: "br_test"}
	if url, title := s.Meta(); url != "" || title != "" {
		t.Fatalf("fresh session Meta = (%q, %q), want empty", url, title)
	}
	var nilSession *Session
	if url, title := nilSession.Meta(); url != "" || title != "" {
		t.Fatalf("nil session Meta = (%q, %q), want empty", url, title)
	}
	nilSession.setMeta("https://example.test/", "ignored")
}

func TestSessionProxyScopeEnforcement(t *testing.T) {
	chrome := requireBrowserChrome(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><html><head><title>%s</title></head><body><h1>PROXIED-OK:%s</h1></body></html>", r.Host, r.URL.Path)
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}

	policy := platform.ScopePolicy{
		Include:         []string{"allowed.example.test"},
		AllowPrivateIPs: true,
	}
	ctx := context.Background()
	gw, err := egress.New(ctx, egress.Config{
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			return "task-browser-test", policy, true, nil
		},
		LookupIP: func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	defer gw.Close()

	cfg := browserTestConfig(t, chrome)
	cfg.ProxyURL = gw.HTTPProxyURL()
	mgr := NewManager(cfg)
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(ctx)
	if err != nil {
		t.Fatalf("Launch with proxy: %v", err)
	}
	if err := sess.Navigate("http://allowed.example.test:" + port + "/allowed"); err != nil {
		t.Fatalf("in-scope navigate through gateway: %v", err)
	}
	snap, err := sess.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot allowed: %v", err)
	}
	if !strings.Contains(snap.Text, "PROXIED-OK:/allowed") {
		t.Fatalf("allowed page did not load through gateway: %+v", snap)
	}
	allowed, blockedBefore := gw.Stats().AllowedRequests, gw.Stats().BlockedRequests
	if allowed == 0 {
		t.Fatalf("gateway saw no allowed browser request: %+v", gw.Stats())
	}

	// Out-of-scope navigation must be denied by the gateway, not merely by the
	// page/agent's own allowed_domains list. Chrome may surface a navigation
	// error or its net-error page; either way the in-scope server response must
	// never appear and the gateway must record a block.
	_ = sess.Navigate("http://blocked.example.test:" + port + "/secret")
	snapBlocked, snapErr := sess.Snapshot()
	if snapErr == nil && strings.Contains(snapBlocked.Text, "PROXIED-OK:/secret") {
		t.Fatalf("out-of-scope page content leaked: %+v", snapBlocked)
	}
	deadline := time.Now().Add(2 * time.Second)
	for gw.Stats().BlockedRequests <= blockedBefore && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if got := gw.Stats().BlockedRequests; got <= blockedBefore {
		t.Fatalf("gateway blocked requests = %d, want > %d", got, blockedBefore)
	}
}
