package browser

import (
	"context"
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

// TestSessionSubresourceAndRedirectScope verifies that page-initiated subresource
// requests and redirects are still enforced by the PwnTerm gateway, not just
// top-level navigation. A page on the allowed host fetches the blocked host and
// attempts a blocked redirect; both must be denied while a same-origin fetch
// succeeds.
func TestSessionSubresourceAndRedirectScope(t *testing.T) {
	chrome := requireBrowserChrome(t)
	var serverURL string
	pageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = fmt.Fprintf(w, `<!doctype html><html><head><title>Scope Subresource</title></head><body>
<h1>Scope test</h1><p id="out">start</p>
<script>
(async () => {
  const out = document.getElementById('out');
  try { const r = await fetch('/api/allowed'); out.textContent = 'allowed:' + await r.text(); } catch(e) { out.textContent = 'allowed-error:' + e; }
  try { const r = await fetch('http://blocked.example.test:%s/secret'); const t = await r.text(); out.textContent += '|blocked-leaked:' + t; }
  catch(e) { out.textContent += '|blocked-denied'; }
})();
</script></body></html>`, portOfURL(serverURL))
		case "/api/allowed":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("ALLOWED-SUBRESOURCE-OK"))
		case "/redirect":
			http.Redirect(w, r, "http://blocked.example.test:"+portOfURL(serverURL)+"/secret", http.StatusFound)
		default:
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("SECRET-BLOCKED-PAYLOAD"))
		}
	}))
	defer pageSrv.Close()
	serverURL = pageSrv.URL
	u, _ := url.Parse(pageSrv.URL)
	_, port, _ := net.SplitHostPort(u.Host)

	policy := platform.ScopePolicy{Include: []string{"allowed.example.test"}, AllowPrivateIPs: true}
	gw, err := egress.New(context.Background(), egress.Config{
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			return "task-browser-subresource", policy, true, nil
		},
		LookupIP: func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	defer gw.Close()

	cfg := Config{
		ChromePath: chrome, Headless: true, ProxyURL: gw.HTTPProxyURL(),
		UserDataDir: filepath.Join(t.TempDir(), "profile"), Timeout: 60 * time.Second,
	}
	// Use the gateway's own HTTP proxy URL in the page script's blocked target.
	_ = port
	mgr := NewManager(cfg)
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("launch browser: %v", err)
	}
	if err := sess.Navigate("http://allowed.example.test:" + port + "/"); err != nil {
		t.Fatalf("navigate allowed page: %v", err)
	}
	deadline := time.Now().Add(4 * time.Second)
	var out string
	for time.Now().Before(deadline) {
		if err := sess.Evaluate(`document.getElementById('out').innerText`, &out); err != nil {
			t.Fatalf("evaluate page status: %v", err)
		}
		if strings.Contains(out, "blocked-denied") && strings.Contains(out, "ALLOWED-SUBRESOURCE-OK") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(out, "allowed:ALLOWED-SUBRESOURCE-OK") {
		t.Fatalf("allowed same-origin subresource failed: %q", out)
	}
	if strings.Contains(out, "blocked-leaked") || strings.Contains(out, "SECRET-BLOCKED-PAYLOAD") {
		t.Fatalf("blocked subresource leaked into page: %q", out)
	}
	if !strings.Contains(out, "blocked-denied") {
		t.Fatalf("blocked subresource was not attempted/denied: %q", out)
	}
	if gw.Stats().BlockedRequests == 0 {
		t.Fatalf("gateway recorded no blocked subresource requests: %+v", gw.Stats())
	}

	// A top-level redirect from an allowed host to a blocked host is enforced
	// hop-by-hop by the gateway and must not render the blocked payload.
	blockedBefore := gw.Stats().BlockedRequests
	_ = sess.Navigate("http://allowed.example.test:" + port + "/redirect")
	deadline = time.Now().Add(2 * time.Second)
	for gw.Stats().BlockedRequests <= blockedBefore && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if gw.Stats().BlockedRequests <= blockedBefore {
		t.Fatalf("gateway did not block the redirect hop: before=%d after=%d", blockedBefore, gw.Stats().BlockedRequests)
	}
	snap, err := sess.Snapshot()
	if err == nil && strings.Contains(snap.Text, "SECRET-BLOCKED-PAYLOAD") {
		t.Fatalf("blocked redirect payload leaked: %+v", snap)
	}
}

func portOfURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	_, p, _ := net.SplitHostPort(u.Host)
	return p
}
