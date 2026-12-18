package daemon

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func loopbackReq(method, origin, host string, tlsConn bool) *http.Request {
	scheme := "http"
	if tlsConn {
		scheme = "https"
	}
	r := httptest.NewRequest(method, scheme+"://"+host+"/api/v1/tasks", nil)
	r.Host = host
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if tlsConn {
		r.TLS = &tls.ConnectionState{}
	}
	return r
}

func TestSameOriginLoopbackAliases(t *testing.T) {
	cases := []struct {
		name   string
		origin string
		host   string
		tls    bool
		want   bool
	}{
		{"exact host", "http://localhost:8787", "localhost:8787", false, true},
		{"localhost vs 127.0.0.1", "http://localhost:8787", "127.0.0.1:8787", false, true},
		{"127.0.0.1 vs localhost", "http://127.0.0.1:8787", "localhost:8787", false, true},
		{"ipv6 loopback vs localhost", "http://[::1]:8787", "localhost:8787", false, true},
		{"localhost vs ipv6 loopback", "http://localhost:8787", "[::1]:8787", false, true},
		{"default http port folded", "http://localhost", "localhost:80", false, true},
		{"cross port rejected", "http://localhost:3000", "127.0.0.1:8787", false, false},
		{"cross scheme rejected", "https://localhost:8787", "127.0.0.1:8787", false, false},
		{"https exact", "https://localhost:8787", "localhost:8787", true, true},
		{"non-loopback never aliased", "http://example.com:8787", "localhost:8787", false, false},
		{"origin null rejected", "null", "127.0.0.1:8787", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sameOrigin(tc.origin, tc.host, tc.tls); got != tc.want {
				t.Fatalf("sameOrigin(%q, %q, tls=%v) = %v, want %v", tc.origin, tc.host, tc.tls, got, tc.want)
			}
		})
	}
}

func TestOriginAllowedAndStateOriginAllowedUseLoopbackAliases(t *testing.T) {
	g, err := newAccessGuard("", false, nil, nil)
	if err != nil {
		t.Fatalf("newAccessGuard: %v", err)
	}

	// WebSocket CheckOrigin: localhost origin vs 127.0.0.1 host is allowed.
	if !g.originAllowed(loopbackReq(http.MethodGet, "http://localhost:8787", "127.0.0.1:8787", false)) {
		t.Fatal("originAllowed should allow same-port loopback alias for WS")
	}
	// Cross-port WS is still rejected.
	if g.originAllowed(loopbackReq(http.MethodGet, "http://localhost:3000", "127.0.0.1:8787", false)) {
		t.Fatal("originAllowed must reject cross-port loopback alias")
	}

	// State-changing POST across loopback aliases is allowed.
	if !g.stateOriginAllowed(loopbackReq(http.MethodPost, "http://localhost:8787", "127.0.0.1:8787", false)) {
		t.Fatal("stateOriginAllowed should allow same-port loopback alias for POST")
	}
	// State-changing POST across ports is rejected.
	if g.stateOriginAllowed(loopbackReq(http.MethodPost, "http://localhost:3000", "127.0.0.1:8787", false)) {
		t.Fatal("stateOriginAllowed must reject cross-port loopback alias")
	}
}

func TestApplySecurityHeadersCrossLoopbackAliasCORS(t *testing.T) {
	g, err := newAccessGuard("", false, nil, nil)
	if err != nil {
		t.Fatalf("newAccessGuard: %v", err)
	}

	// A browser page at localhost:8787 fetching 127.0.0.1:8787 must receive CORS.
	rr := httptest.NewRecorder()
	req := loopbackReq(http.MethodGet, "http://localhost:8787", "127.0.0.1:8787", false)
	if handled := g.applySecurityHeaders(rr, req); handled {
		t.Fatal("GET should not be handled as preflight")
	}
	if got := rr.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:8787" {
		t.Fatalf("ACAO = %q, want http://localhost:8787", got)
	}
	if got := rr.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("Allow-Credentials = %q", got)
	}
	if got := rr.Header().Get("Vary"); !strings.Contains(got, "Origin") {
		t.Fatalf("Vary = %q, want Origin", got)
	}

	// OPTIONS preflight for a cross-loopback-alias fetch returns 204.
	rr = httptest.NewRecorder()
	req = loopbackReq(http.MethodOptions, "http://localhost:8787", "127.0.0.1:8787", false)
	if handled := g.applySecurityHeaders(rr, req); !handled {
		t.Fatal("OPTIONS preflight should be handled")
	}
	if rr.Code != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want 204", rr.Code)
	}

	// Cross-port must NOT receive CORS headers.
	rr = httptest.NewRecorder()
	req = loopbackReq(http.MethodGet, "http://localhost:3000", "127.0.0.1:8787", false)
	_ = g.applySecurityHeaders(rr, req)
	if got := rr.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("cross-port ACAO = %q, want empty", got)
	}
}

func TestCookieSecretHexSurvivesAcrossInstances(t *testing.T) {
	secret := strings.Repeat("ab", 32) // 64 hex chars -> 32 bytes
	t.Setenv("PWNTERM_COOKIE_SECRET_HEX", secret)

	g1, err := newAccessGuard("", false, nil, nil)
	if err != nil {
		t.Fatalf("first guard: %v", err)
	}
	value := g1.mintSessionCookieValue()

	// Simulate a restart: a brand-new guard seeded with the same hex secret must
	// still verify the old signed cookie.
	g2, err := newAccessGuard("", false, nil, nil)
	if err != nil {
		t.Fatalf("second guard: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: value})
	if !g2.verifySessionCookie(req) {
		t.Fatal("cookie minted by previous instance was rejected after restart")
	}

	// A tampered cookie is still rejected.
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.AddCookie(&http.Cookie{Name: sessionCookieName, Value: value + "x"})
	if g2.verifySessionCookie(req2) {
		t.Fatal("tampered cookie was accepted")
	}
}

func TestCookieSecretHexInvalidFallsBackToRandom(t *testing.T) {
	t.Setenv("PWNTERM_COOKIE_SECRET_HEX", "not-hex")
	g, err := newAccessGuard("", false, nil, nil)
	if err != nil {
		t.Fatalf("newAccessGuard with invalid hex secret: %v", err)
	}
	if g == nil || len(g.cookieSecret) != 32 {
		t.Fatalf("expected 32-byte random fallback secret, got %d", len(g.cookieSecret))
	}
}
