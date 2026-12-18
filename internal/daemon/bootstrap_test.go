package daemon

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func bootstrapReq(method, target, remoteAddr string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	if remoteAddr != "" {
		r.RemoteAddr = remoteAddr
	}
	return r
}

func TestIssueBootstrapNonceAndIdempotentRedeem(t *testing.T) {
	srv, _, _ := newRuntimeWSTestServer(t)

	nonce, redirectURL, err := srv.IssueBootstrapNonce()
	if err != nil {
		t.Fatalf("IssueBootstrapNonce: %v", err)
	}
	if nonce == "" {
		t.Fatal("empty nonce")
	}
	wantPrefix := strings.TrimRight(srv.URL(), "/") + "/api/v1/auth/bootstrap?nonce="
	if !strings.HasPrefix(redirectURL, wantPrefix) {
		t.Fatalf("redirectURL = %q, want prefix %q", redirectURL, wantPrefix)
	}

	// First real navigation plants a HttpOnly Lax session cookie and redirects.
	rr := httptest.NewRecorder()
	srv.handleAuthBootstrap(rr, bootstrapReq(http.MethodGet, redirectURL, "127.0.0.1:12345"))
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("bootstrap status = %d, want 303", rr.Code)
	}
	if got := rr.Header().Get("Location"); got != "/" {
		t.Fatalf("Location = %q, want /", got)
	}
	var session *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == sessionCookieName {
			session = c
		}
	}
	if session == nil {
		t.Fatal("bootstrap did not set ap_session cookie")
	}
	if !session.HttpOnly {
		t.Fatal("ap_session cookie must be HttpOnly")
	}
	if session.SameSite != http.SameSiteLaxMode {
		t.Fatalf("ap_session SameSite = %v, want Lax", session.SameSite)
	}

	// A second prefetch within the 60s TTL is idempotently accepted.
	rr2 := httptest.NewRecorder()
	srv.handleAuthBootstrap(rr2, bootstrapReq(http.MethodGet, redirectURL, "127.0.0.1:12345"))
	if rr2.Code != http.StatusSeeOther {
		t.Fatalf("second bootstrap status = %d, want 303 (idempotent)", rr2.Code)
	}
}

func TestBootstrapRejectsExpiredWrongAndMissingNonce(t *testing.T) {
	srv, _, _ := newRuntimeWSTestServer(t)

	nonce, redirectURL, err := srv.IssueBootstrapNonce()
	if err != nil {
		t.Fatalf("IssueBootstrapNonce: %v", err)
	}

	// Expire the nonce deterministically.
	srv.bootstrapMu.Lock()
	srv.bootstraps[nonce] = time.Now().Add(-time.Second)
	srv.bootstrapMu.Unlock()

	rr := httptest.NewRecorder()
	srv.handleAuthBootstrap(rr, bootstrapReq(http.MethodGet, redirectURL, "127.0.0.1:12345"))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expired nonce status = %d, want 401", rr.Code)
	}

	// Wrong nonce.
	rr = httptest.NewRecorder()
	srv.handleAuthBootstrap(rr, bootstrapReq(http.MethodGet, strings.TrimRight(srv.URL(), "/")+"/api/v1/auth/bootstrap?nonce=deadbeef", "127.0.0.1:12345"))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("wrong nonce status = %d, want 401", rr.Code)
	}

	// Missing nonce.
	rr = httptest.NewRecorder()
	srv.handleAuthBootstrap(rr, bootstrapReq(http.MethodGet, strings.TrimRight(srv.URL(), "/")+"/api/v1/auth/bootstrap", "127.0.0.1:12345"))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("missing nonce status = %d, want 401", rr.Code)
	}
}

func TestBootstrapRejectsNonLoopbackRemoteAddr(t *testing.T) {
	srv, _, _ := newRuntimeWSTestServer(t)
	_, redirectURL, err := srv.IssueBootstrapNonce()
	if err != nil {
		t.Fatalf("IssueBootstrapNonce: %v", err)
	}

	rr := httptest.NewRecorder()
	srv.handleAuthBootstrap(rr, bootstrapReq(http.MethodGet, redirectURL, "192.168.1.5:12345"))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("non-loopback bootstrap status = %d, want 403", rr.Code)
	}
}

func TestBootstrapUnavailableInHubMode(t *testing.T) {
	srv, _, _, _ := newHardeningServer(t, func(cfg *Config) {
		cfg.HubMode = true
	})

	if _, _, err := srv.IssueBootstrapNonce(); err == nil {
		t.Fatal("IssueBootstrapNonce should fail in HubMode")
	}

	rr := httptest.NewRecorder()
	srv.handleAuthBootstrap(rr, bootstrapReq(http.MethodGet, srv.URL()+"/api/v1/auth/bootstrap?nonce=x", "127.0.0.1:12345"))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("hub bootstrap status = %d, want 404", rr.Code)
	}
}
