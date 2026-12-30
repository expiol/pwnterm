package daemon

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCookieSecretFilePersistsAcrossInstances(t *testing.T) {
	t.Setenv("PWNTERM_COOKIE_SECRET_HEX", "")
	path := filepath.Join(t.TempDir(), "cookie-secret.hex")
	g1, err := newAccessGuardWithSecretFile("ap_test_token", true, nil, nil, path)
	if err != nil {
		t.Fatalf("first guard: %v", err)
	}
	value := g1.mintSessionCookieValue()
	g2, err := newAccessGuardWithSecretFile("ap_test_token", true, nil, nil, path)
	if err != nil {
		t.Fatalf("second guard: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://example.test/api/v1/overview", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: value})
	if !g2.verifySessionCookie(req) {
		t.Fatal("cookie minted before restart was rejected after loading persisted secret")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat secret file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("secret file mode = %o, want 600", info.Mode().Perm())
	}
}

func TestSessionRenewalWindow(t *testing.T) {
	g, err := newAccessGuard("ap_test_token", true, nil, nil)
	if err != nil {
		t.Fatalf("newAccessGuard: %v", err)
	}
	makeReq := func(expiry time.Time) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "https://example.test/api/v1/overview", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: g.mintSessionCookieValueAt(expiry)})
		return req
	}
	if !g.shouldRenewSessionCookie(makeReq(time.Now().Add(1 * time.Hour))) {
		t.Fatal("a valid session inside the 3h renewal window should renew")
	}
	if g.shouldRenewSessionCookie(makeReq(time.Now().Add(8 * time.Hour))) {
		t.Fatal("a session with 8h remaining should not renew yet")
	}
	if g.shouldRenewSessionCookie(makeReq(time.Now().Add(-1 * time.Minute))) {
		t.Fatal("an expired session must not renew")
	}
}

func TestWithAuthRenewsNearExpiryCookie(t *testing.T) {
	srv, _, client, _ := newHardeningServer(t, nil)
	base := srv.URL()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	client.Jar.SetCookies(u, []*http.Cookie{{
		Name: sessionCookieName, Value: srv.guard.mintSessionCookieValueAt(time.Now().Add(1 * time.Hour)),
		Path: "/", Secure: true, HttpOnly: true,
	}})
	resp, err := client.Get(base + "/api/v1/overview")
	if err != nil {
		t.Fatalf("GET overview: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET overview status = %d, want 200", resp.StatusCode)
	}
	var renewed *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			renewed = c
			break
		}
	}
	if renewed == nil || renewed.Value == "" || renewed.MaxAge <= 0 {
		t.Fatalf("near-expiry session was not renewed: %+v", resp.Cookies())
	}
}

func TestWithAuthDoesNotRenewFarExpiryCookie(t *testing.T) {
	srv, _, client, _ := newHardeningServer(t, nil)
	base := srv.URL()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	client.Jar.SetCookies(u, []*http.Cookie{{
		Name: sessionCookieName, Value: srv.guard.mintSessionCookieValueAt(time.Now().Add(8 * time.Hour)),
		Path: "/", Secure: true, HttpOnly: true,
	}})
	resp, err := client.Get(base + "/api/v1/overview")
	if err != nil {
		t.Fatalf("GET overview: %v", err)
	}
	defer resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			t.Fatalf("far-expiry session should not be reissued: %+v", c)
		}
	}
}
