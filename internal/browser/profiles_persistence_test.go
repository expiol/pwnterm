package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func profileTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>Profile Persistence</title></head><body><h1>Profile Persistence</h1></body></html>`))
	}))
}

// setProfileTestState writes a persistent non-session cookie and a localStorage
// key for the page's origin. The cookie has Max-Age so Chrome must flush it to
// the profile directory on close.
func setProfileTestState(t *testing.T, sess *Session, cookieValue, localStorageValue string) {
	t.Helper()
	cookie := fmt.Sprintf("pwnterm_profile_cookie=%s; Max-Age=86400; Path=/", cookieValue)
	expr := fmt.Sprintf(`(() => { document.cookie = %q; localStorage.setItem('pwnterm_profile_key', %q); return true; })()`, cookie, localStorageValue)
	var ok bool
	if err := sess.Evaluate(expr, &ok); err != nil {
		t.Fatalf("seed profile state: %v", err)
	}
}

type profileTestState struct {
	Cookie string `json:"cookie"`
	LS     string `json:"ls"`
}

func readProfileTestState(t *testing.T, sess *Session) profileTestState {
	t.Helper()
	var raw string
	if err := sess.Evaluate(`JSON.stringify({cookie: document.cookie || '', ls: localStorage.getItem('pwnterm_profile_key') || ''})`, &raw); err != nil {
		t.Fatalf("read profile state: %v", err)
	}
	var state profileTestState
	if err := json.Unmarshal([]byte(raw), &state); err != nil {
		t.Fatalf("decode profile state %q: %v", raw, err)
	}
	return state
}

// TestNamedProfilePersistsCookiesAndLocalStorageAcrossSessions is a real-Chrome
// test: a named persistent profile survives Close/Launch (cookies and
// localStorage), while the ephemeral default starts clean and never sees the
// named profile's state.
func TestNamedProfilePersistsCookiesAndLocalStorageAcrossSessions(t *testing.T) {
	chrome := requireBrowserChrome(t)
	srv := profileTestServer(t)
	defer srv.Close()

	profilesRoot := filepath.Join(t.TempDir(), "profiles")
	mgr := NewManager(Config{
		ChromePath:  chrome,
		Headless:    true,
		ProfilesDir: profilesRoot,
		Timeout:     60 * time.Second,
	})
	defer func() { _ = mgr.CloseAll() }()
	ctx := context.Background()

	first, err := mgr.LaunchWithOptions(ctx, BrowserOpenOptions{Profile: "persist"})
	if err != nil {
		t.Fatalf("launch persistent profile: %v", err)
	}
	if first.Profile() != "persist" || !first.Headless() {
		t.Fatalf("first session Profile=%q Headless=%v, want persist/true", first.Profile(), first.Headless())
	}
	if err := first.Navigate(srv.URL + "/"); err != nil {
		t.Fatalf("navigate first session: %v", err)
	}
	setProfileTestState(t, first, "v1", "local-v1")
	if got := readProfileTestState(t, first); !strings.Contains(got.Cookie, "pwnterm_profile_cookie=v1") || got.LS != "local-v1" {
		t.Fatalf("seeded state = %+v, want cookie v1 and localStorage local-v1", got)
	}
	// The named directory lives below the configured root with mode 0700.
	profileDir := filepath.Join(profilesRoot, "persist")
	if st, err := os.Stat(profileDir); err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
		t.Fatalf("profile directory %s: st=%v err=%v, want 0700 directory", profileDir, st, err)
	}
	// A concurrent second session for the same profile is refused with a clear
	// error instead of starting a conflicting Chrome on the same directory.
	if _, err := mgr.LaunchWithOptions(ctx, BrowserOpenOptions{Profile: "persist"}); err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("concurrent same-profile launch error = %v, want already in use", err)
	}
	listed, err := mgr.Profiles()
	if err != nil || len(listed) != 1 || listed[0].Name != "persist" || !listed[0].Exists || !listed[0].Active {
		t.Fatalf("Profiles() while persist is live = %+v err=%v", listed, err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close first session: %v", err)
	}

	// Second session, same profile name: cookie and localStorage must survive.
	second, err := mgr.LaunchWithOptions(ctx, BrowserOpenOptions{Profile: "persist"})
	if err != nil {
		t.Fatalf("relaunch persistent profile: %v", err)
	}
	if err := second.Navigate(srv.URL + "/"); err != nil {
		t.Fatalf("navigate second session: %v", err)
	}
	got := readProfileTestState(t, second)
	if !strings.Contains(got.Cookie, "pwnterm_profile_cookie=v1") {
		t.Fatalf("persistent cookie missing after relaunch: cookie=%q", got.Cookie)
	}
	if got.LS != "local-v1" {
		t.Fatalf("localStorage missing after relaunch: ls=%q, want local-v1", got.LS)
	}
	// Write from the second session and confirm it survives a fresh Manager
	// instance too (state is on disk, not in-manager memory).
	setProfileTestState(t, second, "v2", "local-v2")
	if err := second.Close(); err != nil {
		t.Fatalf("close second session: %v", err)
	}
	mgr2 := NewManager(Config{ChromePath: chrome, Headless: true, ProfilesDir: profilesRoot, Timeout: 60 * time.Second})
	defer func() { _ = mgr2.CloseAll() }()
	third, err := mgr2.LaunchWithOptions(ctx, BrowserOpenOptions{Profile: "persist"})
	if err != nil {
		t.Fatalf("launch persistent profile from a fresh manager: %v", err)
	}
	if err := third.Navigate(srv.URL + "/"); err != nil {
		t.Fatalf("navigate third session: %v", err)
	}
	got = readProfileTestState(t, third)
	if !strings.Contains(got.Cookie, "pwnterm_profile_cookie=v2") || got.LS != "local-v2" {
		t.Fatalf("second-session state did not persist: %+v, want cookie v2 and localStorage local-v2", got)
	}
	if err := third.Close(); err != nil {
		t.Fatalf("close third session: %v", err)
	}

	// Ephemeral default: nothing is written to or read from the named profile.
	eph1, err := mgr.LaunchWithOptions(ctx, BrowserOpenOptions{})
	if err != nil {
		t.Fatalf("launch ephemeral session: %v", err)
	}
	if eph1.Profile() != "" {
		t.Fatalf("ephemeral session Profile() = %q, want empty", eph1.Profile())
	}
	if err := eph1.Navigate(srv.URL + "/"); err != nil {
		t.Fatalf("navigate ephemeral session: %v", err)
	}
	got = readProfileTestState(t, eph1)
	if strings.Contains(got.Cookie, "pwnterm_profile_cookie=") || got.LS != "" {
		t.Fatalf("ephemeral session inherited persistent profile state: %+v", got)
	}
	setProfileTestState(t, eph1, "ephemeral", "ephemeral-local")
	if err := eph1.Close(); err != nil {
		t.Fatalf("close ephemeral session: %v", err)
	}
	eph2, err := mgr.LaunchWithOptions(ctx, BrowserOpenOptions{})
	if err != nil {
		t.Fatalf("relaunch ephemeral session: %v", err)
	}
	defer func() { _ = eph2.Close() }()
	if err := eph2.Navigate(srv.URL + "/"); err != nil {
		t.Fatalf("navigate second ephemeral session: %v", err)
	}
	got = readProfileTestState(t, eph2)
	if strings.Contains(got.Cookie, "pwnterm_profile_cookie=") || got.LS != "" {
		t.Fatalf("ephemeral state leaked across sessions: %+v, want empty", got)
	}
	// Only the named profile is listed; ephemeral sessions never create one.
	listed, err = mgr.Profiles()
	if err != nil || len(listed) != 1 || listed[0].Name != "persist" || listed[0].Active {
		t.Fatalf("Profiles() after ephemeral sessions = %+v err=%v", listed, err)
	}
}

// TestPerSessionHeadlessOverrideRunsWithoutDisplay proves the per-open Headless
// override is wired through LaunchWithOptions against a manager whose default
// is headed: forcing headless for the session succeeds on a host with no
// display, and the manager default is unchanged.
func TestPerSessionHeadlessOverrideRunsWithoutDisplay(t *testing.T) {
	chrome := requireBrowserChrome(t)
	mgr := NewManager(Config{
		ChromePath:  chrome,
		Headless:    false, // headed manager default; must not be used here
		ProfilesDir: filepath.Join(t.TempDir(), "profiles"),
		Timeout:     60 * time.Second,
	})
	defer func() { _ = mgr.CloseAll() }()

	forceHeadless := true
	sess, err := mgr.LaunchWithOptions(context.Background(), BrowserOpenOptions{Headless: &forceHeadless, Profile: "override"})
	if err != nil {
		t.Fatalf("launch with per-session headless override: %v", err)
	}
	if !sess.Headless() {
		t.Fatalf("session Headless() = false, want true after Headless=true override")
	}
	if sess.Profile() != "override" {
		t.Fatalf("session Profile() = %q, want override", sess.Profile())
	}
	if mgr.Config().Headless {
		t.Fatalf("per-session override mutated the manager default to headless")
	}
	if err := sess.Navigate("about:blank"); err != nil {
		t.Fatalf("headless override session unusable: %v", err)
	}
}
