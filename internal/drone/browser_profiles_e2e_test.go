package drone

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

// TestDroneBrowserNamedProfilePersistsAcrossSessions is a real-Chrome drone
// test: a named profile survives browser_open/browser_close/browser_open on the
// drone (cookies and localStorage), the drone profile directory is task-scoped
// below the configured root, and the open payload reports the profile. It skips
// when Chrome is not installed.
func TestDroneBrowserNamedProfilePersistsAcrossSessions(t *testing.T) {
	chrome := browser.FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not installed; skipping drone browser profile test")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>Drone Profile</title></head><body><h1>Drone Profile</h1></body></html>`))
	}))
	defer srv.Close()
	targetURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	profilesRoot := filepath.Join(t.TempDir(), "profiles")
	d, err := New(Config{
		ID: "rt_browser_profile_e2e", Name: "browser-profile-e2e", Role: "worker",
		BrowserChromePath: chrome, BrowserProfilesDir: profilesRoot,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.closeBrowserSessions()
	defer func() { _ = d.egress.Close() }()

	const taskID = "task-profile-e2e"
	d.roeMu.Lock()
	d.roe[taskID] = fleet.RoESyncPayload{
		TaskID: taskID, RoEHash: "hash-profile-e2e",
		ScopePolicy: platform.ScopePolicy{Include: []string{targetURL.Host}, AllowPrivateIPs: true},
	}
	d.roeMu.Unlock()

	open := func() (fleet.RemoteBrowserResult, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(fleet.RemoteBrowserOpenRequest{
			TaskID: taskID, RoEHash: "hash-profile-e2e", URL: srv.URL + "/", Profile: "work",
		})
		res, err := d.browserOpen(context.Background(), raw)
		if err != nil {
			t.Fatalf("browserOpen: %v", err)
		}
		var payload map[string]any
		if err := json.Unmarshal(res.Payload, &payload); err != nil {
			t.Fatalf("decode open payload %s: %v", res.Payload, err)
		}
		return res, payload
	}
	action := func(sessionID, action, expr string) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(fleet.RemoteBrowserActionRequest{
			TaskID: taskID, SessionID: sessionID, Action: action, Expression: expr,
		})
		res, err := d.browserAction(context.Background(), raw)
		if err != nil {
			t.Fatalf("browserAction(%s): %v", action, err)
		}
		var payload map[string]any
		if err := json.Unmarshal(res.Payload, &payload); err != nil {
			t.Fatalf("decode %s payload %s: %v", action, res.Payload, err)
		}
		return payload
	}

	first, openPayload := open()
	if openPayload["profile"] != "work" || openPayload["headed"] != false {
		t.Fatalf("open payload = %v, want profile=work headed=false", openPayload)
	}
	seed := action(first.SessionID, "evaluate", `(() => { document.cookie = 'drone_profile_cookie=v1; Max-Age=86400; Path=/'; localStorage.setItem('drone_profile_key', 'drone-local'); return true; })()`)
	if seed["result"] != true {
		t.Fatalf("seed evaluate result = %v", seed)
	}
	raw, _ := json.Marshal(fleet.RemoteBrowserCloseRequest{TaskID: taskID, SessionID: first.SessionID})
	if _, err := d.browserClose(context.Background(), raw); err != nil {
		t.Fatalf("browserClose first: %v", err)
	}

	// The profile lives under the task-scoped drone directory with mode 0700.
	profileDir := filepath.Join(d.browserProfilesDirForTask(taskID), "work")
	if st, err := os.Stat(profileDir); err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
		t.Fatalf("drone profile dir %s: st=%v err=%v, want 0700 directory", profileDir, st, err)
	}
	if !strings.HasPrefix(profileDir, filepath.Join(profilesRoot, "tasks")+string(filepath.Separator)) {
		t.Fatalf("drone profile dir %q is not task-scoped below %q", profileDir, profilesRoot)
	}

	second, openPayload2 := open()
	if openPayload2["profile"] != "work" || second.SessionID == first.SessionID {
		t.Fatalf("reopen payload/session = %v / %q", openPayload2, second.SessionID)
	}
	state := action(second.SessionID, "evaluate", `JSON.stringify({cookie: document.cookie || '', ls: localStorage.getItem('drone_profile_key') || ''})`)
	stateJSON, _ := state["result"].(string)
	var got struct {
		Cookie string `json:"cookie"`
		LS     string `json:"ls"`
	}
	if err := json.Unmarshal([]byte(stateJSON), &got); err != nil {
		t.Fatalf("decode profile state %q: %v", stateJSON, err)
	}
	if !strings.Contains(got.Cookie, "drone_profile_cookie=v1") || got.LS != "drone-local" {
		t.Fatalf("drone profile state after reopen = %+v, want cookie v1 and localStorage drone-local", got)
	}
	raw, _ = json.Marshal(fleet.RemoteBrowserCloseRequest{TaskID: taskID, SessionID: second.SessionID})
	if _, err := d.browserClose(context.Background(), raw); err != nil {
		t.Fatalf("browserClose second: %v", err)
	}
}
