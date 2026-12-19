package tools

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
)

func TestBrowserProfileSchemaReadOnlyAndActions(t *testing.T) {
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-such-chrome")})
	tool := NewBrowserTool(mgr, nil, nil, "sess-browser-profiles")

	schema := tool.InputSchema()
	enum, ok := schema.Properties["action"]["enum"].([]string)
	if !ok {
		t.Fatalf("action schema enum = %T %v", schema.Properties["action"]["enum"], schema.Properties["action"]["enum"])
	}
	hasAction := map[string]bool{}
	for _, a := range enum {
		hasAction[a] = true
	}
	for _, want := range []string{"profiles", "profile_delete", "open", "close"} {
		if !hasAction[want] {
			t.Errorf("action enum missing %q: %v", want, enum)
		}
	}
	for _, prop := range []string{"profile", "headed"} {
		if _, ok := schema.Properties[prop]; !ok {
			t.Errorf("input schema missing property %q", prop)
		}
	}
	if got, _ := schema.Properties["profile"]["maxLength"].(int); got != browser.ProfileNameMaxLen {
		t.Errorf("profile schema maxLength = %v, want %d", schema.Properties["profile"]["maxLength"], browser.ProfileNameMaxLen)
	}

	readOnlyCases := map[string]bool{
		"profiles": true, "profile_delete": false, "open": false, "list": true,
	}
	for action, want := range readOnlyCases {
		raw, _ := json.Marshal(map[string]any{"action": action})
		if got := tool.IsReadOnly(raw); got != want {
			t.Errorf("IsReadOnly(%s) = %v, want %v", action, got, want)
		}
	}
}

func TestBrowserToolProfilesListAndDelete(t *testing.T) {
	root := filepath.Join(t.TempDir(), "profiles")
	t.Setenv(browser.ProfilesDirEnv, root)
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-such-chrome")})
	tool := NewBrowserTool(mgr, nil, nil, "sess-browser-profiles")

	// A missing root lists nothing and is not created by the read-only action.
	out := callBrowserToolOK(t, tool, map[string]any{"action": "profiles"})
	if out["count"] != float64(0) || out["root"] != root {
		t.Fatalf("profiles on missing root = %v", out)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("profiles action created the profiles root: stat err=%v", err)
	}

	for _, name := range []string{"alpha", "beta"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const secret = "SECRET-COOKIE-CONTENT"
	if err := os.WriteFile(filepath.Join(root, "alpha", "Cookies"), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}

	out = callBrowserToolOK(t, tool, map[string]any{"action": "profiles"})
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), secret) || strings.Contains(string(raw), "\"Cookies\"") {
		t.Fatalf("profiles listing leaked cookie contents: %s", raw)
	}
	if out["count"] != float64(2) {
		t.Fatalf("profiles count = %v, want 2: %v", out["count"], out)
	}
	profiles, _ := out["profiles"].([]any)
	if len(profiles) != 2 {
		t.Fatalf("profiles = %v", out["profiles"])
	}
	first, _ := profiles[0].(map[string]any)
	second, _ := profiles[1].(map[string]any)
	if first["name"] != "alpha" || first["exists"] != true || first["active"] != false ||
		second["name"] != "beta" || second["exists"] != true || second["active"] != false {
		t.Fatalf("profiles = %v", profiles)
	}

	// profile_delete requires a name and validates it before touching anything.
	if got := callBrowserToolFail(t, tool, map[string]any{"action": "profile_delete"}); !strings.Contains(got, "requires profile") {
		t.Fatalf("profile_delete without profile error = %q", got)
	}
	for _, bad := range []string{"../escape", "a/b", "Bad.Name", "UPPER"} {
		got := callBrowserToolFail(t, tool, map[string]any{"action": "profile_delete", "profile": bad})
		if !strings.Contains(got, "profile name") {
			t.Fatalf("profile_delete(%q) error = %q, want profile name validation", bad, got)
		}
	}

	// Delete one profile; the other remains; a second delete reports missing.
	del := callBrowserToolOK(t, tool, map[string]any{"action": "profile_delete", "profile": "beta"})
	if del["status"] != "deleted" || del["profile"] != "beta" {
		t.Fatalf("profile_delete(beta) = %v", del)
	}
	if _, err := os.Stat(filepath.Join(root, "beta")); !os.IsNotExist(err) {
		t.Fatalf("beta directory still exists after delete: %v", err)
	}
	if got := callBrowserToolFail(t, tool, map[string]any{"action": "profile_delete", "profile": "beta"}); !strings.Contains(got, "does not exist") {
		t.Fatalf("second profile_delete(beta) error = %q", got)
	}
	out = callBrowserToolOK(t, tool, map[string]any{"action": "profiles"})
	if out["count"] != float64(1) {
		t.Fatalf("profiles after delete = %v", out)
	}

	// Profile administration is local-only: explicit node/via fails closed and
	// never reaches the fleet.
	stub := &stubBrowserFleet{}
	remoteTool := NewBrowserTool(mgr, nil, func() string { return "task-1" }, "sess-browser-profiles")
	remoteTool.SetFleet(stub, "", "")
	for _, args := range []map[string]any{
		{"action": "profiles", "node": "@worker-a"},
		{"action": "profile_delete", "profile": "alpha", "via": "relay-1"},
	} {
		got := callBrowserToolFail(t, remoteTool, args)
		if !strings.Contains(got, "local-only") {
			t.Fatalf("%v error = %q, want local-only", args["action"], got)
		}
	}
	if len(stub.openReqs) != 0 || len(stub.actionReqs) != 0 {
		t.Fatalf("profile admin with node/via reached the fleet: %+v %+v", stub.openReqs, stub.actionReqs)
	}

	// profile/headed are open options: other actions reject them instead of
	// silently ignoring the caller's intent.
	if got := callBrowserToolFail(t, tool, map[string]any{"action": "snapshot", "profile": "alpha"}); !strings.Contains(got, "only supported with action=open") {
		t.Fatalf("snapshot+profile error = %q", got)
	}
	if got := callBrowserToolFail(t, tool, map[string]any{"action": "navigate", "url": "http://target.test/", "headed": false}); !strings.Contains(got, "only supported with action=open") {
		t.Fatalf("navigate+headed error = %q", got)
	}
	// open validates the profile name before resolving a session or launching.
	if got := callBrowserToolFail(t, tool, map[string]any{"action": "open", "profile": "../escape"}); !strings.Contains(got, "profile name") {
		t.Fatalf("open traversal profile error = %q", got)
	}
	if len(mgr.List()) != 0 {
		t.Fatalf("validation-only calls launched a browser session: %+v", mgr.List())
	}
}

func TestBrowserToolRemoteProfileAndHeadedPayload(t *testing.T) {
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-such-chrome")})
	stub := &stubBrowserFleet{}
	tool := NewBrowserTool(mgr, nil, func() string { return "task-remote-profile" }, "sess-browser-profiles")
	tool.SetFleet(stub, "", "")

	// headed=false must map to Headless=true in the drone request and come back
	// as the drone-acknowledged headed=false.
	opened := callBrowserToolOK(t, tool, map[string]any{
		"action": "open", "node": "@worker-a", "url": "http://target.test/", "profile": "work", "headed": false,
	})
	if opened["remote"] != true || opened["profile"] != "work" || opened["headed"] != false {
		t.Fatalf("remote open profile/headed = %v", opened)
	}
	if len(stub.openReqs) != 1 {
		t.Fatalf("open RPC count = %d, want 1", len(stub.openReqs))
	}
	req := stub.openReqs[0]
	if req.Profile != "work" || req.Headless == nil || !*req.Headless || req.TaskID != "task-remote-profile" || req.URL != "http://target.test/" {
		t.Fatalf("remote open request = %+v, want Profile=work Headless=true", req)
	}

	// The remote descriptor records the acknowledged profile/headed state.
	list := callBrowserToolOK(t, tool, map[string]any{"action": "list"})
	remotes, _ := list["remote_sessions"].([]any)
	if len(remotes) != 1 {
		t.Fatalf("remote_sessions = %v", list["remote_sessions"])
	}
	entry, _ := remotes[0].(map[string]any)
	if entry["profile"] != "work" || entry["headed"] != false {
		t.Fatalf("remote session descriptor = %v", entry)
	}

	// Reopening a mapped session cannot change profile/headed.
	if got := callBrowserToolFail(t, tool, map[string]any{"action": "open", "session_id": "br_remote_1", "profile": "work"}); !strings.Contains(got, "cannot be changed") {
		t.Fatalf("remote reopen with profile error = %q", got)
	}
	if got := callBrowserToolFail(t, tool, map[string]any{"action": "open", "session_id": "br_remote_1", "headed": false}); !strings.Contains(got, "cannot be changed") {
		t.Fatalf("remote reopen with headed error = %q", got)
	}
	if len(stub.openReqs) != 1 {
		t.Fatalf("rejected reopen called the fleet: %+v", stub.openReqs)
	}

	// headed=true maps to Headless=false (a visible window on the drone host).
	opened2 := callBrowserToolOK(t, tool, map[string]any{
		"action": "open", "node": "@worker-a", "headed": true, "profile": "work-2",
	})
	if opened2["headed"] != true || opened2["profile"] != "work-2" {
		t.Fatalf("second remote open = %v", opened2)
	}
	req2 := stub.openReqs[1]
	if req2.Profile != "work-2" || req2.Headless == nil || *req2.Headless {
		t.Fatalf("second remote open request = %+v, want Profile=work-2 Headless=false", req2)
	}

	// Profiles are local-only even while a remote session is active and no
	// node/via is passed: list the local root (empty), not the remote host.
	local := callBrowserToolOK(t, tool, map[string]any{"action": "profiles"})
	if local["count"] != float64(0) {
		t.Fatalf("local profiles while remote active = %v", local)
	}

	// Invalid profile names fail before any RPC.
	before := len(stub.openReqs)
	if got := callBrowserToolFail(t, tool, map[string]any{"action": "open", "node": "@worker-a", "profile": "../escape"}); !strings.Contains(got, "profile name") {
		t.Fatalf("remote invalid profile error = %q", got)
	}
	if len(stub.openReqs) != before {
		t.Fatalf("invalid remote profile reached the fleet: %+v", stub.openReqs)
	}

	// Remote profile admin is explicitly unsupported.
	for _, args := range []map[string]any{
		{"action": "profiles", "node": "@worker-a"},
		{"action": "profile_delete", "node": "@worker-a", "profile": "work"},
	} {
		got := callBrowserToolFail(t, tool, args)
		if !strings.Contains(got, "local-only") {
			t.Fatalf("%v with node error = %q, want local-only", args["action"], got)
		}
	}
}

func TestBrowserToolOpenProfileAndPerSessionHeadlessOverride(t *testing.T) {
	chrome := browser.FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not installed; skipping browser profile tool test")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>Profile Tool OK</title></head><body><h1>Profile Tool OK</h1></body></html>`))
	}))
	defer srv.Close()

	root := filepath.Join(t.TempDir(), "profiles")
	// Manager default is headed; each open below passes headed=false, which must
	// force a headless session for just that session (no display required).
	mgr := browser.NewManager(browser.Config{
		ChromePath: chrome, Headless: false, ProfilesDir: root, Timeout: 60 * time.Second,
	})
	defer func() { _ = mgr.CloseAll() }()
	tool := NewBrowserTool(mgr, nil, nil, "sess-browser-profiles")

	opened := callBrowserToolOK(t, tool, map[string]any{
		"action": "open", "url": srv.URL + "/", "profile": "work", "headed": false,
	})
	sid, _ := opened["session_id"].(string)
	if sid == "" || opened["profile"] != "work" || opened["headed"] != false {
		t.Fatalf("open with profile/headed = %v", opened)
	}
	if sess, ok := mgr.Get(sid); !ok || !sess.Headless() || sess.Profile() != "work" {
		t.Fatalf("manager session = %+v ok=%v, want headless profile work", sess, ok)
	}
	if mgr.Config().Headless {
		t.Fatalf("per-open headed=false mutated the manager default to headless")
	}

	// Persist a cookie/localStorage value in the named profile, close, reopen.
	callBrowserToolOK(t, tool, map[string]any{
		"action": "evaluate", "session_id": sid,
		"expression": `(() => { document.cookie = 'pwnterm_tool_cookie=tool-v1; Max-Age=86400; Path=/'; localStorage.setItem('pwnterm_tool_key', 'tool-local'); return true; })()`,
	})
	callBrowserToolOK(t, tool, map[string]any{"action": "close", "session_id": sid})

	reopened := callBrowserToolOK(t, tool, map[string]any{
		"action": "open", "url": srv.URL + "/", "profile": "work", "headed": false,
	})
	sid2, _ := reopened["session_id"].(string)
	if sid2 == "" || sid2 == sid {
		t.Fatalf("reopen session id = %q (first %q)", sid2, sid)
	}
	storage := callBrowserToolOK(t, tool, map[string]any{"action": "storage", "session_id": sid2})
	rawStorage, _ := json.Marshal(storage)
	for _, want := range []string{"pwnterm_tool_cookie=tool-v1", "pwnterm_tool_key", "tool-local"} {
		if !strings.Contains(string(rawStorage), want) {
			t.Fatalf("reopened profile storage missing %q: %s", want, rawStorage)
		}
	}

	// Reopening the live session with a different profile or headed mode fails
	// with a clear error; matching options are accepted and reuse the session.
	if got := callBrowserToolFail(t, tool, map[string]any{"action": "open", "session_id": sid2, "profile": "other"}); !strings.Contains(got, "uses profile") {
		t.Fatalf("reopen with different profile error = %q", got)
	}
	if got := callBrowserToolFail(t, tool, map[string]any{"action": "open", "session_id": sid2, "headed": true}); !strings.Contains(got, "already running headless") {
		t.Fatalf("reopen with headed mismatch error = %q", got)
	}
	same := callBrowserToolOK(t, tool, map[string]any{"action": "open", "session_id": sid2, "profile": "work", "headed": false})
	if same["session_id"] != sid2 || same["profile"] != "work" || same["headed"] != false {
		t.Fatalf("idempotent reopen = %v", same)
	}

	// The profile is listed as active, and deleting it while in use is refused.
	list := callBrowserToolOK(t, tool, map[string]any{"action": "profiles"})
	profiles, _ := list["profiles"].([]any)
	if len(profiles) != 1 {
		t.Fatalf("profiles while work is active = %v", list)
	}
	info, _ := profiles[0].(map[string]any)
	if info["name"] != "work" || info["exists"] != true || info["active"] != true {
		t.Fatalf("active profile info = %v", info)
	}
	if got := callBrowserToolFail(t, tool, map[string]any{"action": "profile_delete", "profile": "work"}); !strings.Contains(got, "in use") {
		t.Fatalf("profile_delete active error = %q", got)
	}

	// After close the profile can be deleted.
	callBrowserToolOK(t, tool, map[string]any{"action": "close", "session_id": sid2})
	del := callBrowserToolOK(t, tool, map[string]any{"action": "profile_delete", "profile": "work"})
	if del["status"] != "deleted" || del["profile"] != "work" {
		t.Fatalf("profile_delete after close = %v", del)
	}
	list = callBrowserToolOK(t, tool, map[string]any{"action": "profiles"})
	if list["count"] != float64(0) {
		t.Fatalf("profiles after delete = %v", list)
	}
}
