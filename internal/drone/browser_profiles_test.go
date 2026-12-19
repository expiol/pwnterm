package drone

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

func TestDroneBrowserProfileValidationAndTaskScope(t *testing.T) {
	noChrome := filepath.Join(t.TempDir(), "no-such-chrome")
	profilesRoot := filepath.Join(t.TempDir(), "profiles")
	d, err := New(Config{
		ID: "rt_browser_profiles", Name: "browser-profiles", Role: "worker",
		BrowserChromePath: noChrome, BrowserProfilesDir: profilesRoot,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.closeBrowserSessions()
	defer func() { _ = d.egress.Close() }()
	for _, taskID := range []string{"task-prof", "task-other"} {
		d.roeMu.Lock()
		d.roe[taskID] = fleet.RoESyncPayload{
			TaskID: taskID, RoEHash: "hash-" + taskID,
			ScopePolicy: platform.ScopePolicy{Include: []string{"*"}, AllowPrivateIPs: true},
		}
		d.roeMu.Unlock()
	}
	open := func(taskID, profile string) (fleet.RemoteBrowserResult, error) {
		raw, _ := json.Marshal(fleet.RemoteBrowserOpenRequest{
			TaskID: taskID, RoEHash: "hash-" + taskID, Profile: profile,
		})
		return d.browserOpen(context.Background(), raw)
	}

	// Invalid names are rejected before Chrome discovery and before any profile
	// directory (or its root) is created.
	for _, bad := range []string{"../escape", "a/b", "Bad.Name", strings.Repeat("a", 65)} {
		if _, err := open("task-prof", bad); err == nil || !strings.Contains(err.Error(), "profile name") {
			t.Fatalf("browser_open profile %q error = %v, want profile name validation", bad, err)
		}
	}
	if _, err := os.Stat(profilesRoot); !os.IsNotExist(err) {
		t.Fatalf("invalid remote profile created the profiles root: stat err=%v", err)
	}

	// A valid profile passes validation and fails only at Chrome discovery (this
	// drone points at a missing Chrome); the profiles root is not created yet.
	if _, err := open("task-prof", "work"); err == nil || !strings.Contains(err.Error(), "chrome executable") {
		t.Fatalf("browser_open valid profile error = %v, want missing chrome executable", err)
	}
	if _, err := os.Stat(profilesRoot); !os.IsNotExist(err) {
		t.Fatalf("failed remote open created the profiles root: stat err=%v", err)
	}

	// The same profile name cannot be used by two live sessions for one task.
	d.browserMu.Lock()
	d.browserSessions["br_profile_live"] = &droneBrowserSession{
		id: "br_profile_live", taskID: "task-prof", profile: "work",
		manager: browser.NewManager(browser.Config{ChromePath: noChrome}),
	}
	d.browserMu.Unlock()
	if _, err := open("task-prof", "work"); err == nil || !strings.Contains(err.Error(), "already in use") || !strings.Contains(err.Error(), "br_profile_live") {
		t.Fatalf("duplicate live profile error = %v, want already-in-use naming br_profile_live", err)
	}
	// A different task may use the same logical profile name: drone profiles are
	// task-scoped, so its directory differs and there is no conflict.
	if _, err := open("task-other", "work"); err == nil || !strings.Contains(err.Error(), "chrome executable") {
		t.Fatalf("same profile in another task error = %v, want no conflict (missing chrome)", err)
	}
	d.browserMu.Lock()
	delete(d.browserSessions, "br_profile_live")
	d.browserMu.Unlock()

	// Empty profiles keep the existing validation/default path.
	if _, err := open("task-prof", ""); err == nil || !strings.Contains(err.Error(), "chrome executable") {
		t.Fatalf("browser_open without profile error = %v, want missing chrome executable", err)
	}
}

func TestDroneBrowserProfileScopeAndHeadlessMapping(t *testing.T) {
	root := filepath.Join(t.TempDir(), "profiles")
	a := droneBrowserProfilesDirForTask(root, "task-a")
	aAgain := droneBrowserProfilesDirForTask(root, "task-a")
	b := droneBrowserProfilesDirForTask(root, "task-b")
	if a != aAgain {
		t.Fatalf("task profile dir not deterministic: %q vs %q", a, aAgain)
	}
	if a == b {
		t.Fatalf("different tasks share a profile dir: %q", a)
	}
	for _, dir := range []string{a, b} {
		if filepath.Dir(filepath.Dir(dir)) != root || filepath.Base(filepath.Dir(dir)) != "tasks" {
			t.Fatalf("task profile dir %q not under <root>/tasks/<task-scope>", dir)
		}
		if len(filepath.Base(dir)) != 32 {
			t.Fatalf("task scope segment %q length = %d, want 32 hex chars", filepath.Base(dir), len(filepath.Base(dir)))
		}
	}

	// The root resolves from Config.BrowserProfilesDir first, then
	// PWNTERM_BROWSER_PROFILES_DIR.
	envRoot := filepath.Join(t.TempDir(), "env-profiles")
	t.Setenv(browser.ProfilesDirEnv, envRoot)
	withOverride := &Drone{cfg: Config{BrowserProfilesDir: root}}
	if got := withOverride.browserProfilesDirForTask("task-a"); got != a {
		t.Fatalf("config override dir = %q, want %q", got, a)
	}
	withEnv := &Drone{cfg: Config{}}
	wantEnv := droneBrowserProfilesDirForTask(envRoot, "task-a")
	if got := withEnv.browserProfilesDirForTask("task-a"); got != wantEnv {
		t.Fatalf("env root dir = %q, want %q", got, wantEnv)
	}

	// Headless mapping: nil keeps the drone default (headless); true is
	// headless; false is an explicit per-session headed override.
	if !effectiveDroneBrowserHeadless(nil) {
		t.Fatal("nil Headless should default to headless")
	}
	yes, no := true, false
	if !effectiveDroneBrowserHeadless(&fleet.RemoteBrowserOpenRequest{Headless: &yes}) {
		t.Fatal("Headless=true should stay headless")
	}
	if effectiveDroneBrowserHeadless(&fleet.RemoteBrowserOpenRequest{Headless: &no}) {
		t.Fatal("Headless=false should map to headed")
	}
}
