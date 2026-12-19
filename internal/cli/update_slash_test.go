package cli

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/settings"
	"github.com/expiol/pwnterm/internal/tasks"
	"github.com/expiol/pwnterm/internal/types"
	"github.com/expiol/pwnterm/internal/update"
)

type fakeUpdateRelease struct {
	mu     sync.Mutex
	latest string
	binary []byte
	asset  string
	sha    string
	calls  int32
	down   bool
}

func newFakeUpdateRelease(t *testing.T, latest string, binary []byte) (*fakeUpdateRelease, *httptest.Server) {
	t.Helper()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	f := &fakeUpdateRelease{
		latest: latest,
		binary: append([]byte(nil), binary...),
		asset:  fmt.Sprintf("pwnterm-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext),
	}
	f.sha = fmt.Sprintf("%x", sha256.Sum256(f.binary))
	srv := httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeUpdateRelease) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	latest, binary, asset, sha, down := f.latest, append([]byte(nil), f.binary...), f.asset, f.sha, f.down
	f.mu.Unlock()
	switch {
	case r.URL.Path == "/latest":
		atomic.AddInt32(&f.calls, 1)
		if down {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v" + latest,
			"html_url": "https://example.test/releases/v" + latest,
		})
	case strings.HasSuffix(r.URL.Path, "/checksums.txt"):
		fmt.Fprintf(w, "%s  %s\n", sha, asset)
	case strings.HasSuffix(r.URL.Path, "/"+asset):
		_, _ = w.Write(binary)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeUpdateRelease) setLatest(latest string) {
	f.mu.Lock()
	f.latest = latest
	f.mu.Unlock()
}

func (f *fakeUpdateRelease) setDown(down bool) {
	f.mu.Lock()
	f.down = down
	f.mu.Unlock()
}

func (f *fakeUpdateRelease) apiCalls() int32 { return atomic.LoadInt32(&f.calls) }

func configureReleaseEnv(t *testing.T, srv *httptest.Server) {
	t.Helper()
	t.Setenv("PWNTERM_UPDATE_CHECK_URL", srv.URL+"/latest")
	t.Setenv("PWNTERM_UPDATE_RELEASE_BASE_URL", srv.URL)
}

func newUpdateTestApp(t *testing.T, version string) *App {
	t.Helper()
	app := newSlashTestApp(t)
	app.version = version
	return app
}

func writeUpdateCacheFile(t *testing.T, latest, dismissed string, checkedAt time.Time) {
	t.Helper()
	entry := map[string]any{
		"latest_version": latest,
		"url":            "https://example.test/releases/v" + latest,
		"checked_at":     checkedAt.UTC().Format(time.RFC3339),
	}
	if dismissed != "" {
		entry["dismissed_version"] = dismissed
	}
	data, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(updateCachePath(), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func updateCachePath() string {
	return filepath.Join(os.Getenv("PWNTERM_HOME"), "update-check.json")
}

func TestSlashUpdateUpToDateAndErrors(t *testing.T) {
	f, srv := newFakeUpdateRelease(t, "1.0.0", nil)
	configureReleaseEnv(t, srv)
	app := newUpdateTestApp(t, "1.0.0")

	var promptCalled bool
	app.promptHook = func(string, bool) (string, error) {
		promptCalled = true
		return "", nil
	}
	out, handled, exit := app.handleSlash("/update")
	if !handled || exit || out != "✓ PwnTerm v1.0.0 is up to date." {
		t.Fatalf("/update up-to-date = %q handled=%v exit=%v", out, handled, exit)
	}
	if promptCalled {
		t.Fatal("up-to-date check must not ask to update")
	}

	// A failed check reports the error and does not prompt.
	f.setDown(true)
	out, handled, exit = app.handleSlash("/update")
	if !handled || exit || !strings.HasPrefix(out, "✗ Update check failed:") {
		t.Fatalf("/update check error = %q handled=%v exit=%v", out, handled, exit)
	}
	if promptCalled {
		t.Fatal("failed check must not ask to update")
	}

	// Offline/connection error is also a clean check-failed message.
	f.setDown(false)
	srv.Close()
	out, handled, exit = app.handleSlash("/update")
	if !handled || exit || !strings.HasPrefix(out, "✗ Update check failed:") {
		t.Fatalf("/update offline = %q handled=%v exit=%v", out, handled, exit)
	}
}

func TestSlashUpdateConfirmYesAppliesVerifiedRelease(t *testing.T) {
	newBinary := []byte("#!/bin/sh\necho pwnterm-updated\n")
	_, srv := newFakeUpdateRelease(t, "9.9.9", newBinary)
	configureReleaseEnv(t, srv)

	app := newUpdateTestApp(t, "1.0.0")
	target := filepath.Join(t.TempDir(), "pwnterm")
	if err := os.WriteFile(target, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	var applyCalls int32
	app.updateApplyFn = func(ctx context.Context, opts update.ApplyOptions) (update.ApplyResult, error) {
		atomic.AddInt32(&applyCalls, 1)
		opts.TargetExecPath = target
		return update.Apply(ctx, opts)
	}
	var promptLabel string
	app.promptHook = func(label string, _ bool) (string, error) {
		promptLabel = label
		return "y", nil
	}

	out, handled, exit := app.handleSlash("/update")
	if !handled || exit {
		t.Fatalf("/update handled=%v exit=%v out=%q", handled, exit, out)
	}
	wantPrompt := "Update available! v1.0.0 → v9.9.9. Update now? [y/N]: "
	if promptLabel != wantPrompt {
		t.Fatalf("prompt label = %q, want %q", promptLabel, wantPrompt)
	}
	for _, want := range []string{"Downloading v9.9.9…", "Verifying SHA-256 and installing v9.9.9…", "✓ Updated PwnTerm to v9.9.9. Please restart PwnTerm."} {
		if !strings.Contains(out, want) {
			t.Fatalf("/update output missing %q:\n%s", want, out)
		}
	}
	if got := atomic.LoadInt32(&applyCalls); got != 1 {
		t.Fatalf("apply calls = %d, want 1", got)
	}
	installed, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	if string(installed) != string(newBinary) {
		t.Fatalf("installed binary = %q, want %q", installed, newBinary)
	}
	if app.installedVersion != "9.9.9" {
		t.Fatalf("installedVersion = %q, want 9.9.9", app.installedVersion)
	}
	if hint, ok := app.startupUpdateHint(); !ok || !strings.Contains(hint.Plain, "restart pwnterm") || hint.Tone != "yellow" {
		t.Fatalf("post-update hint = %+v ok=%v, want restart reminder", hint, ok)
	}
	// A second /update must not reinstall the release already on disk.
	out, handled, exit = app.handleSlash("/update")
	if !handled || exit || !strings.Contains(out, "already installed") {
		t.Fatalf("second /update = %q handled=%v exit=%v", out, handled, exit)
	}
	if got := atomic.LoadInt32(&applyCalls); got != 1 {
		t.Fatalf("apply calls after second /update = %d, want 1", got)
	}
}

func TestSlashUpdateDeclineIsOneTimeAndDoesNotDismiss(t *testing.T) {
	f, srv := newFakeUpdateRelease(t, "9.9.9", []byte("new"))
	configureReleaseEnv(t, srv)
	app := newUpdateTestApp(t, "1.0.0")
	var applyCalls int32
	app.updateApplyFn = func(context.Context, update.ApplyOptions) (update.ApplyResult, error) {
		atomic.AddInt32(&applyCalls, 1)
		return update.ApplyResult{}, nil
	}

	// n, empty Enter and EOF all mean "not now": none may persist a dismissal.
	cases := []struct {
		name   string
		answer string
		err    error
	}{
		{name: "n", answer: "n"},
		{name: "empty", answer: ""},
		{name: "EOF", answer: "", err: io.EOF},
	}
	for _, tc := range cases {
		// Reset the availability state so each case is asked again from scratch.
		f.setLatest("9.9.9")
		app.promptHook = func(string, bool) (string, error) { return tc.answer, tc.err }
		out, handled, exit := app.handleSlash("/update")
		if !handled || exit || !strings.Contains(out, "Update skipped. Run /update anytime to upgrade to v9.9.9.") {
			t.Fatalf("%s decline = %q handled=%v exit=%v", tc.name, out, handled, exit)
		}
		if strings.Contains(out, "until the next version") {
			t.Fatalf("%s decline must not claim a dismissal: %q", tc.name, out)
		}
		raw, err := os.ReadFile(updateCachePath())
		if err != nil {
			t.Fatalf("%s: read cache: %v", tc.name, err)
		}
		var cached map[string]any
		if err := json.Unmarshal(raw, &cached); err != nil {
			t.Fatal(err)
		}
		if _, has := cached["dismissed_version"]; has {
			t.Fatalf("%s decline persisted dismissed_version: %s", tc.name, raw)
		}
		peek, ok := update.PeekCached("1.0.0", updateCachePath())
		if !ok || peek.Dismissed() || !peek.Available {
			t.Fatalf("%s: PeekCached = %+v ok=%v, want available and not dismissed", tc.name, peek, ok)
		}
		// The startup hint keeps showing until the operator explicitly skips
		// until the next version.
		if hint, ok := app.startupUpdateHint(); !ok || !strings.Contains(hint.Plain, "v1.0.0 → v9.9.9 available") {
			t.Fatalf("%s: startup hint = %+v ok=%v, want still shown", tc.name, hint, ok)
		}
	}
	if got := atomic.LoadInt32(&applyCalls); got != 0 {
		t.Fatalf("apply calls after declines = %d, want 0", got)
	}
	// Each decline still forced a fresh check and asked again (3 declines + 0 apply).
	if got := f.apiCalls(); got < int32(len(cases)) {
		t.Fatalf("declines made %d API calls, want >= %d", got, len(cases))
	}
	// An explicit dismissal (TUI "Skip until next version" action) is the only
	// thing that hides the hint; /update still bypasses it.
	if err := update.DismissVersion(updateCachePath(), "9.9.9"); err != nil {
		t.Fatalf("DismissVersion: %v", err)
	}
	if hint, ok := app.startupUpdateHint(); ok {
		t.Fatalf("startup hint should be hidden after explicit dismissal, got %+v", hint)
	}
	label := ""
	app.promptHook = func(l string, _ bool) (string, error) { label = l; return "n", nil }
	if _, _, _ = app.handleSlash("/update"); !strings.Contains(label, "Update available! v1.0.0 → v9.9.9") {
		t.Fatalf("/update after dismissal prompt = %q, want fresh question", label)
	}
}

func TestSlashUpdateRejectsLegacyArgsAndMenuItems(t *testing.T) {
	f, srv := newFakeUpdateRelease(t, "9.9.9", nil)
	configureReleaseEnv(t, srv)
	app := newUpdateTestApp(t, "1.0.0")
	for _, line := range []string{"/update check", "/update force", "/update bogus", "/upgrade check"} {
		out, handled, exit := app.handleSlash(line)
		if !handled || exit {
			t.Fatalf("%s handled=%v exit=%v", line, handled, exit)
		}
		if out != "usage: /update  —  check for and install the latest PwnTerm release" {
			t.Fatalf("%s output = %q, want usage", line, out)
		}
	}
	if got := f.apiCalls(); got != 0 {
		t.Fatalf("legacy args made %d update API calls, want 0", got)
	}
	if isBareUpdateSlash("/update check") || isBareUpdateSlash("/update force") {
		t.Fatal("args must not be treated as the bare interactive /update")
	}
	if !isBareUpdateSlash("/update") || !isBareUpdateSlash("  /upgrade  ") {
		t.Fatal("bare /update and /upgrade must route to the interactive flow")
	}

	// The palette offers /update as a directly submittable command, with no
	// check|force argument entries.
	top := app.slashMenu("/upd")
	found := false
	for _, it := range top {
		if it.Label == "/update" {
			found = true
			if it.Insert != "/update" || !it.Submit {
				t.Fatalf("/update palette item = %+v, want direct submit", it)
			}
		}
	}
	if !found {
		t.Fatalf("slashMenu(/upd) missing /update: %+v", top)
	}
	if args := app.slashMenu("/update "); len(args) != 0 {
		t.Fatalf("/update arg menu = %+v, want empty", args)
	}
	if args := app.slashMenu("/upgrade "); len(args) != 0 {
		t.Fatalf("/upgrade arg menu = %+v, want empty", args)
	}

	help := app.helpText()
	if !strings.Contains(help, "/update") || strings.Contains(help, "check|force") {
		t.Fatalf("help text still advertises check|force:\n%s", help)
	}
}

func TestSlashUpdateGuardsConcurrencyDevBuildAndProxyLock(t *testing.T) {
	f, srv := newFakeUpdateRelease(t, "9.9.9", nil)
	configureReleaseEnv(t, srv)
	app := newUpdateTestApp(t, "1.0.0")

	if isBusySafeSlash("/update") || isBusySafeSlash("/upgrade") {
		t.Fatal("/update and /upgrade must not be busy-safe (no concurrent model turn + self-update)")
	}
	if !isBusySafeSlash("/status") {
		t.Fatal("/status should remain busy-safe")
	}

	// An in-flight update rejects re-entry without touching the network.
	app.updating.Store(true)
	out, handled, exit := app.handleSlash("/update")
	if !handled || exit || out != "An update is already in progress." {
		t.Fatalf("concurrent /update = %q handled=%v exit=%v", out, handled, exit)
	}
	app.updating.Store(false)
	if got := f.apiCalls(); got != 0 {
		t.Fatalf("concurrent /update made %d API calls", got)
	}

	// Development builds get an explicit message instead of a bogus "up to date".
	devApp := newUpdateTestApp(t, "dev")
	out, _, _ = devApp.handleSlash("/update")
	if !strings.HasPrefix(out, "✗ Update check failed:") || !strings.Contains(out, "release build") {
		t.Fatalf("dev /update = %q, want release-build explanation", out)
	}
	if hint, ok := devApp.startupUpdateHint(); ok {
		t.Fatalf("dev build should not show an update hint, got %+v", hint)
	}

	// Locked kill-switch: /update must refuse instead of dialing GitHub direct.
	locked := newUpdateTestApp(t, "1.0.0")
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.Addr().String()
	_ = dead.Close()
	_, _ = locked.egressGateway.SetUpstream(context.Background(), egress.UpstreamConfig{URL: "http://" + deadAddr}, true)
	if !locked.egressGateway.UpstreamStatus().Locked {
		t.Fatal("test setup: gateway should be locked")
	}
	callsBefore := f.apiCalls()
	out, handled, exit = locked.handleSlash("/update")
	if !handled || exit {
		t.Fatalf("locked /update handled=%v exit=%v", handled, exit)
	}
	if !strings.HasPrefix(out, "✗ Update check failed:") || !strings.Contains(out, "LOCKED") {
		t.Fatalf("locked /update = %q, want kill-switch refusal", out)
	}
	if got := f.apiCalls(); got != callsBefore {
		t.Fatalf("locked /update dialed the API (%d new calls)", got-callsBefore)
	}
}

func TestUpdateHintRenderingFromCache(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	app := newBannerTestApp(t, "https://api.openai.com/v1")
	app.version = "1.0.0"

	// With no cache there is no hint at all.
	if hint, ok := app.startupUpdateHint(); ok {
		t.Fatalf("unexpected hint without cache: %+v", hint)
	}
	if out := renderPlainBanner(t, app); strings.Contains(out, "available · /update") || strings.Contains(out, "update   ") {
		t.Fatalf("default banner unexpectedly shows update hint:\n%s", out)
	}

	writeUpdateCacheFile(t, "9.9.9", "", time.Now())
	hint, ok := app.startupUpdateHint()
	if !ok || hint.Plain != "v1.0.0 → v9.9.9 available · /update to upgrade" || hint.Tone != "green" {
		t.Fatalf("hint = %+v ok=%v", hint, ok)
	}

	var buf strings.Builder
	u := app.newUI(false)
	u.out = &buf
	u.err = &buf
	u.color = false
	u.showUpdateHint = true
	u.banner(app)
	out := buf.String()
	if strings.Count(out, "available · /update to upgrade") != 1 {
		t.Fatalf("banner should contain exactly one inline update hint:\n%s", out)
	}
	if !strings.Contains(out, "update   v1.0.0 → v9.9.9 available · /update to upgrade") {
		t.Fatalf("banner hint row missing:\n%s", out)
	}
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if n := len([]rune(line)); n > 80 {
			t.Fatalf("banner line with hint exceeds 80 columns (%d): %q", n, line)
		}
	}

	// Same version, dismissed version, disabled checks, dev build and
	// installedVersion all suppress/alter the hint appropriately.
	writeUpdateCacheFile(t, "1.0.0", "", time.Now())
	if _, ok := app.startupUpdateHint(); ok {
		t.Fatal("equal latest version must not show a hint")
	}
	writeUpdateCacheFile(t, "9.9.9", "9.9.9", time.Now())
	if _, ok := app.startupUpdateHint(); ok {
		t.Fatal("dismissed latest version must not show a hint")
	}
	writeUpdateCacheFile(t, "9.9.10", "9.9.9", time.Now())
	if hint, ok := app.startupUpdateHint(); !ok || !strings.Contains(hint.Plain, "v9.9.10") {
		t.Fatalf("newer version after dismissal should show, got %+v ok=%v", hint, ok)
	}

	t.Setenv("PWNTERM_NO_UPDATE_CHECK", "1")
	if _, ok := app.startupUpdateHint(); ok {
		t.Fatal("PWNTERM_NO_UPDATE_CHECK=1 must hide the hint")
	}
	t.Setenv("PWNTERM_NO_UPDATE_CHECK", "")
	t.Setenv("PWNTERM_UPDATE_CHECK", "0")
	if _, ok := app.startupUpdateHint(); ok {
		t.Fatal("PWNTERM_UPDATE_CHECK=0 must hide the hint")
	}
	t.Setenv("PWNTERM_UPDATE_CHECK", "")

	disabled := false
	app.settings.AutoUpdateCheck = &disabled
	if _, ok := app.startupUpdateHint(); ok {
		t.Fatal("settings.autoUpdateCheck=false must hide the hint")
	}
	enabled := true
	app.settings.AutoUpdateCheck = &enabled
	if _, ok := app.startupUpdateHint(); !ok {
		t.Fatal("settings.autoUpdateCheck=true should allow the hint")
	}

	app.version = "dev"
	if _, ok := app.startupUpdateHint(); ok {
		t.Fatal("dev build must not show an update hint")
	}
	app.version = "1.0.0"
	app.installedVersion = "9.9.10"
	hint, ok = app.startupUpdateHint()
	if !ok || hint.Plain != "updated to v9.9.10 — restart pwnterm to use it" || hint.Tone != "yellow" {
		t.Fatalf("installedVersion hint = %+v ok=%v", hint, ok)
	}
	// The restart reminder is shown even when automatic checks are disabled.
	t.Setenv("PWNTERM_NO_UPDATE_CHECK", "1")
	if _, ok := app.startupUpdateHint(); !ok {
		t.Fatal("restart reminder should survive PWNTERM_NO_UPDATE_CHECK")
	}
}

func TestUpdateBackgroundRefreshRespectsTTLAndDismissal(t *testing.T) {
	f, srv := newFakeUpdateRelease(t, "9.9.9", nil)
	configureReleaseEnv(t, srv)
	app := newUpdateTestApp(t, "1.0.0")

	// Stale cache: one silent refresh updates the cache and preserves the
	// operator's dismissed_version.
	writeUpdateCacheFile(t, "1.0.0", "1.0.0", time.Now().Add(-72*time.Hour))
	app.refreshUpdateCache(context.Background())
	if got := f.apiCalls(); got != 1 {
		t.Fatalf("stale refresh API calls = %d, want 1", got)
	}
	peek, ok := update.PeekCached("1.0.0", updateCachePath())
	if !ok || !peek.Available || peek.LatestVersion != "9.9.9" {
		t.Fatalf("cache after refresh = %+v ok=%v", peek, ok)
	}
	if peek.DismissedVersion != "1.0.0" || peek.Dismissed() {
		t.Fatalf("dismissed_version after refresh = %q (dismissed=%v), want preserved 1.0.0 and lifted", peek.DismissedVersion, peek.Dismissed())
	}

	// Fresh cache: no network request at all.
	app.refreshUpdateCache(context.Background())
	if got := f.apiCalls(); got != 1 {
		t.Fatalf("fresh-cache refresh API calls = %d, want 1", got)
	}

	// Disabled automatic checks skip the background refresh entirely.
	disabled := false
	app.settings.AutoUpdateCheck = &disabled
	writeUpdateCacheFile(t, "1.0.0", "", time.Now().Add(-72*time.Hour))
	app.startUpdateBackgroundRefresh()
	time.Sleep(100 * time.Millisecond)
	if got := f.apiCalls(); got != 1 {
		t.Fatalf("disabled background refresh API calls = %d, want 1", got)
	}
}

func TestUpdateBackgroundRefreshSkippedWhenLocked(t *testing.T) {
	f, srv := newFakeUpdateRelease(t, "9.9.9", nil)
	configureReleaseEnv(t, srv)
	app := newUpdateTestApp(t, "1.0.0")
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.Addr().String()
	_ = dead.Close()
	_, _ = app.egressGateway.SetUpstream(context.Background(), egress.UpstreamConfig{URL: "http://" + deadAddr}, true)
	if !app.egressGateway.UpstreamStatus().Locked {
		t.Fatal("test setup: gateway should be locked")
	}
	writeUpdateCacheFile(t, "1.0.0", "", time.Now().Add(-72*time.Hour))
	app.startUpdateBackgroundRefresh()
	time.Sleep(100 * time.Millisecond)
	if got := f.apiCalls(); got != 0 {
		t.Fatalf("locked background refresh made %d API calls, want 0", got)
	}
	if app.updateBlockedReason() == "" {
		t.Fatal("locked egress should yield a blocked reason")
	}
}

// newUpdateTUISession builds a minimal TUI session whose key channel is
// controlled by the test. It mirrors the wiring in runInteractiveTUI without
// needing a real PTY.
func newUpdateTUISession(t *testing.T) (*App, *tuiSession, *syncBuffer, chan keyMsg) {
	t.Helper()
	app := newUpdateTestApp(t, "1.0.0")
	app.config.PrintMode = false
	buf := &syncBuffer{}
	out := &crlfWriter{w: buf}
	u := app.newUI(true)
	u.out = out
	u.err = out
	u.color = false
	keys := make(chan keyMsg, 32)
	s := &tuiSession{app: app, u: u, out: out, keys: keys}
	s.ed = &lineEditor{
		app:         app,
		out:         out,
		prompt:      app.composerPrompt(90),
		placeholder: "Type a message or / for commands",
		width:       90,
		height:      30,
		color:       false,
	}
	return app, s, buf, keys
}

func waitBufferContains(t *testing.T, buf *syncBuffer, substr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(buf.String(), substr) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %q in TUI output:\n%s", substr, buf.String())
}

func TestTUIUpdateNowPickerAsksAndApplies(t *testing.T) {
	newBinary := []byte("#!/bin/sh\necho tui-updated\n")
	_, srv := newFakeUpdateRelease(t, "9.9.9", newBinary)
	configureReleaseEnv(t, srv)
	app, s, buf, keys := newUpdateTUISession(t)

	target := filepath.Join(t.TempDir(), "pwnterm")
	if err := os.WriteFile(target, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	app.updateApplyFn = func(ctx context.Context, opts update.ApplyOptions) (update.ApplyResult, error) {
		opts.TargetExecPath = target
		return update.Apply(ctx, opts)
	}

	done := make(chan struct{})
	go func() {
		s.runInteractiveUpdate()
		close(done)
	}()

	// Picker opens with the two Codex-style choices (no check|force menu).
	waitBufferContains(t, buf, "Update available!")
	text := buf.String()
	for _, want := range []string{"Update now", "Skip until next version", "v1.0.0 → v9.9.9"} {
		if !strings.Contains(text, want) {
			t.Fatalf("picker output missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "check|force") {
		t.Fatalf("picker still exposes check|force:\n%s", text)
	}
	// Default selection is "Update now".
	keys <- keyMsg{ev: keyEvent{kind: keyEnter}}

	waitBufferContains(t, buf, "Updated PwnTerm to v9.9.9. Please restart PwnTerm.")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("runInteractiveUpdate did not return:\n%s", buf.String())
	}
	installed, err := os.ReadFile(target)
	if err != nil || string(installed) != string(newBinary) {
		t.Fatalf("installed binary = %q err=%v", installed, err)
	}
	if app.installedVersion != "9.9.9" {
		t.Fatalf("installedVersion = %q, want 9.9.9", app.installedVersion)
	}
	if hint, ok := app.startupUpdateHint(); !ok || !strings.Contains(hint.Plain, "restart pwnterm") {
		t.Fatalf("post-update hint = %+v ok=%v", hint, ok)
	}
}

func TestTUIUpdateSkipOneTimeDoesNotDismiss(t *testing.T) {
	_, srv := newFakeUpdateRelease(t, "9.9.9", []byte("new"))
	configureReleaseEnv(t, srv)
	app, s, buf, keys := newUpdateTUISession(t)
	var applyCalls int32
	app.updateApplyFn = func(context.Context, update.ApplyOptions) (update.ApplyResult, error) {
		atomic.AddInt32(&applyCalls, 1)
		return update.ApplyResult{}, nil
	}

	done := make(chan struct{})
	go func() {
		s.runInteractiveUpdate()
		close(done)
	}()
	waitBufferContains(t, buf, "Skip until next version")
	text := buf.String()
	for _, want := range []string{"Update now", "Skip", "Skip until next version"} {
		if !strings.Contains(text, want) {
			t.Fatalf("picker missing %q:\n%s", want, text)
		}
	}
	// Move to the second option (one-time Skip) and select it.
	keys <- keyMsg{ev: keyEvent{kind: keyDown}}
	keys <- keyMsg{ev: keyEvent{kind: keyEnter}}
	waitBufferContains(t, buf, "Update skipped. Run /update anytime to upgrade to v9.9.9.")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("runInteractiveUpdate did not return:\n%s", buf.String())
	}
	if got := atomic.LoadInt32(&applyCalls); got != 0 {
		t.Fatalf("apply calls after skip = %d, want 0", got)
	}
	peek, ok := update.PeekCached("1.0.0", updateCachePath())
	if !ok || peek.Dismissed() || peek.DismissedVersion != "" {
		t.Fatalf("one-time Skip must not persist a dismissal: %+v ok=%v", peek, ok)
	}
	raw, err := os.ReadFile(updateCachePath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "dismissed_version") {
		t.Fatalf("one-time Skip wrote dismissed_version: %s", raw)
	}
	if hint, ok := app.startupUpdateHint(); !ok || !strings.Contains(hint.Plain, "v1.0.0 → v9.9.9 available") {
		t.Fatalf("one-time Skip should leave the startup hint visible, got %+v ok=%v", hint, ok)
	}
}

func TestTUIUpdateSkipUntilNextVersionDismisses(t *testing.T) {
	f, srv := newFakeUpdateRelease(t, "9.9.9", []byte("new"))
	configureReleaseEnv(t, srv)
	app, s, buf, keys := newUpdateTUISession(t)
	var applyCalls int32
	app.updateApplyFn = func(context.Context, update.ApplyOptions) (update.ApplyResult, error) {
		atomic.AddInt32(&applyCalls, 1)
		return update.ApplyResult{}, nil
	}

	done := make(chan struct{})
	go func() {
		s.runInteractiveUpdate()
		close(done)
	}()
	waitBufferContains(t, buf, "Skip until next version")
	// Move past "Update now" and "Skip" to the third option, then select it.
	keys <- keyMsg{ev: keyEvent{kind: keyDown}}
	keys <- keyMsg{ev: keyEvent{kind: keyDown}}
	keys <- keyMsg{ev: keyEvent{kind: keyEnter}}
	waitBufferContains(t, buf, "Update skipped until the next version (v9.9.9)")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("runInteractiveUpdate did not return:\n%s", buf.String())
	}
	if got := atomic.LoadInt32(&applyCalls); got != 0 {
		t.Fatalf("apply calls after skip = %d, want 0", got)
	}
	peek, ok := update.PeekCached("1.0.0", updateCachePath())
	if !ok || !peek.Dismissed() || peek.DismissedVersion != "9.9.9" {
		t.Fatalf("cache after Skip until next version = %+v ok=%v, want dismissed 9.9.9", peek, ok)
	}
	if hint, ok := app.startupUpdateHint(); ok {
		t.Fatalf("startup hint should be hidden after Skip until next version, got %+v", hint)
	}
	if got := f.apiCalls(); got == 0 {
		t.Fatal("TUI check did not hit the release API")
	}
}

func TestTUIUpdateEscCancelsApplyAndReportsTruthfully(t *testing.T) {
	_, srv := newFakeUpdateRelease(t, "9.9.9", []byte("new"))
	configureReleaseEnv(t, srv)
	app, s, buf, keys := newUpdateTUISession(t)
	app.updateApplyFn = func(ctx context.Context, opts update.ApplyOptions) (update.ApplyResult, error) {
		if opts.Progress != nil {
			opts.Progress(update.Progress{Stage: "downloading", Version: "9.9.9", Percent: 40})
		}
		<-ctx.Done()
		return update.ApplyResult{}, ctx.Err()
	}

	done := make(chan struct{})
	go func() {
		s.runInteractiveUpdate()
		close(done)
	}()
	waitBufferContains(t, buf, "Update now")
	keys <- keyMsg{ev: keyEvent{kind: keyEnter}}
	waitBufferContains(t, buf, "Downloading v9.9.9… 40%")
	keys <- keyMsg{ev: keyEvent{kind: keyEsc}}
	waitBufferContains(t, buf, "Update canceled — nothing was changed.")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("runInteractiveUpdate did not return after Esc:\n%s", buf.String())
	}
	if app.installedVersion != "" {
		t.Fatalf("installedVersion = %q after cancel, want empty", app.installedVersion)
	}
}

func TestTUIUpdateCheckEscCancelsAndBusyGuard(t *testing.T) {
	_, srv := newFakeUpdateRelease(t, "9.9.9", nil)
	configureReleaseEnv(t, srv)
	app, s, buf, keys := newUpdateTUISession(t)

	checkStarted := make(chan struct{})
	release := make(chan struct{})
	app.updateCheckFn = func(ctx context.Context, opts update.Options) (update.Result, error) {
		close(checkStarted)
		<-release
		<-ctx.Done()
		return update.Result{}, ctx.Err()
	}
	done := make(chan struct{})
	go func() {
		s.runInteractiveUpdate()
		close(done)
	}()
	<-checkStarted
	keys <- keyMsg{ev: keyEvent{kind: keyEsc}}
	waitBufferContains(t, buf, "Update check canceled.")
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("runInteractiveUpdate did not return after check cancel:\n%s", buf.String())
	}

	// While a model turn is busy, executeLine refuses rather than starting an
	// update; the key path queues non-busy-safe slash commands instead.
	app.updateCheckFn = nil
	s.busy = true
	fired := false
	s.app.updateCheckFn = func(context.Context, update.Options) (update.Result, error) {
		fired = true
		return update.Result{}, nil
	}
	if s.executeLine("/update") {
		t.Fatal("busy /update should not exit the session")
	}
	if fired {
		t.Fatal("busy /update must not start an update check")
	}
	waitBufferContains(t, buf, "cannot run while a turn is active")
}

func TestTUIExecuteLineLegacyUpdateArgsShowUsage(t *testing.T) {
	_, srv := newFakeUpdateRelease(t, "9.9.9", nil)
	configureReleaseEnv(t, srv)
	_, s, buf, _ := newUpdateTUISession(t)
	if s.executeLine("/update check") {
		t.Fatal("/update check should not exit")
	}
	waitBufferContains(t, buf, "usage: /update")
	if strings.Contains(buf.String(), "Update available!") {
		t.Fatalf("/update check must not open the update flow:\n%s", buf.String())
	}
}

// TestUpdateUsesTaskProxyProfileForCheckAndApply pins the v3.2 task-level
// egress binding: with a task DefaultProxyProfile set, background refresh and
// `/update` (check + checksums + download + install) tunnel through the named
// profile's egress gateway instead of dialing direct or using the global proxy.
func TestUpdateUsesTaskProxyProfileForCheckAndApply(t *testing.T) {
	newBinary := []byte("#!/bin/sh\necho profile-updated\n")
	_, srv := newFakeUpdateRelease(t, "9.9.9", newBinary)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxyB := startCLIMockProxy(t, u.Host)
	proxyA := startCLIMockProxy(t, u.Host)
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{
		"egress-b": {URL: "http://" + proxyB.addr()},
	})
	app.version = "1.0.0"
	configureReleaseEnv(t, srv)
	bindProxyTestTask(t, app, "egress-b", nil)
	// A global pinned proxy also exists: the task default profile must win.
	setCLIGlobalProxyA(t, app, proxyA)

	// Background/refresh check goes through the task profile route.
	writeUpdateCacheFile(t, "1.0.0", "", time.Now().Add(-72*time.Hour))
	app.refreshUpdateCache(context.Background())
	if proxyB.count() == 0 {
		t.Fatal("background update refresh did not tunnel through the task proxy profile")
	}
	peek, ok := update.PeekCached("1.0.0", updateCachePath())
	if !ok || !peek.Available || peek.LatestVersion != "9.9.9" {
		t.Fatalf("cache after profile refresh = %+v ok=%v", peek, ok)
	}

	// `/update` confirm -> apply: every request must use the profile route.
	target := filepath.Join(t.TempDir(), "pwnterm")
	if err := os.WriteFile(target, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	var applyCalls int32
	app.updateApplyFn = func(ctx context.Context, opts update.ApplyOptions) (update.ApplyResult, error) {
		atomic.AddInt32(&applyCalls, 1)
		opts.TargetExecPath = target
		return update.Apply(ctx, opts)
	}
	app.promptHook = func(string, bool) (string, error) { return "y", nil }
	before := proxyB.count()
	out, handled, exit := app.handleSlash("/update")
	if !handled || exit || !strings.Contains(out, "✓ Updated PwnTerm to v9.9.9. Please restart PwnTerm.") {
		t.Fatalf("/update via task profile = %q handled=%v exit=%v", out, handled, exit)
	}
	if got := atomic.LoadInt32(&applyCalls); got != 1 {
		t.Fatalf("apply calls = %d, want 1", got)
	}
	if proxyB.count() <= before {
		t.Fatal("/update did not tunnel its check/download through the task proxy profile")
	}
	installed, err := os.ReadFile(target)
	if err != nil || string(installed) != string(newBinary) {
		t.Fatalf("installed binary = %q err=%v, want fake release", installed, err)
	}
	if got := proxyA.count(); got != 0 {
		t.Fatalf("update traffic used the global proxy %d times despite the task default profile", got)
	}
}

// TestUpdateTaskProxyProfileFailsClosed covers the two fail-closed cases: a
// task references a profile missing from settings.ProxyProfiles, and a profile
// whose upstream is unreachable. Neither may direct-dial the release API; the
// manual /update error must be clear and background refresh must stay silent.
func TestUpdateTaskProxyProfileFailsClosed(t *testing.T) {
	// (a) Task default points at a profile that no longer exists.
	f, srv := newFakeUpdateRelease(t, "9.9.9", nil)
	configureReleaseEnv(t, srv)
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{"egress-b": {URL: "http://127.0.0.1:1"}})
	app.version = "1.0.0"
	task := bindProxyTestTask(t, app, "egress-b", nil)
	ghost := "ghost"
	if _, err := app.platform.Store().UpdateTask(context.Background(), task.ID, platform.UpdateTaskInput{DefaultProxyProfile: &ghost}); err != nil {
		t.Fatalf("retarget task default profile: %v", err)
	}
	app.promptHook = func(string, bool) (string, error) {
		t.Fatal("blocked /update must not ask to update")
		return "", nil
	}
	out, handled, exit := app.handleSlash("/update")
	if !handled || exit || !strings.HasPrefix(out, "✗ Update check failed:") || !strings.Contains(out, "ghost") {
		t.Fatalf("missing-profile /update = %q handled=%v exit=%v", out, handled, exit)
	}
	if got := f.apiCalls(); got != 0 {
		t.Fatalf("missing-profile /update made %d API calls, want 0 (no direct dial)", got)
	}
	writeUpdateCacheFile(t, "1.0.0", "", time.Now().Add(-72*time.Hour))
	app.startUpdateBackgroundRefresh()
	app.refreshUpdateCache(context.Background())
	time.Sleep(100 * time.Millisecond)
	if got := f.apiCalls(); got != 0 {
		t.Fatalf("missing-profile background refresh made %d API calls, want 0", got)
	}
	if reason := app.updateBlockedReason(); !strings.Contains(reason, "ghost") {
		t.Fatalf("updateBlockedReason = %q, want missing-profile explanation", reason)
	}

	// (b) Profile exists but its upstream is unreachable: the profile gateway
	// probe fails closed and the release API is never reached directly.
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.Addr().String()
	_ = dead.Close()
	f2, srv2 := newFakeUpdateRelease(t, "9.9.9", nil)
	configureReleaseEnv(t, srv2)
	app2 := newProxyCLIApp(t, map[string]settings.ProxyProfile{"dead": {URL: "http://" + deadAddr}})
	app2.version = "1.0.0"
	bindProxyTestTask(t, app2, "dead", nil)
	app2.promptHook = func(string, bool) (string, error) {
		t.Fatal("blocked /update must not ask to update")
		return "", nil
	}
	out, handled, exit = app2.handleSlash("/update")
	if !handled || exit || !strings.HasPrefix(out, "✗ Update check failed:") {
		t.Fatalf("unreachable-profile /update = %q handled=%v exit=%v", out, handled, exit)
	}
	if !strings.Contains(out, "dead") || !strings.Contains(out, "unreachable") {
		t.Fatalf("unreachable-profile /update error not clear: %q", out)
	}
	if got := f2.apiCalls(); got != 0 {
		t.Fatalf("unreachable-profile /update made %d API calls, want 0 (no direct dial)", got)
	}
	writeUpdateCacheFile(t, "1.0.0", "", time.Now().Add(-72*time.Hour))
	app2.refreshUpdateCache(context.Background())
	if got := f2.apiCalls(); got != 0 {
		t.Fatalf("unreachable-profile background refresh made %d API calls, want 0", got)
	}
}

// newUpdateSideEventSession returns a TUI session with live side-event channels
// so the update loops can be tested for starvation.
func newUpdateSideEventSession(t *testing.T) (*App, *tuiSession, *syncBuffer, chan keyMsg) {
	t.Helper()
	app, s, buf, keys := newUpdateTUISession(t)
	s.proxyAlerts = make(chan proxyDisconnectAlert, 4)
	s.remoteInputs = make(chan remoteInputMsg, 16)
	s.agentEvents = make(chan types.AgentRun, 32)
	s.taskNotices = make(chan tasks.TaskNotification, 32)
	return app, s, buf, keys
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

// TestTUIUpdateDrainsSideEventsWhileApplying proves the apply loop keeps
// draining agent events, remote inputs and task notices (the producers never
// block on full buffers) and replays them after the update finishes.
func TestTUIUpdateDrainsSideEventsWhileApplying(t *testing.T) {
	_, srv := newFakeUpdateRelease(t, "9.9.9", []byte("new"))
	configureReleaseEnv(t, srv)
	app, s, buf, keys := newUpdateSideEventSession(t)
	releaseApply := make(chan struct{})
	app.updateApplyFn = func(ctx context.Context, opts update.ApplyOptions) (update.ApplyResult, error) {
		if opts.Progress != nil {
			opts.Progress(update.Progress{Stage: "downloading", Version: "9.9.9", Percent: 40})
		}
		select {
		case <-releaseApply:
			return update.ApplyResult{Version: "9.9.9"}, nil
		case <-ctx.Done():
			return update.ApplyResult{}, ctx.Err()
		}
	}

	done := make(chan struct{})
	go func() {
		s.runInteractiveUpdate()
		close(done)
	}()
	waitBufferContains(t, buf, "Update now")
	keys <- keyMsg{ev: keyEvent{kind: keyEnter}}
	waitBufferContains(t, buf, "Downloading v9.9.9… 40%")

	// Enqueue every side event while Apply is blocked.
	s.agentEvents <- types.AgentRun{ID: "run_1", Background: true, Status: types.AgentRunCompleted, Title: "bg scan"}
	s.remoteInputs <- remoteInputMsg{prompt: "/status"}
	noticesSent := 0
	if s.taskNotices != nil {
		s.taskNotices <- tasks.TaskNotification{TaskID: "bg_1", Description: "done", Status: string(types.TaskStatusCompleted), OutputPath: "/tmp/out"}
		noticesSent = 1
	}
	// The channels must drain while apply is still in flight.
	waitUntil(t, "side-event channels to drain during apply", func() bool {
		return len(s.agentEvents) == 0 && len(s.remoteInputs) == 0 && len(s.taskNotices) == 0
	})
	select {
	case <-done:
		t.Fatal("update returned before Apply completed")
	default:
	}
	close(releaseApply)

	waitBufferContains(t, buf, "Updated PwnTerm to v9.9.9. Please restart PwnTerm.")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("update did not return after apply:\n%s", buf.String())
	}
	waitBufferContains(t, buf, "version: 1.0.0")
	waitBufferContains(t, buf, "agent finished")
	if noticesSent == 1 {
		waitBufferContains(t, buf, "bg_1")
	}
	if len(s.agentEvents) != 0 || len(s.remoteInputs) != 0 {
		t.Fatalf("side events left queued: agentEvents=%d remoteInputs=%d", len(s.agentEvents), len(s.remoteInputs))
	}
}

// TestTUIUpdateProxyAlertCancelsApply proves a kill-switch alert is handled
// immediately during apply (not starved behind the download) and cancels it.
func TestTUIUpdateProxyAlertCancelsApply(t *testing.T) {
	_, srv := newFakeUpdateRelease(t, "9.9.9", []byte("new"))
	configureReleaseEnv(t, srv)
	app, s, buf, keys := newUpdateSideEventSession(t)
	app.updateApplyFn = func(ctx context.Context, opts update.ApplyOptions) (update.ApplyResult, error) {
		if opts.Progress != nil {
			opts.Progress(update.Progress{Stage: "downloading", Version: "9.9.9", Percent: 40})
		}
		<-ctx.Done()
		return update.ApplyResult{}, ctx.Err()
	}

	done := make(chan struct{})
	go func() {
		s.runInteractiveUpdate()
		close(done)
	}()
	waitBufferContains(t, buf, "Update now")
	keys <- keyMsg{ev: keyEvent{kind: keyEnter}}
	waitBufferContains(t, buf, "Downloading v9.9.9… 40%")
	s.proxyAlerts <- proxyDisconnectAlert{
		status:       egress.UpstreamStatus{URL: "socks5://127.0.0.1:1080", LockReason: "proxy disconnected"},
		clearedFiles: 2,
	}
	waitBufferContains(t, buf, "EGRESS KILL-SWITCH ENGAGED")
	waitBufferContains(t, buf, "Update canceled — nothing was changed.")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("update did not return after proxy alert:\n%s", buf.String())
	}
	if app.installedVersion != "" {
		t.Fatalf("installedVersion = %q after kill-switch cancel, want empty", app.installedVersion)
	}
}

// TestTUIUpdateRemoteInterruptCancelsApply proves a remote interrupt cancels an
// in-flight apply and reports cancellation truthfully.
func TestTUIUpdateRemoteInterruptCancelsApply(t *testing.T) {
	_, srv := newFakeUpdateRelease(t, "9.9.9", []byte("new"))
	configureReleaseEnv(t, srv)
	app, s, buf, keys := newUpdateSideEventSession(t)
	app.updateApplyFn = func(ctx context.Context, opts update.ApplyOptions) (update.ApplyResult, error) {
		if opts.Progress != nil {
			opts.Progress(update.Progress{Stage: "downloading", Version: "9.9.9", Percent: 40})
		}
		<-ctx.Done()
		return update.ApplyResult{}, ctx.Err()
	}

	done := make(chan struct{})
	go func() {
		s.runInteractiveUpdate()
		close(done)
	}()
	waitBufferContains(t, buf, "Update now")
	keys <- keyMsg{ev: keyEvent{kind: keyEnter}}
	waitBufferContains(t, buf, "Downloading v9.9.9… 40%")
	s.remoteInputs <- remoteInputMsg{interrupt: true}
	waitBufferContains(t, buf, "Update canceled — nothing was changed.")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("update did not return after remote interrupt:\n%s", buf.String())
	}
	if app.installedVersion != "" {
		t.Fatalf("installedVersion = %q after remote interrupt, want empty", app.installedVersion)
	}
}

// TestTUIUpdateApplyTimesOut covers the 2-minute total apply deadline (shrunk
// for the test) and the distinct timeout message.
func TestTUIUpdateApplyTimesOut(t *testing.T) {
	_, srv := newFakeUpdateRelease(t, "9.9.9", []byte("new"))
	configureReleaseEnv(t, srv)
	app, s, buf, keys := newUpdateTUISession(t)
	oldTimeout := updateApplyTimeout
	updateApplyTimeout = 80 * time.Millisecond
	t.Cleanup(func() { updateApplyTimeout = oldTimeout })
	app.updateApplyFn = func(ctx context.Context, opts update.ApplyOptions) (update.ApplyResult, error) {
		<-ctx.Done()
		return update.ApplyResult{}, ctx.Err()
	}

	done := make(chan struct{})
	go func() {
		s.runInteractiveUpdate()
		close(done)
	}()
	waitBufferContains(t, buf, "Update now")
	keys <- keyMsg{ev: keyEvent{kind: keyEnter}}
	waitBufferContains(t, buf, "Update failed: timed out after 80ms — run /update to try again.")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("update did not return after timeout:\n%s", buf.String())
	}
	if app.installedVersion != "" {
		t.Fatalf("installedVersion = %q after timeout, want empty", app.installedVersion)
	}
}
