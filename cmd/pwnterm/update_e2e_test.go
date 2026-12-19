package main_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/platform"
)

// newUpdateReleaseServer serves a fake GitHub release: /latest, checksums.txt
// and the current-platform asset under /releases/download/v<latest>/.
func newUpdateReleaseServer(t *testing.T, latest string, binary []byte) (*httptest.Server, *int32) {
	t.Helper()
	var calls int32
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	asset := fmt.Sprintf("pwnterm-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext)
	sha := fmt.Sprintf("%x", sha256.Sum256(binary))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/latest":
			atomic.AddInt32(&calls, 1)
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
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func updateReleaseEnv(srv *httptest.Server) []string {
	return []string{
		"PWNTERM_NO_UPDATE_CHECK=",
		"PWNTERM_UPDATE_CHECK=",
		"PWNTERM_UPDATE_CHECK_URL=" + srv.URL + "/latest",
		"PWNTERM_UPDATE_RELEASE_BASE_URL=" + srv.URL,
	}
}

func writeCachedUpdate(t *testing.T, home, latest, dismissed string, checkedAt time.Time) {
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
	if err := os.WriteFile(filepath.Join(home, "update-check.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readCachedUpdate(t *testing.T, home string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(home, "update-check.json"))
	if err != nil {
		t.Fatalf("read update cache: %v", err)
	}
	var entry map[string]any
	if err := json.Unmarshal(data, &entry); err != nil {
		t.Fatalf("parse update cache: %v", err)
	}
	return entry
}

// runCustomCLI runs an arbitrary executable (for example a disposable copy of
// the built CLI) with the same hermetic environment as runCLIWithInput.
func runCustomCLI(t *testing.T, binary, home, input string, extraEnv []string, args ...string) cliResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = home
	cmd.Env = baseEnv(home, extraEnv)
	cmd.Stdin = strings.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("run %s %v: %v (stdout=%s stderr=%s)", binary, args, err, stdout.String(), stderr.String())
		}
	}
	return cliResult{stdout: stdout.String(), stderr: stderr.String(), exitCode: code}
}

func copyCLIBinary(t *testing.T, dst string) {
	t.Helper()
	data, err := os.ReadFile(cliBinary)
	if err != nil {
		t.Fatalf("read built CLI: %v", err)
	}
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		t.Fatalf("copy built CLI: %v", err)
	}
}

// TestCLIUpdateStartupIsSilentWithoutTTY pins the Codex-style contract: the old
// three-line stderr banner is gone, and non-interactive invocations (version,
// config, -p, piped --repl, --help) neither emit update text nor touch the
// release API — even when a cached update is available and auto-check is on.
func TestCLIUpdateStartupIsSilentWithoutTTY(t *testing.T) {
	srv, calls := newUpdateReleaseServer(t, "9.9.9", []byte("unused"))
	home := t.TempDir()
	env := updateReleaseEnv(srv)

	for _, args := range [][]string{{"version"}, {"config", "show"}} {
		res := runCLI(t, home, env, args...)
		if res.exitCode != 0 {
			t.Fatalf("pwnterm %v failed: %+v", args, res)
		}
		combined := res.stdout + res.stderr
		for _, bad := range []string{"Update available", "Release:", "curl -fsSL"} {
			if strings.Contains(combined, bad) {
				t.Fatalf("pwnterm %v emitted legacy update text %q: %+v", args, bad, res)
			}
		}
		if got := atomic.LoadInt32(calls); got != 0 {
			t.Fatalf("pwnterm %v made %d update API calls, want 0", args, got)
		}
	}

	// Seed a cached update and enable auto checks: non-TTY sessions must still
	// stay silent and offline (no hint row, no background TTL refresh).
	writeCachedUpdate(t, home, "9.9.9", "", time.Now())
	res := runCLIWithInput(t, home, "/exit\n", env, "--repl")
	if res.exitCode != 0 {
		t.Fatalf("piped --repl failed: %+v", res)
	}
	combined := res.stdout + res.stderr
	for _, bad := range []string{"Update available", "available · /update", "→ v9.9.9", "Release:"} {
		if strings.Contains(combined, bad) {
			t.Fatalf("piped --repl emitted update text %q with cached release: %+v", bad, res)
		}
	}
	if got := atomic.LoadInt32(calls); got != 0 {
		t.Fatalf("piped --repl made %d update API calls, want 0", got)
	}

	// Print mode never reaches the update path either.
	res = runCLI(t, home, env, "-p", "hello")
	if strings.Contains(res.stdout+res.stderr, "Update available") || strings.Contains(res.stdout+res.stderr, "Release:") {
		t.Fatalf("print mode emitted update text: %+v", res)
	}
	if got := atomic.LoadInt32(calls); got != 0 {
		t.Fatalf("print mode made %d update API calls, want 0", got)
	}

	// --help stays a pure command listing (no startup banner).
	res = runCLI(t, home, env, "--help")
	if strings.Contains(res.stderr, "Update available") || strings.Contains(res.stderr, "curl -fsSL") {
		t.Fatalf("--help emitted a startup banner on stderr: %+v", res)
	}
	if got := atomic.LoadInt32(calls); got != 0 {
		t.Fatalf("--help made %d update API calls, want 0", got)
	}
}

// TestCLIUpdateREPLConfirmDeclineIsOneTime covers the no-arg REPL closed loop:
// `/update` checks fresh and asks directly; n / empty Enter is a one-time skip
// that must NOT persist dismissed_version. A later `/update` still asks, and
// legacy check|force args remain local usage errors.
func TestCLIUpdateREPLConfirmDeclineIsOneTime(t *testing.T) {
	srv, calls := newUpdateReleaseServer(t, "9.9.9", []byte("not-used"))
	home := t.TempDir()
	env := updateReleaseEnv(srv)

	res := runCLIWithInput(t, home, "/update\nn\n/exit\n", env, "--repl")
	if res.exitCode != 0 {
		t.Fatalf("/update decline failed: %+v", res)
	}
	wantPrompt := fmt.Sprintf("Update available! v%s → v9.9.9. Update now? [y/N]: ", constants.Version)
	for _, want := range []string{wantPrompt, "Update skipped. Run /update anytime to upgrade to v9.9.9."} {
		if !strings.Contains(res.stdout, want) {
			t.Fatalf("/update decline output missing %q:\n%s\nstderr:\n%s", want, res.stdout, res.stderr)
		}
	}
	if strings.Contains(res.stdout, "until the next version") || strings.Contains(res.stdout, "check|force") {
		t.Fatalf("/update decline output has stray dismissal/check|force text:\n%s", res.stdout)
	}
	cached := readCachedUpdate(t, home)
	if _, has := cached["dismissed_version"]; has {
		t.Fatalf("n decline persisted dismissed_version: %v", cached)
	}
	if cached["latest_version"] != "9.9.9" {
		t.Fatalf("cache after decline = %v, want latest_version 9.9.9", cached)
	}
	callsAfterDecline := atomic.LoadInt32(calls)
	if callsAfterDecline == 0 {
		t.Fatal("/update did not perform a fresh check")
	}

	// Nothing was dismissed, so /update asks again; empty Enter is another
	// one-time skip and still persists no dismissal.
	res = runCLIWithInput(t, home, "/update\n\n/exit\n", env, "--repl")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Update available!") || !strings.Contains(res.stdout, "Update skipped. Run /update anytime to upgrade to v9.9.9.") {
		t.Fatalf("second /update after decline should ask again: %+v", res)
	}
	if got := atomic.LoadInt32(calls); got <= callsAfterDecline {
		t.Fatalf("/update after decline made no fresh API call (calls=%d)", got)
	}
	if c := readCachedUpdate(t, home); c["dismissed_version"] != nil {
		t.Fatalf("empty Enter persisted dismissed_version: %v", c)
	}

	// `/update check` and `/update force` are now usage errors, offline.
	before := atomic.LoadInt32(calls)
	for _, legacy := range []string{"/update check", "/update force"} {
		res = runCLIWithInput(t, home, legacy+"\n/exit\n", env, "--repl")
		if res.exitCode != 0 || !strings.Contains(res.stdout, "usage: /update") {
			t.Fatalf("%s = %+v, want usage error", legacy, res)
		}
		if strings.Contains(res.stdout, "Update available! v") {
			t.Fatalf("%s opened the update flow:\n%s", legacy, res.stdout)
		}
	}
	if got := atomic.LoadInt32(calls); got != before {
		t.Fatalf("legacy update args made %d API calls, want 0", got-before)
	}
}

// TestCLIUpdateREPLConfirmYesSelfUpdates runs the real download → SHA-256 →
// atomic-replace path against a disposable copy of the CLI binary so the
// shared test binary is never modified.
func TestCLIUpdateREPLConfirmYesSelfUpdates(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX self-replace copy test")
	}
	newBinary := []byte("#!/bin/sh\necho pwnterm-updated\n")
	srv, _ := newUpdateReleaseServer(t, "9.9.9", newBinary)
	home := t.TempDir()
	target := filepath.Join(home, "pwnterm-update-copy")
	copyCLIBinary(t, target)

	res := runCustomCLI(t, target, home, "/update\ny\n/exit\n", updateReleaseEnv(srv), "--repl")
	if res.exitCode != 0 {
		t.Fatalf("REPL /update y failed: %+v", res)
	}
	for _, want := range []string{
		fmt.Sprintf("Update available! v%s → v9.9.9. Update now? [y/N]: ", constants.Version),
		"Downloading",
		"✓ Updated PwnTerm to v9.9.9. Please restart PwnTerm.",
	} {
		if !strings.Contains(res.stdout, want) {
			t.Fatalf("update output missing %q:\n%s\nstderr:\n%s", want, res.stdout, res.stderr)
		}
	}
	installed, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read replaced binary: %v", err)
	}
	if string(installed) != string(newBinary) {
		t.Fatalf("binary was not replaced with the verified release: %q", installed)
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm()&0o100 == 0 {
		t.Fatalf("replaced binary is not executable: info=%v err=%v", info, err)
	}
}

// TestCLIUpdateCommandSurface keeps the explicit `pwnterm update` command:
// --force is gone, pinned egress is fail-closed before dialing, and the
// command still applies a verified release when egress is not pinned.
func TestCLIUpdateCommandSurface(t *testing.T) {
	srv, calls := newUpdateReleaseServer(t, "9.9.9", []byte("unused"))
	home := t.TempDir()
	_ = srv

	// --force was removed with the old check|force UX.
	res := runCLI(t, home, nil, "update", "--force")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "unknown flag: --force") {
		t.Fatalf("pwnterm update --force = %+v, want unknown flag error", res)
	}

	// Pinned egress refuses the direct download instead of leaking past it.
	res = runCLI(t, home, []string{"PWNTERM_EGRESS_PROXY=http://127.0.0.1:1"}, "update")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "PWNTERM_EGRESS_PROXY") {
		t.Fatalf("pinned egress update = %+v, want refusal", res)
	}
	if got := atomic.LoadInt32(calls); got != 0 {
		t.Fatalf("refused update made %d API calls, want 0", got)
	}

	if runtime.GOOS == "windows" {
		t.Skip("POSIX self-replace copy test")
	}
	newBinary := []byte("#!/bin/sh\necho cli-updated\n")
	srv2, _ := newUpdateReleaseServer(t, "9.9.9", newBinary)
	target := filepath.Join(home, "pwnterm-update-cmd-copy")
	copyCLIBinary(t, target)
	res = runCustomCLI(t, target, home, "", updateReleaseEnv(srv2), "update")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Updated PwnTerm to v9.9.9") {
		t.Fatalf("pwnterm update = %+v", res)
	}
	installed, err := os.ReadFile(target)
	if err != nil || string(installed) != string(newBinary) {
		t.Fatalf("pwnterm update did not replace binary: err=%v data=%q", err, installed)
	}
}

// TestCLIUpdateCommandHonorsTaskProxyProfile proves the standalone
// `pwnterm update --task <id>` fails closed (no direct dial) when the selected
// task binds a v3.2 egress proxy profile; in-session `/update` is the route
// that can tunnel through the profile.
func TestCLIUpdateCommandHonorsTaskProxyProfile(t *testing.T) {
	srv, calls := newUpdateReleaseServer(t, "9.9.9", []byte("unused"))
	home := t.TempDir()
	taskID := newTask(t, home, "update task proxy guard", "127.0.0.1")
	store := openStore(t, home)
	profile := "corp-egress"
	if _, err := store.UpdateTask(context.Background(), taskID, platform.UpdateTaskInput{DefaultProxyProfile: &profile}); err != nil {
		t.Fatalf("set task default proxy profile: %v", err)
	}

	env := updateReleaseEnv(srv)
	res := runCLI(t, home, env, "update", "--task", taskID)
	if res.exitCode == 0 {
		t.Fatalf("pwnterm update --task with a task proxy profile should fail closed: %+v", res)
	}
	combined := res.stdout + res.stderr
	for _, want := range []string{"proxy profile", "corp-egress", "run /update inside the session"} {
		if !strings.Contains(combined, want) {
			t.Fatalf("task-profile refusal missing %q: %+v", want, res)
		}
	}
	if got := atomic.LoadInt32(calls); got != 0 {
		t.Fatalf("task-profile refusal made %d update API calls, want 0", got)
	}

	// An unknown --task also fails closed rather than silently updating direct.
	res = runCLI(t, home, env, "update", "--task", "task-does-not-exist")
	if res.exitCode == 0 || !strings.Contains(res.stdout+res.stderr, "cannot load task") {
		t.Fatalf("pwnterm update --task <missing> = %+v, want fail-closed error", res)
	}
	if got := atomic.LoadInt32(calls); got != 0 {
		t.Fatalf("unknown-task refusal made %d update API calls, want 0", got)
	}
}
