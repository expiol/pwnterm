package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func testAssetName() string {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	return fmt.Sprintf("pwnterm-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext)
}

// fakeRelease serves a /latest check endpoint and a /releases/download/vX
// tree with checksums.txt plus the current-platform binary.
func fakeRelease(t *testing.T, version string, bin []byte, wrongChecksum bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	asset := testAssetName()

	mux.HandleFunc("/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v" + version,
			"html_url": "https://example.test/releases/v" + version,
		})
	})

	base := "/releases/download/v" + version
	mux.HandleFunc(base+"/checksums.txt", func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256(bin)
		if wrongChecksum {
			sum[0] ^= 0xff
		}
		fmt.Fprintf(w, "%s  %s\n", hex.EncodeToString(sum[:]), asset)
	})
	mux.HandleFunc(base+"/"+asset, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(bin)))
		_, _ = w.Write(bin)
	})
	return httptest.NewServer(mux)
}

func TestApplyDownloadsVerifiesAndInstalls(t *testing.T) {
	bin := []byte("#!/bin/sh\necho NEW_BINARY\n")
	api := fakeRelease(t, "9.9.9", bin, false)
	defer api.Close()

	target := filepath.Join(t.TempDir(), "pwnterm-bin")
	var stages []string
	res, err := Apply(context.Background(), ApplyOptions{
		CurrentVersion: "1.0.0",
		APIURL:         api.URL + "/latest",
		ReleaseBaseURL: api.URL,
		TargetExecPath: target,
		Progress: func(p Progress) {
			stages = append(stages, p.Stage)
		},
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.Version != "9.9.9" {
		t.Fatalf("Apply version = %q, want 9.9.9", res.Version)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read installed binary: %v", err)
	}
	if string(got) != string(bin) {
		t.Fatalf("installed binary = %q, want %q", got, bin)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatalf("stat installed binary: %v", err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("installed mode = %o, want 755", info.Mode().Perm())
		}
	}
	found := false
	for _, s := range stages {
		if s == "installed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("progress stages = %v, want to include installed", stages)
	}
}

func TestApplyRejectsChecksumMismatch(t *testing.T) {
	bin := []byte("some-payload")
	api := fakeRelease(t, "9.9.9", bin, true)
	defer api.Close()

	target := filepath.Join(t.TempDir(), "pwnterm-bin")
	if _, err := Apply(context.Background(), ApplyOptions{
		CurrentVersion: "1.0.0",
		APIURL:         api.URL + "/latest",
		ReleaseBaseURL: api.URL,
		TargetExecPath: target,
	}); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("Apply error = %v, want SHA-256 mismatch", err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("target binary must not be created on checksum mismatch (stat err = %v)", err)
	}
}

func TestApplyReturnsErrAlreadyLatest(t *testing.T) {
	bin := []byte("ignored")
	api := fakeRelease(t, "1.0.0", bin, false)
	defer api.Close()

	_, err := Apply(context.Background(), ApplyOptions{
		CurrentVersion: "1.0.0",
		APIURL:         api.URL + "/latest",
		ReleaseBaseURL: api.URL,
		TargetExecPath: filepath.Join(t.TempDir(), "pwnterm-bin"),
	})
	if !errors.Is(err, ErrAlreadyLatest) {
		t.Fatalf("Apply error = %v, want ErrAlreadyLatest", err)
	}
}

func TestApplyForceReinstallsSameVersion(t *testing.T) {
	bin := []byte("forced-reinstall")
	api := fakeRelease(t, "1.0.0", bin, false)
	defer api.Close()

	target := filepath.Join(t.TempDir(), "pwnterm-bin")
	res, err := Apply(context.Background(), ApplyOptions{
		CurrentVersion: "1.0.0",
		APIURL:         api.URL + "/latest",
		ReleaseBaseURL: api.URL,
		TargetExecPath: target,
		Force:          true,
	})
	if err != nil {
		t.Fatalf("Apply force: %v", err)
	}
	if res.Version != "1.0.0" {
		t.Fatalf("Apply force version = %q", res.Version)
	}
}

func TestMergeEnvDedupAndOverride(t *testing.T) {
	out := mergeEnv([]string{"A=1", "B=2"}, []string{"B=3", "C=4"})
	got := make(map[string]string)
	for _, kv := range out {
		k, v, _ := strings.Cut(kv, "=")
		got[k] = v
	}
	if got["A"] != "1" || got["B"] != "3" || got["C"] != "4" {
		t.Fatalf("mergeEnv = %v", out)
	}
}

func TestSupervisorRestartDetection(t *testing.T) {
	t.Setenv("PWNTERM_UPDATE_RESTART", "exit")
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("NOTIFY_SOCKET", "")
	if !supervisorRestart() {
		t.Fatal("PWNTERM_UPDATE_RESTART=exit should trigger supervisor restart")
	}
	t.Setenv("PWNTERM_UPDATE_RESTART", "")
	t.Setenv("NOTIFY_SOCKET", "/run/systemd/notify")
	if !supervisorRestart() {
		t.Fatal("NOTIFY_SOCKET should trigger supervisor restart")
	}
	t.Setenv("NOTIFY_SOCKET", "")
	t.Setenv("INVOCATION_ID", "abc")
	if !supervisorRestart() {
		t.Fatal("INVOCATION_ID should trigger supervisor restart")
	}
	t.Setenv("INVOCATION_ID", "")
	if supervisorRestart() {
		t.Fatal("no supervisor env should not trigger supervisor restart")
	}
}

func TestCleanupOldExecutableIsSafe(t *testing.T) {
	// Must never panic or error when no .old sibling exists.
	CleanupOldExecutable()
}
