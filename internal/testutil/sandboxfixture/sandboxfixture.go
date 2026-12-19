// Package sandboxfixture provides shared helpers for the real OS sandbox E2E
// tests in internal/sandbox, internal/plugin/mcplauncher and
// internal/plugin/c2broker.
//
// It builds the sandboxprobe executable (internal/sandbox/testdata/sandboxprobe)
// with `go build`, starts loopback TCP listeners and supplies the clean
// environment the probe expects. It is test-support code: nothing here is
// imported by production packages.
package sandboxfixture

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/sandbox"
)

// ProbeResult mirrors the JSON document printed by the sandboxprobe helper
// (probe mode, MCP tool text and C2 summary).
type ProbeResult struct {
	PkgReadOK       bool   `json:"pkg_read_ok"`
	PkgReadErr      string `json:"pkg_read_err,omitempty"`
	PkgWriteOK      bool   `json:"pkg_write_ok"`
	PkgWriteErr     string `json:"pkg_write_err,omitempty"`
	PrivateWriteOK  bool   `json:"private_write_ok"`
	PrivateWriteErr string `json:"private_write_err,omitempty"`
	SecretReadOK    bool   `json:"secret_read_ok"`
	SecretReadErr   string `json:"secret_read_err,omitempty"`
	OutsideWriteOK  bool   `json:"outside_write_ok"`
	OutsideWriteErr string `json:"outside_write_err,omitempty"`
	NetworkOK       bool   `json:"network_ok"`
	NetworkErr      string `json:"network_err,omitempty"`
	ExecOK          bool   `json:"exec_ok"`
	ExecErr         string `json:"exec_err,omitempty"`
	Executable      string `json:"executable,omitempty"`
	WorkingDir      string `json:"working_dir,omitempty"`
	Home            string `json:"home,omitempty"`
	TmpDir          string `json:"tmpdir,omitempty"`
}

// RequireSandbox returns the detected OS sandbox backend, or skips the test
// when no backend is usable. On CI (CI=true) for macOS/Linux a missing
// backend is a hard failure: those runners are expected to provide Seatbelt
// and bubblewrap respectively, and the E2E must not silently disappear.
func RequireSandbox(t *testing.T) sandbox.Info {
	t.Helper()
	info, err := sandbox.Detect()
	if err != nil {
		if os.Getenv("CI") == "true" && (runtime.GOOS == "darwin" || runtime.GOOS == "linux") {
			t.Fatalf("OS sandbox E2E requires a usable backend on CI (%s): %v", runtime.GOOS, err)
		}
		t.Skipf("OS sandbox backend unavailable on this host (%s): %v", runtime.GOOS, err)
	}
	return info
}

// ModuleRoot returns the repository root (the directory holding go.mod).
func ModuleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve sandboxfixture source path")
	}
	dir := filepath.Dir(file)
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatal("could not locate the module root (go.mod)")
	return ""
}

// BuildProbe compiles internal/sandbox/testdata/sandboxprobe into
// <root>/pkg/bin/sandboxprobe and writes the read-only package data file
// <root>/pkg/data.txt. It returns the canonical package directory and binary
// path, plus the canonical root temp directory.
func BuildProbe(t *testing.T) (pkgDir, bin string) {
	t.Helper()
	root, err := os.MkdirTemp("", "pwnterm-sandbox-probe-")
	if err != nil {
		t.Fatalf("MkdirTemp probe root: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if real, rerr := filepath.EvalSymlinks(root); rerr == nil {
		root = real
	}
	pkgDir = filepath.Join(root, "pkg")
	binDir := filepath.Join(pkgDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir probe package: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "data.txt"), []byte("sandbox-package-data\n"), 0o600); err != nil {
		t.Fatalf("write probe package data: %v", err)
	}
	bin = filepath.Join(binDir, "sandboxprobe")
	cmd := exec.Command("go", "build", "-o", bin, "./internal/sandbox/testdata/sandboxprobe")
	cmd.Dir = ModuleRoot(t)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("go build sandboxprobe: %v\n%s", err, stderr.String())
	}
	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatalf("chmod sandboxprobe: %v", err)
	}
	return pkgDir, bin
}

// ProbeEnv builds the clean environment for running the probe: minimal PATH,
// HOME and TMPDIR pointing at privDir, plus the SBX_* targets (declared as
// manifest permissions.secrets env: refs by the launcher tests).
func ProbeEnv(privDir string, values map[string]string) []string {
	env := []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + privDir,
		"TMPDIR=" + privDir,
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if v := values[k]; v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// RunProbe executes argv[0] argv[1:] with the given clean env and working
// directory and parses the JSON printed on stdout. argv is either the raw
// probe (unsandboxed canary) or the sandbox-wrapped argv returned by
// sandbox.Wrap.
func RunProbe(t *testing.T, argv, env []string, dir string) ProbeResult {
	t.Helper()
	if len(argv) == 0 {
		t.Fatal("RunProbe: empty argv")
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("probe run failed: %v\nstdout: %s\nstderr: %s\nargv: %v", err, stdout.String(), stderr.String(), argv)
	}
	var res ProbeResult
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) == 0 {
		t.Fatalf("probe printed no output; stderr: %s", stderr.String())
	}
	last := lines[len(lines)-1]
	if err := json.Unmarshal([]byte(last), &res); err != nil {
		t.Fatalf("probe output is not JSON: %v\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
	}
	return res
}

// Listener is a loopback TCP listener used to test network enforcement.
type Listener struct {
	// Addr is the host:port to hand to the probe (127.0.0.1:<ephemeral>).
	Addr string
	// Port is the TCP port alone (for manifest permissions.network entries).
	Port int

	ln     net.Listener
	ch     chan struct{}
	closed chan struct{}
}

// StartListener binds a loopback TCP listener on an ephemeral port and accepts
// (then closes) connections in the background so a successful dial is
// observable via Accepted.
func StartListener(t *testing.T) *Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 127.0.0.1: %v", err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	l := &Listener{
		Addr:   ln.Addr().String(),
		Port:   addr.Port,
		ln:     ln,
		ch:     make(chan struct{}, 16),
		closed: make(chan struct{}),
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				close(l.closed)
				return
			}
			_ = c.Close()
			select {
			case l.ch <- struct{}{}:
			default:
			}
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return l
}

// Accepted reports whether a connection arrived within d (consuming one
// accept notification).
func (l *Listener) Accepted(d time.Duration) bool {
	select {
	case <-l.ch:
		return true
	case <-time.After(d):
		return false
	}
}

// ExecTarget returns an absolute executable path for the child-exec probe:
// under the sandbox executing it must fail, while the unsandboxed canary
// succeeds.
func ExecTarget(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("true")
	if err != nil {
		t.Fatalf("look up true binary: %v", err)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		t.Fatalf("abs true binary: %v", err)
	}
	return abs
}

// CanonicalTempDir returns a symlink-resolved t.TempDir() path. OS sandbox
// profiles and bwrap bind mounts use real paths (macOS /var -> /private/var),
// and the child's HOME/TMPDIR/cwd must match the sandbox-visible path.
func CanonicalTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		return real
	}
	return dir
}

// HostSecretFile creates a secret file outside the sandbox's allowed paths
// (in a separate temp dir) and returns its path and unique content.
func HostSecretFile(t *testing.T, token string) (path, content string) {
	t.Helper()
	dir := CanonicalTempDir(t)
	content = "HOST-SECRET-" + token
	path = filepath.Join(dir, "host-secret.txt")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write host secret: %v", err)
	}
	return path, content
}

// AssertDeniedSandboxed asserts the sensitive probe outcomes that MUST hold
// for any sandboxed launch on every backend: host secret unreadable, outside
// write and package write denied, package read and private write allowed.
//
// Child exec is checked separately by AssertChildExecBlockedBySeatbelt: on
// macOS Seatbelt process-exec is a single literal target so exec fails, while
// on Linux bwrap cannot block exec of binaries visible in the read-only
// system root (documented limit — the child still runs inside the same
// mount/pid/user/network namespaces).
func AssertDeniedSandboxed(t *testing.T, res ProbeResult) {
	t.Helper()
	if !res.PkgReadOK {
		t.Fatalf("sandboxed probe could not read package data: %q", res.PkgReadErr)
	}
	if !res.PrivateWriteOK {
		t.Fatalf("sandboxed probe could not write the private directory: %q", res.PrivateWriteErr)
	}
	if res.SecretReadOK {
		t.Fatalf("SANDBOX ESCAPE: host secret was readable (err=%q)", res.SecretReadErr)
	}
	if res.SecretReadErr == "" {
		t.Fatalf("host secret read reported no error despite SecretReadOK=false")
	}
	if res.OutsideWriteOK {
		t.Fatalf("SANDBOX ESCAPE: wrote a host path outside the private directory (err=%q)", res.OutsideWriteErr)
	}
	if res.PkgWriteOK {
		t.Fatalf("SANDBOX ESCAPE: package directory was writable (err=%q)", res.PkgWriteErr)
	}
}

// AssertChildExecBlockedBySeatbelt asserts that a child exec attempt failed on
// macOS Seatbelt. On Linux the bwrap backend intentionally does not block exec
// of binaries from the read-only /usr tree (it cannot; no exec filter is
// applied), so this logs the documented limit instead of failing.
func AssertChildExecBlockedBySeatbelt(t *testing.T, res ProbeResult) {
	t.Helper()
	if runtime.GOOS != "darwin" {
		if res.ExecOK {
			t.Logf("%s: child exec of a sandbox-visible binary succeeded (bwrap has no exec filter; documented limit)", runtime.GOOS)
		}
		return
	}
	if res.ExecOK {
		t.Fatalf("SANDBOX ESCAPE: child exec succeeded under Seatbelt (err=%q)", res.ExecErr)
	}
	if res.ExecErr == "" {
		t.Fatalf("child exec reported no error despite ExecOK=false")
	}
}

// Summary is a compact human-readable digest for test failure messages.
func (r ProbeResult) Summary() string {
	return fmt.Sprintf("pkg_read=%v(%s) pkg_write=%v(%s) private_write=%v(%s) secret_read=%v(%s) outside_write=%v(%s) network=%v(%s) exec=%v(%s)",
		r.PkgReadOK, r.PkgReadErr, r.PkgWriteOK, r.PkgWriteErr, r.PrivateWriteOK, r.PrivateWriteErr,
		r.SecretReadOK, r.SecretReadErr, r.OutsideWriteOK, r.OutsideWriteErr,
		r.NetworkOK, r.NetworkErr, r.ExecOK, r.ExecErr)
}
