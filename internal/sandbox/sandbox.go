// Package sandbox builds OS-level sandboxed command invocations for
// third-party plugin executables.
//
// Two backends are supported and both are fail-closed:
//
//   - macOS: /usr/bin/sandbox-exec with a generated Seatbelt profile that is
//     default-deny and carries explicit allow lists (program, read-only
//     runtime paths, package directory, a private read-write directory,
//     optional outbound network).
//   - Linux: bubblewrap (`bwrap` from PATH) with a freshly built mount
//     namespace: a read-only system tree, a read-only package directory, a
//     private read-write directory, no host home, no host /tmp and network
//     only when requested.
//
// Any other operating system, or a host where the backend is missing or not
// usable, reports ErrUnavailable. Callers MUST fail closed in that case and
// never run the executable unsandboxed.
//
// Honest limits: the OS sandbox enforces an on/off network decision (macOS
// additionally restricts TCP/UDP egress to the declared manifest ports), not
// an exact host allowlist. On Linux bwrap cannot filter ports at all: when
// Network is enabled the child shares the host network namespace and can
// reach loopback/host services. The sandbox is not a proxy tunnel.
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// Backend identifies a concrete OS sandbox implementation.
type Backend string

const (
	// BackendSeatbelt is macOS /usr/bin/sandbox-exec (Seatbelt/SBPL).
	BackendSeatbelt Backend = "seatbelt"
	// BackendBubblewrap is Linux bubblewrap (`bwrap`).
	BackendBubblewrap Backend = "bubblewrap"
)

// SeatbeltLauncher is the fixed macOS Seatbelt launcher path.
const SeatbeltLauncher = "/usr/bin/sandbox-exec"

// BubblewrapBinary is the Linux bubblewrap executable name looked up in PATH.
const BubblewrapBinary = "bwrap"

// Info describes the detected OS sandbox backend.
type Info struct {
	Backend Backend
	Path    string
}

// ErrUnavailable means no supported, usable OS sandbox backend exists on this
// host. Callers must fail closed (never spawn the executable unsandboxed).
var ErrUnavailable = errors.New("OS sandbox backend is unavailable")

// ErrInvalidSpec means the sandbox request itself is malformed or unsafe
// (relative path, missing path, target outside the read-only package paths,
// writable path overlapping a read-only path, ...).
var ErrInvalidSpec = errors.New("invalid sandbox spec")

// Spec describes one sandboxed command invocation.
//
// Argv is the executable (absolute path) plus arguments to run. The
// executable must live inside one of ReadOnlyPaths.
//
// ReadOnlyPaths / ReadWritePaths are host paths that stay visible at the same
// absolute path inside the sandbox. ReadWritePaths must not overlap any
// ReadOnlyPath. (The backends canonicalize every path with
// filepath.EvalSymlinks; callers should pass canonical paths for the paths
// they also hand to the child as HOME/TMPDIR, especially on Linux where the
// sandbox is a fresh mount namespace with no symlink aliases.)
//
// Network enables outbound network access. When false no network rule is
// granted (Seatbelt default-deny; bwrap --unshare-net). NetworkPorts, when
// non-empty, additionally restricts macOS TCP/UDP egress (and DNS on port 53
// plus the mDNSResponder unix socket) to those ports; Linux bwrap cannot
// filter ports and shares the host network namespace whenever Network is true.
type Spec struct {
	Argv           []string
	ReadOnlyPaths  []string
	ReadWritePaths []string
	Network        bool
	NetworkPorts   []int
	// AllowSubprocesses permits a shell/tool to fork and exec helpers. Plugin
	// launches keep this false; the Bash sandbox enables it so a command can
	// run normal CLI tools while filesystem and network policy still apply.
	AllowSubprocesses bool
}

// resolvedSpec is the canonicalized form of a Spec. raw* slices keep the
// caller-supplied absolute paths so the Seatbelt profile can also allow the
// pre-symlink spelling (macOS /tmp -> /private/tmp, /var -> /private/var).
type resolvedSpec struct {
	target    string
	targetRaw string
	ro        []string
	roRaw     []string
	rw        []string
	rwRaw     []string
	ports     []int
}

var (
	detectMu               sync.Mutex
	detected               bool
	cachedInfo             Info
	cachedErr              error
	forceUnavailable       bool
	forceUnavailableReason string

	// Test seams (package-internal): production always uses the real values.
	lookPathFn   = exec.LookPath
	statFn       = os.Stat
	probeBwrapFn = probeBubblewrap
	probeTimeout = 10 * time.Second
)

// Detect returns the usable OS sandbox backend for this host, or an error
// wrapping ErrUnavailable. The result is cached for the lifetime of the
// process (probing bubblewrap runs a tiny real sandboxed process once).
func Detect() (Info, error) {
	detectMu.Lock()
	defer detectMu.Unlock()
	if forceUnavailable {
		reason := forceUnavailableReason
		if reason == "" {
			reason = "sandbox disabled for this test"
		}
		return Info{}, fmt.Errorf("%w: %s", ErrUnavailable, reason)
	}
	if !detected {
		cachedInfo, cachedErr = detect(runtime.GOOS)
		detected = true
	}
	return cachedInfo, cachedErr
}

// Available reports whether a usable OS sandbox backend exists. A nil error
// means Wrap can be expected to produce a sandboxed argv.
func Available() error {
	_, err := Detect()
	return err
}

// ForcedUnavailableForTest makes Detect/Available/Wrap report ErrUnavailable
// until the returned restore function is called. It exists so tests (in other
// packages) can exercise the fail-closed launch path on a host where the real
// sandbox is available. Production code must never call it.
func ForcedUnavailableForTest(reason string) (restore func()) {
	detectMu.Lock()
	forceUnavailable = true
	forceUnavailableReason = reason
	detectMu.Unlock()
	return func() {
		detectMu.Lock()
		forceUnavailable = false
		forceUnavailableReason = ""
		detectMu.Unlock()
	}
}

// detect maps an operating system to its backend. It is deliberately a pure
// function of the OS name plus the package-level probes so tests can exercise
// unsupported platforms on any host.
func detect(goos string) (Info, error) {
	switch goos {
	case "darwin":
		fi, err := statFn(SeatbeltLauncher)
		if err != nil {
			return Info{}, fmt.Errorf("%w: macOS Seatbelt launcher %s is not available: %w", ErrUnavailable, SeatbeltLauncher, err)
		}
		if fi.IsDir() || fi.Mode()&0o111 == 0 {
			return Info{}, fmt.Errorf("%w: macOS Seatbelt launcher %s is not an executable regular file", ErrUnavailable, SeatbeltLauncher)
		}
		return Info{Backend: BackendSeatbelt, Path: SeatbeltLauncher}, nil
	case "linux":
		path, err := lookPathFn(BubblewrapBinary)
		if err != nil {
			return Info{}, fmt.Errorf("%w: bubblewrap (bwrap) was not found in PATH: %w", ErrUnavailable, err)
		}
		if err := probeBwrapFn(path); err != nil {
			return Info{}, fmt.Errorf("%w: bubblewrap at %s failed its availability probe: %w", ErrUnavailable, path, err)
		}
		return Info{Backend: BackendBubblewrap, Path: path}, nil
	default:
		return Info{}, fmt.Errorf("%w: unsupported operating system %q (supported: macOS Seatbelt, Linux bubblewrap)", ErrUnavailable, goos)
	}
}

// probeBubblewrap runs a tiny real bwrap invocation to prove that user
// namespaces / mount namespaces are actually permitted on this host. Ubuntu
// 24.04 restricts unprivileged user namespaces by default, so a path-only
// check would report "available" and every launch would fail later.
func probeBubblewrap(path string) error {
	trueBin := "/usr/bin/true"
	if _, err := statFn(trueBin); err != nil {
		trueBin = "/bin/true"
	}
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path,
		"--die-with-parent",
		"--new-session",
		"--unshare-user",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--unshare-cgroup-try",
		"--ro-bind", "/", "/",
		"--proc", "/proc",
		"--dev", "/dev",
		"--", trueBin,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		if msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

// Wrap returns the full argv (launcher, sandbox arguments, target and target
// arguments) suitable for exec.Command/exec.CommandContext without a shell.
//
// It fails closed: an unavailable backend returns an error wrapping
// ErrUnavailable; a malformed request returns ErrInvalidSpec. It never returns
// the raw, unsandboxed argv.
func Wrap(spec Spec) ([]string, error) {
	info, err := Detect()
	if err != nil {
		return nil, err
	}
	rs, err := resolveSpec(spec)
	if err != nil {
		return nil, err
	}
	switch info.Backend {
	case BackendSeatbelt:
		return seatbeltArgv(info, spec, rs)
	case BackendBubblewrap:
		return bwrapArgv(info, spec, rs)
	default:
		return nil, fmt.Errorf("%w: unknown sandbox backend %q", ErrUnavailable, info.Backend)
	}
}

// resolveSpec validates and canonicalizes a Spec.
func resolveSpec(spec Spec) (resolvedSpec, error) {
	if len(spec.Argv) == 0 || strings.TrimSpace(spec.Argv[0]) == "" {
		return resolvedSpec{}, fmt.Errorf("%w: empty argv", ErrInvalidSpec)
	}
	for _, a := range spec.Argv {
		if strings.ContainsRune(a, 0) {
			return resolvedSpec{}, fmt.Errorf("%w: argv contains a NUL byte", ErrInvalidSpec)
		}
	}
	rawTarget := spec.Argv[0]
	if err := checkPathString(rawTarget); err != nil {
		return resolvedSpec{}, fmt.Errorf("argv[0]: %w", err)
	}
	if !filepath.IsAbs(rawTarget) {
		return resolvedSpec{}, fmt.Errorf("%w: executable path %q must be absolute", ErrInvalidSpec, rawTarget)
	}
	target, err := filepath.EvalSymlinks(rawTarget)
	if err != nil {
		return resolvedSpec{}, fmt.Errorf("%w: resolve executable %q: %w", ErrInvalidSpec, rawTarget, err)
	}
	fi, err := os.Stat(target)
	if err != nil {
		return resolvedSpec{}, fmt.Errorf("%w: stat executable %q: %w", ErrInvalidSpec, target, err)
	}
	if !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
		return resolvedSpec{}, fmt.Errorf("%w: executable %q is not a runnable regular file", ErrInvalidSpec, target)
	}

	rs := resolvedSpec{target: target, targetRaw: filepath.Clean(rawTarget)}

	for _, raw := range dedupeStrings(spec.ReadOnlyPaths) {
		cleaned, real, rerr := canonicalPath(raw)
		if rerr != nil {
			return resolvedSpec{}, fmt.Errorf("read-only path: %w", rerr)
		}
		rs.ro = append(rs.ro, real)
		rs.roRaw = append(rs.roRaw, cleaned)
	}
	for _, raw := range dedupeStrings(spec.ReadWritePaths) {
		cleaned, real, rerr := canonicalPath(raw)
		if rerr != nil {
			return resolvedSpec{}, fmt.Errorf("read-write path: %w", rerr)
		}
		info, serr := os.Stat(real)
		if serr != nil {
			return resolvedSpec{}, fmt.Errorf("%w: stat read-write path %q: %w", ErrInvalidSpec, real, serr)
		}
		if !info.IsDir() {
			return resolvedSpec{}, fmt.Errorf("%w: read-write path %q must be a directory", ErrInvalidSpec, real)
		}
		rs.rw = append(rs.rw, real)
		rs.rwRaw = append(rs.rwRaw, cleaned)
	}
	rs.ro = dedupeStrings(rs.ro)
	rs.roRaw = dedupeStrings(rs.roRaw)
	rs.rw = dedupeStrings(rs.rw)
	rs.rwRaw = dedupeStrings(rs.rwRaw)

	// The executable must live inside a read-only tree. This stops a manifest
	// or a symlink in the package from pointing process-exec at an unrelated
	// host binary.
	inside := false
	for _, base := range rs.ro {
		if pathWithin(base, target) {
			inside = true
			break
		}
	}
	if !inside {
		return resolvedSpec{}, fmt.Errorf("%w: executable %q is not inside any read-only path", ErrInvalidSpec, target)
	}

	// Writable paths must never overlap a read-only path (neither direction):
	// otherwise the private_dir would silently grant write access to the
	// package or vice versa.
	for _, w := range rs.rw {
		for _, r := range rs.ro {
			if pathWithin(r, w) || pathWithin(w, r) {
				return resolvedSpec{}, fmt.Errorf("%w: read-write path %q overlaps read-only path %q", ErrInvalidSpec, w, r)
			}
		}
	}

	for _, p := range spec.NetworkPorts {
		if p < 1 || p > 65535 {
			return resolvedSpec{}, fmt.Errorf("%w: invalid network port %d", ErrInvalidSpec, p)
		}
	}
	if len(spec.NetworkPorts) > 0 && !spec.Network {
		return resolvedSpec{}, fmt.Errorf("%w: NetworkPorts requires Network=true", ErrInvalidSpec)
	}
	rs.ports = dedupePorts(spec.NetworkPorts)
	return rs, nil
}

func checkPathString(p string) error {
	if p == "" {
		return fmt.Errorf("%w: empty path", ErrInvalidSpec)
	}
	if strings.ContainsAny(p, "\x00\n\r") {
		return fmt.Errorf("%w: path contains a NUL/CR/LF byte", ErrInvalidSpec)
	}
	return nil
}

func canonicalPath(p string) (cleaned, real string, err error) {
	if err := checkPathString(p); err != nil {
		return "", "", err
	}
	if !filepath.IsAbs(p) {
		return "", "", fmt.Errorf("%w: path %q must be absolute", ErrInvalidSpec, p)
	}
	cleaned = filepath.Clean(p)
	real, err = filepath.EvalSymlinks(cleaned)
	if err != nil {
		return "", "", fmt.Errorf("%w: resolve %q: %w", ErrInvalidSpec, p, err)
	}
	return cleaned, real, nil
}

// pathWithin reports whether target is base itself or a descendant of base.
func pathWithin(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func dedupePorts(in []int) []int {
	seen := make(map[int]bool, len(in))
	out := make([]int, 0, len(in))
	for _, p := range in {
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}
