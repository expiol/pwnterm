package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testSpec builds a minimal valid Spec: an executable inside a package dir and
// a private dir, both under a canonical temp root.
func testSpec(t *testing.T) (spec Spec, root, pkgDir, privDir, target string) {
	t.Helper()
	root = t.TempDir()
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	pkgDir = filepath.Join(root, "pkg")
	privDir = filepath.Join(root, "private")
	if err := os.MkdirAll(filepath.Join(pkgDir, "bin"), 0o755); err != nil {
		t.Fatalf("mkdir pkg: %v", err)
	}
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatalf("mkdir private: %v", err)
	}
	target = filepath.Join(pkgDir, "bin", "adapter")
	if err := os.WriteFile(target, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write target: %v", err)
	}
	spec = Spec{
		Argv:           []string{target, "serve", "--mode=mcp"},
		ReadOnlyPaths:  []string{pkgDir},
		ReadWritePaths: []string{privDir},
	}
	return spec, root, pkgDir, privDir, target
}

// section returns the body of the first "(allow <name>..." block.
func profileSection(t *testing.T, profile, name string) string {
	t.Helper()
	idx := strings.Index(profile, "(allow "+name)
	if idx < 0 {
		t.Fatalf("profile has no (allow %s...) block:\n%s", name, profile)
	}
	rest := profile[idx:]
	end := strings.Index(rest, "\n)\n")
	if end < 0 {
		t.Fatalf("unterminated (allow %s...) block", name)
	}
	return rest[:end]
}

func TestDetectUnsupportedOSFailsClosed(t *testing.T) {
	for _, goos := range []string{"windows", "freebsd", "openbsd", "plan9", "js"} {
		info, err := detect(goos)
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("detect(%q) err = %v, want ErrUnavailable", goos, err)
		}
		if info.Backend != "" || info.Path != "" {
			t.Fatalf("detect(%q) returned an info despite being unavailable: %+v", goos, info)
		}
		if !strings.Contains(err.Error(), goos) {
			t.Fatalf("detect(%q) error should name the platform: %v", goos, err)
		}
	}
}

func TestDetectDarwinRequiresExecutableSeatbeltLauncher(t *testing.T) {
	prevStat := statFn
	t.Cleanup(func() { statFn = prevStat })

	// A non-executable regular file is not a usable seatbelt launcher.
	notExec := filepath.Join(t.TempDir(), "sandbox-exec")
	if err := os.WriteFile(notExec, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	statFn = func(string) (os.FileInfo, error) { return os.Stat(notExec) }
	if _, err := detect("darwin"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("non-executable seatbelt launcher: err = %v, want ErrUnavailable", err)
	}

	// Executable file => seatbelt backend at the fixed path.
	exec := filepath.Join(t.TempDir(), "sandbox-exec")
	if err := os.WriteFile(exec, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	statFn = func(string) (os.FileInfo, error) { return os.Stat(exec) }
	info, err := detect("darwin")
	if err != nil || info.Backend != BackendSeatbelt || info.Path != SeatbeltLauncher {
		t.Fatalf("darwin detect = %+v err=%v", info, err)
	}

	// Missing launcher.
	statFn = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	if _, err := detect("darwin"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing seatbelt launcher: err = %v, want ErrUnavailable", err)
	}
}

func TestDetectLinuxRequiresWorkingBubblewrap(t *testing.T) {
	prevLook, prevProbe := lookPathFn, probeBwrapFn
	t.Cleanup(func() { lookPathFn, probeBwrapFn = prevLook, prevProbe })

	// Missing bwrap in PATH.
	lookPathFn = func(string) (string, error) { return "", errors.New("not found") }
	if _, err := detect("linux"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing bwrap: err = %v, want ErrUnavailable", err)
	}

	// bwrap found but its user-namespace probe fails (e.g. Ubuntu 24.04
	// unprivileged userns restriction): must be unavailable, never silently
	// downgraded to an unsandboxed launch.
	lookPathFn = func(string) (string, error) { return "/usr/bin/bwrap", nil }
	probeBwrapFn = func(string) error { return errors.New("unshare(CLONE_NEWUSER): Operation not permitted") }
	_, err := detect("linux")
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("failing bwrap probe: err = %v, want ErrUnavailable", err)
	}
	if !strings.Contains(err.Error(), "probe") {
		t.Fatalf("failing bwrap probe error should explain the probe: %v", err)
	}

	// Working bwrap => bubblewrap backend.
	probeBwrapFn = func(string) error { return nil }
	info, err := detect("linux")
	if err != nil || info.Backend != BackendBubblewrap || info.Path != "/usr/bin/bwrap" {
		t.Fatalf("linux detect = %+v err=%v", info, err)
	}
}

func TestWrapFailsClosedWhenSandboxUnavailable(t *testing.T) {
	spec, _, _, _, _ := testSpec(t)
	restore := ForcedUnavailableForTest("unit test: no backend")
	defer restore()

	argv, err := Wrap(spec)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Wrap err = %v, want ErrUnavailable", err)
	}
	if argv != nil {
		t.Fatalf("Wrap returned argv despite being unavailable: %v", argv)
	}
	if err := Available(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Available err = %v, want ErrUnavailable", err)
	}
	if _, err := Detect(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Detect err = %v, want ErrUnavailable", err)
	}
}

func TestResolveSpecRejectsUnsafeRequests(t *testing.T) {
	spec, root, pkgDir, privDir, target := testSpec(t)

	// A valid spec resolves and keeps the canonical paths.
	rs, err := resolveSpec(spec)
	if err != nil {
		t.Fatalf("resolveSpec(valid): %v", err)
	}
	if rs.target != target || len(rs.ro) != 1 || rs.ro[0] != pkgDir || len(rs.rw) != 1 || rs.rw[0] != privDir {
		t.Fatalf("resolved spec = %+v", rs)
	}

	outsideExe := filepath.Join(t.TempDir(), "outside-exe")
	if err := os.WriteFile(outsideExe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(pkgDir, "not-exec.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "missing")

	cases := []struct {
		name string
		mut  func(*Spec)
	}{
		{"empty argv", func(s *Spec) { s.Argv = nil }},
		{"relative target", func(s *Spec) { s.Argv = []string{"bin/adapter"} }},
		{"missing target", func(s *Spec) { s.Argv = []string{missing} }},
		{"non-executable target", func(s *Spec) { s.Argv = []string{script} }},
		{"target outside read-only paths", func(s *Spec) { s.Argv = []string{outsideExe} }},
		{"relative readonly path", func(s *Spec) { s.ReadOnlyPaths = []string{"relative/pkg"} }},
		{"missing readonly path", func(s *Spec) { s.ReadOnlyPaths = []string{missing} }},
		{"relative readwrite path", func(s *Spec) { s.ReadWritePaths = []string{"relative/private"} }},
		{"missing readwrite path", func(s *Spec) { s.ReadWritePaths = []string{missing} }},
		{"readwrite equals package", func(s *Spec) { s.ReadWritePaths = []string{pkgDir} }},
		{"readwrite inside package", func(s *Spec) { s.ReadWritePaths = []string{filepath.Join(pkgDir, "bin")} }},
		{"package inside readwrite", func(s *Spec) { s.ReadWritePaths = []string{root} }},
		{"ports without network", func(s *Spec) { s.Network = false; s.NetworkPorts = []int{443} }},
		{"invalid port", func(s *Spec) { s.Network = true; s.NetworkPorts = []int{0} }},
		{"argv nul byte", func(s *Spec) { s.Argv = []string{target, "bad\x00arg"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mut := spec
			mut.Argv = append([]string(nil), spec.Argv...)
			tc.mut(&mut)
			if _, err := resolveSpec(mut); !errors.Is(err, ErrInvalidSpec) {
				t.Fatalf("resolveSpec err = %v, want ErrInvalidSpec", err)
			}
		})
	}

	// A path containing a newline is rejected before it can break a profile
	// literal.
	t.Run("newline path", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "line\nbreak")
		if err := os.WriteFile(bad, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		mut := spec
		mut.Argv = []string{bad}
		if _, err := resolveSpec(mut); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("newline target err = %v, want ErrInvalidSpec", err)
		}
	})

	// An executable symlink inside the package pointing outside the read-only
	// tree must be rejected by the canonical containment check.
	t.Run("symlink escapes package", func(t *testing.T) {
		link := filepath.Join(pkgDir, "bin", "escape")
		if err := os.Symlink(outsideExe, link); err != nil {
			t.Skipf("symlink not supported: %v", err)
		}
		mut := spec
		mut.Argv = []string{link}
		if _, err := resolveSpec(mut); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("escaping symlink target err = %v, want ErrInvalidSpec", err)
		}
	})
}

func TestSeatbeltProfileDefaultDenyAndTargeted(t *testing.T) {
	spec, root, pkgDir, privDir, target := testSpec(t)
	secret := filepath.Join(root, "host-secret.txt")
	if err := os.WriteFile(secret, []byte("do not read"), 0o600); err != nil {
		t.Fatal(err)
	}
	rs, err := resolveSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	profile := seatbeltProfile(rs, spec)

	if !strings.HasPrefix(profile, "(version 1)\n(deny default)\n") {
		t.Fatalf("profile must start with version 1 + deny default:\n%s", profile)
	}
	if strings.Contains(profile, "(allow default)") {
		t.Fatalf("profile must not allow default:\n%s", profile)
	}

	// Only the target executable may be exec'd; no process-fork rule exists
	// (default-deny denies child process creation).
	pe := profileSection(t, profile, "process-exec")
	if !strings.Contains(pe, "(literal "+sbplQuote(target)+")") {
		t.Fatalf("process-exec block does not allow the target:\n%s", pe)
	}
	if strings.Count(pe, "(literal ") != 1 {
		t.Fatalf("process-exec must allow exactly one literal target:\n%s", pe)
	}
	if strings.Contains(profile, "process-fork") {
		t.Fatalf("profile must not allow process-fork:\n%s", profile)
	}

	// file-read*: target, package dir, private dir, "/", system roots; never
	// a subpath of "/" or the host secret path.
	reads := profileSection(t, profile, "file-read*")
	for _, want := range []string{
		`(literal "/")`,
		"(subpath " + sbplQuote(pkgDir) + ")",
		"(subpath " + sbplQuote(privDir) + ")",
	} {
		if !strings.Contains(reads, want) {
			t.Fatalf("file-read* block missing %s:\n%s", want, reads)
		}
	}
	if strings.Contains(reads, `(subpath "/")`) {
		t.Fatalf("file-read* must never allow subpath /:\n%s", reads)
	}
	if strings.Contains(profile, sbplQuote(secret)) {
		t.Fatalf("profile mentions the host secret path %q:\n%s", secret, profile)
	}
	if strings.Contains(profile, sbplQuote(filepath.Join(root, "host-secret.txt"))) {
		t.Fatalf("profile leaks the secret path")
	}

	// file-write*: only /dev/null and the private dir.
	writes := profileSection(t, profile, "file-write*")
	for _, line := range strings.Split(writes, "\n")[1:] {
		line = strings.TrimSpace(line)
		if line == "" || line == ")" {
			continue
		}
		if line == `(literal "/dev/null")` {
			continue
		}
		if line == "(subpath "+sbplQuote(privDir)+")" {
			continue
		}
		t.Fatalf("unexpected file-write rule: %s", line)
	}
	if strings.Contains(writes, sbplQuote(pkgDir)) {
		t.Fatalf("package dir must not be writable:\n%s", writes)
	}

	// file-read-metadata must be per-directory literal, never global.
	metas := profileSection(t, profile, "file-read-metadata")
	if strings.Contains(metas, "(subpath ") {
		t.Fatalf("file-read-metadata must not grant subpaths:\n%s", metas)
	}
	for _, line := range strings.Split(metas, "\n")[1:] {
		line = strings.TrimSpace(line)
		if line == "" || line == ")" {
			continue
		}
		if !strings.HasPrefix(line, "(literal ") {
			t.Fatalf("metadata rule is not a literal: %s", line)
		}
	}
	// The ancestors of the package/private dir are readable as metadata, but
	// the secret file itself is not.
	if strings.Contains(metas, sbplQuote(secret)) {
		t.Fatalf("secret file metadata must not be allowed:\n%s", metas)
	}
	if !strings.Contains(metas, "(literal "+sbplQuote(filepath.Dir(privDir))+")") {
		t.Fatalf("private-dir ancestor metadata missing:\n%s", metas)
	}

	// No network rules when Spec.Network is false.
	if strings.Contains(profile, "network") || strings.Contains(profile, "mDNSResponder") || strings.Contains(profile, "system-socket") {
		t.Fatalf("network rules emitted without Spec.Network:\n%s", profile)
	}
}

func TestSeatbeltNetworkRules(t *testing.T) {
	spec, _, _, _, _ := testSpec(t)
	rs, err := resolveSpec(spec)
	if err != nil {
		t.Fatal(err)
	}

	// Network=true without ports: unrestricted outbound network.
	all := spec
	all.Network = true
	rawProfile := seatbeltProfile(rs, all)
	if !strings.Contains(rawProfile, "(allow system-socket)") {
		t.Fatalf("network profile missing system-socket:\n%s", rawProfile)
	}
	if !strings.Contains(rawProfile, "(allow network-outbound\n)") {
		t.Fatalf("unrestricted network profile should have an unfiltered network-outbound rule:\n%s", rawProfile)
	}
	if strings.Contains(rawProfile, "(remote tcp") {
		t.Fatalf("unrestricted network profile unexpectedly has port filters:\n%s", rawProfile)
	}

	// Network=true with ports: only the declared ports (+ DNS 53) and the
	// mDNSResponder unix socket.
	filtered := spec
	filtered.Network = true
	filtered.NetworkPorts = []int{443, 8443}
	rs2, err := resolveSpec(filtered)
	if err != nil {
		t.Fatal(err)
	}
	profile := seatbeltProfile(rs2, filtered)
	for _, want := range []string{
		`(remote tcp "*:443")`,
		`(remote udp "*:443")`,
		`(remote tcp "*:8443")`,
		`(remote udp "*:8443")`,
		`(remote tcp "*:53")`,
		`(remote udp "*:53")`,
	} {
		if !strings.Contains(profile, want) {
			t.Fatalf("filtered network profile missing %s:\n%s", want, profile)
		}
	}
	if strings.Contains(profile, `*:80"`) {
		t.Fatalf("filtered network profile allowed an undeclared port 80:\n%s", profile)
	}
	if _, err := os.Stat(mDNSResponderSocket); err == nil {
		if !strings.Contains(profile, "(remote unix-socket (path-literal "+sbplQuote(mDNSResponderSocket)+"))") {
			t.Fatalf("filtered network profile missing the mDNSResponder unix socket:\n%s", profile)
		}
	}
}

func TestSeatbeltEscapesQuoteAndBackslashInPaths(t *testing.T) {
	root := t.TempDir()
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	pkgDir := filepath.Join(root, `pkg "quoted" \ dir`)
	privDir := filepath.Join(root, "priv")
	if err := os.MkdirAll(filepath.Join(pkgDir, "bin"), 0o755); err != nil {
		t.Fatalf("mkdir weird pkg: %v", err)
	}
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(pkgDir, "bin", "adapter")
	if err := os.WriteFile(target, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	spec := Spec{Argv: []string{target}, ReadOnlyPaths: []string{pkgDir}, ReadWritePaths: []string{privDir}}
	rs, err := resolveSpec(spec)
	if err != nil {
		t.Fatalf("resolveSpec weird path: %v", err)
	}
	profile := seatbeltProfile(rs, spec)
	// The raw quote/backslash must be escaped inside the SBPL string literal.
	if !strings.Contains(profile, `\"quoted\"`) {
		t.Fatalf("quote not escaped in profile:\n%s", profile)
	}
	if !strings.Contains(profile, `\\ dir`) {
		t.Fatalf("backslash not escaped in profile:\n%s", profile)
	}
	// No unescaped literal break-out: every line with the path must contain
	// the escaped form.
	for _, line := range strings.Split(profile, "\n") {
		if strings.Contains(line, pkgDir) && !strings.Contains(line, `pkg \"quoted\" \\ dir`) {
			t.Fatalf("unescaped path in profile line: %s", line)
		}
	}
}

func TestSeatbeltAllowsSubprocessesWhenRequested(t *testing.T) {
	spec, _, _, _, _ := testSpec(t)
	spec.AllowSubprocesses = true
	rs, err := resolveSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	profile := seatbeltProfile(rs, spec)
	for _, want := range []string{"(allow process-exec)", "(allow process-fork)", "(allow signal)"} {
		if !strings.Contains(profile, want) {
			t.Fatalf("subprocess profile missing %q:\n%s", want, profile)
		}
	}
}

func TestBwrapArgvShape(t *testing.T) {
	spec, _, pkgDir, privDir, target := testSpec(t)
	rs, err := resolveSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	info := Info{Backend: BackendBubblewrap, Path: "/usr/bin/bwrap"}
	argv, err := bwrapArgv(info, spec, rs)
	if err != nil {
		t.Fatalf("bwrapArgv: %v", err)
	}
	if argv[0] != info.Path {
		t.Fatalf("argv[0] = %q, want %q", argv[0], info.Path)
	}
	joined := strings.Join(argv, "\x00")
	for _, flag := range []string{
		"--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid",
		"--unshare-ipc", "--unshare-uts", "--unshare-cgroup-try", "--unshare-net",
		"--proc", "--dev", "--chdir",
	} {
		if !strings.Contains(joined, "\x00"+flag+"\x00") {
			t.Fatalf("bwrap argv missing %s: %v", flag, argv)
		}
	}
	if !strings.Contains(joined, "\x00--ro-bind\x00"+pkgDir+"\x00"+pkgDir+"\x00") {
		t.Fatalf("bwrap argv missing read-only package bind: %v", argv)
	}
	if !strings.Contains(joined, "\x00--bind\x00"+privDir+"\x00"+privDir+"\x00") {
		t.Fatalf("bwrap argv missing read-write private bind: %v", argv)
	}
	if !strings.Contains(joined, "\x00--chdir\x00"+privDir+"\x00") {
		t.Fatalf("bwrap argv missing --chdir privateDir: %v", argv)
	}
	// The sandbox root (including --dir ancestors of the private dir) is
	// remounted read-only so only the private bind mount is writable.
	if !strings.Contains(joined, "\x00--remount-ro\x00/\x00") {
		t.Fatalf("bwrap argv missing --remount-ro /: %v", argv)
	}
	// Never bind the host root or host home wholesale.
	for i := 0; i+2 < len(argv); i++ {
		if argv[i] == "--ro-bind" && (argv[i+1] == "/" || argv[i+1] == os.Getenv("HOME")) {
			t.Fatalf("bwrap argv binds a forbidden root: %v", argv[i:i+3])
		}
	}
	// Target follows the final "--".
	sep := -1
	for i, a := range argv {
		if a == "--" {
			sep = i
		}
	}
	if sep < 0 || sep+2 >= len(argv) {
		t.Fatalf("bwrap argv missing -- <target> <args>: %v", argv)
	}
	if argv[sep+1] != target {
		t.Fatalf("bwrap target = %q, want %q", argv[sep+1], target)
	}
	if got := strings.Join(argv[sep+2:], " "); got != "serve --mode=mcp" {
		t.Fatalf("bwrap target args = %q", got)
	}
	// Ancestor directories of the private dir are created before its bind.
	parent := filepath.Dir(privDir)
	if !strings.Contains(joined, "\x00--dir\x00"+parent+"\x00") {
		t.Fatalf("bwrap argv missing --dir %s: %v", parent, argv)
	}

	// Network: no --unshare-net and the sandbox keeps the host netns.
	specNet := spec
	specNet.Network = true
	specNet.NetworkPorts = []int{443}
	rsNet, err := resolveSpec(specNet)
	if err != nil {
		t.Fatal(err)
	}
	netArgv, err := bwrapArgv(info, specNet, rsNet)
	if err != nil {
		t.Fatalf("bwrapArgv(net): %v", err)
	}
	netJoined := strings.Join(netArgv, "\x00")
	if strings.Contains(netJoined, "\x00--unshare-net\x00") {
		t.Fatalf("bwrap argv must not unshare net when Network=true: %v", netArgv)
	}
}

func TestWrapNeverReturnsRawBinaryOnAvailableHost(t *testing.T) {
	spec, _, _, _, target := testSpec(t)
	info, err := Detect()
	if err != nil {
		t.Skipf("no OS sandbox on this host: %v", err)
	}
	argv, err := Wrap(spec)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if len(argv) == 0 || argv[0] != info.Path {
		t.Fatalf("Wrap argv[0] = %v, want the sandbox launcher %q", argv, info.Path)
	}
	if argv[0] == target {
		t.Fatalf("Wrap returned the raw target as argv[0]: %v", argv)
	}
}
