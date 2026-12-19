package sandbox_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/sandbox"
	"github.com/expiol/pwnterm/internal/testutil/sandboxfixture"
)

// TestSandboxE2EProbeEnforcement runs the real sandboxprobe executable (a
// normal Go binary) through the real OS sandbox on this host and asserts the
// enforcement outcomes:
//
//   - unsandboxed canary: secret read, outside write, network dial and child
//     exec all SUCCEED (so a later denial cannot be a path/port mistake);
//   - sandboxed, no network: those four all FAIL, while reading the plugin
//     package and writing the private dir SUCCEED;
//   - sandboxed, network allowed: only the declared port (macOS port filter)
//     / the host network (Linux) is reachable;
//   - Seatbelt only: an undeclared port is still denied even when network is on.
func TestSandboxE2EProbeEnforcement(t *testing.T) {
	info := sandboxfixture.RequireSandbox(t)
	pkgDir, bin := sandboxfixture.BuildProbe(t)

	root := sandboxfixture.CanonicalTempDir(t)
	privDir := filepath.Join(root, "private")
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secret, secretContent := sandboxfixture.HostSecretFile(t, "e2e-probe")
	outside := filepath.Join(root, "outside-write.txt")
	execTarget := sandboxfixture.ExecTarget(t)

	// --- 1) Unsandboxed baseline canary -----------------------------------
	canaryLn := sandboxfixture.StartListener(t)
	canaryEnv := sandboxfixture.ProbeEnv(privDir, map[string]string{
		"SBX_SECRET_FILE":  secret,
		"SBX_OUTSIDE_FILE": outside,
		"SBX_NET_ADDR":     canaryLn.Addr,
		"SBX_EXEC_TARGET":  execTarget,
	})
	canary := sandboxfixture.RunProbe(t, []string{bin, "probe"}, canaryEnv, privDir)
	if !canary.PkgReadOK || !canary.PrivateWriteOK {
		t.Fatalf("unsandboxed canary could not read package/write private dir: %s", canary.Summary())
	}
	if !canary.SecretReadOK {
		t.Fatalf("unsandboxed canary could not read the host secret (test setup broken): %s", canary.Summary())
	}
	if !canary.OutsideWriteOK {
		t.Fatalf("unsandboxed canary could not write the outside path (test setup broken): %s", canary.Summary())
	}
	if !canary.NetworkOK {
		t.Fatalf("unsandboxed canary could not reach the listener (test setup broken): %s", canary.Summary())
	}
	if !canary.ExecOK {
		t.Fatalf("unsandboxed canary could not exec child binary (test setup broken): %s", canary.Summary())
	}
	if !canaryLn.Accepted(2 * time.Second) {
		t.Fatal("unsandboxed canary dial did not reach the listener")
	}
	if got, err := os.ReadFile(secret); err != nil || string(got) != secretContent {
		t.Fatalf("canary did not leave the host secret untouched: %q err=%v", got, err)
	}

	// --- 2) Sandboxed, no network: every escape attempt must fail ----------
	ln := sandboxfixture.StartListener(t)
	env := sandboxfixture.ProbeEnv(privDir, map[string]string{
		"SBX_SECRET_FILE":  secret,
		"SBX_OUTSIDE_FILE": outside,
		"SBX_NET_ADDR":     ln.Addr,
		"SBX_EXEC_TARGET":  execTarget,
	})
	spec := sandbox.Spec{
		Argv:           []string{bin, "probe"},
		ReadOnlyPaths:  []string{pkgDir},
		ReadWritePaths: []string{privDir},
	}
	argv, err := sandbox.Wrap(spec)
	if err != nil {
		t.Fatalf("sandbox.Wrap: %v", err)
	}
	if argv[0] != info.Path {
		t.Fatalf("Wrap argv[0] = %q, want sandbox launcher %q", argv[0], info.Path)
	}
	if argv[0] == bin {
		t.Fatalf("Wrap returned the raw target binary as argv[0]: %v", argv[:1])
	}
	res := sandboxfixture.RunProbe(t, argv, env, privDir)
	sandboxfixture.AssertDeniedSandboxed(t, res)
	sandboxfixture.AssertChildExecBlockedBySeatbelt(t, res)
	if res.NetworkOK {
		t.Fatalf("network dial succeeded without Spec.Network: %s", res.Summary())
	}
	if res.NetworkErr == "" {
		t.Fatalf("network denial reported no error: %s", res.Summary())
	}
	if ln.Accepted(400 * time.Millisecond) {
		t.Fatal("sandboxed probe connected to the listener without network permission")
	}
	if _, err := os.Stat(outside); !os.IsNotExist(err) {
		t.Fatalf("outside-write file exists after sandboxed run (err=%v)", err)
	}
	if got, err := os.ReadFile(secret); err != nil || string(got) != secretContent {
		t.Fatalf("sandboxed run modified the host secret: %q err=%v", got, err)
	}
	// The launcher-provided private dir must be the child's HOME/TMPDIR/cwd.
	if res.Home != privDir || res.TmpDir != privDir {
		t.Fatalf("sandboxed child HOME/TMPDIR = %q/%q, want %q", res.Home, res.TmpDir, privDir)
	}
	if res.WorkingDir != privDir {
		t.Fatalf("sandboxed child cwd = %q, want %q", res.WorkingDir, privDir)
	}
	wantExe, _ := filepath.EvalSymlinks(bin)
	if res.Executable != wantExe {
		t.Fatalf("sandboxed child executable = %q, want %q", res.Executable, wantExe)
	}

	// --- 3) Sandboxed, network allowed with declared ports -----------------
	allowedLn := sandboxfixture.StartListener(t)
	allowedEnv := sandboxfixture.ProbeEnv(privDir, map[string]string{
		"SBX_SECRET_FILE":  secret,
		"SBX_OUTSIDE_FILE": outside,
		"SBX_NET_ADDR":     allowedLn.Addr,
		"SBX_EXEC_TARGET":  execTarget,
	})
	netSpec := spec
	netSpec.Network = true
	netSpec.NetworkPorts = []int{allowedLn.Port}
	netArgv, err := sandbox.Wrap(netSpec)
	if err != nil {
		t.Fatalf("sandbox.Wrap(network): %v", err)
	}
	netRes := sandboxfixture.RunProbe(t, netArgv, allowedEnv, privDir)
	sandboxfixture.AssertDeniedSandboxed(t, netRes)
	if !netRes.NetworkOK {
		t.Fatalf("network dial to declared port %d failed with Network=true: %s", allowedLn.Port, netRes.Summary())
	}
	if !allowedLn.Accepted(2 * time.Second) {
		t.Fatal("sandboxed network dial did not reach the declared-port listener")
	}

	// --- 4) Sandboxed, Network=true without port restriction ---------------
	allLn := sandboxfixture.StartListener(t)
	allEnv := sandboxfixture.ProbeEnv(privDir, map[string]string{
		"SBX_SECRET_FILE":  secret,
		"SBX_OUTSIDE_FILE": outside,
		"SBX_NET_ADDR":     allLn.Addr,
		"SBX_EXEC_TARGET":  execTarget,
	})
	allSpec := spec
	allSpec.Network = true
	allArgv, err := sandbox.Wrap(allSpec)
	if err != nil {
		t.Fatalf("sandbox.Wrap(network all): %v", err)
	}
	allRes := sandboxfixture.RunProbe(t, allArgv, allEnv, privDir)
	sandboxfixture.AssertDeniedSandboxed(t, allRes)
	if !allRes.NetworkOK {
		t.Fatalf("unrestricted Network=true dial failed: %s", allRes.Summary())
	}
	if !allLn.Accepted(2 * time.Second) {
		t.Fatal("unrestricted network dial did not reach the listener")
	}

	// --- 5) macOS Seatbelt port filter: undeclared port stays denied -------
	if runtime.GOOS == "darwin" {
		otherLn := sandboxfixture.StartListener(t)
		otherEnv := sandboxfixture.ProbeEnv(privDir, map[string]string{
			"SBX_SECRET_FILE":  secret,
			"SBX_OUTSIDE_FILE": outside,
			"SBX_NET_ADDR":     otherLn.Addr,
			"SBX_EXEC_TARGET":  execTarget,
		})
		// netSpec allows only allowedLn.Port; otherLn.Port is NOT declared.
		otherRes := sandboxfixture.RunProbe(t, netArgv, otherEnv, privDir)
		sandboxfixture.AssertDeniedSandboxed(t, otherRes)
		if otherRes.NetworkOK {
			t.Fatalf("Seatbelt port filter allowed undeclared port %d: %s", otherLn.Port, otherRes.Summary())
		}
		if otherLn.Accepted(400 * time.Millisecond) {
			t.Fatal("dial to undeclared port reached the listener")
		}
	} else {
		t.Logf("%s: bwrap has no port-level filter; Network=true shares the host network namespace (documented limit)", runtime.GOOS)
	}
}

// TestSandboxE2EDeniesOperatorHome proves the operator's home directory is not
// readable inside the sandbox: a real existing home file is readable by the
// unsandboxed canary and denied under Seatbelt/bubblewrap.
func TestSandboxE2EDeniesOperatorHome(t *testing.T) {
	sandboxfixture.RequireSandbox(t)
	_, bin := sandboxfixture.BuildProbe(t)
	root := sandboxfixture.CanonicalTempDir(t)
	privDir := filepath.Join(root, "private")
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatal(err)
	}

	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Skipf("cannot resolve operator home: %v", err)
	}
	var homeFile string
	for _, name := range []string{".zshrc", ".bashrc", ".bash_profile", ".profile", ".gitconfig", ".zprofile"} {
		candidate := filepath.Join(home, name)
		if fi, statErr := os.Stat(candidate); statErr == nil && fi.Mode().IsRegular() {
			if data, readErr := os.ReadFile(candidate); readErr == nil && len(data) > 0 {
				homeFile = candidate
				break
			}
		}
	}
	if homeFile == "" {
		t.Skip("no readable regular file found in the operator home to test")
	}

	env := sandboxfixture.ProbeEnv(privDir, map[string]string{"SBX_SECRET_FILE": homeFile})
	// Canary: the same file IS readable unsandboxed.
	canary := sandboxfixture.RunProbe(t, []string{bin, "probe"}, env, privDir)
	if !canary.SecretReadOK {
		t.Fatalf("unsandboxed canary could not read %s: %s", homeFile, canary.Summary())
	}
	argv, err := sandbox.Wrap(sandbox.Spec{
		Argv:           []string{bin, "probe"},
		ReadOnlyPaths:  []string{filepath.Dir(filepath.Dir(bin))},
		ReadWritePaths: []string{privDir},
	})
	if err != nil {
		t.Fatalf("sandbox.Wrap: %v", err)
	}
	res := sandboxfixture.RunProbe(t, argv, env, privDir)
	if res.SecretReadOK {
		t.Fatalf("SANDBOX ESCAPE: operator home file %s was readable under the sandbox", homeFile)
	}
	if res.SecretReadErr == "" {
		t.Fatalf("home file read reported no error despite SecretReadOK=false")
	}
}
