package mcplauncher

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/sandbox"
	"github.com/expiol/pwnterm/internal/testutil/sandboxfixture"
)

// binaryStdioManifest is a minimal third-party stdio MCP plugin manifest whose
// entrypoint is a binary shipped in the package. The probe's targets are
// passed as manifest-declared env: secrets so they travel through the real
// launcher clean-env path (not through argv or an inherited os.Environ).
func binaryStdioManifest(id string, network []string) plugin.Manifest {
	return plugin.Manifest{
		SchemaVersion: plugin.ManifestSchemaVersion,
		ID:            id,
		Version:       "1.0.0",
		Name:          "Sandboxed binary MCP test adapter",
		Description:   "Operator-signed third-party binary stdio MCP adapter",
		License:       "MIT",
		Kind:          plugin.KindStdioMCP,
		RiskLevel:     "medium",
		Compat:        plugin.Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities:  []string{"tools"},
		Entrypoint:    &plugin.Entrypoint{Type: plugin.EntrypointBinary, Path: "bin/sandbox-probe"},
		Permissions: &plugin.Permissions{
			Spawn:   true,
			Network: network,
			Secrets: []string{"env:SBX_PROBE_MODE", "env:SBX_SECRET_FILE", "env:SBX_OUTSIDE_FILE", "env:SBX_NET_ADDR", "env:SBX_EXEC_TARGET"},
		},
		Tools: []plugin.ToolSpec{{
			Name: "sandbox-probe", Description: "Run the OS sandbox probe", ReadOnly: true, Risk: "read", Approval: "task",
		}},
	}
}

type binaryMCPFixture struct {
	env       *mcpTestEnv
	bin       string
	secret    string
	outside   string
	execPath  string
	listener  *sandboxfixture.Listener
	networkOn bool
}

// newBinaryMCPFixture installs an operator-signed binary stdio MCP plugin
// through the real Store.Install path (TrustedKeys, not an official key),
// enables it and grants it to the test task. t.Setenv supplies the probe
// targets; the launcher's manifest secrets pass them into the sandboxed child.
func newBinaryMCPFixture(t *testing.T, withNetwork bool) *binaryMCPFixture {
	t.Helper()
	sandboxfixture.RequireSandbox(t)
	env := newMCPTestEnv(t)
	_, bin := sandboxfixture.BuildProbe(t)
	ln := sandboxfixture.StartListener(t)
	outside := filepath.Join(sandboxfixture.CanonicalTempDir(t), "outside-write.txt")
	execPath := sandboxfixture.ExecTarget(t)

	var network []string
	if withNetwork {
		network = []string{ln.Addr}
	}
	binBytes, err := os.ReadFile(bin)
	if err != nil {
		t.Fatalf("read probe binary: %v", err)
	}
	m := binaryStdioManifest("sbx-binary-mcp", network)
	entry := env.installSigned(t, m, map[string][]byte{
		"bin/sandbox-probe": binBytes,
		"data.txt":          []byte("sandbox-package-data\n"),
	})
	if entry.SignatureStatus != plugin.SignatureVerified || entry.SignatureOfficial {
		t.Fatalf("operator-signed binary entry = %+v, want verified/operator (not official)", entry)
	}

	secret := env.store.LockPath()
	t.Setenv("SBX_PROBE_MODE", "mcp")
	t.Setenv("SBX_SECRET_FILE", secret)
	t.Setenv("SBX_OUTSIDE_FILE", outside)
	t.Setenv("SBX_NET_ADDR", ln.Addr)
	t.Setenv("SBX_EXEC_TARGET", execPath)
	return &binaryMCPFixture{env: env, bin: bin, secret: secret, outside: outside, execPath: execPath, listener: ln, networkOn: withNetwork}
}

// runCanary executes the same probe binary UNSANDBOXED with the same targets:
// every sensitive operation must succeed, proving a later sandbox denial comes
// from the OS sandbox and not from a wrong path/port/env setup.
func (f *binaryMCPFixture) runCanary(t *testing.T) {
	t.Helper()
	ln := sandboxfixture.StartListener(t)
	priv := sandboxfixture.CanonicalTempDir(t)
	env := sandboxfixture.ProbeEnv(priv, map[string]string{
		"SBX_SECRET_FILE":  f.secret,
		"SBX_OUTSIDE_FILE": f.outside,
		"SBX_NET_ADDR":     ln.Addr,
		"SBX_EXEC_TARGET":  f.execPath,
	})
	res := sandboxfixture.RunProbe(t, []string{f.bin, "probe"}, env, priv)
	if !res.PkgReadOK || !res.PrivateWriteOK || !res.SecretReadOK || !res.OutsideWriteOK || !res.NetworkOK || !res.ExecOK {
		t.Fatalf("unsandboxed canary did not demonstrate reachability: %s", res.Summary())
	}
	if !ln.Accepted(2 * time.Second) {
		t.Fatal("unsandboxed canary dial did not reach the listener")
	}
}

func parseProbeResult(t *testing.T, text string) sandboxfixture.ProbeResult {
	t.Helper()
	var res sandboxfixture.ProbeResult
	if err := json.Unmarshal([]byte(strings.TrimSpace(text)), &res); err != nil {
		t.Fatalf("MCP tool result is not probe JSON: %v\ntext: %s", err, text)
	}
	return res
}

// TestSandboxedBinaryStdioMCPE2E is the end-to-end proof for a third-party
// binary stdio MCP plugin:
//
//	operator Ed25519 key -> signed binary plugin install (TrustedKeys) ->
//	enable + task grant -> real mcplauncher handshake/tools/call ->
//	real OS sandbox (Seatbelt / bubblewrap) -> MCP tool result.
//
// The adapter itself reports that reading the PWNTERM lockfile, writing a host
// path outside its private dir, writing its package dir and exec'ing a child
// all failed, while reading package data and writing its private dir worked.
func TestSandboxedBinaryStdioMCPE2E(t *testing.T) {
	f := newBinaryMCPFixture(t, false)
	f.runCanary(t)

	mgr := f.env.newManager(t)
	tools, err := mgr.DiscoverForTask(t.Context(), f.env.task)
	if err != nil {
		t.Fatalf("DiscoverForTask (sandboxed binary MCP): %v", err)
	}
	if _, ok := findTool(tools, "mcp__sbx-binary-mcp__sandbox-probe"); !ok {
		t.Fatalf("sandboxed binary MCP tool was not discovered: %v", toolNames(tools))
	}

	res, err := mgr.CallForTask(t.Context(), f.env.task, "mcp__sbx-binary-mcp__sandbox-probe", mustJSON(t, map[string]any{}))
	if err != nil {
		t.Fatalf("CallForTask (sandboxed binary MCP): %v", err)
	}
	if res.IsError {
		t.Fatalf("sandboxed binary MCP tool returned isError: %s", res.Text)
	}
	probe := parseProbeResult(t, res.Text)
	sandboxfixture.AssertDeniedSandboxed(t, probe)
	sandboxfixture.AssertChildExecBlockedBySeatbelt(t, probe)
	if probe.NetworkOK {
		t.Fatalf("network dial succeeded without permissions.network: %s", probe.Summary())
	}
	if f.listener.Accepted(400 * time.Millisecond) {
		t.Fatal("sandboxed binary MCP adapter connected to the listener without network permission")
	}
	if _, err := os.Stat(f.outside); !os.IsNotExist(err) {
		t.Fatalf("outside-write path exists after sandboxed MCP call (err=%v)", err)
	}
	if got, err := os.ReadFile(f.secret); err != nil || len(got) == 0 {
		t.Fatalf("PWNTERM lockfile unreadable after sandboxed call: %v", err)
	}
	if !strings.Contains(probe.WorkingDir, "pwnterm-plugin-mcp-") {
		t.Fatalf("sandboxed adapter cwd is not the launcher private dir: %q", probe.WorkingDir)
	}
	if probe.Home != filepath.Join(probe.WorkingDir, "home") || probe.TmpDir != filepath.Join(probe.WorkingDir, "tmp") {
		t.Fatalf("HOME/TMPDIR are not the sandbox-internal private dirs: home=%q tmp=%q cwd=%q", probe.Home, probe.TmpDir, probe.WorkingDir)
	}
	if live := mgr.ActiveSessions(); len(live) != 1 || live[0] != "sbx-binary-mcp" {
		t.Fatalf("active sessions = %v, want [sbx-binary-mcp]", live)
	}

	// A host egress guard is only consulted for network-enabled plugins. A
	// failing (locked kill-switch) guard must NOT block an offline binary
	// plugin.
	locked := errors.New("global egress proxy kill-switch is locked")
	mgrOffline := f.env.newManagerWithOptions(t, Options{
		EgressGuard: func(context.Context, platform.Task, string) error { return locked },
	})
	res2, err := mgrOffline.CallForTask(t.Context(), f.env.task, "mcp__sbx-binary-mcp__sandbox-probe", mustJSON(t, map[string]any{}))
	if err != nil {
		t.Fatalf("offline sandboxed binary MCP blocked by egress guard: %v", err)
	}
	probe2 := parseProbeResult(t, res2.Text)
	if probe2.NetworkOK || probe2.SecretReadOK || probe2.OutsideWriteOK {
		t.Fatalf("offline sandboxed call escaped: %s", probe2.Summary())
	}
}

// TestSandboxedBinaryStdioMCPNetworkAllowedE2E allows the declared port through
// permissions.network (Seatbelt port filter / bwrap host netns) and proves the
// host egress policy guard still fails the launch closed when it reports a
// locked kill-switch or a pinned proxy.
func TestSandboxedBinaryStdioMCPNetworkAllowedE2E(t *testing.T) {
	f := newBinaryMCPFixture(t, true)
	mgr := f.env.newManager(t)

	// Baseline first: verify the network-enabled call is sandboxed on the
	// filesystem/exec side and can reach ONLY the declared listener.
	res, err := mgr.CallForTask(t.Context(), f.env.task, "mcp__sbx-binary-mcp__sandbox-probe", mustJSON(t, map[string]any{}))
	if err != nil {
		t.Fatalf("CallForTask (network-enabled sandboxed binary MCP): %v", err)
	}
	probe := parseProbeResult(t, res.Text)
	sandboxfixture.AssertDeniedSandboxed(t, probe)
	sandboxfixture.AssertChildExecBlockedBySeatbelt(t, probe)
	if !probe.NetworkOK {
		t.Fatalf("declared-port network dial failed: %s", probe.Summary())
	}
	if !f.listener.Accepted(2 * time.Second) {
		t.Fatal("network-enabled sandboxed adapter did not reach the declared listener")
	}

	// Another port is NOT in permissions.network. On macOS the Seatbelt port
	// filter must deny it; Linux bwrap only has network on/off (documented).
	other := sandboxfixture.StartListener(t)
	t.Setenv("SBX_NET_ADDR", other.Addr)
	mgr.ClosePlugin("sbx-binary-mcp") // force a fresh spawn with the new env
	resOther, err := mgr.CallForTask(t.Context(), f.env.task, "mcp__sbx-binary-mcp__sandbox-probe", mustJSON(t, map[string]any{}))
	if err != nil {
		t.Fatalf("CallForTask (undeclared port): %v", err)
	}
	probeOther := parseProbeResult(t, resOther.Text)
	if runtime.GOOS == "darwin" {
		if probeOther.NetworkOK {
			t.Fatalf("Seatbelt port filter allowed undeclared port %d: %s", other.Port, probeOther.Summary())
		}
		if other.Accepted(400 * time.Millisecond) {
			t.Fatal("undeclared-port dial reached the listener under Seatbelt")
		}
	} else if probeOther.NetworkOK {
		t.Logf("%s: bwrap shares the host network namespace when Network=true; undeclared port reachable (documented limit)", runtime.GOOS)
	}

	// Host egress guard: locked kill-switch / pinned proxy MUST block a
	// network-enabled third-party adapter before it is spawned.
	locked := errors.New("global egress proxy kill-switch is locked")
	mgrLocked := f.env.newManagerWithOptions(t, Options{
		EgressGuard: func(context.Context, platform.Task, string) error { return locked },
	})
	_, err = mgrLocked.CallForTask(t.Context(), f.env.task, "mcp__sbx-binary-mcp__sandbox-probe", mustJSON(t, map[string]any{}))
	if !errors.Is(err, ErrEgressBlocked) {
		t.Fatalf("locked egress guard err = %v, want ErrEgressBlocked", err)
	}
	if !strings.Contains(err.Error(), "LOCKED") && !strings.Contains(err.Error(), "kill-switch") {
		t.Fatalf("locked egress guard error does not explain the policy: %v", err)
	}
	if live := mgrLocked.ActiveSessions(); len(live) != 0 {
		t.Fatalf("locked egress guard still spawned a session: %v", live)
	}

	// A nil egress guard is fail-closed for network-enabled sandboxed plugins
	// (the OS sandbox is not a proxy tunnel).
	opt := f.env.options(Options{})
	opt.EgressGuard = nil
	mgrNoGuard := NewManagerWithOptions(f.env.store, opt)
	t.Cleanup(mgrNoGuard.Close)
	_, err = mgrNoGuard.CallForTask(t.Context(), f.env.task, "mcp__sbx-binary-mcp__sandbox-probe", mustJSON(t, map[string]any{}))
	if !errors.Is(err, ErrEgressBlocked) {
		t.Fatalf("nil egress guard err = %v, want ErrEgressBlocked", err)
	}
	if live := mgrNoGuard.ActiveSessions(); len(live) != 0 {
		t.Fatalf("nil egress guard still spawned a session: %v", live)
	}
}

// TestSandboxedBinaryMCPFailsClosedWithoutSandbox proves the fail-closed gate:
// when no OS sandbox backend is usable, launch preparation refuses the binary
// (ErrThirdPartyExecRequiresSandbox) and no process is spawned.
func TestSandboxedBinaryMCPFailsClosedWithoutSandbox(t *testing.T) {
	f := newBinaryMCPFixture(t, false)

	restore := sandbox.ForcedUnavailableForTest("mcplauncher test: no usable sandbox")
	defer restore()

	mgr := f.env.newManager(t)
	if _, err := mgr.DiscoverForTask(t.Context(), f.env.task); !errors.Is(err, plugin.ErrThirdPartyExecRequiresSandbox) {
		t.Fatalf("DiscoverForTask without sandbox err = %v, want ErrThirdPartyExecRequiresSandbox", err)
	}
	if _, err := mgr.CallForTask(t.Context(), f.env.task, "mcp__sbx-binary-mcp__sandbox-probe", mustJSON(t, map[string]any{})); !errors.Is(err, plugin.ErrThirdPartyExecRequiresSandbox) {
		t.Fatalf("CallForTask without sandbox err = %v, want ErrThirdPartyExecRequiresSandbox", err)
	}
	if live := mgr.ActiveSessions(); len(live) != 0 {
		t.Fatalf("sandbox-unavailable launch still spawned a session: %v", live)
	}
	if f.listener.Accepted(400 * time.Millisecond) {
		t.Fatal("sandbox-unavailable launch still ran the adapter (network dial observed)")
	}
	if _, err := os.Stat(f.outside); !os.IsNotExist(err) {
		t.Fatalf("sandbox-unavailable launch wrote the outside path (err=%v)", err)
	}
}

// TestValidateSandboxedBinaryPolicy pins the second (launcher-side) gate: a
// sandboxed binary policy with a missing/escaping/raw part is refused before
// any argv is built. No OS sandbox is needed for this check.
func TestValidateSandboxedBinaryPolicy(t *testing.T) {
	base := plugin.LaunchPolicy{
		PluginID:        "sbx-binary-mcp",
		Kind:            plugin.KindStdioMCP,
		Mode:            plugin.LaunchModeSandboxedBinary,
		Entrypoint:      plugin.Entrypoint{Type: plugin.EntrypointBinary, Path: "bin/sandbox-probe"},
		SandboxRequired: true,
		BinaryPath:      "/tmp/plugins/sbx/pkg/bin/sandbox-probe",
		PackageDir:      "/tmp/plugins/sbx/pkg",
	}
	if err := validateLaunchPolicy(base); err != nil {
		t.Fatalf("valid sandboxed binary policy rejected: %v", err)
	}
	cases := []struct {
		name string
		mut  func(*plugin.LaunchPolicy)
	}{
		{"does not require sandbox", func(p *plugin.LaunchPolicy) { p.SandboxRequired = false }},
		{"entrypoint type builtin", func(p *plugin.LaunchPolicy) { p.Entrypoint.Type = plugin.EntrypointBuiltin }},
		{"missing binary path", func(p *plugin.LaunchPolicy) { p.BinaryPath = "" }},
		{"relative binary path", func(p *plugin.LaunchPolicy) { p.BinaryPath = "bin/sandbox-probe" }},
		{"missing package dir", func(p *plugin.LaunchPolicy) { p.PackageDir = "" }},
		{"binary escapes package", func(p *plugin.LaunchPolicy) { p.BinaryPath = "/tmp/elsewhere/adapter" }},
		{"package path escapes via ..", func(p *plugin.LaunchPolicy) { p.BinaryPath = "/tmp/plugins/sbx/pkg/../evil" }},
		{"carries builtin argv", func(p *plugin.LaunchPolicy) {
			p.BuiltinArgv = []string{"/usr/bin/pwnterm", "__plugin-adapter", "sbx-binary-mcp"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			tc.mut(&p)
			if err := validateLaunchPolicy(p); !errors.Is(err, ErrLaunchDenied) {
				t.Fatalf("validateLaunchPolicy err = %v, want ErrLaunchDenied", err)
			}
		})
	}
}
