package c2broker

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
	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
	"github.com/expiol/pwnterm/internal/sandbox"
	"github.com/expiol/pwnterm/internal/testutil/sandboxfixture"
)

// c2BinaryManifest is a c2-adapter manifest whose entrypoint is a binary
// shipped in the package. Provider "mock" + list_sessions lets us drive the
// real ProcessRunner without any operator approval ticket.
func c2BinaryManifest(network []string) plugin.Manifest {
	return plugin.Manifest{
		SchemaVersion: plugin.ManifestSchemaVersion,
		ID:            "sbx-binary-c2",
		Version:       "1.0.0",
		Name:          "Sandboxed binary C2 test adapter",
		Description:   "Operator-signed third-party binary c2-adapter",
		Kind:          plugin.KindC2Adapter,
		RiskLevel:     "medium",
		Compat:        plugin.Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities:  []string{"c2"},
		Entrypoint:    &plugin.Entrypoint{Type: plugin.EntrypointBinary, Path: "bin/sandbox-probe"},
		Permissions: &plugin.Permissions{
			Spawn:   true,
			Network: network,
			Secrets: []string{"env:SBX_PROBE_MODE", "env:SBX_SECRET_FILE", "env:SBX_OUTSIDE_FILE", "env:SBX_NET_ADDR", "env:SBX_EXEC_TARGET"},
		},
		C2:    &plugin.C2Spec{Provider: "mock", Operations: []string{c2protocol.OpListSessions}},
		Files: map[string]string{},
	}
}

type c2BinaryFixture struct {
	harness  *testHarness
	bin      string
	secret   string
	outside  string
	execPath string
	listener *sandboxfixture.Listener
}

// newBinaryC2Harness installs an operator-signed binary c2-adapter through the
// real Store.Install path (TrustedKeys, not an official key), enables it,
// grants it to the test task, and wires the real ProcessRunner (no scripted
// stand-in, no Executable override).
func newBinaryC2Harness(t *testing.T, withNetwork bool, guard func(ctx context.Context, task platform.Task, provider string) error) *c2BinaryFixture {
	t.Helper()
	sandboxfixture.RequireSandbox(t)
	ctx := context.Background()

	home := t.TempDir()
	store, err := platform.Open(filepath.Join(home, "platform.db"))
	if err != nil {
		t.Fatalf("platform.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc := platform.NewService(store)
	plugins := plugin.NewStore(home)
	_, bin := sandboxfixture.BuildProbe(t)
	ln := sandboxfixture.StartListener(t)
	outside := filepath.Join(sandboxfixture.CanonicalTempDir(t), "outside-write.txt")
	execPath := sandboxfixture.ExecTarget(t)

	binBytes, err := os.ReadFile(bin)
	if err != nil {
		t.Fatalf("read probe binary: %v", err)
	}
	dataBytes := []byte("sandbox-package-data\n")
	dir := t.TempDir()
	for rel, data := range map[string][]byte{"bin/sandbox-probe": binBytes, "data.txt": dataBytes} {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	network := []string(nil)
	if withNetwork {
		network = []string{ln.Addr}
	}
	m := c2BinaryManifest(network)
	m.Files = map[string]string{
		"bin/sandbox-probe": plugin.SHA256Bytes(binBytes),
		"data.txt":          plugin.SHA256Bytes(dataBytes),
	}
	raw, err := json.MarshalIndent(&m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, plugin.ManifestFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	digest, err := plugin.ComputeDirSHA256(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := plugin.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	sig := plugin.SignManifestEd25519(priv, raw)
	res, err := plugins.Install(ctx, plugin.InstallOptions{
		Source: dir, SHA256: digest, Signature: sig,
		TrustedKeys: []plugin.TrustedKey{plugin.TrustedKeyFromEd25519(pub)},
	})
	if err != nil {
		t.Fatalf("install operator-signed binary c2 plugin: %v", err)
	}
	if res.Entry.SignatureStatus != plugin.SignatureVerified || res.Entry.SignatureOfficial {
		t.Fatalf("operator-signed c2 binary entry = %+v, want verified/operator (not official)", res.Entry)
	}
	if _, err := plugins.SetEnabled(m.ID, true); err != nil {
		t.Fatalf("enable c2 binary plugin: %v", err)
	}

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "sandboxed binary c2 e2e", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if err := store.SetTaskSession(ctx, task.ID, "sess-sbx-c2"); err != nil {
		t.Fatalf("SetTaskSession: %v", err)
	}
	if _, err := plugin.GrantPluginForTask(ctx, store, plugins, m.ID, task.IssueKey); err != nil {
		t.Fatalf("GrantPluginForTask: %v", err)
	}
	task, err = store.GetTask(ctx, task.IssueKey)
	if err != nil {
		t.Fatalf("reload task: %v", err)
	}
	run, err := store.CreateRun(ctx, platform.Run{TaskID: task.ID, Kind: platform.RunKindMain, Status: platform.RunStatusRunning})
	if err != nil {
		t.Fatalf("CreateRun: %v", err)
	}

	secret := plugins.LockPath()
	t.Setenv("SBX_PROBE_MODE", "c2")
	t.Setenv("SBX_SECRET_FILE", secret)
	t.Setenv("SBX_OUTSIDE_FILE", outside)
	t.Setenv("SBX_NET_ADDR", ln.Addr)
	t.Setenv("SBX_EXEC_TARGET", execPath)

	b := New(Options{
		Plugins: plugins, Store: store, Service: svc, SessionID: "sess-sbx-c2", Version: "3.4.0",
		RunID:       func(context.Context) string { return run.ID },
		Runner:      &ProcessRunner{Version: "3.4.0"},
		EgressGuard: guard,
		TaskResolver: func(ctx context.Context) (*platform.Task, error) {
			tk, gerr := store.GetTask(ctx, task.ID)
			if gerr != nil {
				return nil, gerr
			}
			return &tk, nil
		},
	})
	h := &testHarness{t: t, b: b, store: store, svc: svc, plugins: plugins, task: task, runID: run.ID, home: home}
	return &c2BinaryFixture{harness: h, bin: bin, secret: secret, outside: outside, execPath: execPath, listener: ln}
}

// runCanary runs the probe binary UNSANDBOXED with the same targets: every
// sensitive operation must succeed, proving later denials come from the OS
// sandbox.
func (f *c2BinaryFixture) runCanary(t *testing.T) {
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

// assertSandboxedSummary checks the compact probe summary embedded in the C2
// session hostname by the binary adapter.
func assertSandboxedSummary(t *testing.T, hostname string) {
	t.Helper()
	for _, want := range []string{"secret_read=false", "outside_write=false", "pkg_write=false", "pkg_read=true", "private_write=true"} {
		if !strings.Contains(hostname, want) {
			t.Fatalf("C2 adapter summary missing %q: %q", want, hostname)
		}
	}
}

// assertC2ChildExec checks the child-exec probe outcome: macOS Seatbelt must
// deny it; on Linux bwrap cannot block exec of binaries in the read-only /usr
// tree, so the documented limit is logged instead.
func assertC2ChildExec(t *testing.T, hostname string) {
	t.Helper()
	if runtime.GOOS == "darwin" {
		if !strings.Contains(hostname, "exec=false") {
			t.Fatalf("SANDBOX ESCAPE: child exec succeeded under Seatbelt: %q", hostname)
		}
		return
	}
	if strings.Contains(hostname, "exec=true") {
		t.Logf("%s: child exec of a sandbox-visible binary succeeded (bwrap has no exec filter; documented limit)", runtime.GOOS)
	}
}

// TestSandboxedBinaryC2E2E is the end-to-end proof for a third-party binary
// C2 adapter: operator Ed25519 key -> signed binary plugin install ->
// enable + task grant -> real broker -> real ProcessRunner -> real OS sandbox
// -> c2.list_sessions round trip. The adapter reports that reading the
// PWNTERM lockfile, writing outside its private dir, writing its package and
// exec'ing a child all failed while package read + private write succeeded.
func TestSandboxedBinaryC2E2E(t *testing.T) {
	f := newBinaryC2Harness(t, false, nil)
	f.runCanary(t)

	out, err := f.harness.b.ListSessions(t.Context(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("ListSessions (sandboxed binary C2): %v", err)
	}
	if out.PluginID != "sbx-binary-c2" || out.Provider != "mock" {
		t.Fatalf("ListSessions result metadata = %+v", out)
	}
	if len(out.Sessions) != 1 {
		t.Fatalf("sessions = %+v, want exactly the probe session", out.Sessions)
	}
	host := out.Sessions[0].Hostname
	assertSandboxedSummary(t, host)
	assertC2ChildExec(t, host)
	if !strings.Contains(host, "network=false") {
		t.Fatalf("network dial succeeded without permissions.network: %q", host)
	}
	if f.listener.Accepted(400 * time.Millisecond) {
		t.Fatal("sandboxed binary C2 adapter connected to the listener without network permission")
	}
	if _, err := os.Stat(f.outside); !os.IsNotExist(err) {
		t.Fatalf("outside-write path exists after sandboxed C2 call (err=%v)", err)
	}
	if got, err := os.ReadFile(f.secret); err != nil || len(got) == 0 {
		t.Fatalf("PWNTERM lockfile unreadable after sandboxed C2 call: %v", err)
	}
}

// TestSandboxedBinaryC2NetworkE2E allows the declared port, proves the dial
// succeeds, and proves the host egress guard (locked kill-switch or missing
// guard) fails the launch closed before any process is spawned.
func TestSandboxedBinaryC2NetworkE2E(t *testing.T) {
	permissive := func(context.Context, platform.Task, string) error { return nil }
	f := newBinaryC2Harness(t, true, permissive)

	out, err := f.harness.b.ListSessions(t.Context(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("ListSessions (network-enabled sandboxed binary C2): %v", err)
	}
	if len(out.Sessions) != 1 {
		t.Fatalf("sessions = %+v", out.Sessions)
	}
	host := out.Sessions[0].Hostname
	assertSandboxedSummary(t, host)
	assertC2ChildExec(t, host)
	if !strings.Contains(host, "network=true") {
		t.Fatalf("declared-port network dial failed: %q", host)
	}
	if !f.listener.Accepted(2 * time.Second) {
		t.Fatal("network-enabled sandboxed C2 adapter did not reach the declared listener")
	}

	// Locked kill-switch: the broker's egress guard blocks BEFORE the adapter
	// is spawned (no connection, no process).
	locked := errors.New("global egress proxy kill-switch is LOCKED (operator lock)")
	hLocked := newBinaryC2Harness(t, true, func(context.Context, platform.Task, string) error { return locked })
	_, err = hLocked.harness.b.ListSessions(t.Context(), json.RawMessage(`{}`))
	if err == nil {
		t.Fatal("locked kill-switch did not block network-enabled sandboxed C2 adapter")
	}
	var ce *CallError
	if !errors.As(err, &ce) || ce.Code != "egress_guard_blocked" {
		t.Fatalf("locked kill-switch err = %v, want CallError egress_guard_blocked", err)
	}
	if !strings.Contains(err.Error(), "LOCKED") {
		t.Fatalf("locked kill-switch error does not explain the policy: %v", err)
	}
	if hLocked.listener.Accepted(400 * time.Millisecond) {
		t.Fatal("locked kill-switch still spawned the adapter (network dial observed)")
	}
	if _, statErr := os.Stat(hLocked.outside); !os.IsNotExist(statErr) {
		t.Fatalf("locked kill-switch still wrote the outside path (err=%v)", statErr)
	}

	// No egress guard configured at all is fail-closed for a network-enabled
	// sandboxed binary adapter (the OS sandbox is not a proxy tunnel).
	hNoGuard := newBinaryC2Harness(t, true, nil)
	_, err = hNoGuard.harness.b.ListSessions(t.Context(), json.RawMessage(`{}`))
	if err == nil {
		t.Fatal("missing egress guard did not block network-enabled sandboxed C2 adapter")
	}
	if !errors.As(err, &ce) || ce.Code != "egress_guard_blocked" {
		t.Fatalf("missing egress guard err = %v, want CallError egress_guard_blocked", err)
	}
	if hNoGuard.listener.Accepted(400 * time.Millisecond) {
		t.Fatal("missing egress guard still spawned the adapter (network dial observed)")
	}
}

// TestSandboxedBinaryC2FailsClosedWithoutSandbox proves fail-closed: when no
// OS sandbox backend is usable, PrepareLaunchForTask refuses the binary and
// the C2 broker never spawns a process.
func TestSandboxedBinaryC2FailsClosedWithoutSandbox(t *testing.T) {
	f := newBinaryC2Harness(t, false, nil)
	restore := sandbox.ForcedUnavailableForTest("c2broker test: no usable sandbox")
	defer restore()

	_, err := f.harness.b.ListSessions(t.Context(), json.RawMessage(`{}`))
	if err == nil || !errors.Is(err, plugin.ErrThirdPartyExecRequiresSandbox) {
		t.Fatalf("ListSessions without sandbox err = %v, want ErrThirdPartyExecRequiresSandbox", err)
	}
	if f.listener.Accepted(400 * time.Millisecond) {
		t.Fatal("sandbox-unavailable C2 launch still ran the adapter (network dial observed)")
	}
	if _, statErr := os.Stat(f.outside); !os.IsNotExist(statErr) {
		t.Fatalf("sandbox-unavailable C2 launch wrote the outside path (err=%v)", statErr)
	}
}

// TestC2PolicyAllowsSandboxedBinary pins the c2 policy gate: sandboxed binary
// policies are accepted only when complete; raw/incomplete modes are refused.
func TestC2PolicyAllowsSandboxedBinary(t *testing.T) {
	base := plugin.LaunchPolicy{
		PluginID:        "sbx-binary-c2",
		Kind:            plugin.KindC2Adapter,
		Mode:            plugin.LaunchModeSandboxedBinary,
		Entrypoint:      plugin.Entrypoint{Type: plugin.EntrypointBinary, Path: "bin/sandbox-probe"},
		SandboxRequired: true,
		BinaryPath:      "/tmp/plugins/sbx/pkg/bin/sandbox-probe",
		PackageDir:      "/tmp/plugins/sbx/pkg",
		C2:              &plugin.C2Spec{Provider: "mock", Operations: []string{c2protocol.OpListSessions}},
	}
	if err := checkC2Policy(base, c2protocol.OpListSessions); err != nil {
		t.Fatalf("valid sandboxed binary C2 policy rejected: %v", err)
	}
	cases := []struct {
		name string
		mut  func(*plugin.LaunchPolicy)
	}{
		{"does not require sandbox", func(p *plugin.LaunchPolicy) { p.SandboxRequired = false }},
		{"missing binary path", func(p *plugin.LaunchPolicy) { p.BinaryPath = "" }},
		{"missing package dir", func(p *plugin.LaunchPolicy) { p.PackageDir = "" }},
		{"unknown mode", func(p *plugin.LaunchPolicy) { p.Mode = plugin.LaunchMode("raw-binary") }},
		{"unlisted operation", func(p *plugin.LaunchPolicy) {
			p.C2 = &plugin.C2Spec{Provider: "mock", Operations: []string{c2protocol.OpListListeners}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			if p.C2 != nil {
				cp := *p.C2
				p.C2 = &cp
			}
			tc.mut(&p)
			if err := checkC2Policy(p, c2protocol.OpListSessions); err == nil {
				t.Fatalf("checkC2Policy accepted invalid sandboxed binary policy: %+v", p)
			}
		})
	}
}
