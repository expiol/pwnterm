package plugin

import (
	"errors"
	"reflect"
	"testing"

	"github.com/expiol/pwnterm/internal/sandbox"
)

func sandboxedPolicy() LaunchPolicy {
	return LaunchPolicy{
		PluginID:        "sbx-binary-mcp",
		Kind:            KindStdioMCP,
		Mode:            LaunchModeSandboxedBinary,
		SandboxRequired: true,
		BinaryPath:      "/opt/pwnterm/pkg/bin/adapter",
		PackageDir:      "/opt/pwnterm/pkg",
		Entrypoint:      Entrypoint{Type: EntrypointBinary, Path: "bin/adapter"},
		Network:         []string{"api.example.test:443", "127.0.0.1:8443", "api.example.test:443"},
	}
}

func TestSandboxSpecForPolicy(t *testing.T) {
	p := sandboxedPolicy()
	spec, err := SandboxSpecForPolicy(p, "/tmp/pwnterm-private")
	if err != nil {
		t.Fatalf("SandboxSpecForPolicy: %v", err)
	}
	if !reflect.DeepEqual(spec.Argv, []string{p.BinaryPath}) {
		t.Fatalf("spec argv = %v, want exactly the binary", spec.Argv)
	}
	if !reflect.DeepEqual(spec.ReadOnlyPaths, []string{p.PackageDir}) {
		t.Fatalf("spec read-only = %v, want the package dir", spec.ReadOnlyPaths)
	}
	if !reflect.DeepEqual(spec.ReadWritePaths, []string{"/tmp/pwnterm-private"}) {
		t.Fatalf("spec read-write = %v, want the private dir", spec.ReadWritePaths)
	}
	if !spec.Network || !reflect.DeepEqual(spec.NetworkPorts, []int{443, 8443}) {
		t.Fatalf("spec network = %v ports=%v, want true / [443 8443]", spec.Network, spec.NetworkPorts)
	}

	// No permissions.network => network off, no ports.
	p.Network = nil
	spec, err = SandboxSpecForPolicy(p, "/tmp/pwnterm-private")
	if err != nil {
		t.Fatalf("SandboxSpecForPolicy (offline): %v", err)
	}
	if spec.Network || len(spec.NetworkPorts) != 0 {
		t.Fatalf("offline spec network = %v ports=%v", spec.Network, spec.NetworkPorts)
	}

	cases := []struct {
		name string
		mut  func(*LaunchPolicy, *string)
	}{
		{"not sandboxed mode", func(p *LaunchPolicy, _ *string) { p.Mode = LaunchModeBuiltin }},
		{"does not require sandbox", func(p *LaunchPolicy, _ *string) { p.SandboxRequired = false }},
		{"missing binary path", func(p *LaunchPolicy, _ *string) { p.BinaryPath = "" }},
		{"relative binary path", func(p *LaunchPolicy, _ *string) { p.BinaryPath = "bin/adapter" }},
		{"missing package dir", func(p *LaunchPolicy, _ *string) { p.PackageDir = "" }},
		{"relative private dir", func(_ *LaunchPolicy, priv *string) { *priv = "private" }},
		{"empty private dir", func(_ *LaunchPolicy, priv *string) { *priv = "" }},
		{"invalid network entry", func(p *LaunchPolicy, _ *string) { p.Network = []string{"missing-port"} }},
		{"invalid network port", func(p *LaunchPolicy, _ *string) { p.Network = []string{"example.test:99999"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := sandboxedPolicy()
			priv := "/tmp/pwnterm-private"
			tc.mut(&p, &priv)
			if _, err := SandboxSpecForPolicy(p, priv); !errors.Is(err, ErrUnsupportedEntrypoint) {
				t.Fatalf("SandboxSpecForPolicy err = %v, want ErrUnsupportedEntrypoint", err)
			}
		})
	}
}

func TestLaunchArgvDispatchesAndNeverReturnsRawBinary(t *testing.T) {
	// Builtin: unchanged argv, no private dir required.
	builtin := LaunchPolicy{
		PluginID: "builtin-mcp", Kind: KindStdioMCP, Mode: LaunchModeBuiltin,
		BuiltinArgv: []string{"/usr/bin/pwnterm", "__plugin-adapter", "builtin-mcp"},
	}
	argv, err := builtin.LaunchArgv("")
	if err != nil || !reflect.DeepEqual(argv, builtin.BuiltinArgv) {
		t.Fatalf("builtin LaunchArgv = %v err=%v, want unchanged builtin argv", argv, err)
	}

	// Sandboxed binary: with the sandbox forced unavailable the dispatch must
	// fail closed and never fall back to the raw binary path.
	p := sandboxedPolicy()
	restore := sandbox.ForcedUnavailableForTest("plugin sandboxexec test: no backend")
	defer restore()
	argv, err = p.LaunchArgv("/tmp/pwnterm-private")
	if err == nil || argv != nil {
		t.Fatalf("LaunchArgv with no sandbox = %v err=%v, want fail-closed", argv, err)
	}
	if !errors.Is(err, sandbox.ErrUnavailable) {
		t.Fatalf("LaunchArgv err = %v, want sandbox.ErrUnavailable", err)
	}
	if _, err := p.SandboxArgv("/tmp/pwnterm-private"); !errors.Is(err, sandbox.ErrUnavailable) {
		t.Fatalf("SandboxArgv err = %v, want sandbox.ErrUnavailable", err)
	}
	// Raw Argv() is refused for a sandboxed binary policy regardless.
	raw, rerr := p.Argv()
	if rerr == nil || raw != nil || !errors.Is(rerr, ErrThirdPartyExecRequiresSandbox) {
		t.Fatalf("Argv() = %v err=%v, want refusal with ErrThirdPartyExecRequiresSandbox", raw, rerr)
	}
}
