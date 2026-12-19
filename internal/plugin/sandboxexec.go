package plugin

import (
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/expiol/pwnterm/internal/sandbox"
)

// SandboxSpecForPolicy translates a resolved sandboxed-binary launch policy
// into the OS sandbox request:
//
//   - argv: the package-shipped executable (policy.BinaryPath) and nothing else;
//   - read-only: the verified plugin package directory (policy.PackageDir);
//   - read-write: the per-process private directory created by the launcher
//     (HOME/TMPDIR/cwd for the adapter);
//   - network: allowed only when the manifest declares permissions.network;
//     on macOS the declared ports restrict TCP/UDP egress (plus DNS), on
//     Linux bwrap only offers network on/off.
//
// It fails closed on an incomplete policy so no caller can build a spec from a
// half-resolved binary launch.
func SandboxSpecForPolicy(policy LaunchPolicy, privateDir string) (sandbox.Spec, error) {
	if policy.Mode != LaunchModeSandboxedBinary {
		return sandbox.Spec{}, fmt.Errorf("%w: plugin %s launch mode %q is not a sandboxed binary", ErrUnsupportedEntrypoint, policy.PluginID, policy.Mode)
	}
	if !policy.SandboxRequired {
		return sandbox.Spec{}, fmt.Errorf("%w: plugin %s sandboxed binary policy does not require the OS sandbox", ErrUnsupportedEntrypoint, policy.PluginID)
	}
	if strings.TrimSpace(policy.BinaryPath) == "" || strings.TrimSpace(policy.PackageDir) == "" {
		return sandbox.Spec{}, fmt.Errorf("%w: plugin %s sandboxed binary policy is missing binaryPath/packageDir", ErrUnsupportedEntrypoint, policy.PluginID)
	}
	if !filepath.IsAbs(policy.BinaryPath) || !filepath.IsAbs(policy.PackageDir) {
		return sandbox.Spec{}, fmt.Errorf("%w: plugin %s binaryPath/packageDir must be absolute", ErrUnsupportedEntrypoint, policy.PluginID)
	}
	if strings.TrimSpace(privateDir) == "" || !filepath.IsAbs(privateDir) {
		return sandbox.Spec{}, fmt.Errorf("%w: plugin %s private directory must be an absolute path", ErrUnsupportedEntrypoint, policy.PluginID)
	}

	network := len(policy.Network) > 0
	ports, err := sandboxNetworkPorts(policy.Network)
	if err != nil {
		return sandbox.Spec{}, fmt.Errorf("%w: plugin %s: %w", ErrUnsupportedEntrypoint, policy.PluginID, err)
	}

	return sandbox.Spec{
		Argv:           []string{policy.BinaryPath},
		ReadOnlyPaths:  []string{policy.PackageDir},
		ReadWritePaths: []string{privateDir},
		Network:        network,
		NetworkPorts:   ports,
	}, nil
}

// sandboxNetworkPorts extracts the unique TCP/UDP ports from the manifest's
// canonical host:port network allowlist. Network entries were validated at
// install time; an unparsable entry fails closed instead of silently widening
// the Seatbelt port filter.
func sandboxNetworkPorts(network []string) ([]int, error) {
	if len(network) == 0 {
		return nil, nil
	}
	seen := map[int]bool{}
	ports := make([]int, 0, len(network))
	for _, entry := range network {
		_, portStr, err := net.SplitHostPort(strings.TrimSpace(entry))
		if err != nil {
			return nil, fmt.Errorf("invalid permissions.network entry %q: %w", entry, err)
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid permissions.network port in %q", entry)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}

// SandboxArgv returns the full, sandbox-wrapped argv for a
// LaunchModeSandboxedBinary policy: the platform launcher
// (/usr/bin/sandbox-exec with a generated Seatbelt profile, or bwrap with an
// explicit mount namespace) followed by the package executable. It never
// returns the raw executable path. Any sandbox error (unavailable backend,
// invalid policy, target outside the package dir) is returned to the caller,
// which must fail closed and not spawn anything.
func (p LaunchPolicy) SandboxArgv(privateDir string) ([]string, error) {
	spec, err := SandboxSpecForPolicy(p, privateDir)
	if err != nil {
		return nil, err
	}
	return sandbox.Wrap(spec)
}

// LaunchArgv returns the full argv for every executable launch mode: the
// unchanged first-party builtin argv for LaunchModeBuiltin, or the
// OS-sandbox-wrapped argv for LaunchModeSandboxedBinary. Callers (MCP stdio
// launcher, C2 ProcessRunner) should use this method instead of Argv().
func (p LaunchPolicy) LaunchArgv(privateDir string) ([]string, error) {
	switch p.Mode {
	case LaunchModeBuiltin:
		return p.Argv()
	case LaunchModeSandboxedBinary:
		return p.SandboxArgv(privateDir)
	default:
		return nil, fmt.Errorf("%w: launch mode %q has no process argv", ErrUnsupportedEntrypoint, p.Mode)
	}
}
