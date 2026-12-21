package mcplauncher

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/plugin"
)

// cleanPathEnv is the only PATH a builtin plugin adapter ever sees. It points
// at the system directories only; the adapter is a compiled-in first-party
// driver, but if it shells out to a helper it still cannot pick up a
// project-local or operator-home binary.
const cleanPathEnv = "/usr/bin:/bin"

// launcherReservedEnv lists environment variables a manifest
// permissions.secrets `env:NAME` ref may never inject. Besides the launcher's
// clean-env tuple (PATH/HOME/TMPDIR/TMP/TEMP/PWD/OLDPWD) this blocks dynamic
// loader/shell hooks (LD_*, DYLD_*, IFS, BASH_ENV, GODEBUG...) and PWNTERM_*/
// MCP_* names (host PwnTerm state and adapter-protocol-style variables). A
// collision is rejected at launch, never silently overridden.
var launcherReservedEnv = map[string]bool{
	"PATH": true, "HOME": true, "TMPDIR": true, "TMP": true, "TEMP": true,
	"PWD": true, "OLDPWD": true, "SHELL": true, "IFS": true,
	"BASH_ENV": true, "ENV": true, "GODEBUG": true, "GOTRACEBACK": true,
	"LD_PRELOAD": true, "DYLD_INSERT_LIBRARIES": true,
}

// launcherReservedEnvPrefixes blocks whole families of host/loader variables:
// dynamic linker injection (LD_*/DYLD_*), host PwnTerm configuration/state
// (PWNTERM_*), and adapter-protocol-style MCP_* names. Case-insensitive so
// lower-cased variants cannot slip past.
var launcherReservedEnvPrefixes = []string{"LD_", "DYLD_", "PWNTERM_", "MCP_"}

// isReservedAdapterEnv reports whether a manifest secret env:NAME would
// override a launcher-owned, loader-sensitive or adapter-protocol variable.
func isReservedAdapterEnv(name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if upper == "" {
		return true
	}
	if launcherReservedEnv[upper] {
		return true
	}
	for _, prefix := range launcherReservedEnvPrefixes {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

// buildLaunchEnv computes the exact environment for a builtin stdio adapter
// from the process environment only (no operator plugin-env store; hermetic
// helper used by tests and callers that want env-only resolution). Production
// uses buildLaunchEnvWithHome.
//
// It never consults os.Environ() for arbitrary keys: only the fixed minimal
// PATH/HOME/TMPDIR tuple plus manifest-declared `env:` secret refs are
// injected. keychain: refs are rejected. Missing env values are skipped rather
// than failing launch; only the declared names are ever read.
//
// The returned values must never be logged. launchEnvNames is exposed for
// tests/diagnostics so operators can audit variable names without values.
func buildLaunchEnv(policy plugin.LaunchPolicy, homeDir, tmpDir string, lookup func(string) (string, bool)) ([]string, error) {
	return buildLaunchEnvWithHome(policy, homeDir, tmpDir, "", lookup)
}

// buildLaunchEnvWithHome is buildLaunchEnv plus the operator plugin-env secret
// store at pwnHome: for each manifest-declared env: ref, a non-empty process
// env value wins, else the stored value is injected. Only declared names are
// ever read. A malformed/insecure store fails the launch closed.
func buildLaunchEnvWithHome(policy plugin.LaunchPolicy, homeDir, tmpDir, pwnHome string, lookup func(string) (string, bool)) ([]string, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if policy.Permissions.Secrets != nil {
		for _, ref := range policy.Permissions.Secrets {
			if !strings.HasPrefix(ref, "env:") {
				return nil, fmt.Errorf("%w: unsupported secret ref %q (only env: references are supported)", ErrLaunchDenied, ref)
			}
		}
	}
	env := []string{
		"PATH=" + cleanPathEnv,
		"HOME=" + homeDir,
		"TMPDIR=" + tmpDir,
	}
	seen := map[string]bool{}
	// Derive from Permissions.Secrets (not the copied SecretEnvNames helper
	// field) so the launch contract is self-contained even for callers that
	// build a LaunchPolicy without ResolveLaunchPolicy.
	names := make([]string, 0, len(policy.Permissions.Secrets))
	for _, ref := range policy.Permissions.Secrets {
		names = append(names, strings.TrimPrefix(ref, "env:"))
	}
	sort.Strings(names)
	var fromStore []string
	for _, name := range names {
		if isReservedAdapterEnv(name) {
			return nil, fmt.Errorf("%w: manifest secret ref env:%s collides with a launcher-owned, loader-sensitive or adapter-protocol variable", ErrLaunchDenied, name)
		}
		if seen[name] {
			continue
		}
		value, ok := lookup(name)
		if ok && value != "" {
			seen[name] = true
			env = append(env, name+"="+value)
			continue
		}
		// Declared but not present in the process env: may come from the
		// operator plugin-env store (resolved below).
		fromStore = append(fromStore, name)
	}
	if len(fromStore) > 0 && strings.TrimSpace(pwnHome) != "" {
		extra, err := plugin.ResolveAdapterSecretEnv(pwnHome, policy.PluginID, fromStore, lookup)
		if err != nil {
			return nil, fmt.Errorf("%w: operator plugin-env store for %s: %w", ErrLaunchDenied, policy.PluginID, err)
		}
		env = append(env, extra...)
	}
	sort.Strings(env)
	return env, nil
}

// launchEnvNames returns just the variable names of an env slice (no values)
// for safe diagnostics.
func launchEnvNames(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
