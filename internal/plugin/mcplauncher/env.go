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

// launcherReservedEnv lists the variables the launcher owns. A manifest
// permissions.secrets `env:NAME` ref that collides with one of these is
// rejected at launch instead of silently overriding the clean environment.
var launcherReservedEnv = map[string]bool{
	"PATH": true, "HOME": true, "TMPDIR": true, "PWD": true, "OLDPWD": true,
}

// buildLaunchEnv computes the exact environment for a builtin stdio adapter.
//
// It never consults os.Environ() for arbitrary keys: only the fixed minimal
// PATH/HOME/TMPDIR tuple plus manifest-declared `env:` secret refs are
// injected. keychain: refs are rejected (v3.3 only supports env:). Missing
// env values are skipped rather than failing launch (the manifest cannot mark
// a secret required); only the declared names are ever read from the host
// environment.
//
// The returned values must never be logged. launchEnvNames is exposed for
// tests/diagnostics so operators can audit variable names without values.
func buildLaunchEnv(policy plugin.LaunchPolicy, homeDir, tmpDir string, lookup func(string) (string, bool)) ([]string, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if policy.Permissions.Secrets != nil {
		for _, ref := range policy.Permissions.Secrets {
			if !strings.HasPrefix(ref, "env:") {
				return nil, fmt.Errorf("%w: unsupported secret ref %q (v3.3 only supports env: references)", ErrLaunchDenied, ref)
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
	for _, name := range names {
		if launcherReservedEnv[name] {
			return nil, fmt.Errorf("%w: manifest secret ref env:%s collides with a launcher-owned variable", ErrLaunchDenied, name)
		}
		if seen[name] {
			continue
		}
		value, ok := lookup(name)
		if !ok {
			// Declared but not present in the operator environment: leave it
			// unset rather than fabricating a value. No other host variable is
			// copied into the child.
			continue
		}
		seen[name] = true
		env = append(env, name+"="+value)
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
