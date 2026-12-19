package plugin

import (
	"fmt"
	"os"
	"strings"
)

// AgentSubprocessEnv is the environment sentinel injected into every
// agent-spawned Bash / session child process (see internal/tools
// commandEnvironment). Operator-only CLI paths (`pwnterm plugin ...`,
// `pwnterm tools install|uninstall|ai`, `pwnterm __plugin-adapter`) refuse to
// run when it is set, closing shell-evasion routes such as
// `sh -c 'pwnterm plugin install ...'`, `$(which pwnterm) tools install`,
// or a Python subprocess that inherits the environment.
//
// The first-party MCP/C2 launcher MUST NOT pass this variable to adapter
// children: use AdapterEnvironment / StripAgentSubprocessEnv (or an equivalent
// clean environment) when spawning `pwnterm __plugin-adapter <id>`.
const AgentSubprocessEnv = "PWNTERM_AGENT_SUBPROCESS"

// IsAgentSubprocess reports whether this process was spawned by an agent
// subprocess (Bash/session child) as marked by AgentSubprocessEnv.
func IsAgentSubprocess() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(AgentSubprocessEnv))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// RejectAgentSubprocess returns a fail-closed error when the current process
// carries the agent-subprocess sentinel. operation names the blocked action for
// the error message (e.g. "pwnterm plugin install").
func RejectAgentSubprocess(operation string) error {
	if !IsAgentSubprocess() {
		return nil
	}
	return fmt.Errorf("%s is operator-only and cannot run from an agent-spawned subprocess (%s is set); ask the operator to run it directly in their own terminal", operation, AgentSubprocessEnv)
}

// StripAgentSubprocessEnv returns a copy of env without AgentSubprocessEnv.
// Other variables and ordering are preserved.
func StripAgentSubprocessEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if ok && strings.EqualFold(key, AgentSubprocessEnv) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// AdapterEnvironment builds the environment for a first-party builtin adapter
// subprocess (`pwnterm __plugin-adapter <id>`): it removes the agent sentinel
// and applies the given extra KEY=VALUE overrides (for example the clean HOME,
// TMPDIR and manifest-declared `env:` secret references supplied by the MCP/C2
// launcher). Launchers should start from a clean base rather than os.Environ();
// this helper guarantees the sentinel never leaks into adapter children.
func AdapterEnvironment(base []string, extra map[string]string) []string {
	out := StripAgentSubprocessEnv(base)
	for key, value := range extra {
		out = append(out, key+"="+value)
	}
	return out
}
