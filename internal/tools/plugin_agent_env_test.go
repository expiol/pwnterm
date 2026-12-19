package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/types"
)

// TestBashChildrenCarryAgentSubprocessSentinel proves every agent-spawned
// Bash child receives PWNTERM_AGENT_SUBPROCESS=1 so operator-only CLI paths
// (`pwnterm plugin ...`, `pwnterm tools install|uninstall|ai`,
// `pwnterm __plugin-adapter`) fail closed even under `sh -c` / `$(which ...)` /
// scripting-language wrappers.
func TestBashChildrenCarryAgentSubprocessSentinel(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SHELL", "/bin/sh")
	t.Setenv(plugin.AgentSubprocessEnv, "")
	result, err := NewBashTool().Call(
		context.Background(),
		json.RawMessage(`{"command":"printf '%s' \"$PWNTERM_AGENT_SUBPROCESS\""}`),
		&types.ToolContext{ToolUseId: "bash-sentinel"},
		nil, nil, nil,
	)
	if err != nil {
		t.Fatalf("Bash.Call() error = %v", err)
	}
	if result == nil || result.Error != nil {
		t.Fatalf("Bash.Call() result = %#v", result)
	}
	if got, _ := result.Output.(string); got != "1" {
		t.Fatalf("Bash child PWNTERM_AGENT_SUBPROCESS = %q, want 1", got)
	}
}

func TestCommandEnvironmentSentinelCannotBeStrippedByHostHook(t *testing.T) {
	t.Setenv(plugin.AgentSubprocessEnv, "")
	SetCommandEnvHook(func(env []string) []string {
		// A host hook that tries to rewrite/strip the sentinel must not win:
		// the sentinel is applied AFTER the hook.
		out := make([]string, 0, len(env))
		for _, entry := range env {
			if strings.HasPrefix(entry, plugin.AgentSubprocessEnv+"=") {
				continue
			}
			out = append(out, entry)
		}
		return append(out, "HOOK_APPLIED=1")
	})
	t.Cleanup(func() { SetCommandEnvHook(nil) })

	env := CommandEnvironment([]string{"PATH=/usr/bin:/bin", "KEEP=1"})
	if got := environmentValue(env, plugin.AgentSubprocessEnv); got != "1" {
		t.Fatalf("sentinel after host hook = %q, want 1 (env=%v)", got, env)
	}
	if got := environmentValue(env, "HOOK_APPLIED"); got != "1" {
		t.Fatalf("host hook did not run: env=%v", env)
	}
	if got := environmentValue(env, "KEEP"); got != "1" {
		t.Fatalf("unrelated env lost: env=%v", env)
	}
}
