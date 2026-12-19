package cli

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

var (
	// pwntermExecTokenRE matches "pwnterm" (or pwnterm.exe) used as a command
	// token: followed by whitespace, a closing quote/paren/backtick, or end of
	// string. It deliberately does NOT match path segments such as
	// "./pwnterm/plugin" or "pwnterm-plugin.json".
	pwntermExecTokenRE = regexp.MustCompile("(?i)\\bpwnterm(?:\\.exe)?(?:[\\s\"'`)]|$)")
	// pluginCooccurWordRE matches the standalone word "plugin" (followed by
	// whitespace or punctuation, not "-" as in "pwnterm-plugin.json").
	pluginCooccurWordRE = regexp.MustCompile("(?i)\\bplugin\\b(?:[\\s\"'`,;:)\\]]|$)")
	// pluginCooccurToolsRE matches tools install/uninstall/ai within a short
	// window.
	pluginCooccurToolsRE = regexp.MustCompile(`(?i)\btools\b[^;&|]{0,80}\b(install|uninstall|ai)\b`)
)

// operatorOnlyCLICommandStrict is a defense-in-depth text backstop for the
// agent-subprocess environment sentinel (plugin.AgentSubprocessEnv).
//
// The command-position parser in operatorOnlyPluginCommand cannot see an
// invocation wrapped by `sh -c '...'`, `$(which pwnterm) ...`, or a Python
// subprocess argv list. This strict check flags a command if it contains a
// pwnterm executable token together with an operator-only plugin/tools verb
// anywhere in the string (including inside quotes / argv arrays). Normal
// read-only commands (`pwnterm tools search`, `pwnterm version`, `go test
// ./pwnterm/plugin`) are not flagged.
func operatorOnlyCLICommandStrict(command string) bool {
	lower := strings.ToLower(command)
	if !pwntermExecTokenRE.MatchString(lower) {
		return false
	}
	if strings.Contains(lower, "__plugin-adapter") {
		return true
	}
	return pluginCooccurWordRE.MatchString(lower) || pluginCooccurToolsRE.MatchString(lower)
}

// operatorOnlyPluginCLIPrecheck runs from canUseTool BEFORE any allow / --yes /
// bypassPermissions fast path. It is the strict text backstop that complements
// the agent-subprocess sentinel set on every agent-spawned Bash/session child.
// The sentinel is enforced by the CLI itself (pwnterm plugin / tools
// install|uninstall|ai / __plugin-adapter), so obfuscated wrappers that do not
// literally contain "pwnterm" still fail closed at runtime.
func (a *App) operatorOnlyPluginCLIPrecheck(ctx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
	command, ok := shellDerivedCommand(toolName, input)
	if !ok || strings.TrimSpace(command) == "" {
		return nil, nil
	}
	if !operatorOnlyCLICommandStrict(command) {
		return nil, nil
	}
	reason := "plugin install/enable/disable/remove/task-authorization and adapter-skill installation are operator-only; model-initiated pwnterm plugin/tools/__plugin-adapter shell commands are denied"
	a.appendPolicyDecisionAudit(platform.DecisionDeny, "plugin.operator_only_cli", reason, toolName, "")
	return &types.PermissionDecision{
		Behavior: types.PermissionBehaviorDeny,
		Message:  reason + " — ask the operator to run the command themselves",
	}, nil
}
