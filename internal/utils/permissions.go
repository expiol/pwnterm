package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/types"
)

// =============================================================================
// Permission Manager
// =============================================================================

// ruleSourcePriority lists rule sources from highest to lowest precedence.
// Rules are evaluated in this order so that decisions are deterministic
// regardless of Go's map iteration order.
var ruleSourcePriority = []types.PermissionRuleSource{
	types.SourcePolicySettings,
	types.SourceFlagSettings,
	types.SourceCliArg,
	types.SourceProjectSettings,
	types.SourceLocalSettings,
	types.SourceUserSettings,
	types.SourceCommand,
	types.SourceSession,
}

// PermissionManager manages permission rules and decisions.
type PermissionManager struct {
	mu                       sync.RWMutex
	mode                     types.PermissionMode
	additionalWorkingDirs    map[string]types.AdditionalWorkingDirectory
	alwaysAllowRules         types.ToolPermissionRulesBySource
	alwaysDenyRules          types.ToolPermissionRulesBySource
	alwaysAskRules           types.ToolPermissionRulesBySource
	bypassPermissionsEnabled bool

	// wildcardCache memoizes compiled wildcard patterns. Guarded by its own
	// mutex so it can be populated under the manager's read lock.
	wildcardMu    sync.Mutex
	wildcardCache map[string]*regexp.Regexp
}

// NewPermissionManager creates a new permission manager.
func NewPermissionManager() *PermissionManager {
	return &PermissionManager{
		mode:                     types.PermissionModeDefault,
		additionalWorkingDirs:    make(map[string]types.AdditionalWorkingDirectory),
		alwaysAllowRules:         make(types.ToolPermissionRulesBySource),
		alwaysDenyRules:          make(types.ToolPermissionRulesBySource),
		alwaysAskRules:           make(types.ToolPermissionRulesBySource),
		bypassPermissionsEnabled: false,
		wildcardCache:            make(map[string]*regexp.Regexp),
	}
}

// GetMode returns the current permission mode.
func (pm *PermissionManager) GetMode() types.PermissionMode {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return pm.mode
}

// SetMode sets the permission mode.
func (pm *PermissionManager) SetMode(mode types.PermissionMode) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	pm.mode = mode
	pm.bypassPermissionsEnabled = (mode == types.PermissionModeBypassPermissions)
}

// GetContext returns the current permission context.
func (pm *PermissionManager) GetContext() types.ToolPermissionContext {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	return types.ToolPermissionContext{
		Mode:                             pm.mode,
		AdditionalWorkingDirectories:     pm.additionalWorkingDirs,
		AlwaysAllowRules:                 pm.alwaysAllowRules,
		AlwaysDenyRules:                  pm.alwaysDenyRules,
		AlwaysAskRules:                   pm.alwaysAskRules,
		IsBypassPermissionsModeAvailable: pm.bypassPermissionsEnabled,
	}
}

// AddAllowRule adds an allow rule from a source.
func (pm *PermissionManager) AddAllowRule(source types.PermissionRuleSource, rule string) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	if pm.alwaysAllowRules[source] == nil {
		pm.alwaysAllowRules[source] = []string{}
	}
	pm.alwaysAllowRules[source] = append(pm.alwaysAllowRules[source], rule)
}

// AddDenyRule adds a deny rule from a source.
func (pm *PermissionManager) AddDenyRule(source types.PermissionRuleSource, rule string) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	if pm.alwaysDenyRules[source] == nil {
		pm.alwaysDenyRules[source] = []string{}
	}
	pm.alwaysDenyRules[source] = append(pm.alwaysDenyRules[source], rule)
}

// AddAskRule adds an ask rule from a source.
func (pm *PermissionManager) AddAskRule(source types.PermissionRuleSource, rule string) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	if pm.alwaysAskRules[source] == nil {
		pm.alwaysAskRules[source] = []string{}
	}
	pm.alwaysAskRules[source] = append(pm.alwaysAskRules[source], rule)
}

// AddWorkingDirectory adds an additional working directory.
func (pm *PermissionManager) AddWorkingDirectory(path string, source types.WorkingDirectorySource) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}
	pm.additionalWorkingDirs[absPath] = types.AdditionalWorkingDirectory{
		Path:   absPath,
		Source: source,
	}
}

// =============================================================================
// Permission Checking
// =============================================================================

// CheckPermission checks if a tool can be used with the given input.
func (pm *PermissionManager) CheckPermission(ctx context.Context, toolName string, input json.RawMessage, toolCtx *types.ToolContext) (*types.PermissionResult, error) {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	// Check explicit deny rules first in every mode so hard operator/project
	// blocks cannot be bypassed by mode switches.
	for _, source := range ruleSourcePriority {
		for _, rule := range pm.alwaysDenyRules[source] {
			if pm.matchesRule(toolName, rule, input, false) {
				return &types.PermissionResult{
					Behavior: types.PermissionBehaviorDeny,
					Message:  fmt.Sprintf("Denied by rule '%s' from %s", rule, source),
					DecisionReason: &types.PermissionDecisionReason{
						Type: "rule",
						Rule: &types.PermissionRule{
							Source:       source,
							RuleBehavior: types.PermissionBehaviorDeny,
							RuleValue:    types.PermissionRuleValue{ToolName: toolName, RuleContent: rule},
						},
					},
				}, nil
			}
		}
	}

	// Check bypass mode
	if pm.mode == types.PermissionModeBypassPermissions && pm.bypassPermissionsEnabled {
		return &types.PermissionResult{
			Behavior: types.PermissionBehaviorAllow,
		}, nil
	}

	// Plan mode allows only read-only/planning tools and the plan mode tools
	// themselves. This is enforced before user allow rules so plan mode cannot
	// be bypassed by stale session/project rules.
	if pm.mode == types.PermissionModePlan {
		mcpReadOnly := toolCtx != nil && toolCtx.ToolIsReadOnly
		if isPlanModeAllowedTool(toolName, mcpReadOnly) {
			return &types.PermissionResult{
				Behavior: types.PermissionBehaviorAllow,
			}, nil
		}
		return &types.PermissionResult{
			Behavior: types.PermissionBehaviorDeny,
			Message:  fmt.Sprintf("Tool '%s' is not allowed in plan mode", toolName),
			DecisionReason: &types.PermissionDecisionReason{
				Type: "mode",
				Mode: types.PermissionModePlan,
			},
		}, nil
	}

	// Check accept edits mode (only for file edit tools)
	if pm.mode == types.PermissionModeAcceptEdits {
		if toolName == "Edit" || toolName == "Write" || toolName == "MultiEdit" {
			return &types.PermissionResult{
				Behavior: types.PermissionBehaviorAllow,
			}, nil
		}
	}

	// Check dont-ask mode
	if pm.mode == types.PermissionModeDontAsk {
		return &types.PermissionResult{
			Behavior: types.PermissionBehaviorDeny,
			Message:  "Permission mode is set to 'dont-ask'. All operations are denied.",
			DecisionReason: &types.PermissionDecisionReason{
				Type: "mode",
				Mode: types.PermissionModeDontAsk,
			},
		}, nil
	}

	for _, source := range ruleSourcePriority {
		for _, rule := range pm.alwaysAllowRules[source] {
			if pm.matchesRule(toolName, rule, input, true) {
				return &types.PermissionResult{
					Behavior: types.PermissionBehaviorAllow,
					DecisionReason: &types.PermissionDecisionReason{
						Type: "rule",
						Rule: &types.PermissionRule{
							Source:       source,
							RuleBehavior: types.PermissionBehaviorAllow,
							RuleValue:    types.PermissionRuleValue{ToolName: toolName, RuleContent: rule},
						},
					},
				}, nil
			}
		}
	}

	for _, source := range ruleSourcePriority {
		for _, rule := range pm.alwaysAskRules[source] {
			if pm.matchesRule(toolName, rule, input, false) {
				return &types.PermissionResult{
					Behavior: types.PermissionBehaviorAsk,
					Message:  fmt.Sprintf("Rule '%s' from %s requires approval", rule, source),
					DecisionReason: &types.PermissionDecisionReason{
						Type: "rule",
						Rule: &types.PermissionRule{
							Source:       source,
							RuleBehavior: types.PermissionBehaviorAsk,
							RuleValue:    types.PermissionRuleValue{ToolName: toolName, RuleContent: rule},
						},
					},
				}, nil
			}
		}
	}

	// Default: ask for permission
	return &types.PermissionResult{
		Behavior: types.PermissionBehaviorAsk,
		Message:  fmt.Sprintf("Tool '%s' requires permission", toolName),
	}, nil
}

func isPlanModeAllowedTool(toolName string, mcpReadOnly bool) bool {
	switch toolName {
	case constants.ToolFileRead, constants.ToolGlob, constants.ToolGrep, constants.ToolLSP,
		constants.ToolSkill,
		constants.ToolAskUser, constants.ToolEnterPlanMode, constants.ToolExitPlanMode,
		constants.ToolCronList, constants.ToolTodoWrite,
		// v3.5.1: read-only plugin catalog lookup is safe in plan mode;
		// plugin_install is NOT listed and remains denied in plan mode.
		"plugin_search":
		return true
	default:
		// MCP tools are allowed in plan mode only when the server annotated
		// them readOnlyHint (and not destructive); unknown/unannotated MCP
		// tools remain denied.
		return mcpReadOnly && strings.HasPrefix(toolName, "mcp__")
	}
}

// =============================================================================
// Rule Matching
// =============================================================================

// matchesRule checks if a tool/input matches a permission rule. strict is set
// for allow rules so that command matching uses a conservative token-boundary
// prefix (never a substring) and refuses to auto-allow compound commands; deny
// and ask rules stay deliberately broad.
func (pm *PermissionManager) matchesRule(toolName, rule string, input json.RawMessage, strict bool) bool {
	// Parse rule (format: "ToolName" or "ToolName(pattern)")
	if strings.HasPrefix(rule, toolName) {
		if len(rule) == len(toolName) {
			// Exact tool name match
			return true
		}
		if rule[len(toolName)] == '(' {
			// Has pattern - extract and match
			pattern := rule[len(toolName)+1:]
			if idx := strings.LastIndex(pattern, ")"); idx != -1 {
				pattern = pattern[:idx]
			}
			return pm.matchesPattern(pattern, input, strict)
		}
	}

	// Check for wildcard rules
	if rule == "*" || rule == "**" {
		return true
	}

	return false
}

// matchesPattern checks if input matches a pattern.
func (pm *PermissionManager) matchesPattern(pattern string, input json.RawMessage, strict bool) bool {
	// Parse input as map
	var inputMap map[string]any
	if err := json.Unmarshal(input, &inputMap); err != nil {
		return false
	}

	// Check common patterns
	switch {
	case strings.HasPrefix(pattern, "file:"):
		filePattern := strings.TrimPrefix(pattern, "file:")
		if filePath, ok := inputMap["file_path"].(string); ok {
			return pm.wildcardMatch(filePattern, filePath)
		}
		if filePath, ok := inputMap["target_file"].(string); ok {
			return pm.wildcardMatch(filePattern, filePath)
		}

	case strings.HasPrefix(pattern, "path:"):
		pathPattern := strings.TrimPrefix(pattern, "path:")
		if path, ok := inputMap["path"].(string); ok {
			return pm.wildcardMatch(pathPattern, path)
		}

	case strings.HasPrefix(pattern, "command:"):
		cmdPattern := strings.TrimPrefix(pattern, "command:")
		if command, ok := inputMap["command"].(string); ok {
			if strings.ContainsAny(cmdPattern, "*?") {
				return pm.wildcardMatch(cmdPattern, command)
			}
			if strict {
				// Allow rules must not grant more than the exact command
				// prefix that was approved: require a token-boundary prefix
				// match and refuse compound commands so an approved `git`
				// prefix can never silently allow `git x && rm -rf`.
				return commandAllowPrefixMatch(cmdPattern, command)
			}
			return strings.Contains(command, cmdPattern)
		}

	default:
		// Try to match any string field
		for _, v := range inputMap {
			if str, ok := v.(string); ok {
				if pm.wildcardMatch(pattern, str) {
					return true
				}
			}
		}
	}

	return false
}

// bashChainOperators introduce an additional command, a background job, or an
// I/O redirection into a shell line; a prefix-based allow rule must never
// auto-approve a command that contains one. Bare "&" backgrounds a job and lets
// a second command run (`git status & rm -rf /`), and ">"/"<" redirect I/O to
// arbitrary paths, so both extend behavior beyond the approved simple command.
// The multi-char operators (&&, &>, >>, ...) are covered by their single-char
// substrings below.
var bashChainOperators = []string{"&", "|", ";", "\n", "\r", "`", "$(", "<(", ">(", ">", "<"}

// commandAllowPrefixMatch reports whether an allow rule prefix safely covers a
// concrete shell command. It only matches a single, simple command whose
// leading token(s) equal the approved prefix on a token boundary.
func commandAllowPrefixMatch(prefix, command string) bool {
	prefix = strings.TrimSpace(prefix)
	command = strings.TrimSpace(command)
	if prefix == "" || command == "" {
		return false
	}
	for _, op := range bashChainOperators {
		if strings.Contains(command, op) {
			return false
		}
	}
	if command == prefix {
		return true
	}
	return strings.HasPrefix(command, prefix+" ")
}

// wildcardMatch matches a wildcard pattern (supporting * and ?) against s,
// memoizing the compiled regex for reuse.
func (pm *PermissionManager) wildcardMatch(pattern, s string) bool {
	pm.wildcardMu.Lock()
	re, cached := pm.wildcardCache[pattern]
	if !cached {
		re = regexp.MustCompile("^" + wildcardToRegex(pattern) + "$")
		pm.wildcardCache[pattern] = re
	}
	pm.wildcardMu.Unlock()
	return re.MatchString(s)
}

// wildcardToRegex converts a shell-style wildcard pattern to a regex body.
func wildcardToRegex(pattern string) string {
	var result strings.Builder
	result.Grow(len(pattern) * 2)
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		switch ch {
		case '*':
			result.WriteString(".*")
		case '?':
			result.WriteString(".")
		case '.', '+', '(', ')', '[', ']', '{', '}', '^', '$', '|', '\\':
			result.WriteByte('\\')
			result.WriteByte(ch)
		default:
			result.WriteByte(ch)
		}
	}
	return result.String()
}

// ParseRuleValue parses a rule string like "Bash(git:*)" into a
// types.PermissionRuleValue.
func ParseRuleValue(s string) types.PermissionRuleValue {
	if !strings.Contains(s, "(") {
		return types.PermissionRuleValue{ToolName: s}
	}
	parts := strings.SplitN(s, "(", 2)
	return types.PermissionRuleValue{
		ToolName:    parts[0],
		RuleContent: strings.TrimSuffix(parts[1], ")"),
	}
}

// FormatRuleValue formats a types.PermissionRuleValue as a rule string.
func FormatRuleValue(v types.PermissionRuleValue) string {
	if v.RuleContent == "" {
		return v.ToolName
	}
	return fmt.Sprintf("%s(%s)", v.ToolName, v.RuleContent)
}

// =============================================================================
// Path Validation
// =============================================================================

// ValidatePath checks if a path is allowed for access.
func (pm *PermissionManager) ValidatePath(path string) error {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	// Get absolute path
	absPath, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("failed to resolve path: %w", err)
	}

	// Check working directory
	if cwd, err := os.Getwd(); err == nil && pathContainedIn(absPath, cwd) {
		return nil
	}

	// Check additional working directories
	for dirPath := range pm.additionalWorkingDirs {
		if pathContainedIn(absPath, dirPath) {
			return nil
		}
	}

	// Check common allowed directories. Minimal services may omit HOME; resolve
	// the account home from the OS in that case.
	homeDir, homeErr := os.UserHomeDir()
	if homeErr != nil || strings.TrimSpace(homeDir) == "" {
		if current, uerr := user.Current(); uerr == nil {
			homeDir = current.HomeDir
		}
	}
	if strings.TrimSpace(homeDir) != "" && pathContainedIn(absPath, homeDir) {
		return nil
	}

	// Check temp directories
	for _, tmp := range []string{"/tmp", "/var/tmp", os.TempDir()} {
		if pathContainedIn(absPath, tmp) {
			return nil
		}
	}

	return fmt.Errorf("path '%s' is outside allowed directories", path)
}

// pathContainedIn reports whether target is dir itself or a descendant of dir.
// It uses filepath.Rel so a plain string prefix can never make a sibling like
// "/home/user-evil" appear to be inside "/home/user".
func pathContainedIn(target, dir string) bool {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return false
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absDir, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// =============================================================================
// Bash Command Classification
// =============================================================================

// DangerousPatterns contains patterns that are considered dangerous.
var DangerousPatterns = []string{
	"rm -rf /",
	"rm -rf /*",
	"rm -rf ~",
	"rm -rf $HOME",
	":(){ :|:& };:", // Fork bomb
	"mkfs",
	"dd if=",
	"shred",
	"wget http",
	"curl http",
	"> /dev/sd",
	"> /dev/hd",
	"chmod -R 777 /",
	"chown -R",
	"git push --force",
	"git push -f",
	"git reset --hard",
	"DROP DATABASE",
	"DROP TABLE",
	"TRUNCATE TABLE",
	"DELETE FROM",
	"sudo rm",
}

// ClassifyBashCommand classifies a bash command for risk level.
func (pm *PermissionManager) ClassifyBashCommand(command string) (riskLevel types.RiskLevel, reason string) {
	command = strings.ToLower(command)

	// Check for dangerous patterns
	for _, pattern := range DangerousPatterns {
		if strings.Contains(command, strings.ToLower(pattern)) {
			return types.RiskLevelHigh, fmt.Sprintf("Command contains dangerous pattern: %s", pattern)
		}
	}

	// Check for network operations
	if strings.Contains(command, "curl") || strings.Contains(command, "wget") || strings.Contains(command, "nc ") {
		return types.RiskLevelMedium, "Command involves network operations"
	}

	// Check for file deletion
	if strings.Contains(command, "rm ") {
		if strings.Contains(command, "-rf") || strings.Contains(command, "-r") || strings.Contains(command, "-f") {
			return types.RiskLevelMedium, "Command involves recursive/forced deletion"
		}
		return types.RiskLevelLow, "Command involves file deletion"
	}

	// Check for sudo
	if strings.Contains(command, "sudo ") {
		return types.RiskLevelMedium, "Command requires elevated privileges"
	}

	// Check for package managers
	if strings.Contains(command, "npm install") || strings.Contains(command, "pip install") ||
		strings.Contains(command, "apt install") || strings.Contains(command, "yum install") {
		return types.RiskLevelLow, "Command installs packages"
	}

	// Default to low risk
	return types.RiskLevelLow, "Standard command"
}

// =============================================================================
// Permission Updates
// =============================================================================

// ApplyUpdate applies a permission update.
func (pm *PermissionManager) ApplyUpdate(update types.PermissionUpdate) error {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	// Convert destination to source
	source := types.PermissionRuleSource(update.Destination)

	switch update.Type {
	case types.UpdateTypeAddRules:
		for _, rule := range update.Rules {
			switch update.Behavior {
			case types.PermissionBehaviorAllow:
				if pm.alwaysAllowRules[source] == nil {
					pm.alwaysAllowRules[source] = []string{}
				}
				pm.alwaysAllowRules[source] = append(pm.alwaysAllowRules[source], FormatRuleValue(rule))
			case types.PermissionBehaviorDeny:
				if pm.alwaysDenyRules[source] == nil {
					pm.alwaysDenyRules[source] = []string{}
				}
				pm.alwaysDenyRules[source] = append(pm.alwaysDenyRules[source], FormatRuleValue(rule))
			case types.PermissionBehaviorAsk:
				if pm.alwaysAskRules[source] == nil {
					pm.alwaysAskRules[source] = []string{}
				}
				pm.alwaysAskRules[source] = append(pm.alwaysAskRules[source], FormatRuleValue(rule))
			}
		}

	case types.UpdateTypeRemoveRules:
		for _, rule := range update.Rules {
			ruleStr := FormatRuleValue(rule)
			pm.alwaysAllowRules[source] = removeRule(pm.alwaysAllowRules[source], ruleStr)
			pm.alwaysDenyRules[source] = removeRule(pm.alwaysDenyRules[source], ruleStr)
			pm.alwaysAskRules[source] = removeRule(pm.alwaysAskRules[source], ruleStr)
		}

	case types.UpdateTypeSetMode:
		pm.mode = update.Mode

	case types.UpdateTypeAddDirectories:
		for _, dir := range update.Directories {
			pm.additionalWorkingDirs[dir] = types.AdditionalWorkingDirectory{
				Path:   dir,
				Source: types.SourceSession,
			}
		}

	case types.UpdateTypeRemoveDirectories:
		for _, dir := range update.Directories {
			delete(pm.additionalWorkingDirs, dir)
		}
	}

	return nil
}

// removeRule returns a new slice with the first occurrence of rule removed.
func removeRule(rules []string, rule string) []string {
	for i, r := range rules {
		if r == rule {
			out := make([]string, 0, len(rules)-1)
			out = append(out, rules[:i]...)
			out = append(out, rules[i+1:]...)
			return out
		}
	}
	return rules
}
