package desktop

import (
	"autopentest-go/internal/types"
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func defaultDesktopPermissionRules() []DesktopPermissionRule {
	now := time.Now().UnixMilli()
	return []DesktopPermissionRule{
		{ID: "default-read", Source: "project", Behavior: "allow", ToolName: "Read", CreatedAt: now},
		{ID: "default-glob", Source: "project", Behavior: "allow", ToolName: "Glob", CreatedAt: now},
		{ID: "default-grep", Source: "project", Behavior: "allow", ToolName: "Grep", CreatedAt: now},
		{ID: "default-lsp", Source: "project", Behavior: "allow", ToolName: "LSP", CreatedAt: now},
		{ID: "default-write", Source: "project", Behavior: "ask", ToolName: "Write", CreatedAt: now},
		{ID: "default-edit", Source: "project", Behavior: "ask", ToolName: "Edit", CreatedAt: now},
		{ID: "default-multiedit", Source: "project", Behavior: "ask", ToolName: "MultiEdit", CreatedAt: now},
		{ID: "default-bash", Source: "project", Behavior: "ask", ToolName: "Bash", CreatedAt: now},
		{ID: "default-webfetch", Source: "project", Behavior: "ask", ToolName: "WebFetch", CreatedAt: now},
	}
}

func normalizeDesktopPermissionRules(rules []DesktopPermissionRule, defaultSource string) []DesktopPermissionRule {
	normalized := make([]DesktopPermissionRule, 0, len(rules))
	seen := make(map[string]bool)
	for _, rule := range rules {
		rule.ToolName = strings.TrimSpace(rule.ToolName)
		if rule.ToolName == "" {
			continue
		}
		rule.RuleContent = strings.TrimSpace(rule.RuleContent)
		rule.Behavior = normalizedRuleBehavior(rule.Behavior)
		rule.Source = normalizedRuleSource(rule.Source, defaultSource)
		if rule.CreatedAt == 0 {
			rule.CreatedAt = time.Now().UnixMilli()
		}
		if rule.ID == "" {
			rule.ID = stableRuleID(rule)
		}
		key := strings.Join([]string{rule.Source, rule.Behavior, rule.ToolName, rule.RuleContent}, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		normalized = append(normalized, rule)
	}
	sort.SliceStable(normalized, func(i, j int) bool {
		if normalized[i].Source != normalized[j].Source {
			return normalized[i].Source < normalized[j].Source
		}
		if normalized[i].ToolName != normalized[j].ToolName {
			return normalized[i].ToolName < normalized[j].ToolName
		}
		return normalized[i].Behavior < normalized[j].Behavior
	})
	return normalized
}

func splitPermissionRulesByScope(rules []DesktopPermissionRule) ([]DesktopPermissionRule, []DesktopPermissionRule) {
	projectRules := make([]DesktopPermissionRule, 0, len(rules))
	sessionRules := make([]DesktopPermissionRule, 0)
	for _, rule := range rules {
		if normalizedRuleSource(rule.Source, "project") == "session" {
			rule.Source = "session"
			sessionRules = append(sessionRules, rule)
			continue
		}
		rule.Source = normalizedRuleSource(rule.Source, "project")
		projectRules = append(projectRules, rule)
	}
	return projectRules, sessionRules
}

func normalizedRuleBehavior(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "allow", "deny", "ask":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "ask"
	}
}

func normalizedRuleSource(value, fallback string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "user", "usersettings":
		return "user"
	case "project", "projectsettings":
		return "project"
	case "local", "localsettings":
		return "local"
	case "session":
		return "session"
	default:
		if fallback == "" {
			return "project"
		}
		return normalizedRuleSource(fallback, "project")
	}
}

func stableRuleID(rule DesktopPermissionRule) string {
	sum := sha1.Sum([]byte(strings.Join([]string{rule.Source, rule.Behavior, rule.ToolName, rule.RuleContent}, "\x00")))
	return fmt.Sprintf("rule-%x", sum[:8])
}

func toInternalPermissionMode(mode string) types.PermissionMode {
	switch normalizeDesktopPermissionMode(mode) {
	case desktopPermissionModeFull:
		return types.PermissionModeBypassPermissions
	case desktopPermissionModeApprove:
		return types.PermissionModeAcceptEdits
	case desktopPermissionModeAsk:
		return types.PermissionModeDefault
	}
	switch strings.TrimSpace(mode) {
	case string(types.PermissionModeAcceptEdits):
		return types.PermissionModeAcceptEdits
	case string(types.PermissionModeBypassPermissions):
		return types.PermissionModeBypassPermissions
	case string(types.PermissionModeDontAsk):
		return types.PermissionModeDontAsk
	case string(types.PermissionModePlan):
		return types.PermissionModePlan
	default:
		return types.PermissionModeDefault
	}
}

func normalizeDesktopPermissionMode(mode string) string {
	switch strings.TrimSpace(mode) {
	case desktopPermissionModeAsk:
		return desktopPermissionModeAsk
	case desktopPermissionModeApprove:
		return desktopPermissionModeApprove
	case desktopPermissionModeFull:
		return desktopPermissionModeFull
	case string(types.PermissionModeAcceptEdits), string(types.PermissionModeDefault), string(types.PermissionModePlan):
		return desktopPermissionModeAsk
	case string(types.PermissionModeDontAsk):
		return desktopPermissionModeAsk
	case string(types.PermissionModeBypassPermissions):
		return desktopPermissionModeFull
	default:
		return desktopPermissionModeAsk
	}
}

func toInternalRuleSource(source string) types.PermissionRuleSource {
	switch normalizedRuleSource(source, "project") {
	case "user":
		return types.SourceUserSettings
	case "local":
		return types.SourceLocalSettings
	case "session":
		return types.SourceSession
	default:
		return types.SourceProjectSettings
	}
}

func formatDesktopPermissionRule(rule DesktopPermissionRule) string {
	if strings.TrimSpace(rule.RuleContent) == "" {
		return strings.TrimSpace(rule.ToolName)
	}
	return fmt.Sprintf("%s(%s)", strings.TrimSpace(rule.ToolName), strings.TrimSpace(rule.RuleContent))
}

func upsertPermissionRule(rules []DesktopPermissionRule, rule DesktopPermissionRule) []DesktopPermissionRule {
	rule = normalizeDesktopPermissionRules([]DesktopPermissionRule{rule}, rule.Source)[0]
	key := strings.Join([]string{rule.Source, rule.Behavior, rule.ToolName, rule.RuleContent}, "\x00")
	for _, existing := range rules {
		existingKey := strings.Join([]string{
			normalizedRuleSource(existing.Source, "project"),
			normalizedRuleBehavior(existing.Behavior),
			strings.TrimSpace(existing.ToolName),
			strings.TrimSpace(existing.RuleContent),
		}, "\x00")
		if existingKey == key {
			return rules
		}
	}
	return append(rules, rule)
}

func permissionRuleContent(toolName string, input json.RawMessage) string {
	var inputMap map[string]any
	if err := json.Unmarshal(input, &inputMap); err != nil {
		return "*"
	}
	switch toolName {
	case "Bash":
		if command, ok := inputMap["command"].(string); ok && strings.TrimSpace(command) != "" {
			return "command:" + commandPrefixForRule(command)
		}
	case "Read":
		if path, ok := inputMap["target_file"].(string); ok {
			return "file:" + filepath.Clean(path)
		}
	case "Write", "Edit", "MultiEdit":
		if path, ok := inputMap["file_path"].(string); ok {
			return "file:" + filepath.Clean(path)
		}
	case "WebFetch":
		if url, ok := inputMap["url"].(string); ok {
			return url
		}
	}
	for _, value := range inputMap {
		if text, ok := value.(string); ok && strings.TrimSpace(text) != "" {
			return text
		}
	}
	return "*"
}

func commandPrefixForRule(command string) string {
	command = strings.TrimSpace(command)
	if command == "" {
		return "*"
	}
	for _, sep := range []string{"&&", "||", ";", "|"} {
		if idx := strings.Index(command, sep); idx > 0 {
			command = command[:idx]
		}
	}
	parts := strings.Fields(command)
	if len(parts) == 0 {
		return "*"
	}
	return parts[0]
}

func permissionPromptMessage(toolName string, riskLevel types.RiskLevel, reason string) string {
	if riskLevel == types.RiskLevelHigh {
		return fmt.Sprintf("%s is classified as high risk: %s", toolName, reason)
	}
	if reason != "" {
		return fmt.Sprintf("%s requires approval: %s", toolName, reason)
	}
	return fmt.Sprintf("%s requires approval", toolName)
}

func extractToolPaths(input json.RawMessage) []string {
	var inputMap map[string]any
	if err := json.Unmarshal(input, &inputMap); err != nil {
		return nil
	}
	keys := []string{"path", "file_path", "target_file", "notebook_path", "target_directory"}
	var paths []string
	for _, key := range keys {
		if value, ok := inputMap[key].(string); ok && strings.TrimSpace(value) != "" {
			paths = append(paths, value)
		}
	}
	return paths
}

func pathWithinWorkspace(path, cwd string) error {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(cwd) == "" {
		return nil
	}
	if strings.Contains(path, "\x00") {
		return fmt.Errorf("path contains invalid null byte")
	}
	absCwd, err := filepath.Abs(cwd)
	if err != nil {
		return fmt.Errorf("failed to resolve workspace: %w", err)
	}
	cleanPath := path
	if !filepath.IsAbs(cleanPath) {
		cleanPath = filepath.Join(absCwd, cleanPath)
	}
	absPath, err := filepath.Abs(cleanPath)
	if err != nil {
		return fmt.Errorf("failed to resolve path: %w", err)
	}
	// Resolve symlinks on both sides before comparing. A path that lexically
	// sits inside the workspace but is (or traverses) a symlink pointing outside
	// would otherwise pass this check and let a file tool read/write out of scope.
	absCwd = resolveSymlinksBestEffort(absCwd)
	absPath = resolveSymlinksBestEffort(absPath)
	rel, err := filepath.Rel(absCwd, absPath)
	if err != nil {
		return fmt.Errorf("failed to compare path with workspace: %w", err)
	}
	if rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..") {
		return nil
	}
	return fmt.Errorf("sandbox blocked path outside workspace: %s", path)
}

// resolveSymlinksBestEffort resolves symlinks in path. For paths that do not yet
// exist (e.g. a file about to be created), it resolves the deepest existing
// ancestor and re-appends the remaining components, so a symlinked parent
// directory is still caught.
func resolveSymlinksBestEffort(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	dir := path
	var rest []string
	for {
		parent := filepath.Dir(dir)
		if parent == dir {
			return path
		}
		rest = append([]string{filepath.Base(dir)}, rest...)
		if resolved, err := filepath.EvalSymlinks(parent); err == nil {
			return filepath.Join(append([]string{resolved}, rest...)...)
		}
		dir = parent
	}
}

// commandEscapesWorkspace reports whether a shell command references a path that
// resolves outside the workspace. It runs only in strict sandbox mode as an
// augmentation to BashCommandIsSafe. Rather than the old substring blocklist —
// which both missed escapes (`< /etc/passwd`, `cat ~/x`) and false-flagged any
// string containing " /usr/" — it tokenizes the command and validates every
// absolute, home (~), or parent-traversal ("..") operand against the workspace
// root via pathWithinWorkspace.
func commandEscapesWorkspace(command, cwd string) bool {
	if strings.TrimSpace(cwd) == "" {
		return false
	}
	for _, field := range strings.Fields(command) {
		if scopeTokenEscapesWorkspace(field, cwd) {
			return true
		}
	}
	return false
}

// scopeTokenEscapesWorkspace decides whether a single shell token denotes a path
// outside the workspace. Plain relative names (which stay inside the workspace)
// are ignored; only absolute paths, ~-home references, and parent traversals are
// resolved and checked.
func scopeTokenEscapesWorkspace(token, cwd string) bool {
	// Strip leading redirection operators (<, >, >>, 2>, &>) and surrounding quotes.
	token = strings.TrimLeft(token, "<>&0123456789")
	token = strings.Trim(token, "'\"")
	if token == "" {
		return false
	}

	switch {
	case token == "~" || strings.HasPrefix(token, "~/"):
		home, err := os.UserHomeDir()
		if err != nil {
			return true // cannot resolve home in strict mode -> treat as escape
		}
		token = filepath.Join(home, strings.TrimPrefix(token[1:], "/"))
	case strings.HasPrefix(token, "~"):
		return true // ~otheruser cannot be resolved statically -> conservative
	}

	hasParent := token == ".." ||
		strings.HasPrefix(token, "../") ||
		strings.Contains(token, "/../") ||
		strings.HasSuffix(token, "/..")
	if !filepath.IsAbs(token) && !hasParent {
		return false
	}
	return pathWithinWorkspace(token, cwd) != nil
}
