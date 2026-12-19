package tools

import (
	"context"
	"strings"
	"sync"

	"github.com/expiol/pwnterm/internal/plugin"
)

// PluginSkillProvider returns the plugin playbooks (`plugin:<id>`) that are
// authorized for the CURRENT active task. The host (CLI App) installs it with
// SetPluginSkillProvider; it must enforce the four-layer gate
// (installed → enabled → task allowedPlugins + plugin allowedTasks → verified
// package) and return an empty slice when no task is bound or nothing matches.
//
// Plugin playbooks are deliberately excluded from LoadSkillDefinitions so they
// are never auto-injected into the system prompt and never enter the resident
// skill catalog. They are discoverable/loadable only through the Skill tool
// when the task is authorized.
type PluginSkillProvider func() []SkillDefinition

var (
	pluginSkillProviderMu sync.RWMutex
	pluginSkillProvider   PluginSkillProvider
)

// SetPluginSkillProvider installs (or clears, with nil) the host provider.
func SetPluginSkillProvider(p PluginSkillProvider) {
	pluginSkillProviderMu.Lock()
	pluginSkillProvider = p
	pluginSkillProviderMu.Unlock()
}

// ResetPluginSkillProvider clears the provider (tests / shutdown).
func ResetPluginSkillProvider() {
	SetPluginSkillProvider(nil)
}

func authorizedPluginSkills() []SkillDefinition {
	pluginSkillProviderMu.RLock()
	p := pluginSkillProvider
	pluginSkillProviderMu.RUnlock()
	if p == nil {
		return nil
	}
	return p()
}

// pluginSkillsForContext returns the plugin playbooks authorized for the current
// tool call.
//
// Task context (v3.3 follow-up): when the tool-call context carries an explicit
// run task id (tools.ProxyRunScope.TaskID — set by Agent runs/subagents and
// scheduler workers), that task is resolved directly from the workspace store
// (plugin.PlaybookSkillsForTaskRef) instead of consulting the App's global
// "active task". This prevents a worker running task B from listing/loading
// task A's playbooks in daemon/multi-task sessions. If an explicit run task is
// present but cannot be resolved, the result fails closed (empty list) rather
// than falling back to the active task.
//
// Interactive REPL calls carry no run task id and keep using the host-installed
// provider (the operator-bound active task).
func pluginSkillsForContext(ctx context.Context) []SkillDefinition {
	if ctx != nil {
		if taskID := strings.TrimSpace(ProxyRunScopeFrom(ctx).TaskID); taskID != "" {
			playbooks, err := plugin.PlaybookSkillsForTaskRef(taskID)
			if err != nil {
				return nil
			}
			return skillDefinitionsFromPlaybooks(playbooks)
		}
	}
	return authorizedPluginSkills()
}

func skillDefinitionsFromPlaybooks(playbooks []plugin.PlaybookSkill) []SkillDefinition {
	out := make([]SkillDefinition, 0, len(playbooks))
	for _, p := range playbooks {
		out = append(out, SkillDefinition{
			Name:         p.ID,
			Description:  p.Description,
			Triggers:     p.Triggers,
			Priority:     p.Priority,
			Path:         p.Path,
			Source:       "plugin:" + p.PluginID,
			Content:      p.Content,
			AllowedFiles: append([]string(nil), p.Files...),
		})
	}
	return out
}

// IsPluginSkillName reports whether a Skill tool argument addresses the
// plugin namespace (`plugin:<id>`).
func IsPluginSkillName(name string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), "plugin:")
}

// resolvePluginSkill resolves only task-authorized plugin skills. Any
// non-authorized `plugin:<id>` (unknown, disabled, not allowlisted, tampered)
// is reported as not found — the caller must not fall back to disk skills.
func resolvePluginSkill(ctx context.Context, rawName string) (SkillDefinition, bool) {
	if !IsPluginSkillName(rawName) {
		return SkillDefinition{}, false
	}
	normalized := strings.ToLower(strings.TrimSpace(rawName))
	for _, skill := range pluginSkillsForContext(ctx) {
		if strings.ToLower(strings.TrimSpace(skill.Name)) == normalized {
			return skill, true
		}
	}
	return SkillDefinition{}, false
}
