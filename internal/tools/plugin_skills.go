package tools

import (
	"strings"
	"sync"
)

// PluginSkillProvider returns the plugin playbooks (`plugin:<id>`) that are
// authorized for the CURRENT task. The host (CLI App) installs it with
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

// IsPluginSkillName reports whether a Skill tool argument addresses the
// plugin namespace (`plugin:<id>`).
func IsPluginSkillName(name string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), "plugin:")
}

// resolvePluginSkill resolves only task-authorized plugin skills. Any
// non-authorized `plugin:<id>` (unknown, disabled, not allowlisted, tampered)
// is reported as not found — the caller must not fall back to disk skills.
func resolvePluginSkill(rawName string) (SkillDefinition, bool) {
	if !IsPluginSkillName(rawName) {
		return SkillDefinition{}, false
	}
	normalized := strings.ToLower(strings.TrimSpace(rawName))
	for _, skill := range authorizedPluginSkills() {
		if strings.ToLower(strings.TrimSpace(skill.Name)) == normalized {
			return skill, true
		}
	}
	return SkillDefinition{}, false
}
