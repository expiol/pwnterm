package cli

import (
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/prompt"
	providerpkg "github.com/expiol/pwnterm/internal/provider"
)

func validPromptStyle(raw string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" || trimmed == "auto" {
		return true
	}
	return prompt.NormalizeStyle(trimmed) != prompt.StyleAuto
}

func validWorkflowMode(raw string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return true
	}
	_, ok := prompt.WorkflowModes[trimmed]
	return ok
}

func validPermissionModeValue(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "default", "acceptedits", "accept-edits", "bypasspermissions", "bypass-permissions",
		"yolo", "dontask", "dont-ask", "plan":
		return true
	default:
		return false
	}
}

// validateExplicitConfig rejects invalid explicit profile/provider/prompt/
// workflow/permission values before any network client is built. Previously
// unknown values silently fell back to defaults (for example an unknown
// provider became Anthropic).
func (a *App) validateExplicitConfig() error {
	if a.settings == nil {
		return nil
	}
	if profile := strings.TrimSpace(a.config.Profile); profile != "" {
		if _, ok := a.settings.Profiles[profile]; !ok {
			return fmt.Errorf("unknown profile %q; list profiles with `/profile list` or create it with `pwnterm config set --profile %s ...`", profile, profile)
		}
	}
	checks := []struct {
		name  string
		value string
		valid func(string) bool
	}{
		{"prompt style", a.config.PromptStyle, validPromptStyle},
		{"prompt style", a.settings.PromptStyle, validPromptStyle},
		{"workflow", a.config.Workflow, validWorkflowMode},
		{"workflow", a.settings.Workflow, validWorkflowMode},
		{"permission mode", a.config.PermissionMode, validPermissionModeValue},
		{"permission mode", a.settings.PermissionMode, validPermissionModeValue},
	}
	for _, check := range checks {
		if !check.valid(check.value) {
			return fmt.Errorf("unknown %s %q; expected one of the documented values (see `pwnterm config set --help` or `/help`)", check.name, check.value)
		}
	}
	return nil
}

// validateResolvedProvider rejects unknown provider names and unresolved bare
// models instead of silently routing them to a default provider.
func validateResolvedProvider(effProvider, effModel, rawProviderOverride string) error {
	if strings.TrimSpace(effProvider) != "" {
		if !providerpkg.IsKnownProvider(effProvider) {
			return fmt.Errorf("unknown provider %q; expected a known API protocol (openai, anthropic, bedrock, vertex, foundry) or a catalog provider ID (deepseek, moonshot, openrouter, ...)", effProvider)
		}
		return nil
	}
	if strings.TrimSpace(effModel) != "" && strings.TrimSpace(rawProviderOverride) == "" {
		return fmt.Errorf("cannot determine API provider for model %q: pass --provider, select a profile, or set the provider's API key environment variable", effModel)
	}
	return nil
}
