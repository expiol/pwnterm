package desktop

import (
	"autopentest-go/internal/api"
	"autopentest-go/internal/memory"
	"autopentest-go/internal/utils"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

func (a *Service) withResolvedDefaults(settings AppSettings) AppSettings {
	defaults := defaultSettings()
	legacyPermissions := settings.Language == "" && settings.PermissionMode == "" && settings.SandboxMode == "" && len(settings.PermissionRules) == 0
	settings.Provider = strings.TrimSpace(settings.Provider)
	settings.BaseURL = strings.TrimSpace(settings.BaseURL)
	settings.APIKey = strings.TrimSpace(settings.APIKey)
	settings.Model = strings.TrimSpace(settings.Model)
	settings.Cwd = strings.TrimSpace(settings.Cwd)
	settings.Language = strings.TrimSpace(settings.Language)
	settings.PermissionMode = strings.TrimSpace(settings.PermissionMode)
	settings.SandboxMode = strings.TrimSpace(settings.SandboxMode)
	settings.Memory = memory.NormalizeSettings(settings.Memory)
	if settings.Provider == "" {
		settings.Provider = api.ResolveProvider("")
	}
	if settings.Provider == api.ProviderOpenAI {
		if settings.BaseURL == "" {
			settings.BaseURL = api.DefaultOpenAIBaseURL
		}
	} else if settings.BaseURL == "" {
		settings.BaseURL = api.DefaultAnthropicBaseURL
	}
	if settings.APIKey == "" {
		if settings.Provider == api.ProviderOpenAI {
			settings.APIKey = os.Getenv("OPENAI_API_KEY")
		} else {
			settings.APIKey = os.Getenv("ANTHROPIC_API_KEY")
		}
	}
	if settings.Model == "" {
		settings.Model = api.DefaultModelForProvider(settings.Provider)
	}
	if settings.MaxTurns <= 0 {
		settings.MaxTurns = defaultMaxToolTurnsPerMessage
	}
	settings.MaxTurns = normalizeMaxToolTurns(settings.MaxTurns)
	if settings.MaxTurnsMode == "" {
		settings.MaxTurnsMode = defaults.MaxTurnsMode
	}
	settings.MaxTurnsMode = normalizeMaxTurnsMode(settings.MaxTurnsMode)
	if settings.Cwd == "" {
		cwd, _ := os.Getwd()
		settings.Cwd = cwd
	}
	if settings.Language == "" {
		settings.Language = defaults.Language
	}
	if settings.PermissionMode == "" {
		settings.PermissionMode = defaults.PermissionMode
	}
	settings.PermissionMode = normalizeDesktopPermissionMode(settings.PermissionMode)
	if settings.SandboxMode == "" {
		settings.SandboxMode = defaults.SandboxMode
	}
	if legacyPermissions {
		settings.DangerousCommandConfirm = defaults.DangerousCommandConfirm
	}
	if len(settings.PermissionRules) == 0 && legacyPermissions {
		settings.PermissionRules = defaultDesktopPermissionRules()
	} else {
		settings.PermissionRules = normalizeDesktopPermissionRules(settings.PermissionRules, "project")
	}
	settings.ToolRepositories = normalizeToolRepositories(settings.ToolRepositories, settings.Cwd)
	return settings
}

func (a *Service) loadSettings() (AppSettings, error) {
	data, err := os.ReadFile(a.settingsPath)
	if err != nil {
		return AppSettings{}, err
	}
	var settings AppSettings
	if err := json.Unmarshal(data, &settings); err != nil {
		return AppSettings{}, err
	}
	applyMemorySettingsMigrations(data, &settings)
	if settings.MaxTurnsMode == "" && settings.MaxTurns > 0 && settings.MaxTurns <= 20 {
		settings.MaxTurns = defaultMaxToolTurnsPerMessage
		settings.MaxTurnsMode = maxTurnsModeAuto
	}
	return a.withResolvedDefaults(settings), nil
}

func applyMemorySettingsMigrations(data []byte, settings *AppSettings) {
	if settings == nil {
		return
	}
	var raw struct {
		Memory map[string]json.RawMessage `json:"memory"`
	}
	if err := json.Unmarshal(data, &raw); err != nil || raw.Memory == nil {
		return
	}
	if _, ok := raw.Memory["humanRules"]; !ok {
		settings.Memory.HumanRules = ""
		settings.Memory.UseHumanRules = true
	}
}

func (a *Service) saveSettings(settings AppSettings) error {
	if err := os.MkdirAll(filepath.Dir(a.settingsPath), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(a.settingsPath, data, 0600)
}

func defaultSettings() AppSettings {
	cwd, _ := os.Getwd()
	provider := api.ResolveProvider("")
	return AppSettings{
		Provider:                provider,
		BaseURL:                 defaultBaseURL(provider),
		APIKey:                  defaultAPIKey(provider),
		Model:                   api.DefaultModelForProvider(provider),
		MaxTurns:                defaultMaxToolTurnsPerMessage,
		MaxTurnsMode:            maxTurnsModeAuto,
		Cwd:                     cwd,
		Language:                "zh-CN",
		PermissionMode:          desktopPermissionModeAsk,
		SandboxMode:             "workspace",
		DangerousCommandConfirm: true,
		PermissionRules:         defaultDesktopPermissionRules(),
		ToolRepositories:        defaultToolRepositories(cwd),
		Memory:                  memory.DefaultSettings(),
	}
}

func defaultBaseURL(provider string) string {
	if provider == api.ProviderOpenAI {
		if baseURL := os.Getenv("OPENAI_BASE_URL"); baseURL != "" {
			return baseURL
		}
		return api.DefaultOpenAIBaseURL
	}
	if baseURL := os.Getenv("ANTHROPIC_BASE_URL"); baseURL != "" {
		return baseURL
	}
	return api.DefaultAnthropicBaseURL
}

func defaultAPIKey(provider string) string {
	if provider == api.ProviderOpenAI {
		return os.Getenv("OPENAI_API_KEY")
	}
	return os.Getenv("ANTHROPIC_API_KEY")
}

func desktopSettingsPath() (string, error) {
	return filepath.Join(utils.GetAutoPentestConfigHome(), "desktop.json"), nil
}
