package desktop

import (
	"autopentest-go/internal/memory"
	"autopentest-go/internal/utils"
	"autopentest-go/pkg/api"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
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
	if settings.MaxTurnsMode == "" && settings.MaxTurns > 0 && settings.MaxTurns <= 20 {
		settings.MaxTurns = defaultMaxToolTurnsPerMessage
		settings.MaxTurnsMode = maxTurnsModeAuto
	}
	return a.withResolvedDefaults(settings), nil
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

func clearHistoryOnce(configDir string, manager *memory.Manager) error {
	marker := filepath.Join(configDir, "history-v2.marker")
	if _, err := os.Stat(marker); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if manager != nil {
		if err := manager.ClearHistory(); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(configDir, 0755); err != nil {
		return err
	}
	return os.WriteFile(marker, []byte(time.Now().Format(time.RFC3339)), 0600)
}
