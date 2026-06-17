package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"claude-code-go/pkg/api"
)

func TestDesktopAppSaveSettingsPersistsAndNormalizes(t *testing.T) {
	tmp := t.TempDir()
	app := NewDesktopApp()
	app.settingsPath = filepath.Join(tmp, "settings.json")

	settings := AppSettings{
		Provider: api.ProviderOpenAI,
		BaseURL:  "https://example.test/v1",
		APIKey:   "test-key",
		Model:    "mimo-v2.5-pro",
		MaxTurns: 12,
		Cwd:      tmp,
	}
	if err := app.SaveSettings(settings); err != nil {
		t.Fatalf("SaveSettings() error = %v", err)
	}

	loaded, err := app.loadSettings()
	if err != nil {
		t.Fatalf("loadSettings() error = %v", err)
	}
	if loaded.Provider != settings.Provider ||
		loaded.BaseURL != settings.BaseURL ||
		loaded.APIKey != settings.APIKey ||
		loaded.Model != settings.Model ||
		loaded.MaxTurns != settings.MaxTurns ||
		loaded.Cwd != settings.Cwd {
		t.Fatalf("loaded settings = %#v, want %#v", loaded, settings)
	}

	info, err := os.Stat(app.settingsPath)
	if err != nil {
		t.Fatalf("stat settings file: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("settings permissions = %v, want 0600", info.Mode().Perm())
	}
}

func TestDesktopAppDefaultsProviderFields(t *testing.T) {
	app := NewDesktopApp()
	got := app.withResolvedDefaults(AppSettings{
		Provider: api.ProviderOpenAI,
		Model:    "mimo-v2.5-pro",
	})
	if got.BaseURL != api.DefaultOpenAIBaseURL {
		t.Fatalf("base URL = %q, want %q", got.BaseURL, api.DefaultOpenAIBaseURL)
	}
	if got.MaxTurns <= 0 {
		t.Fatalf("max turns = %d, want positive", got.MaxTurns)
	}
	if got.Cwd == "" {
		t.Fatal("cwd is empty")
	}
}

func TestParseDesktopPromptMode(t *testing.T) {
	tests := []struct {
		name       string
		prompt     string
		wantMode   string
		wantPrompt string
	}{
		{
			name:       "attack command",
			prompt:     "/attack 梳理登录接口攻击面",
			wantMode:   "attack",
			wantPrompt: "梳理登录接口攻击面",
		},
		{
			name:       "analysis default",
			prompt:     "分析最近的错误日志",
			wantMode:   "analysis",
			wantPrompt: "分析最近的错误日志",
		},
		{
			name:       "unknown command stays in prompt",
			prompt:     "/unknown keep literal",
			wantMode:   "analysis",
			wantPrompt: "/unknown keep literal",
		},
		{
			name:     "empty command asks for context",
			prompt:   "/audit",
			wantMode: "audit",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mode, gotPrompt := parseDesktopPromptMode(tt.prompt)
			if mode.Name != tt.wantMode {
				t.Fatalf("mode = %q, want %q", mode.Name, tt.wantMode)
			}
			if tt.wantPrompt != "" && gotPrompt != tt.wantPrompt {
				t.Fatalf("prompt = %q, want %q", gotPrompt, tt.wantPrompt)
			}
			if strings.TrimSpace(gotPrompt) == "" {
				t.Fatal("prompt is empty")
			}
		})
	}
}

func TestDesktopSystemPromptIncludesWorkflow(t *testing.T) {
	mode, _ := parseDesktopPromptMode("/attack check scope")
	got := desktopSystemPrompt(AppSettings{Cwd: "/tmp/project"}, mode)
	if !strings.Contains(got, "Current working directory: /tmp/project") {
		t.Fatalf("system prompt missing cwd: %s", got)
	}
	if !strings.Contains(got, "Active workflow: 攻击面验证") {
		t.Fatalf("system prompt missing workflow: %s", got)
	}
	if !strings.Contains(got, "authorized penetration-testing planner") {
		t.Fatalf("system prompt missing attack instructions: %s", got)
	}
}
