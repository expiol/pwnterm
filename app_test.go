package main

import (
	"os"
	"path/filepath"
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
