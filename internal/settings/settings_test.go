package settings

import (
	"path/filepath"
	"testing"
)

func TestSaveLoadAndResolveProfile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("AUTOPENTEST_HOME", home)
	t.Setenv("API_PROVIDER", "")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv("ANTHROPIC_BASE_URL", "")
	t.Setenv("AUTOPENTEST_MODEL", "")
	t.Setenv("OPENAI_MODEL", "")
	t.Setenv("AUTOPENTEST_PROMPT_STYLE", "")

	cfg := Default()
	if err := cfg.SetProfile("local", Profile{Provider: "openai", BaseURL: "http://localhost:11434/v1", Model: "qwen", PromptStyle: "aggressive"}, true); err != nil {
		t.Fatal(err)
	}
	if err := Save(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := filepath.Abs(home); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	eff := loaded.Resolve(Overrides{})
	if eff.Provider != "openai" || eff.Model != "qwen" || eff.PromptStyle != "aggressive" {
		t.Fatalf("effective = %+v", eff)
	}
}

func TestResolveOverrideWins(t *testing.T) {
	cfg := Default()
	cfg.SetProfile("cloud", Profile{Provider: "anthropic", Model: "claude-sonnet-4"}, true)
	eff := cfg.Resolve(Overrides{Model: "override-model"})
	if eff.Model != "override-model" {
		t.Fatalf("Model = %q, want override-model", eff.Model)
	}
}
