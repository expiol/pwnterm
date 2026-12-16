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

func TestContextCharsDefaultAndPrecedence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("AUTOPENTEST_HOME", home)
	t.Setenv("AUTOPENTEST_CONTEXT_CHARS", "")
	cfg := Default()
	if cfg.ContextChars != 300000 {
		t.Fatalf("default ContextChars = %d, want 300000", cfg.ContextChars)
	}
	eff := cfg.Resolve(Overrides{})
	if eff.ContextChars != 300000 {
		t.Fatalf("resolved default = %d, want 300000", eff.ContextChars)
	}
	cfg.ContextChars = 180000
	if got := cfg.Resolve(Overrides{}).ContextChars; got != 180000 {
		t.Fatalf("config value = %d, want 180000", got)
	}
	t.Setenv("AUTOPENTEST_CONTEXT_CHARS", "220000")
	if got := cfg.Resolve(Overrides{}).ContextChars; got != 220000 {
		t.Fatalf("env override = %d, want 220000", got)
	}
	if got := cfg.Resolve(Overrides{ContextChars: 120000}).ContextChars; got != 120000 {
		t.Fatalf("flag override = %d, want 120000", got)
	}
}

func TestSaveLoadContextChars(t *testing.T) {
	home := t.TempDir()
	t.Setenv("AUTOPENTEST_HOME", home)
	cfg := Default()
	cfg.ContextChars = 150000
	if err := Save(cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ContextChars != 150000 {
		t.Fatalf("loaded ContextChars = %d, want 150000", loaded.ContextChars)
	}
}

func TestResolveInfersProviderFromEnvKeysAndEndpoint(t *testing.T) {
	for _, name := range []string{"API_PROVIDER", "LLM_PROVIDER", "AI_PROVIDER", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "OPENAI_MODEL", "AUTOPENTEST_MODEL", "DEEPSEEK_API_KEY", "MOONSHOT_API_KEY"} {
		t.Setenv(name, "")
	}
	cfg := Default()
	t.Setenv("DEEPSEEK_API_KEY", "sk-ds-env")
	eff := cfg.Resolve(Overrides{})
	if eff.Provider != "openai" || eff.ProviderID != "deepseek" || eff.BaseURL != "https://api.deepseek.com/v1" || eff.Model != "deepseek-flash" || eff.APIKey != "sk-ds-env" {
		t.Fatalf("deepseek env inference = %+v", eff)
	}
	if eff.Category != "china" {
		t.Fatalf("category = %q, want china", eff.Category)
	}
	t.Setenv("DEEPSEEK_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "sk-openai")
	eff = cfg.Resolve(Overrides{Model: "gpt-4o-mini"})
	if eff.Provider != "openai" || eff.ProviderID != "openai" {
		t.Fatalf("openai env inference = %+v", eff)
	}
}
