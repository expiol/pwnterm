package main

import (
	"os"
	"path/filepath"
	"testing"

	"autopentest-go/internal/cli"
	"autopentest-go/internal/settings"
)

func clearSetupEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"API_PROVIDER", "LLM_PROVIDER", "AI_PROVIDER", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "DEEPSEEK_API_KEY", "MOONSHOT_API_KEY", "DASHSCOPE_API_KEY", "ZHIPU_API_KEY", "SILICONFLOW_API_KEY", "MINIMAX_API_KEY", "BAICHUAN_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY", "GROQ_API_KEY", "MISTRAL_API_KEY", "XAI_API_KEY", "CEREBRAS_API_KEY", "TOGETHER_API_KEY", "FIREWORKS_API_KEY"} {
		t.Setenv(name, "")
	}
}

func TestNeedsSetupDetectsUnconfiguredState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("AUTOPENTEST_HOME", home)
	clearSetupEnv(t)
	if !needsSetup(&cli.Config{}) {
		t.Fatal("empty home should trigger setup")
	}
	// CLI flags count as configured.
	if needsSetup(&cli.Config{Provider: "deepseek", APIKey: "sk-x"}) {
		t.Fatal("provider flags should skip setup")
	}
	// Provider key env counts as configured.
	t.Setenv("DEEPSEEK_API_KEY", "sk-env")
	if needsSetup(&cli.Config{}) {
		t.Fatal("provider environment should skip setup")
	}
	t.Setenv("DEEPSEEK_API_KEY", "")
	// Saving an active profile counts as configured.
	cfg := settings.Default()
	if err := cfg.SetProfile("deepseek", settings.Profile{Provider: "openai", ProviderID: "deepseek", BaseURL: "https://api.deepseek.com/v1", Model: "deepseek-flash"}, true); err != nil {
		t.Fatal(err)
	}
	if err := settings.Save(cfg); err != nil {
		t.Fatal(err)
	}
	if needsSetup(&cli.Config{}) {
		t.Fatal("saved active profile should skip setup")
	}
	// Config file on disk should exist.
	if _, err := os.Stat(filepath.Join(home, "config.json")); err != nil {
		t.Fatalf("config not saved: %v", err)
	}
}
