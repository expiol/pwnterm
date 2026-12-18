package settings

import "testing"

func clearProviderEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"API_PROVIDER", "LLM_PROVIDER", "AI_PROVIDER",
		"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "DEEPSEEK_API_KEY", "MOONSHOT_API_KEY",
		"OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "PWNTERM_MODEL", "OPENAI_MODEL",
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_BEARER_TOKEN_BEDROCK",
		"ANTHROPIC_FOUNDRY_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS",
	} {
		t.Setenv(name, "")
	}
}

func TestResolveAPIKeysNeverCrossProviders(t *testing.T) {
	clearProviderEnv(t)
	t.Setenv("OPENAI_API_KEY", "sk-openai")
	t.Setenv("ANTHROPIC_API_KEY", "sk-anthropic")
	t.Setenv("DEEPSEEK_API_KEY", "sk-deepseek")

	cfg := Default()
	cfg.SetProfile("claude", Profile{Provider: "anthropic", Model: "claude-sonnet-4"}, true)
	if got := cfg.Resolve(Overrides{}).APIKey; got != "sk-anthropic" {
		t.Fatalf("anthropic profile key = %q, want sk-anthropic", got)
	}

	cfg.SetProfile("gpt", Profile{Provider: "openai", Model: "gpt-4o"}, true)
	if got := cfg.Resolve(Overrides{}).APIKey; got != "sk-openai" {
		t.Fatalf("openai profile key = %q, want sk-openai", got)
	}

	cfg.SetProfile("ds", Profile{Provider: "deepseek", ProviderID: "deepseek", Model: "deepseek-flash"}, true)
	if got := cfg.Resolve(Overrides{}).APIKey; got != "sk-deepseek" {
		t.Fatalf("deepseek profile key = %q, want sk-deepseek (not OpenAI/Anthropic)", got)
	}

	// Provider selected, but only another provider's key exists: never leak it.
	t.Setenv("DEEPSEEK_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	cfg.SetProfile("claude", Profile{Provider: "anthropic", Model: "claude-sonnet-4"}, true)
	eff := cfg.Resolve(Overrides{})
	if eff.APIKey != "" {
		t.Fatalf("anthropic profile with only OPENAI_API_KEY got key %q, want empty", eff.APIKey)
	}
	if eff.Provider != "anthropic" {
		t.Fatalf("provider = %q, want anthropic", eff.Provider)
	}
}

func TestResolveBareModelRoutesToOwningProvider(t *testing.T) {
	cases := []struct {
		model    string
		provider string
		id       string
	}{
		{"gpt-4o-mini", "openai", "openai"},
		{"o3-mini", "openai", "openai"},
		{"claude-sonnet-4-20250514", "anthropic", "anthropic"},
		{"deepseek-chat", "openai", "deepseek"},
		{"qwen2.5-coder", "openai", "dashscope"},
		{"qwen-max", "openai", "dashscope"},
		{"kimi-k2", "openai", "moonshot"},
		{"glm-4.6", "openai", "zhipu"},
		{"gemini-2.5-pro", "openai", "gemini"},
		{"grok-4", "openai", "xai"},
		{"claude-3-5-haiku", "anthropic", "anthropic"},
	}
	for _, tc := range cases {
		t.Run(tc.model, func(t *testing.T) {
			clearProviderEnv(t)
			cfg := Default()
			eff := cfg.Resolve(Overrides{Model: tc.model})
			if eff.Provider != tc.provider || eff.ProviderID != tc.id {
				t.Fatalf("model %q -> provider=%q id=%q, want %q/%q (eff=%+v)", tc.model, eff.Provider, eff.ProviderID, tc.provider, tc.id, eff)
			}
			// Defaults must be filled for the inferred provider, and no unrelated
			// provider key may be attached.
			if eff.APIKey != "" {
				t.Fatalf("model %q picked up key %q from an unrelated provider", tc.model, eff.APIKey)
			}
		})
	}
}

func TestResolveExplicitProviderBeatsModelHeuristic(t *testing.T) {
	clearProviderEnv(t)
	t.Setenv("OPENAI_API_KEY", "sk-openai")
	t.Setenv("ANTHROPIC_API_KEY", "sk-anthropic")
	cfg := Default()
	eff := cfg.Resolve(Overrides{Provider: "anthropic", Model: "gpt-4o-mini"})
	if eff.Provider != "anthropic" || eff.APIKey != "sk-anthropic" {
		t.Fatalf("explicit anthropic + gpt model = %+v, want anthropic/sk-anthropic", eff)
	}
	eff = cfg.Resolve(Overrides{Provider: "bedrock"})
	if eff.Provider != "bedrock" || eff.ProviderID != "bedrock" {
		t.Fatalf("explicit bedrock = %+v", eff)
	}
	if eff.APIKey != "" {
		t.Fatalf("bedrock must not receive an API key, got %q", eff.APIKey)
	}
}

func TestResolveEndpointInferenceStillWinsForLocalAndCustom(t *testing.T) {
	clearProviderEnv(t)
	cfg := Default()
	eff := cfg.Resolve(Overrides{BaseURL: "http://localhost:11434/v1", Model: "qwen2.5-coder"})
	if eff.ProviderID != "ollama" || eff.Provider != "openai" {
		t.Fatalf("local endpoint inference = %+v, want ollama/openai", eff)
	}
	eff = cfg.Resolve(Overrides{BaseURL: "https://api.deepseek.com/v1", Model: "custom-model"})
	if eff.ProviderID != "deepseek" || eff.Provider != "openai" {
		t.Fatalf("deepseek endpoint inference = %+v, want deepseek/openai", eff)
	}
}
