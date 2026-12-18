package api

import "testing"

func TestAPIKeyFromEnvIsProviderScoped(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-openai")
	t.Setenv("ANTHROPIC_API_KEY", "sk-anthropic")
	t.Setenv("ANTHROPIC_FOUNDRY_API_KEY", "sk-foundry")
	cases := []struct {
		provider string
		want     string
	}{
		{ProviderOpenAI, "sk-openai"},
		{ProviderAnthropic, "sk-anthropic"},
		{ProviderFoundry, "sk-foundry"},
		{ProviderBedrock, ""},
		{ProviderVertex, ""},
	}
	for _, tc := range cases {
		if got := apiKeyFromEnv(tc.provider); got != tc.want {
			t.Errorf("apiKeyFromEnv(%s) = %q, want %q", tc.provider, got, tc.want)
		}
	}
}
