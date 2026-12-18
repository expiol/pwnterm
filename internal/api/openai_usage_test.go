package api

import "testing"

func TestOpenAIUsageMapsCacheTokens(t *testing.T) {
	u := openAIUsage{
		PromptTokens:         1000,
		CompletionTokens:     20,
		PromptCacheHitTokens: 700,
		PromptTokensDetails:  &openAIPromptTokenDetails{CachedTokens: 650},
	}.apiUsage()
	if u.InputTokens != 1000 || u.OutputTokens != 20 || u.CacheReadInputTokens != 700 {
		t.Fatalf("DeepSeek-style usage mapping = %+v", u)
	}
	u = openAIUsage{
		PromptTokens:        500,
		CompletionTokens:    10,
		PromptTokensDetails: &openAIPromptTokenDetails{CachedTokens: 320},
	}.apiUsage()
	if u.CacheReadInputTokens != 320 {
		t.Fatalf("OpenAI-style cached_tokens mapping = %+v", u)
	}
}

func TestSupportsStreamUsageForKnownProviders(t *testing.T) {
	for _, tc := range []struct {
		baseURL string
		model   string
		want    bool
	}{
		{"https://api.deepseek.com/v1", "deepseek-flash", true},
		{"https://api.openai.com/v1", "gpt-4o", true},
		{"https://openrouter.ai/api/v1", "other", true},
		{"http://127.0.0.1:11434/v1", "qwen2.5", false},
		{"https://gateway.internal.example/v1", "my-model", false},
	} {
		if got := supportsStreamUsage(tc.baseURL, tc.model); got != tc.want {
			t.Fatalf("supportsStreamUsage(%q, %q) = %v, want %v", tc.baseURL, tc.model, got, tc.want)
		}
	}
}
