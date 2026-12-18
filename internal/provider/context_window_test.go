package provider

import "testing"

func TestContextWindowForModels(t *testing.T) {
	cases := []struct {
		provider string
		baseURL  string
		model    string
		want     int
	}{
		{"deepseek", "https://api.deepseek.com/v1", "deepseek-flash", 1048576},
		{"deepseek", "https://api.deepseek.com/v1", "deepseek-v4-pro", 1048576},
		{"openai", "https://api.openai.com/v1", "gpt-4.1-mini", 1047576},
		{"openai", "https://api.openai.com/v1", "gpt-4o-mini", 128000},
		{"anthropic", "https://api.anthropic.com/v1", "claude-sonnet-4-20250514", 200000},
		{"gemini", "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-2.5-flash", 1048576},
		{"openrouter", "https://openrouter.ai/api/v1", "openai/gpt-4o-mini", 128000},
		{"ollama", "http://127.0.0.1:11434/v1", "qwen2.5-coder", 32768},
		{"custom", "http://127.0.0.1:9000/v1", "my-local-model", 32768},
		{"custom", "https://llm.internal.example/v1", "unknown-model", 128000},
	}
	for _, tc := range cases {
		if got := ContextWindowFor(tc.provider, tc.baseURL, tc.model); got != tc.want {
			t.Fatalf("ContextWindowFor(%q,%q,%q) = %d, want %d", tc.provider, tc.baseURL, tc.model, got, tc.want)
		}
	}
}
