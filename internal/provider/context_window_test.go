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
		{"siliconflow", "https://api.siliconflow.cn/v1", "deepseek-ai/DeepSeek-V3", 128000},
		{"openai", "https://api.openai.com/v1", "gpt-4.1-mini", 1047576},
		{"openai", "https://api.openai.com/v1", "gpt-4o-mini", 128000},
		{"anthropic", "https://api.anthropic.com/v1", "claude-sonnet-4-20250514", 200000},
		{"anthropic", "https://api.anthropic.com/v1", "claude-sonnet-4-6", 1000000},
		{"gemini", "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-2.5-flash", 1048576},
		{"gemini", "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-3-pro", 1048576},
		{"minimax", "https://api.minimaxi.com/v1", "MiniMax-M2", 1000000},
		{"dashscope", "https://dashscope.aliyuncs.com/compatible-mode/v1", "qwen-plus", 1000000},
		{"zhipu", "https://open.bigmodel.cn/api/paas/v4", "glm-4.5", 200000},
		{"xai", "https://api.x.ai/v1", "grok-4", 256000},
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
