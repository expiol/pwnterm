package tokenest

import "testing"

func TestProfileForFamilies(t *testing.T) {
	cases := []struct {
		provider, baseURL, model, want string
	}{
		{"deepseek", "https://api.deepseek.com/v1", "deepseek-flash", "deepseek"},
		{"openai", "https://api.openai.com/v1", "gpt-4.1-mini", "openai"},
		{"openrouter", "https://openrouter.ai/api/v1", "anthropic/claude-sonnet-4", "anthropic"},
		{"gemini", "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-2.5-flash", "gemini"},
		{"dashscope", "https://dashscope.aliyuncs.com/compatible-mode/v1", "qwen-max", "qwen"},
		{"moonshot", "https://api.moonshot.cn/v1", "kimi-k2", "kimi"},
		{"openai", "https://api.openai.com/v1", "unknown-model", "openai"},
		{"ollama", "http://127.0.0.1:11434/v1", "qwen2.5-coder", "local"},
		{"custom", "https://llm.internal.example/v1", "unknown-model", "default"},
	}
	for _, tc := range cases {
		if got := ProfileFor(tc.provider, tc.baseURL, tc.model); got.Name != tc.want {
			t.Fatalf("ProfileFor(%q,%q,%q) = %q, want %q", tc.provider, tc.baseURL, tc.model, got.Name, tc.want)
		}
	}
}

func TestEstimateTextModelDifferences(t *testing.T) {
	chinese := "这是一个用于测试中文分词和上下文预算的句子"
	english := "This is a sentence used to test tokenizer estimation and context budgeting."
	ds := profileDeepSeek().EstimateText(chinese)
	oa := profileOpenAI().EstimateText(chinese)
	if ds >= oa {
		t.Fatalf("DeepSeek CJK estimate %d should be lower than OpenAI estimate %d (0.6 vs 0.65 tokens/char)", ds, oa)
	}
	if got := profileOpenAI().EstimateText(english); got < 10 || got > 40 {
		t.Fatalf("OpenAI English estimate = %d", got)
	}
	if got := profileOpenAI().EstimateText(""); got != 0 {
		t.Fatalf("empty estimate = %d", got)
	}
	if got := profileOpenAI().EstimateText("中"); got != 1 {
		t.Fatalf("single CJK estimate = %d, want 1", got)
	}
	if got := profileOpenAI().EstimateText("a"); got != 1 {
		t.Fatalf("single ASCII estimate = %d, want 1", got)
	}
}
