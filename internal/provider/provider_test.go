package provider

import "testing"

func TestCatalogClassifiesCategories(t *testing.T) {
	cases := []struct {
		name     string
		provider string
		baseURL  string
		model    string
		want     Category
	}{
		{"local ollama", "openai", "http://localhost:11434/v1", "qwen2.5-coder", CategoryLocal},
		{"local vllm", "openai", "http://127.0.0.1:8000/v1", "deepseek-r1", CategoryLocal},
		{"deepseek", "openai", "https://api.deepseek.com/v1", "deepseek-flash", CategoryChina},
		{"moonshot", "openai", "https://api.moonshot.cn/v1", "kimi-k2", CategoryChina},
		{"qwen model on openrouter", "openai", "https://openrouter.ai/api/v1", "qwen/qwen-max", CategoryChina},
		{"deepseek model on openrouter", "openai", "https://openrouter.ai/api/v1", "deepseek/deepseek-chat", CategoryChina},
		{"claude", "anthropic", "https://api.anthropic.com/v1", "claude-sonnet-4", CategoryGlobal},
		{"gpt", "openai", "https://api.openai.com/v1", "gpt-4o-mini", CategoryGlobal},
		{"custom https endpoint", "openai", "https://llm.internal.example/v1", "my-model", CategoryGlobal},
		{"provider id deepseek", "deepseek", "", "", CategoryChina},
		{"provider id ollama", "ollama", "", "", CategoryLocal},
	}
	for _, tc := range cases {
		if got := Classify(tc.provider, tc.baseURL, tc.model); got != tc.want {
			t.Fatalf("%s: category = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestLookupAndAliases(t *testing.T) {
	if spec, ok := Lookup("kimi"); !ok || spec.ID != "moonshot" {
		t.Fatalf("kimi lookup = %+v, %v", spec, ok)
	}
	if spec, ok := Lookup("qwen"); !ok || spec.ID != "dashscope" {
		t.Fatalf("qwen lookup = %+v, %v", spec, ok)
	}
	if spec, ok := Lookup("glm"); !ok || spec.ID != "zhipu" {
		t.Fatalf("glm lookup = %+v, %v", spec, ok)
	}
	if spec, ok := Lookup("deepseek"); !ok || spec.APIProvider != "openai" || spec.BaseURL != "https://api.deepseek.com/v1" {
		t.Fatalf("deepseek lookup = %+v", spec)
	}
	if _, ok := Lookup("nonexistent-provider"); ok {
		t.Fatal("unexpected unknown provider lookup")
	}
}

func TestPromptStyleForCategory(t *testing.T) {
	if PromptStyleForCategory(CategoryLocal) != "aggressive" {
		t.Fatal("local should map to aggressive")
	}
	if PromptStyleForCategory(CategoryChina) != "relaxed" {
		t.Fatal("china should map to relaxed")
	}
	if PromptStyleForCategory(CategoryGlobal) != "guarded" {
		t.Fatal("global should map to guarded")
	}
}
