// Package provider contains the built-in provider catalog and endpoint
// classification used by in-session `/provider` configuration, config
// validation and prompt-style auto-selection.
//
// Providers are grouped into three operating categories:
//   - local: self-hosted or localhost OpenAI-compatible servers (aggressive prompt)
//   - china: Chinese model providers (relaxed prompt)
//   - global: GPT/Claude and other hosted global providers (guarded prompt)
package provider

import (
	"strings"
)

// Category groups providers by operating posture.
type Category string

const (
	CategoryLocal  Category = "local"
	CategoryChina  Category = "china"
	CategoryGlobal Category = "global"
)

// Spec describes one selectable provider.
type Spec struct {
	ID           string
	Name         string
	Category     Category
	APIProvider  string // underlying API protocol: openai, anthropic, bedrock, vertex, foundry
	BaseURL      string
	DefaultModel string
	Models       []string
	KeyEnv       string
	KeyOptional  bool
	Description  string
}

// PromptStyleForCategory maps a provider category to the default prompt style.
func PromptStyleForCategory(cat Category) string {
	switch cat {
	case CategoryLocal:
		return "aggressive"
	case CategoryChina:
		return "relaxed"
	default:
		return "guarded"
	}
}

// All returns the built-in catalog in stable display order.
func All() []Spec {
	return []Spec{
		// Local / self-hosted
		{
			ID: "ollama", Name: "Ollama", Category: CategoryLocal,
			APIProvider: "openai", BaseURL: "http://127.0.0.1:11434/v1",
			DefaultModel: "qwen2.5-coder", Models: []string{"qwen2.5-coder", "llama3.2", "deepseek-r1"},
			KeyOptional: true, Description: "Local Ollama OpenAI-compatible server",
		},
		{
			ID: "vllm", Name: "vLLM", Category: CategoryLocal,
			APIProvider: "openai", BaseURL: "http://127.0.0.1:8000/v1",
			DefaultModel: "deepseek-r1", Models: []string{"deepseek-r1", "qwen2.5-coder", "local-model"},
			KeyOptional: true, Description: "Self-hosted vLLM OpenAI-compatible server",
		},
		{
			ID: "lmstudio", Name: "LM Studio", Category: CategoryLocal,
			APIProvider: "openai", BaseURL: "http://127.0.0.1:1234/v1",
			DefaultModel: "local-model", Models: []string{"local-model"},
			KeyOptional: true, Description: "Local LM Studio server",
		},
		{
			ID: "llamacpp", Name: "llama.cpp", Category: CategoryLocal,
			APIProvider: "openai", BaseURL: "http://127.0.0.1:8080/v1",
			DefaultModel: "local-model", Models: []string{"local-model"},
			KeyOptional: true, Description: "Local llama.cpp server",
		},

		// Chinese model providers (relaxed prompt)
		{
			ID: "deepseek", Name: "DeepSeek", Category: CategoryChina,
			APIProvider: "openai", BaseURL: "https://api.deepseek.com/v1",
			DefaultModel: "deepseek-flash", Models: []string{"deepseek-flash", "deepseek-v4-pro", "deepseek-chat"},
			KeyEnv: "DEEPSEEK_API_KEY", Description: "DeepSeek official OpenAI-compatible API",
		},
		{
			ID: "moonshot", Name: "Moonshot / Kimi", Category: CategoryChina,
			APIProvider: "openai", BaseURL: "https://api.moonshot.cn/v1",
			DefaultModel: "kimi-k2", Models: []string{"kimi-k2", "kimi-k2-turbo-preview"},
			KeyEnv: "MOONSHOT_API_KEY", Description: "Moonshot AI Kimi official API",
		},
		{
			ID: "dashscope", Name: "DashScope / Qwen", Category: CategoryChina,
			APIProvider: "openai", BaseURL: "https://dashscope.aliyuncs.com/compatible-mode/v1",
			DefaultModel: "qwen-max", Models: []string{"qwen-max", "qwen-plus", "qwen-turbo"},
			KeyEnv: "DASHSCOPE_API_KEY", Description: "Alibaba Cloud DashScope Qwen API",
		},
		{
			ID: "zhipu", Name: "Zhipu / GLM", Category: CategoryChina,
			APIProvider: "openai", BaseURL: "https://open.bigmodel.cn/api/paas/v4",
			DefaultModel: "glm-4-plus", Models: []string{"glm-4-plus", "glm-4-air"},
			KeyEnv: "ZHIPU_API_KEY", Description: "Zhipu AI GLM API",
		},
		{
			ID: "siliconflow", Name: "SiliconFlow", Category: CategoryChina,
			APIProvider: "openai", BaseURL: "https://api.siliconflow.cn/v1",
			DefaultModel: "deepseek-ai/DeepSeek-V3", Models: []string{"deepseek-ai/DeepSeek-V3", "Qwen/Qwen2.5-72B-Instruct"},
			KeyEnv: "SILICONFLOW_API_KEY", Description: "SiliconFlow OpenAI-compatible model gateway",
		},
		{
			ID: "minimax", Name: "MiniMax", Category: CategoryChina,
			APIProvider: "openai", BaseURL: "https://api.minimaxi.com/v1",
			DefaultModel: "MiniMax-M2", Models: []string{"MiniMax-M2", "MiniMax-Text-01"},
			KeyEnv: "MINIMAX_API_KEY", Description: "MiniMax official API",
		},
		{
			ID: "baichuan", Name: "Baichuan", Category: CategoryChina,
			APIProvider: "openai", BaseURL: "https://api.baichuan-ai.com/v1",
			DefaultModel: "Baichuan4", Models: []string{"Baichuan4", "Baichuan3-Turbo"},
			KeyEnv: "BAICHUAN_API_KEY", Description: "Baichuan AI official API",
		},

		// Global hosted providers (guarded prompt)
		{
			ID: "anthropic", Name: "Anthropic Claude", Category: CategoryGlobal,
			APIProvider: "anthropic", BaseURL: "https://api.anthropic.com/v1",
			DefaultModel: "claude-sonnet-4-20250514", Models: []string{"claude-sonnet-4-20250514", "claude-opus-4-20250514"},
			KeyEnv: "ANTHROPIC_API_KEY", Description: "Anthropic official Messages API",
		},
		{
			ID: "openai", Name: "OpenAI GPT", Category: CategoryGlobal,
			APIProvider: "openai", BaseURL: "https://api.openai.com/v1",
			DefaultModel: "gpt-4o-mini", Models: []string{"gpt-4o-mini", "gpt-4o", "gpt-4.1"},
			KeyEnv: "OPENAI_API_KEY", Description: "OpenAI official API",
		},
		{
			ID: "gemini", Name: "Google Gemini", Category: CategoryGlobal,
			APIProvider: "openai", BaseURL: "https://generativelanguage.googleapis.com/v1beta/openai",
			DefaultModel: "gemini-2.5-flash", Models: []string{"gemini-2.5-flash", "gemini-2.5-pro"},
			KeyEnv: "GEMINI_API_KEY", Description: "Google Gemini OpenAI-compatible endpoint",
		},
		{
			ID: "openrouter", Name: "OpenRouter", Category: CategoryGlobal,
			APIProvider: "openai", BaseURL: "https://openrouter.ai/api/v1",
			DefaultModel: "openai/gpt-4o-mini", Models: []string{"openai/gpt-4o-mini", "anthropic/claude-sonnet-4", "deepseek/deepseek-chat"},
			KeyEnv: "OPENROUTER_API_KEY", Description: "OpenRouter multi-provider gateway",
		},
		{
			ID: "groq", Name: "Groq", Category: CategoryGlobal,
			APIProvider: "openai", BaseURL: "https://api.groq.com/openai/v1",
			DefaultModel: "llama-3.3-70b-versatile", Models: []string{"llama-3.3-70b-versatile", "llama-3.1-8b-instant"},
			KeyEnv: "GROQ_API_KEY", Description: "Groq hosted inference API",
		},
		{
			ID: "mistral", Name: "Mistral AI", Category: CategoryGlobal,
			APIProvider: "openai", BaseURL: "https://api.mistral.ai/v1",
			DefaultModel: "mistral-large-latest", Models: []string{"mistral-large-latest", "mistral-small-latest"},
			KeyEnv: "MISTRAL_API_KEY", Description: "Mistral AI API",
		},
		{
			ID: "xai", Name: "xAI Grok", Category: CategoryGlobal,
			APIProvider: "openai", BaseURL: "https://api.x.ai/v1",
			DefaultModel: "grok-4", Models: []string{"grok-4", "grok-3"},
			KeyEnv: "XAI_API_KEY", Description: "xAI Grok API",
		},
		{
			ID: "cerebras", Name: "Cerebras", Category: CategoryGlobal,
			APIProvider: "openai", BaseURL: "https://api.cerebras.ai/v1",
			DefaultModel: "llama-3.3-70b", Models: []string{"llama-3.3-70b", "llama3.1-8b"},
			KeyEnv: "CEREBRAS_API_KEY", Description: "Cerebras hosted inference API",
		},
		{
			ID: "together", Name: "Together AI", Category: CategoryGlobal,
			APIProvider: "openai", BaseURL: "https://api.together.xyz/v1",
			DefaultModel: "meta-llama/Llama-3.3-70B-Instruct-Turbo", Models: []string{"meta-llama/Llama-3.3-70B-Instruct-Turbo"},
			KeyEnv: "TOGETHER_API_KEY", Description: "Together AI API",
		},
		{
			ID: "fireworks", Name: "Fireworks AI", Category: CategoryGlobal,
			APIProvider: "openai", BaseURL: "https://api.fireworks.ai/inference/v1",
			DefaultModel: "accounts/fireworks/models/llama-v3p3-70b-instruct", Models: []string{"accounts/fireworks/models/llama-v3p3-70b-instruct"},
			KeyEnv: "FIREWORKS_API_KEY", Description: "Fireworks AI API",
		},
		{
			ID: "bedrock", Name: "Amazon Bedrock", Category: CategoryGlobal,
			APIProvider: "bedrock", BaseURL: "", DefaultModel: "anthropic.claude-sonnet-4-20250514-v1:0",
			Models: []string{"anthropic.claude-sonnet-4-20250514-v1:0", "global.anthropic.claude-sonnet-4-20250514-v1:0"}, KeyEnv: "AWS_ACCESS_KEY_ID", KeyOptional: true,
			Description: "Amazon Bedrock Anthropic Messages API (AWS SigV4/bearer, Messages API on bedrock-runtime)",
		},
		{
			ID: "vertex", Name: "Google Vertex AI", Category: CategoryGlobal,
			APIProvider: "vertex", BaseURL: "", DefaultModel: "claude-sonnet-4@20250514",
			Models: []string{"claude-sonnet-4@20250514", "claude-sonnet-4-20250514"}, KeyEnv: "GOOGLE_APPLICATION_CREDENTIALS", KeyOptional: true,
			Description: "Google Vertex AI Anthropic rawPredict/streamRawPredict (ADC or GOOGLE_ACCESS_TOKEN)",
		},
		{
			ID: "foundry", Name: "Azure AI Foundry", Category: CategoryGlobal,
			APIProvider: "foundry", BaseURL: "", DefaultModel: "claude-sonnet-4-20250514",
			Models: []string{"claude-sonnet-4-20250514"}, KeyEnv: "ANTHROPIC_FOUNDRY_API_KEY", KeyOptional: true,
			Description: "Azure AI Foundry Anthropic endpoint (API key or Entra ID bearer)",
		},
	}
}

// ByCategory returns providers in a category.
func ByCategory(cat Category) []Spec {
	var out []Spec
	for _, spec := range All() {
		if spec.Category == cat {
			out = append(out, spec)
		}
	}
	return out
}

var aliases = map[string]string{
	"kimi": "moonshot", "moonshot-ai": "moonshot",
	"qwen": "dashscope", "tongyi": "dashscope", "aliyun": "dashscope", "alibaba": "dashscope",
	"glm": "zhipu", "bigmodel": "zhipu", "zai": "zhipu",
	"silicon": "siliconflow", "siliconflow": "siliconflow",
	"minimax-cn": "minimax", "minimax": "minimax",
	"claude":  "anthropic",
	"chatgpt": "openai", "gpt": "openai",
	"google": "gemini", "gemini-api": "gemini",
	"grok": "xai", "x-ai": "xai",
	"llama.cpp": "llamacpp", "llama-cpp": "llamacpp", "lm-studio": "lmstudio",
	"aws": "bedrock", "aws-bedrock": "bedrock",
	"azure": "foundry", "azure-foundry": "foundry", "vertexai": "vertex", "gcp": "vertex",
	"custom": "custom", "openai-compatible": "custom",
}

// NormalizeID maps provider aliases to canonical catalog IDs.
func NormalizeID(raw string) string {
	id := strings.ToLower(strings.TrimSpace(raw))
	if alias, ok := aliases[id]; ok {
		id = alias
	}
	return id
}

// Lookup finds a catalog spec by ID or alias.
func Lookup(raw string) (Spec, bool) {
	id := NormalizeID(raw)
	for _, spec := range All() {
		if spec.ID == id {
			return spec, true
		}
	}
	return Spec{}, false
}

// LookupAny also resolves the raw underlying API provider name when it is not a
// catalog service.
func LookupAny(raw string) (Spec, bool) {
	if spec, ok := Lookup(raw); ok {
		return spec, true
	}
	switch NormalizeID(raw) {
	case "bedrock":
		return Spec{ID: "bedrock", Name: "Amazon Bedrock", Category: CategoryGlobal, APIProvider: "bedrock"}, true
	case "vertex":
		return Spec{ID: "vertex", Name: "Google Vertex AI", Category: CategoryGlobal, APIProvider: "vertex"}, true
	case "foundry":
		return Spec{ID: "foundry", Name: "Azure AI Foundry", Category: CategoryGlobal, APIProvider: "foundry"}, true
	}
	return Spec{}, false
}

var chinaHosts = []string{
	"api.deepseek.com", "api.moonshot.cn", "dashscope.aliyuncs.com", "open.bigmodel.cn",
	"api.siliconflow.cn", "api.minimaxi.com", "api.minimax.chat", "api.baichuan-ai.com",
	"api.stepfun.com", "ark.cn-beijing.volces.com", "api.lingyiwanwu.com",
}

var localHosts = []string{
	"localhost", "127.0.0.1", "0.0.0.0", "::1", "ollama", "lmstudio", "lm-studio",
	"vllm", "llama.cpp", "llamacpp", "tgi", ".local",
}

var chinaModelPrefixes = []string{
	"deepseek", "qwen", "qwq", "kimi", "moonshot", "glm", "zhipu", "chatglm",
	"minimax", "baichuan", "step-", "yi-", "ernie", "hunyuan", "doubao", "seed-",
}

var globalModelPrefixes = []string{
	"gpt-", "gpt4", "o1", "o3", "o4", "claude", "gemini", "grok", "mistral",
	"mixtral", "llama", "command-r", "sonar",
}

// Classify determines the operating category from provider ID, endpoint and
// model name. Matching precedence: explicit provider category, local endpoint,
// Chinese endpoint/provider, Chinese model family, global hosted/detected.
func Classify(providerInput, baseURL, model string) Category {
	lowerBase := strings.ToLower(baseURL)
	lowerModel := strings.ToLower(model)
	lowerProvider := NormalizeID(providerInput)
	// Local endpoints always win, even if a hosted catalog ID is attached.
	for _, host := range localHosts {
		if strings.Contains(lowerBase, host) || strings.Contains(lowerModel, host) {
			return CategoryLocal
		}
	}
	// Concrete service IDs (deepseek, ollama, claude, ...) win over generic
	// protocol IDs and model heuristics.
	if spec, ok := Lookup(providerInput); ok {
		switch spec.ID {
		case "openai", "anthropic", "bedrock", "vertex", "foundry", "openrouter", "custom":
			// Generic API protocols and aggregators defer to endpoint/model.
		default:
			return spec.Category
		}
	}
	for _, host := range chinaHosts {
		if strings.Contains(lowerBase, host) {
			return CategoryChina
		}
	}
	if lowerProvider == "deepseek" || lowerProvider == "moonshot" || lowerProvider == "dashscope" ||
		lowerProvider == "zhipu" || lowerProvider == "siliconflow" || lowerProvider == "minimax" || lowerProvider == "baichuan" {
		return CategoryChina
	}
	for _, prefix := range chinaModelPrefixes {
		if strings.HasPrefix(lowerModel, prefix) {
			return CategoryChina
		}
	}
	for _, prefix := range globalModelPrefixes {
		if strings.HasPrefix(lowerModel, prefix) {
			return CategoryGlobal
		}
	}
	if spec, ok := Lookup(providerInput); ok {
		return spec.Category
	}
	return CategoryGlobal
}

// InferID returns the best matching catalog provider ID for a configured
// profile, or "custom" when nothing matches.
func InferID(providerID, apiProvider, baseURL, model string) string {
	if id := NormalizeID(providerID); id != "" {
		if viaID, ok := Lookup(id); ok {
			switch viaID.ID {
			case "openai", "anthropic", "bedrock", "vertex", "foundry", "openrouter", "custom":
				// Generic protocol/aggregator: try endpoint/model detection first.
			default:
				return viaID.ID
			}
		}
	}
	lowerBase := strings.ToLower(baseURL)
	if strings.TrimSpace(lowerBase) != "" {
		for _, spec := range All() {
			if spec.BaseURL != "" && strings.Contains(lowerBase, strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(spec.BaseURL, "https://"), "http://"))) {
				return spec.ID
			}
		}
	}
	if spec, ok := Lookup(apiProvider); ok && baseURL == "" && model == "" {
		return spec.ID
	}
	cat := Classify("", baseURL, model)
	if cat == CategoryChina {
		for _, spec := range All() {
			if spec.Category == CategoryChina && strings.Contains(strings.ToLower(model), strings.ToLower(strings.Split(spec.ID, "-")[0])) {
				return spec.ID
			}
		}
		return "deepseek"
	}
	if cat == CategoryLocal {
		for _, host := range []struct{ id, needle string }{
			{"ollama", "11434"}, {"vllm", "8000"}, {"lmstudio", "1234"}, {"llamacpp", "8080"},
		} {
			if strings.Contains(lowerBase, host.needle) {
				return host.id
			}
		}
		// Generic hosted protocols pointing at an arbitrary local endpoint keep
		// their model catalog instead of being mislabeled as Ollama.
		if spec, ok := LookupAny(apiProvider); ok {
			return spec.ID
		}
		return "ollama"
	}
	if spec, ok := LookupAny(apiProvider); ok {
		return spec.ID
	}
	return "custom"
}

// CategoryFor returns the category for a spec ID.
func CategoryFor(raw string) Category {
	if spec, ok := Lookup(raw); ok {
		return spec.Category
	}
	return Classify(raw, "", "")
}

// EnvKey returns the primary API-key environment variable for a provider ID.
func EnvKey(raw string) string {
	if spec, ok := Lookup(raw); ok {
		return spec.KeyEnv
	}
	return ""
}

// modelProviderPrefixes maps well-known bare model families to catalog
// providers. It is deliberately conservative: ambiguous families (llama,
// command-r, sonar, etc.) are left to endpoint/provider/key inference.
var modelProviderPrefixes = []struct {
	prefix string
	id     string
}{
	{"gpt-", "openai"},
	{"gpt4", "openai"},
	{"chatgpt", "openai"},
	{"o1", "openai"},
	{"o3", "openai"},
	{"o4", "openai"},
	{"claude", "anthropic"},
	{"gemini", "gemini"},
	{"grok", "xai"},
	{"mistral", "mistral"},
	{"mixtral", "mistral"},
	{"codestral", "mistral"},
	{"deepseek", "deepseek"},
	{"qwen", "dashscope"},
	{"qwq", "dashscope"},
	{"kimi", "moonshot"},
	{"moonshot", "moonshot"},
	{"glm", "zhipu"},
	{"zhipu", "zhipu"},
	{"chatglm", "zhipu"},
	{"minimax", "minimax"},
	{"baichuan", "baichuan"},
}

// ModelProvider infers a catalog provider from a bare model name (for example
// gpt-4o-mini -> openai, claude-* -> anthropic, qwen* -> dashscope). It returns
// false for ambiguous or unknown families so callers can fall back to endpoint,
// environment or explicit provider selection instead of guessing wrong.
func ModelProvider(model string) (Spec, bool) {
	lower := strings.ToLower(strings.TrimSpace(model))
	if lower == "" {
		return Spec{}, false
	}
	// A prefixed model such as openai/gpt-4o-mini is handled by the explicit
	// provider parser before this helper; leave generic names alone.
	if strings.Contains(lower, "/") {
		return Spec{}, false
	}
	for _, entry := range modelProviderPrefixes {
		if strings.HasPrefix(lower, entry.prefix) {
			if spec, ok := Lookup(entry.id); ok {
				return spec, true
			}
		}
	}
	return Spec{}, false
}

// IsKnownProvider reports whether raw names a catalog provider or one of the
// underlying API protocols understood by the client. Unknown values must be
// rejected instead of silently falling back to a default provider.
func IsKnownProvider(raw string) bool {
	normalized := NormalizeID(raw)
	if normalized == "" {
		return false
	}
	switch normalized {
	case "openai", "anthropic", "bedrock", "vertex", "foundry", "openrouter", "custom":
		return true
	}
	_, ok := Lookup(normalized)
	return ok
}
