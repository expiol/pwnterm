package provider

import (
	"strings"

	"github.com/expiol/pwnterm/internal/contextbudget"
)

// ContextWindowFor returns the best-known context window in tokens for the
// active provider/model. It prefers explicit model families (including
// OpenRouter-style "vendor/model" ids), then provider defaults, then local vs
// hosted fallbacks. Operators can always override the result with
// context_window when a model has a non-standard or newer window.
func ContextWindowFor(providerID, baseURL, model string) int {
	modelLower := strings.ToLower(strings.TrimSpace(model))
	// OpenRouter/aggregators commonly expose "vendor/model" ids.
	if idx := strings.LastIndex(modelLower, "/"); idx >= 0 {
		modelLower = modelLower[idx+1:]
	}
	providerLower := strings.ToLower(strings.TrimSpace(providerID))
	baseLower := strings.ToLower(strings.TrimSpace(baseURL))

	// Local/self-hosted context windows are deployment-dependent; use the
	// conservative pi-style local fallback unless the operator overrides it.
	cat := Classify(providerID, baseURL, model)
	if cat == CategoryLocal || isLocalEndpoint(baseLower) {
		return contextbudget.DefaultLocalWindowTokens
	}

	// Known model families (longest/most specific prefixes first).
	switch {
	case strings.HasPrefix(modelLower, "deepseek"):
		// DeepSeek V4 official models advertise a 1M-token context window.
		return 1048576
	case strings.HasPrefix(modelLower, "gpt-4.1"):
		return 1047576
	case strings.HasPrefix(modelLower, "gpt-4o"):
		return 128000
	case strings.HasPrefix(modelLower, "gpt-4-turbo"):
		return 128000
	case strings.HasPrefix(modelLower, "gpt-3.5"):
		return 16385
	case strings.HasPrefix(modelLower, "gpt-5"):
		return 400000
	case strings.HasPrefix(modelLower, "o1"), strings.HasPrefix(modelLower, "o3"), strings.HasPrefix(modelLower, "o4"):
		return 200000
	case strings.HasPrefix(modelLower, "claude-"):
		if strings.Contains(modelLower, "-1m") || strings.Contains(modelLower, "1m-") {
			return 1000000
		}
		return 200000
	case strings.HasPrefix(modelLower, "gemini-2.5"):
		return 1048576
	case strings.HasPrefix(modelLower, "gemini-1.5"):
		return 1048576
	case strings.HasPrefix(modelLower, "kimi-k2"):
		return 256000
	case strings.HasPrefix(modelLower, "qwen"):
		return 131072
	case strings.HasPrefix(modelLower, "glm-"):
		return 131072
	case strings.HasPrefix(modelLower, "llama-3"), strings.HasPrefix(modelLower, "llama-4"):
		return 131072
	case strings.HasPrefix(modelLower, "grok-"):
		return 131072
	}

	// Provider defaults.
	switch providerLower {
	case "deepseek":
		return 1048576
	case "gemini":
		return 1048576
	case "anthropic", "bedrock", "vertex", "foundry":
		return 200000
	case "moonshot":
		return 256000
	case "openai":
		return 128000
	case "dashscope":
		return 131072
	}

	// Unknown custom/hosted gateways.
	return contextbudget.DefaultHostedWindowTokens
}

func isLocalEndpoint(baseURL string) bool {
	baseURL = strings.ToLower(strings.TrimSpace(baseURL))
	for _, host := range []string{"127.0.0.1", "localhost", "0.0.0.0", "[::1]", "::1"} {
		if strings.Contains(baseURL, host) {
			return true
		}
	}
	return false
}
