package provider

import (
	"strconv"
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
	case strings.HasPrefix(modelLower, "deepseek-v3"),
		strings.HasPrefix(modelLower, "deepseek-r1"),
		strings.HasPrefix(modelLower, "deepseek-reasoner"):
		return 128000
	case strings.HasPrefix(modelLower, "deepseek"):
		// DeepSeek V4 / V4.1 Flash official models advertise a 1M-token context window.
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
		if strings.Contains(modelLower, "-1m") ||
			strings.Contains(modelLower, "1m-") ||
			strings.Contains(modelLower, "4-6") ||
			strings.Contains(modelLower, "4.6") {
			return 1000000
		}
		return 200000
	case strings.HasPrefix(modelLower, "gemini-3"),
		strings.HasPrefix(modelLower, "gemini-2.5"),
		strings.HasPrefix(modelLower, "gemini-2.0"),
		strings.HasPrefix(modelLower, "gemini-1.5"):
		return 1048576
	case strings.HasPrefix(modelLower, "minimax-text-01"),
		strings.HasPrefix(modelLower, "minimax-m2"):
		return 1000000
	case strings.HasPrefix(modelLower, "kimi-k2"):
		return 256000
	case strings.HasPrefix(modelLower, "qwen-long"),
		strings.HasPrefix(modelLower, "qwen-plus"),
		strings.HasPrefix(modelLower, "qwen-turbo"),
		strings.HasPrefix(modelLower, "qwen3-coder-plus"):
		return 1000000
	case strings.HasPrefix(modelLower, "qwen"):
		return 131072
	case strings.HasPrefix(modelLower, "glm-4-long"):
		return 1000000
	case strings.HasPrefix(modelLower, "glm-5"),
		strings.HasPrefix(modelLower, "glm-4.5"):
		return 200000
	case strings.HasPrefix(modelLower, "glm-"):
		return 131072
	case strings.HasPrefix(modelLower, "llama-3"), strings.HasPrefix(modelLower, "llama-4"):
		return 131072
	case strings.HasPrefix(modelLower, "grok-4"):
		return 256000
	case strings.HasPrefix(modelLower, "grok-"):
		return 131072
	}

	// Provider defaults.
	switch providerLower {
	case "deepseek":
		return 1048576
	case "gemini":
		return 1048576
	case "minimax":
		return 1000000
	case "anthropic", "bedrock", "vertex", "foundry":
		return 200000
	case "moonshot":
		return 256000
	case "openai":
		return 128000
	case "dashscope", "zhipu", "xai":
		return 131072
	}

	// Unknown custom/hosted gateways.
	return contextbudget.DefaultHostedWindowTokens
}

// FormatWindowShort renders a compact human badge such as "1M ctx" or "200k ctx"
// for model picker rows.
func FormatWindowShort(tokens int) string {
	switch {
	case tokens >= 1000000:
		return "1M ctx"
	case tokens >= 1000:
		// Normalize power-of-two windows like 131072 -> 128k and 32768 -> 32k.
		switch tokens {
		case 131072:
			return "128k ctx"
		case 65536:
			return "64k ctx"
		case 32768:
			return "32k ctx"
		case 16384, 16385:
			return "16k ctx"
		}
		return strconv.Itoa(tokens/1000) + "k ctx"
	default:
		return contextbudget.FormatTokens(tokens) + " ctx"
	}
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
