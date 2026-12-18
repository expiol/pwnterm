package constants

import "strings"

// ModelPricing holds USD prices per one million tokens for a model family.
// Cache read/write prices apply to providers that bill prompt caching
// separately (for example Anthropic); leave them zero when not applicable.
type ModelPricing struct {
	InputPerMTok      float64
	OutputPerMTok     float64
	CacheReadPerMTok  float64
	CacheWritePerMTok float64
}

// modelPricingTable maps a model-name prefix to its published pricing. Lookups
// match the longest prefix, so more specific entries win over general ones.
// Prices are approximate list prices in USD per 1M tokens and may drift; unknown
// models report a zero cost rather than guessing.
var modelPricingTable = map[string]ModelPricing{
	// Anthropic Claude.
	"claude-sonnet-4":   {InputPerMTok: 3, OutputPerMTok: 15, CacheReadPerMTok: 0.30, CacheWritePerMTok: 3.75},
	"claude-3-5-sonnet": {InputPerMTok: 3, OutputPerMTok: 15, CacheReadPerMTok: 0.30, CacheWritePerMTok: 3.75},
	"claude-3-7-sonnet": {InputPerMTok: 3, OutputPerMTok: 15, CacheReadPerMTok: 0.30, CacheWritePerMTok: 3.75},
	"claude-3-5-haiku":  {InputPerMTok: 0.80, OutputPerMTok: 4, CacheReadPerMTok: 0.08, CacheWritePerMTok: 1},
	"claude-3-opus":     {InputPerMTok: 15, OutputPerMTok: 75, CacheReadPerMTok: 1.50, CacheWritePerMTok: 18.75},
	"claude-3-haiku":    {InputPerMTok: 0.25, OutputPerMTok: 1.25, CacheReadPerMTok: 0.03, CacheWritePerMTok: 0.30},

	// OpenAI (chat/completions list pricing).
	"gpt-4o-mini":  {InputPerMTok: 0.15, OutputPerMTok: 0.60},
	"gpt-4o":       {InputPerMTok: 2.50, OutputPerMTok: 10},
	"gpt-4.1-mini": {InputPerMTok: 0.40, OutputPerMTok: 1.60},
	"gpt-4.1":      {InputPerMTok: 2, OutputPerMTok: 8},
	"o4-mini":      {InputPerMTok: 1.10, OutputPerMTok: 4.40},

	// DeepSeek (API list pricing; cache-hit input billed at the lower rate,
	// cache-miss input at the standard input rate).
	"deepseek-chat":     {InputPerMTok: 0.27, OutputPerMTok: 1.10, CacheReadPerMTok: 0.07},
	"deepseek-reasoner": {InputPerMTok: 0.55, OutputPerMTok: 2.19, CacheReadPerMTok: 0.14},
	// PwnTerm's DeepSeek catalog aliases (flash/v4-pro). Approximate list prices
	// until the provider publishes dedicated rates; update here when they do.
	"deepseek-flash":  {InputPerMTok: 0.27, OutputPerMTok: 1.10, CacheReadPerMTok: 0.07},
	"deepseek-v4-pro": {InputPerMTok: 0.55, OutputPerMTok: 2.19, CacheReadPerMTok: 0.14},

	// Other China/regional hosted families (approximate list prices).
	"qwen-max":  {InputPerMTok: 1.60, OutputPerMTok: 6.40},
	"qwen-plus": {InputPerMTok: 0.40, OutputPerMTok: 1.20},
	"kimi-k2":   {InputPerMTok: 0.60, OutputPerMTok: 2.50},
	"glm-4.6":   {InputPerMTok: 0.60, OutputPerMTok: 2.20},
	"glm-4.5":   {InputPerMTok: 0.60, OutputPerMTok: 2.20},
}

// LookupModelPricing returns the pricing entry whose prefix best matches the
// given model name. The boolean reports whether a match was found.
func LookupModelPricing(model string) (ModelPricing, bool) {
	model = strings.ToLower(strings.TrimSpace(model))
	if model == "" {
		return ModelPricing{}, false
	}
	var (
		best      ModelPricing
		bestLen   int
		bestFound bool
	)
	for prefix, pricing := range modelPricingTable {
		if strings.HasPrefix(model, prefix) && len(prefix) > bestLen {
			best = pricing
			bestLen = len(prefix)
			bestFound = true
		}
	}
	return best, bestFound
}

// EstimateCostUSD computes the approximate USD cost of a request given token
// counts. inputTokens is uncached/billable input (cacheReadTokens and
// cacheWriteTokens are billed separately; callers with an inclusive prompt
// total should subtract cache reads/writes first). It returns 0 when the
// model's pricing is unknown, so callers never display a fabricated cost for
// an unrecognized model.
func EstimateCostUSD(model string, inputTokens, outputTokens, cacheReadTokens, cacheWriteTokens int) float64 {
	pricing, ok := LookupModelPricing(model)
	if !ok {
		return 0
	}
	const perMillion = 1_000_000.0
	cost := float64(inputTokens) * pricing.InputPerMTok / perMillion
	cost += float64(outputTokens) * pricing.OutputPerMTok / perMillion
	cost += float64(cacheReadTokens) * pricing.CacheReadPerMTok / perMillion
	cost += float64(cacheWriteTokens) * pricing.CacheWritePerMTok / perMillion
	return cost
}
