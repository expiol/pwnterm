package constants

import (
	"strings"
	"time"
)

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

	// DeepSeek legacy models (kept as static USD approximations; current
	// deepseek-flash / deepseek-v4-pro schedules live in EstimateCostAt below
	// because DeepSeek bills in CNY with peak/off-peak rates).
	"deepseek-chat":     {InputPerMTok: 0.27, OutputPerMTok: 1.10, CacheReadPerMTok: 0.07},
	"deepseek-reasoner": {InputPerMTok: 0.55, OutputPerMTok: 2.19, CacheReadPerMTok: 0.14},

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
	return EstimateCostAt(model, inputTokens, outputTokens, cacheReadTokens, cacheWriteTokens, time.Now()).USDApprox
}

const (
	// ApproxCNYPerUSD is only used to keep the legacy total_cost_usd field
	// populated alongside the authoritative CNY estimate. DeepSeek's published
	// list price is in CNY; there is no provider-published USD price.
	ApproxCNYPerUSD = 7.1

	deepSeekPriceSourceURL = "https://api-docs.deepseek.com/zh-cn/quick_start/pricing/"
	deepSeekPriceEffective = "2026-12-18"
	deepSeekPeakNote       = "Chinese public holidays are not encoded; weekday holidays are estimated at peak rates"
)

// PriceTier is one half of DeepSeek's published peak/off-peak price schedule,
// in the schedule's native currency per million tokens.
type PriceTier struct {
	CacheHitPerMTok  float64
	CacheMissPerMTok float64
	OutputPerMTok    float64
}

// deepSeekPrice is a published time-of-day price schedule for a DeepSeek
// model family. Names are matched after stripping a provider prefix and an
// optional "[1m]"-style suffix.
type deepSeekPrice struct {
	Names   []string
	OffPeak PriceTier
	Peak    PriceTier
}

// Source: DeepSeek API pricing page, fetched 2026-12-18. Peak windows are
// Beijing time (UTC+8) weekdays 09:00-12:00 and 14:00-18:00; all other times,
// weekends, and Chinese public holidays are off-peak.
var deepSeekPriceSchedules = []deepSeekPrice{
	{
		Names:   []string{"deepseek-flash", "deepseek-v4-flash", "deepseek-v4-flash-vision-exp"},
		OffPeak: PriceTier{CacheHitPerMTok: 0.02, CacheMissPerMTok: 1, OutputPerMTok: 4},
		Peak:    PriceTier{CacheHitPerMTok: 0.04, CacheMissPerMTok: 2, OutputPerMTok: 8},
	},
	{
		Names:   []string{"deepseek-v4-pro"},
		OffPeak: PriceTier{CacheHitPerMTok: 0.15, CacheMissPerMTok: 4.5, OutputPerMTok: 13.5},
		Peak:    PriceTier{CacheHitPerMTok: 0.30, CacheMissPerMTok: 9, OutputPerMTok: 27},
	},
}

// CostEstimate is a token-priced estimate with its native currency and the
// price period that was applied. It is an estimate, not a provider invoice.
type CostEstimate struct {
	Amount      float64
	Currency    string // CNY (DeepSeek schedule) or USD (static provider table)
	Period      string // peak | offpeak | flat
	USDApprox   float64
	SourceURL   string
	EffectiveAt string
	Note        string
}

var chinaStandardTime = time.FixedZone("CST", 8*60*60)

func pricingModelName(model string) string {
	m := strings.ToLower(strings.TrimSpace(model))
	if i := strings.LastIndex(m, "/"); i >= 0 {
		m = m[i+1:]
	}
	if i := strings.IndexByte(m, '['); i >= 0 {
		m = m[:i]
	}
	return strings.TrimSpace(m)
}

func deepSeekScheduleFor(model string) (deepSeekPrice, bool) {
	name := pricingModelName(model)
	for _, schedule := range deepSeekPriceSchedules {
		for _, alias := range schedule.Names {
			if name == alias || strings.HasPrefix(name, alias+"-") {
				return schedule, true
			}
		}
	}
	return deepSeekPrice{}, false
}

func isChinaPeakTime(at time.Time) bool {
	t := at.In(chinaStandardTime)
	if t.Weekday() == time.Saturday || t.Weekday() == time.Sunday {
		return false
	}
	minute := t.Hour()*60 + t.Minute()
	return (minute >= 9*60 && minute < 12*60) || (minute >= 14*60 && minute < 18*60)
}

// EstimateCostAt prices one response at the moment it was received. DeepSeek
// uses its published CNY peak/off-peak schedule. Other known models use the
// legacy static USD table. Unknown models return a zero estimate rather than a
// fabricated cost.
func EstimateCostAt(model string, uncachedInputTokens, outputTokens, cacheReadTokens, cacheWriteTokens int, at time.Time) CostEstimate {
	if at.IsZero() {
		at = time.Now()
	}
	if schedule, ok := deepSeekScheduleFor(model); ok {
		period, tier := "offpeak", schedule.OffPeak
		if isChinaPeakTime(at) {
			period, tier = "peak", schedule.Peak
		}
		const perMillion = 1_000_000.0
		amount := float64(uncachedInputTokens) * tier.CacheMissPerMTok / perMillion
		amount += float64(outputTokens) * tier.OutputPerMTok / perMillion
		amount += float64(cacheReadTokens) * tier.CacheHitPerMTok / perMillion
		// DeepSeek does not publish a separate cache-write charge.
		return CostEstimate{
			Amount: amount, Currency: "CNY", Period: period,
			USDApprox: amount / ApproxCNYPerUSD,
			SourceURL: deepSeekPriceSourceURL, EffectiveAt: deepSeekPriceEffective,
			Note: deepSeekPeakNote,
		}
	}
	pricing, ok := LookupModelPricing(model)
	if !ok {
		return CostEstimate{}
	}
	const perMillion = 1_000_000.0
	amount := float64(uncachedInputTokens) * pricing.InputPerMTok / perMillion
	amount += float64(outputTokens) * pricing.OutputPerMTok / perMillion
	amount += float64(cacheReadTokens) * pricing.CacheReadPerMTok / perMillion
	amount += float64(cacheWriteTokens) * pricing.CacheWritePerMTok / perMillion
	return CostEstimate{Amount: amount, Currency: "USD", Period: "flat", USDApprox: amount}
}
