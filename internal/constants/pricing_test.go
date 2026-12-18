package constants

import (
	"math"
	"testing"
)

func almostEqual(a, b float64) bool {
	return math.Abs(a-b) < 1e-9
}

func TestLookupModelPricingLongestPrefixWins(t *testing.T) {
	// "claude-3-5-haiku" must win over any shorter "claude-3" style prefix.
	pricing, ok := LookupModelPricing("claude-3-5-haiku-20241022")
	if !ok {
		t.Fatal("expected pricing for claude-3-5-haiku")
	}
	if !almostEqual(pricing.InputPerMTok, 0.80) || !almostEqual(pricing.OutputPerMTok, 4) {
		t.Fatalf("unexpected haiku pricing: %+v", pricing)
	}
}

func TestLookupModelPricingUnknownModel(t *testing.T) {
	if _, ok := LookupModelPricing("some-unknown-model"); ok {
		t.Fatal("unknown model should not match")
	}
	if _, ok := LookupModelPricing(""); ok {
		t.Fatal("empty model should not match")
	}
}

func TestEstimateCostUSDKnownModel(t *testing.T) {
	// 1M input + 1M output for sonnet-4 = 3 + 15 = 18 USD.
	got := EstimateCostUSD("claude-sonnet-4-20250514", 1_000_000, 1_000_000, 0, 0)
	if !almostEqual(got, 18) {
		t.Fatalf("cost = %v, want 18", got)
	}
	// Include cache read/write: +0.30 (read) +3.75 (write) per 1M.
	got = EstimateCostUSD("claude-sonnet-4", 0, 0, 1_000_000, 1_000_000)
	if !almostEqual(got, 0.30+3.75) {
		t.Fatalf("cache cost = %v, want %v", got, 0.30+3.75)
	}
}

func TestEstimateCostUSDUnknownModelIsZero(t *testing.T) {
	if got := EstimateCostUSD("mystery-model", 1_000_000, 1_000_000, 0, 0); got != 0 {
		t.Fatalf("unknown model cost = %v, want 0", got)
	}
}

func TestEstimateCostUSDDeepSeekAndCache(t *testing.T) {
	// DeepSeek must not report a fabricated zero cost for its catalog models.
	for _, model := range []string{"deepseek-chat", "deepseek-reasoner", "deepseek-flash", "deepseek-v4-pro"} {
		if _, ok := LookupModelPricing(model); !ok {
			t.Fatalf("missing pricing entry for %s", model)
		}
		got := EstimateCostUSD(model, 1_000_000, 1_000_000, 0, 0)
		if got <= 0 {
			t.Fatalf("cost for %s = %v, want > 0", model, got)
		}
	}
	// deepseek-chat: 1M input + 1M output = 0.27 + 1.10 = 1.37; cache reads billed separately.
	got := EstimateCostUSD("deepseek-chat", 1_000_000, 1_000_000, 0, 0)
	if !almostEqual(got, 0.27+1.10) {
		t.Fatalf("deepseek-chat cost = %v, want %v", got, 0.27+1.10)
	}
	got = EstimateCostUSD("deepseek-chat", 0, 0, 1_000_000, 0)
	if !almostEqual(got, 0.07) {
		t.Fatalf("deepseek-chat cache-read cost = %v, want 0.07", got)
	}
}
