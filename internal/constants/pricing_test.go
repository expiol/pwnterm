package constants

import (
	"math"
	"testing"
	"time"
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
	// Legacy static DeepSeek models remain priced through the USD table.
	for _, model := range []string{"deepseek-chat", "deepseek-reasoner"} {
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

func cst(t *testing.T, year int, month time.Month, day, hour, minute int) time.Time {
	t.Helper()
	return time.Date(year, month, day, hour, minute, 0, 0, chinaStandardTime)
}

func TestEstimateCostAtDeepSeekSchedule(t *testing.T) {
	// Saturday 10:00 Beijing = off-peak even inside the weekday peak window.
	saturday := cst(t, 2026, time.December, 19, 10, 0)
	// Tuesday 10:00 Beijing = peak.
	tuesday := cst(t, 2026, time.December, 22, 10, 0)

	off := EstimateCostAt("deepseek-flash", 1_000_000, 1_000_000, 1_000_000, 0, saturday)
	if off.Currency != "CNY" || off.Period != "offpeak" {
		t.Fatalf("saturday estimate = %+v, want CNY/offpeak", off)
	}
	// 1M cache-miss input + 1M output + 1M cache-hit input = 1 + 4 + 0.02 CNY.
	if !almostEqual(off.Amount, 5.02) {
		t.Fatalf("flush off-peak amount = %v, want 5.02 CNY", off.Amount)
	}
	if !almostEqual(off.USDApprox, 5.02/ApproxCNYPerUSD) {
		t.Fatalf("USD approximate = %v, want %v", off.USDApprox, 5.02/ApproxCNYPerUSD)
	}

	peak := EstimateCostAt("deepseek-flash", 1_000_000, 1_000_000, 1_000_000, 0, tuesday)
	if peak.Period != "peak" || !almostEqual(peak.Amount, 10.04) {
		t.Fatalf("tuesday peak estimate = %+v, want 10.04 CNY peak", peak)
	}
	// Provider/model prefixes and the historical alias resolve to the same schedule.
	for _, model := range []string{"deepseek/deepseek-flash", "deepseek-flash[1m]", "deepseek-v4-flash"} {
		got := EstimateCostAt(model, 1_000_000, 0, 0, 0, tuesday)
		if got.Period != "peak" || !almostEqual(got.Amount, 2) {
			t.Fatalf("%s peak 1M cache-miss = %+v, want 2 CNY", model, got)
		}
	}
	pro := EstimateCostAt("deepseek-v4-pro", 1_000_000, 1_000_000, 1_000_000, 0, saturday)
	if pro.Currency != "CNY" || !almostEqual(pro.Amount, 18.15) {
		t.Fatalf("v4-pro off-peak = %+v, want 18.15 CNY", pro)
	}
}

func TestChinaPeakBoundaries(t *testing.T) {
	cases := []struct {
		name string
		at   time.Time
		want bool
	}{
		{"weekday 08:59 offpeak", cst(t, 2026, time.December, 22, 8, 59), false},
		{"weekday 09:00 peak", cst(t, 2026, time.December, 22, 9, 0), true},
		{"weekday 11:59 peak", cst(t, 2026, time.December, 22, 11, 59), true},
		{"weekday 12:00 offpeak", cst(t, 2026, time.December, 22, 12, 0), false},
		{"weekday 13:59 offpeak", cst(t, 2026, time.December, 22, 13, 59), false},
		{"weekday 14:00 peak", cst(t, 2026, time.December, 22, 14, 0), true},
		{"weekday 17:59 peak", cst(t, 2026, time.December, 22, 17, 59), true},
		{"weekday 18:00 offpeak", cst(t, 2026, time.December, 22, 18, 0), false},
		{"saturday midday offpeak", cst(t, 2026, time.December, 19, 10, 0), false},
		{"sunday midday offpeak", cst(t, 2026, time.December, 20, 15, 0), false},
	}
	for _, tc := range cases {
		if got := isChinaPeakTime(tc.at); got != tc.want {
			t.Errorf("%s: isChinaPeakTime = %v, want %v", tc.name, got, tc.want)
		}
	}
}
