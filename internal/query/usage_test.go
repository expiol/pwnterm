package query

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/types"
)

func TestUsageCacheAccountingIgnoresProviderConvention(t *testing.T) {
	// DeepSeek/OpenAI: prompt_tokens is inclusive of cached tokens.
	deepseek := Usage{
		InputTokens:          8576,
		PromptTokens:         8576,
		OutputTokens:         2,
		CacheReadInputTokens: 896,
	}
	if got := deepseek.UncachedInputTokens(); got != 7680 {
		t.Fatalf("deepseek uncached input = %d, want 7680", got)
	}
	if got := deepseek.CacheHitRate(); math.Abs(got-10.44776119402985) > 0.001 {
		t.Fatalf("deepseek cache hit rate = %.4f, want ~10.448", got)
	}
	if got := deepseek.ContextTokens(); got != 8578 {
		t.Fatalf("deepseek context tokens = %d, want 8578", got)
	}

	// Anthropic: input_tokens excludes cache reads/writes; PromptTokens is the
	// normalized total used for hit-rate math.
	anthropic := Usage{
		InputTokens:              500,
		PromptTokens:             900,
		CacheReadInputTokens:     300,
		CacheCreationInputTokens: 100,
		OutputTokens:             50,
	}
	if got := anthropic.UncachedInputTokens(); got != 500 {
		t.Fatalf("anthropic uncached input = %d, want 500", got)
	}
	if got := anthropic.CacheHitRate(); math.Abs(got-33.33333333333333) > 0.001 {
		t.Fatalf("anthropic cache hit rate = %.4f, want ~33.333", got)
	}
	if got := anthropic.ContextTokens(); got != 950 {
		t.Fatalf("anthropic context tokens = %d, want 950", got)
	}

	zero := Usage{}
	if zero.CacheHitRate() != 0 || zero.UncachedInputTokens() != 0 {
		t.Fatalf("zero usage = %+v", zero)
	}
}

func TestQueryEngineEmitsCumulativeUsageEvent(t *testing.T) {
	caller := &scriptedCaller{responses: []*api.MessageResponse{{
		StopReason: "end_turn",
		Content:    []api.ContentBlock{{Type: "text", Text: "done"}},
		Usage: api.Usage{
			InputTokens:          1000,
			PromptTokens:         1000,
			CacheReadInputTokens: 800,
			OutputTokens:         20,
		},
	}}}
	engine := NewQueryEngine(QueryEngineConfig{SessionID: "usage-event"})
	engine.caller = caller
	output, err := engine.SubmitMessage(context.Background(), "hello")
	if err != nil {
		t.Fatal(err)
	}
	var usageEvent map[string]string
	for event := range output {
		if msg, ok := event.(SDKMessage); ok && msg.Type == "system" {
			if payload, ok := msg.Message.(map[string]string); ok && payload["subtype"] == "usage" {
				usageEvent = payload
			}
		}
	}
	if usageEvent == nil {
		t.Fatal("missing usage system event")
	}
	if usageEvent["prompt_tokens"] != "1000" || usageEvent["uncached_input_tokens"] != "200" ||
		usageEvent["cache_read_tokens"] != "800" || usageEvent["output_tokens"] != "20" ||
		usageEvent["cache_hit_rate"] != "80.0" {
		t.Fatalf("usage event = %+v", usageEvent)
	}
	if got := engine.UsageSnapshot(); got.PromptTokens != 1000 || got.CacheReadInputTokens != 800 || got.OutputTokens != 20 {
		t.Fatalf("usage snapshot = %+v", got)
	}
}

func TestCalculateCostUsesUncachedInput(t *testing.T) {
	engine := NewQueryEngine(QueryEngineConfig{
		SessionID: "cost",
		ModelTargets: []ModelTarget{{
			ProfileName: "claude", ProviderID: "anthropic", Model: "claude-sonnet-4",
		}},
	})
	// Inclusive prompt total: 2M prompt = 1M uncached + 1M cache read.
	// Expected: 1M * $3 + 1M * $0.30 = $3.30 (not 2M * $3 + $0.30).
	engine.totalUsage = Usage{
		InputTokens:          2000000,
		PromptTokens:         2000000,
		CacheReadInputTokens: 1000000,
		OutputTokens:         0,
	}
	if got := engine.calculateCost(); math.Abs(got-3.30) > 0.0001 {
		t.Fatalf("cost = %.4f, want 3.30", got)
	}
}

func TestCostAccumulatorTracksPeakOffpeakAndNativeCurrency(t *testing.T) {
	engine := NewQueryEngine(QueryEngineConfig{
		SessionID: "cost-deepseek",
		ModelTargets: []ModelTarget{{
			ProfileName: "deepseek", ProviderID: "deepseek", Model: "deepseek-flash",
		}},
	})
	cst := time.FixedZone("CST", 8*60*60)
	offpeak := time.Date(2026, 12, 19, 10, 0, 0, 0, cst) // Saturday
	peak := time.Date(2026, 12, 22, 10, 0, 0, 0, cst)    // Tuesday
	u := Usage{InputTokens: 1_000_000, PromptTokens: 1_000_000, OutputTokens: 1_000_000}
	engine.addCost("deepseek-flash", u, offpeak)
	engine.addCost("deepseek-flash", u, peak)
	usd, cny, currency, period, source, effective := engine.costTotals()
	if currency != "CNY" || period != "mixed" {
		t.Fatalf("currency/period = %q/%q, want CNY/mixed", currency, period)
	}
	if math.Abs(cny-15.0) > 1e-9 { // 5 + 10 = 15 (no cache reads in this usage)
		t.Fatalf("CNY total = %v, want 15", cny)
	}
	if math.Abs(usd-15.0/7.1) > 1e-9 {
		t.Fatalf("USD approx total = %v, want 15/7.1", usd)
	}
	if source == "" || effective == "" {
		t.Fatalf("missing price provenance: source=%q effective=%q", source, effective)
	}
	msg := engine.finalizeResult(ResultMessage{Type: "result"})
	if msg.CostCurrency != "CNY" || msg.CostPeriod != "mixed" || msg.TotalCostCny == 0 || msg.TotalCostUsd == 0 {
		t.Fatalf("finalized result cost fields = %+v", msg)
	}
	if msg.TotalCostCny != cny || msg.TotalCostUsd != usd {
		t.Fatalf("finalized cost totals = %v/%v, want %v/%v", msg.TotalCostCny, msg.TotalCostUsd, cny, usd)
	}
}

func TestCostAccumulatorMixedProviderCurrency(t *testing.T) {
	engine := NewQueryEngine(QueryEngineConfig{SessionID: "cost-mixed"})
	cst := time.FixedZone("CST", 8*60*60)
	at := time.Date(2026, 12, 19, 10, 0, 0, 0, cst)
	oneM := Usage{InputTokens: 1_000_000, PromptTokens: 1_000_000, OutputTokens: 1_000_000}
	engine.addCost("deepseek-flash", oneM, at)  // 5 CNY
	engine.addCost("claude-sonnet-4", oneM, at) // 18 USD
	usd, cny, currency, period, _, _ := engine.costTotals()
	if currency != "MIXED" || period != "mixed" {
		t.Fatalf("currency/period = %q/%q, want MIXED/mixed", currency, period)
	}
	if math.Abs(cny-5.0) > 1e-9 || math.Abs(usd-(5.0/7.1+18)) > 1e-9 {
		t.Fatalf("mixed totals cny=%v usd=%v", cny, usd)
	}
}

func TestCheckpointBudgetCostRoundTripAndLegacyDecode(t *testing.T) {
	usage := Usage{InputTokens: 123, PromptTokens: 123, OutputTokens: 45, CacheReadInputTokens: 67}
	cost := CostState{TotalUSD: 0.42, TotalCNY: 2.98, HasCNY: true, SawPeak: true, Tracked: true, SourceURL: "https://example.test/pricing", EffectiveAt: "2026-12-18"}
	gotUsage, gotCost, ok := decodeCheckpointBudget(encodeCheckpointBudget(usage, cost))
	if !ok || gotUsage != usage || !gotCost.Tracked || gotCost.TotalCNY != cost.TotalCNY || !gotCost.SawPeak || gotCost.SourceURL != cost.SourceURL {
		t.Fatalf("round-trip usage=%+v cost=%+v ok=%v", gotUsage, gotCost, ok)
	}
	// Old checkpoints stored a bare Usage object and must stay readable.
	legacyUsage, legacyCost, ok := decodeCheckpointBudget(string(mustMarshalJSON(usage)))
	if !ok || legacyUsage != usage || legacyCost.Tracked {
		t.Fatalf("legacy decode usage=%+v cost=%+v ok=%v", legacyUsage, legacyCost, ok)
	}
	if _, _, ok := decodeCheckpointBudget("{not-json"); ok {
		t.Fatal("invalid checkpoint budget JSON unexpectedly decoded")
	}
}

func TestCostBudgetCNYStopsBeforeNextModelCall(t *testing.T) {
	limitCNY := 5.0
	engine := NewQueryEngine(QueryEngineConfig{
		SessionID:     "cost-budget-cny",
		CostBudgetCNY: func() float64 { return limitCNY },
	})
	cst := time.FixedZone("CST", 8*60*60)
	at := time.Date(2026, 12, 19, 10, 0, 0, 0, cst) // off-peak Saturday
	// 1M uncached input (¥1) + 1M output (¥4) = ¥5 -> at the CNY cap.
	engine.addCost("deepseek-flash", Usage{InputTokens: 1_000_000, PromptTokens: 1_000_000, OutputTokens: 1_000_000}, at)
	stop, message := engine.costBudgetStop()
	if !stop || !strings.Contains(message, "max_cost_cny") || !strings.Contains(message, "¥5.00") {
		t.Fatalf("CNY budget stop = %v %q", stop, message)
	}
	limitCNY = 10
	if stop, _ := engine.costBudgetStop(); stop {
		t.Fatal("CNY budget stop = true after raising the cap")
	}
}

func TestCostBudgetStopsBeforeNextModelCall(t *testing.T) {
	limit := 0.0
	engine := NewQueryEngine(QueryEngineConfig{
		SessionID:     "cost-budget",
		CostBudgetUSD: func() float64 { return limit },
	})
	cst := time.FixedZone("CST", 8*60*60)
	at := time.Date(2026, 12, 19, 10, 0, 0, 0, cst) // off-peak Saturday
	// 1M output tokens at ¥4/M = ¥4 ≈ $0.5634, above the $0.10 budget.
	engine.addCost("deepseek-flash", Usage{InputTokens: 0, OutputTokens: 1_000_000, PromptTokens: 0}, at)
	limit = 0.10
	stop, message := engine.costBudgetStop()
	if !stop {
		t.Fatal("costBudgetStop = false, want true after crossing the live budget")
	}
	if !strings.Contains(message, "max_cost_usd") || !strings.Contains(message, "¥4.0000") {
		t.Fatalf("budget message = %q", message)
	}
	limit = 10 // raising the live budget lets the next call proceed
	if stop, _ := engine.costBudgetStop(); stop {
		t.Fatal("costBudgetStop = true after budget was raised")
	}
}

func TestPerRunBudgetWarningAt70PercentOnceAndEnforcedAt100Percent(t *testing.T) {
	// claude-sonnet-4 pricing: $3 / 1M uncached input, $15 / 1M output.
	// Turn 0 response: 100k input ($0.30) + 5k output ($0.075) = $0.375 (75% of $0.50 cap).
	// -> Turn 1 receives the one-time 70% tail budget warning!
	// Turn 1 response: 20k input ($0.06) -> total $0.435 (87% of $0.50 cap).
	// -> Turn 2 does NOT receive a second warning!
	// Turn 2 response: 30k input ($0.09) -> total $0.525 (105% of $0.50 cap).
	// -> Before Turn 3, engine stops with cost_budget_reached!
	mkToolResp := func(id string, inTok, outTok int) *api.MessageResponse {
		return &api.MessageResponse{
			Model:      "claude-sonnet-4",
			StopReason: "tool_use",
			Content:    []api.ContentBlock{{Type: "tool_use", ID: id, Name: "Echo", Input: []byte(`{}`)}},
			Usage:      api.Usage{InputTokens: inTok, PromptTokens: inTok, OutputTokens: outTok},
		}
	}
	rc := &recordingCaller{
		responses: []*api.MessageResponse{
			mkToolResp("c0", 100_000, 5_000),
			mkToolResp("c1", 20_000, 0),
			mkToolResp("c2", 30_000, 0),
			textResponse("should never reach turn 3"),
		},
	}
	engine := NewQueryEngine(QueryEngineConfig{
		SessionID:       "per-run-budget",
		PerRunBudgetUSD: 0.50,
		Tools:           []types.Tool{queryFakeTool{name: "Echo", output: "ok", maxChars: 4096}},
		ModelTargets: []ModelTarget{{
			ProfileName: "claude",
			Provider:    "anthropic",
			ProviderID:  "anthropic",
			Model:       "claude-sonnet-4",
			Caller:      rc,
		}},
	})

	output, err := engine.SubmitMessage(context.Background(), "run budgeted loop")
	if err != nil {
		t.Fatalf("SubmitMessage: %v", err)
	}
	warnEvents := 0
	var finalResult ResultMessage
	for ev := range output {
		switch m := ev.(type) {
		case SDKMessage:
			if m.Type == "system" {
				if payload, ok := m.Message.(map[string]string); ok && payload["subtype"] == "cost_budget_warning" {
					warnEvents++
				}
			}
		case ResultMessage:
			finalResult = m
		}
	}

	if warnEvents != 1 {
		t.Fatalf("cost_budget_warning events = %d, want 1", warnEvents)
	}
	if !finalResult.IsError || finalResult.Subtype != "cost_budget_reached" || !strings.Contains(finalResult.Result, "per_run_budget_usd") {
		t.Fatalf("final result = %+v, want cost_budget_reached for per_run_budget_usd", finalResult)
	}

	rc.mu.Lock()
	reqs := append([]api.MessageRequest(nil), rc.requests...)
	rc.mu.Unlock()
	if len(reqs) != 3 {
		t.Fatalf("model calls = %d, want 3 (stopped before 4th call at >=100%%)", len(reqs))
	}
	r0, _ := json.Marshal(reqs[0].Messages)
	r1, _ := json.Marshal(reqs[1].Messages)
	r2, _ := json.Marshal(reqs[2].Messages)
	if strings.Contains(string(r0), "[COST BUDGET:") {
		t.Fatalf("turn 0 unexpectedly had cost warning: %s", r0)
	}
	if !strings.Contains(string(r1), "[COST BUDGET:") {
		t.Fatalf("turn 1 missing 70%% tail cost warning: %s", r1)
	}
	if strings.Contains(string(r2), "[COST BUDGET:") {
		t.Fatalf("turn 2 emitted duplicate 70%% tail cost warning: %s", r2)
	}
}
