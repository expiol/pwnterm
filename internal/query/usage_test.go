package query

import (
	"context"
	"math"
	"testing"

	"github.com/expiol/pwnterm/internal/api"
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
