package query

import (
	"strings"
	"testing"
)

func TestTokenTurnBudgetStopUsesExplicitAndSharedLimits(t *testing.T) {
	shared := SharedBudgetUsage{Tokens: 150, Turns: 2}
	engine := NewQueryEngine(QueryEngineConfig{
		TokenBudget:        func() int64 { return 100 },
		TurnBudget:         func() int { return 2 },
		TaskBudgetUsage:    func() SharedBudgetUsage { return shared },
		PerRunBudgetTokens: 50,
		PerRunBudgetTurns:  3,
	})
	engine.totalUsage = Usage{PromptTokens: 40, OutputTokens: 20}
	stop, msg := engine.tokenTurnBudgetStop(1)
	if !stop || !strings.Contains(msg, "max_intent_tokens") {
		t.Fatalf("per-run token stop = %v %q", stop, msg)
	}
	engine.config.PerRunBudgetTokens = 0
	stop, msg = engine.tokenTurnBudgetStop(1)
	if !stop || !strings.Contains(msg, "max_tokens") {
		t.Fatalf("task token stop = %v %q", stop, msg)
	}
	engine.config.TokenBudget = nil
	stop, msg = engine.tokenTurnBudgetStop(1)
	if !stop || !strings.Contains(msg, "max_llm_turns") {
		t.Fatalf("task turn stop = %v %q", stop, msg)
	}
	// Zero limits are unlimited: no hidden default cap.
	unlimited := NewQueryEngine(QueryEngineConfig{})
	if stop, msg := unlimited.tokenTurnBudgetStop(100); stop {
		t.Fatalf("unlimited budget stopped: %q", msg)
	}
}
