package orchestrator

import (
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
)

func minPositiveFloat(a, b float64) float64 {
	if a <= 0 {
		return b
	}
	if b <= 0 {
		return a
	}
	if a < b {
		return a
	}
	return b
}

// applyTaskBudget wires a scheduler task's explicit budget into one child
// engine. It is additive: zero fields remain unlimited, and an existing
// per-agent cap is only lowered, never raised.
func (s *Scheduler) applyTaskBudget(rt *runningTask, task platform.Task, cfg *query.QueryEngineConfig) {
	if rt == nil || rt.budget == nil || cfg == nil {
		return
	}
	b := task.Budget
	cfg.TokenBudget = func() int64 { return b.MaxTokens }
	cfg.TurnBudget = func() int { return b.MaxLLMTurns }
	cfg.TaskBudgetUsage = rt.budget.usage
	cfg.CostBudgetUSD = func() float64 { return b.MaxCostUSD }
	cfg.CostBudgetCNY = func() float64 { return b.MaxCostCNY }
	if b.MaxIntentTokens > 0 {
		cfg.PerRunBudgetTokens = b.MaxIntentTokens
	}
	if b.MaxIntentTurns > 0 {
		cfg.PerRunBudgetTurns = b.MaxIntentTurns
		if cfg.MaxTurns <= 0 || cfg.MaxTurns > b.MaxIntentTurns {
			cfg.MaxTurns = b.MaxIntentTurns
		}
	}
	if b.MaxIntentCostUSD > 0 {
		cfg.PerRunBudgetUSD = minPositiveFloat(cfg.PerRunBudgetUSD, b.MaxIntentCostUSD)
	}
	if b.MaxIntentCostCNY > 0 {
		cfg.PerRunBudgetCNY = b.MaxIntentCostCNY
	}
	prevTrace := cfg.OnTrace
	cfg.OnTrace = func(ev query.TraceEvent) {
		rt.budget.observeTrace(ev)
		if prevTrace != nil {
			prevTrace(ev)
		}
	}
}
