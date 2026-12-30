package orchestrator

import (
	"fmt"
	"sync"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
)

// taskBudgetLedger is the shared task-wide budget ledger for one scheduler task
// loop. Every planner/challenger/worker response folds its tokens, turn and
// estimated cost into this ledger; engines read the same ledger before each
// model call, so concurrent workers cannot each spend the full task budget.
// Zero limits are unlimited (ARTEX-style explicit configuration; no hidden cap).
type taskBudgetLedger struct {
	mu      sync.Mutex
	budget  platform.TaskBudget
	tokens  int64
	turns   int
	costUSD float64
	costCNY float64
}

func newTaskBudgetLedger(b platform.TaskBudget) *taskBudgetLedger {
	return &taskBudgetLedger{budget: b}
}

func (l *taskBudgetLedger) observeTrace(ev query.TraceEvent) {
	if l == nil || ev.Phase != "response" {
		return
	}
	l.mu.Lock()
	l.tokens += int64(ev.PromptTokens + ev.OutputTokens)
	l.turns++
	l.costUSD += ev.CostUSD
	l.costCNY += ev.CostCNY
	l.mu.Unlock()
}

func (l *taskBudgetLedger) usage() query.SharedBudgetUsage {
	if l == nil {
		return query.SharedBudgetUsage{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return query.SharedBudgetUsage{Tokens: l.tokens, Turns: l.turns, CostUSD: l.costUSD, CostCNY: l.costCNY}
}

// exhausted reports whether a configured task-wide limit has been reached.
func (l *taskBudgetLedger) exhausted() (bool, string) {
	if l == nil {
		return false, ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.budget
	if b.MaxTokens > 0 && l.tokens >= b.MaxTokens {
		return true, fmt.Sprintf("task token budget reached (%d/%d); pausing for wrap-up", l.tokens, b.MaxTokens)
	}
	if b.MaxLLMTurns > 0 && l.turns >= b.MaxLLMTurns {
		return true, fmt.Sprintf("task LLM-turn budget reached (%d/%d); pausing for wrap-up", l.turns, b.MaxLLMTurns)
	}
	if b.MaxCostCNY > 0 && l.costCNY >= b.MaxCostCNY {
		return true, fmt.Sprintf("task CNY budget reached (¥%.4f/¥%g); pausing for wrap-up", l.costCNY, b.MaxCostCNY)
	}
	if b.MaxCostUSD > 0 && l.costUSD >= b.MaxCostUSD {
		return true, fmt.Sprintf("task USD budget reached ($%.4f/$%g); pausing for wrap-up", l.costUSD, b.MaxCostUSD)
	}
	return false, ""
}
