package orchestrator

import (
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
)

func TestTaskBudgetLedgerSharedTokensTurnsAndCost(t *testing.T) {
	ledger := newTaskBudgetLedger(platform.TaskBudget{MaxTokens: 100, MaxLLMTurns: 2, MaxCostUSD: 1.0})
	ledger.observeTrace(query.TraceEvent{Phase: "request", PromptTokens: 999, OutputTokens: 999})
	ledger.observeTrace(query.TraceEvent{Phase: "response", PromptTokens: 60, OutputTokens: 20, CostUSD: 0.4})
	if exhausted, _ := ledger.exhausted(); exhausted {
		t.Fatal("ledger exhausted before limits were reached")
	}
	ledger.observeTrace(query.TraceEvent{Phase: "response", PromptTokens: 20, OutputTokens: 10, CostUSD: 0.3})
	usage := ledger.usage()
	if usage.Tokens != 110 || usage.Turns != 2 || usage.CostUSD != 0.7 {
		t.Fatalf("usage = %+v", usage)
	}
	exhausted, reason := ledger.exhausted()
	if !exhausted || !strings.Contains(reason, "token") {
		t.Fatalf("exhausted = %v %q", exhausted, reason)
	}
}
