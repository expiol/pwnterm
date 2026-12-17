package state

import (
	"context"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/hooks"
)

func TestGoalManagerBlocksThenClearsWhenKeywordSatisfied(t *testing.T) {
	manager := NewGoalManager()
	manager.Set(Goal{Text: "done", Mode: GoalModeKeyword, Pattern: "done", MaxBlocks: 2})

	eval := manager.ShouldBlockStop(context.Background(), "s1", "not yet")
	if !eval.Block {
		t.Fatal("goal should block when keyword is missing")
	}
	if !strings.Contains(eval.Reason, "1/2") {
		t.Fatalf("reason = %q, want block count", eval.Reason)
	}

	eval = manager.ShouldBlockStop(context.Background(), "s1", "all done")
	if eval.Block {
		t.Fatal("goal should not block when keyword is present")
	}
	if _, ok := manager.Current(); ok {
		t.Fatal("goal should clear after satisfaction")
	}
}

func TestGoalStopHookBlocksWithContinuationPrompt(t *testing.T) {
	manager := NewGoalManager()
	manager.SetText("ship it")

	output, err := NewGoalStopHook(manager)(context.Background(), hooks.HookInput{
		EventName: hooks.HookEventStop,
		SessionID: "s1",
		Message:   "still working",
	})
	if err != nil {
		t.Fatalf("hook error: %v", err)
	}
	if output.Decision != "block" {
		t.Fatalf("decision = %q, want block", output.Decision)
	}
	if !strings.Contains(output.SystemMessage, "ship it") {
		t.Fatalf("system message = %q, want goal text", output.SystemMessage)
	}
	if !strings.Contains(output.SystemMessage, "Loop instructions") || !strings.Contains(output.SystemMessage, "smallest next action") {
		t.Fatalf("system message = %q, want loop engineering instructions", output.SystemMessage)
	}
}
