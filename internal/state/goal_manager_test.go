package state

import (
	"context"
	"testing"
)

func TestGoalManagerSetNormalizesDefaults(t *testing.T) {
	m := NewGoalManager()
	g := m.Set(Goal{Text: "  finish task  "})
	if g.Mode != GoalModeKeyword {
		t.Fatalf("Mode = %q, want keyword default", g.Mode)
	}
	if g.Pattern != "finish task" {
		t.Fatalf("Pattern = %q, want trimmed text", g.Pattern)
	}
	if g.MaxBlocks != defaultMaxGoalBlocks {
		t.Fatalf("MaxBlocks = %d, want %d", g.MaxBlocks, defaultMaxGoalBlocks)
	}
}

func TestGoalManagerCurrentAndClear(t *testing.T) {
	m := NewGoalManager()
	if _, ok := m.Current(); ok {
		t.Fatal("no goal should be set initially")
	}
	m.SetText("done")
	if got, ok := m.Current(); !ok || got.Pattern != "done" {
		t.Fatalf("Current = (%+v, %v), want done goal", got, ok)
	}
	m.Clear()
	if _, ok := m.Current(); ok {
		t.Fatal("goal should be cleared")
	}
}

func TestGoalManagerKeywordSatisfiedDoesNotBlock(t *testing.T) {
	m := NewGoalManager()
	m.SetText("SUCCESS")
	eval := m.ShouldBlockStop(context.Background(), "s1", "the run reported SUCCESS")
	if eval.Block {
		t.Fatalf("keyword present should not block: %+v", eval)
	}
	if _, ok := m.Current(); ok {
		t.Fatal("goal should be cleared once satisfied")
	}
}

func TestGoalManagerKeywordUnsatisfiedBlocksUntilGuard(t *testing.T) {
	m := NewGoalManager()
	m.Set(Goal{Text: "DONE", Mode: GoalModeKeyword, MaxBlocks: 2})

	// First two evaluations block; the third trips the guard and clears the goal.
	if eval := m.ShouldBlockStop(context.Background(), "s1", "still working"); !eval.Block {
		t.Fatalf("first eval should block: %+v", eval)
	}
	if eval := m.ShouldBlockStop(context.Background(), "s1", "still working"); !eval.Block {
		t.Fatalf("second eval should block: %+v", eval)
	}
	eval := m.ShouldBlockStop(context.Background(), "s1", "still working")
	if eval.Block {
		t.Fatalf("guard should stop blocking after limit: %+v", eval)
	}
	if _, ok := m.Current(); ok {
		t.Fatal("goal should be cleared once guard trips")
	}
}

func TestGoalManagerRegexMode(t *testing.T) {
	m := NewGoalManager()
	m.Set(Goal{Mode: GoalModeRegex, Pattern: `exit code: 0`})
	if eval := m.ShouldBlockStop(context.Background(), "s1", "process finished exit code: 0"); eval.Block {
		t.Fatalf("matching regex should not block: %+v", eval)
	}

	m.Set(Goal{Mode: GoalModeRegex, Pattern: `\d+ passed`})
	if eval := m.ShouldBlockStop(context.Background(), "s1", "no numbers here"); !eval.Block {
		t.Fatalf("non-matching regex should block: %+v", eval)
	}
}

func TestGoalManagerInvalidRegexBlocksWithReason(t *testing.T) {
	m := NewGoalManager()
	m.Set(Goal{Mode: GoalModeRegex, Pattern: `([`})
	eval := m.ShouldBlockStop(context.Background(), "s1", "anything")
	if !eval.Block {
		t.Fatalf("invalid regex should block: %+v", eval)
	}
}

func TestGoalManagerCommandMode(t *testing.T) {
	m := NewGoalManager()
	// `true` always succeeds -> goal satisfied -> no block.
	m.Set(Goal{Mode: GoalModeCommand, Command: "true"})
	if eval := m.ShouldBlockStop(context.Background(), "s1", "x"); eval.Block {
		t.Fatalf("successful command should not block: %+v", eval)
	}
	// `false` fails -> goal unsatisfied -> block.
	m.Set(Goal{Mode: GoalModeCommand, Command: "false"})
	if eval := m.ShouldBlockStop(context.Background(), "s1", "x"); !eval.Block {
		t.Fatalf("failing command should block: %+v", eval)
	}
}

func TestGoalManagerNoGoalNeverBlocks(t *testing.T) {
	m := NewGoalManager()
	if eval := m.ShouldBlockStop(context.Background(), "s1", "anything"); eval.Block {
		t.Fatalf("no goal should never block: %+v", eval)
	}
}
