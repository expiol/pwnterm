package state

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestAgentGoalBlocksUntilEvaluatorReportsComplete(t *testing.T) {
	m := NewGoalManager()

	calls := 0
	m.SetEvaluator(func(ctx context.Context, req GoalAssessmentRequest) (GoalAssessment, error) {
		calls++
		if req.Goal != "reproduce the auth bypass and capture evidence" {
			t.Fatalf("evaluator got goal %q", req.Goal)
		}
		if calls < 3 {
			return GoalAssessment{Complete: false, Reason: "no evidence yet", NextStep: "probe /stok endpoint"}, nil
		}
		return GoalAssessment{Complete: true, Confidence: 0.9}, nil
	})
	m.Set(Goal{Text: "reproduce the auth bypass and capture evidence", Mode: GoalModeAgent})

	eval := m.ShouldBlockStop(context.Background(), "s1", "starting recon")
	if !eval.Block {
		t.Fatal("attempt 1: expected block")
	}
	if eval.NextStep != "probe /stok endpoint" {
		t.Fatalf("attempt 1 next step = %q", eval.NextStep)
	}
	if !strings.Contains(GoalContinuationPrompt(eval), "probe /stok endpoint") {
		t.Fatalf("continuation prompt missing next step: %s", GoalContinuationPrompt(eval))
	}
	if eval := m.ShouldBlockStop(context.Background(), "s1", "still working"); !eval.Block {
		t.Fatal("attempt 2: expected block")
	}
	if eval := m.ShouldBlockStop(context.Background(), "s1", "evidence captured"); eval.Block {
		t.Fatal("attempt 3: expected completion (no block)")
	}
	if _, active := m.Current(); active {
		t.Fatal("goal should be cleared after completion")
	}
	if calls != 3 {
		t.Fatalf("evaluator calls = %d, want 3", calls)
	}
}

func TestAgentGoalGuardClearsAfterMaxBlocks(t *testing.T) {
	m := NewGoalManager()
	m.SetEvaluator(func(ctx context.Context, req GoalAssessmentRequest) (GoalAssessment, error) {
		return GoalAssessment{Complete: false, Reason: "never done"}, nil
	})
	m.Set(Goal{Text: "impossible goal", Mode: GoalModeAgent, MaxBlocks: 2})

	if eval := m.ShouldBlockStop(context.Background(), "s1", "x"); !eval.Block {
		t.Fatal("attempt 1 should block")
	}
	if eval := m.ShouldBlockStop(context.Background(), "s1", "x"); !eval.Block {
		t.Fatal("attempt 2 should block")
	}
	eval := m.ShouldBlockStop(context.Background(), "s1", "x")
	if eval.Block {
		t.Fatal("attempt 3 should release once the guard limit is exceeded")
	}
	if !strings.Contains(eval.Reason, "guard reached") {
		t.Fatalf("release reason = %q, want guard message", eval.Reason)
	}
	if _, active := m.Current(); active {
		t.Fatal("goal should be cleared after the guard trips")
	}
}

func TestAgentGoalEvaluatorErrorFallsBackToKeyword(t *testing.T) {
	m := NewGoalManager()
	m.SetEvaluator(func(ctx context.Context, req GoalAssessmentRequest) (GoalAssessment, error) {
		return GoalAssessment{}, errors.New("network down")
	})
	m.Set(Goal{Text: "SUCCESS", Mode: GoalModeAgent})

	// Transcript contains the goal keyword, so the fallback should treat it as done.
	if eval := m.ShouldBlockStop(context.Background(), "s1", "the scan reported SUCCESS"); eval.Block {
		t.Fatal("keyword fallback should satisfy the goal when the evaluator errors")
	}
}

func TestAgentGoalWithoutEvaluatorDegradesToKeyword(t *testing.T) {
	m := NewGoalManager()
	m.Set(Goal{Text: "done-token", Mode: GoalModeAgent})

	if eval := m.ShouldBlockStop(context.Background(), "s1", "not there yet"); !eval.Block {
		t.Fatal("expected block when keyword absent and no evaluator wired")
	}
	if eval := m.ShouldBlockStop(context.Background(), "s1", "we are done-token now"); eval.Block {
		t.Fatal("expected completion when keyword present")
	}
}

func TestParseGoalAssessmentToleratesCodeFences(t *testing.T) {
	raw := "Sure!\n```json\n{\"complete\": true, \"confidence\": 1.5, \"reason\": \"all checks pass\", \"next_step\": \"\"}\n```\n"
	got, err := ParseGoalAssessment(raw)
	if err != nil {
		t.Fatalf("ParseGoalAssessment error = %v", err)
	}
	if !got.Complete {
		t.Fatal("expected complete=true")
	}
	if got.Confidence != 1 {
		t.Fatalf("confidence = %v, want clamped to 1", got.Confidence)
	}
	if got.Reason != "all checks pass" {
		t.Fatalf("reason = %q", got.Reason)
	}
}

func TestParseGoalAssessmentRejectsNonJSON(t *testing.T) {
	if _, err := ParseGoalAssessment("I think it is done."); err == nil {
		t.Fatal("expected an error for a response with no JSON object")
	}
}

func TestParseGoalCommandDefaultsToAgentMode(t *testing.T) {
	goal, ok, action := ParseGoalCommand("confirm the vulnerability is reproduced")
	if !ok || action != "set" {
		t.Fatalf("ok=%v action=%q, want true/set", ok, action)
	}
	if goal.Mode != GoalModeAgent {
		t.Fatalf("mode = %q, want agent", goal.Mode)
	}

	kw, _, _ := ParseGoalCommand("keyword: all tests pass")
	if kw.Mode != GoalModeKeyword || kw.Pattern != "all tests pass" {
		t.Fatalf("keyword parse = %+v", kw)
	}
	rx, _, _ := ParseGoalCommand("regex: exit code: 0")
	if rx.Mode != GoalModeRegex {
		t.Fatalf("regex parse mode = %q", rx.Mode)
	}
}

func TestBuildGoalAssessmentMessagesTruncatesTranscript(t *testing.T) {
	long := strings.Repeat("A", maxGoalTranscriptRunes+500)
	system, user := BuildGoalAssessmentMessages(GoalAssessmentRequest{Goal: "g", Transcript: long, Attempt: 2})
	if !strings.Contains(system, "completion judge") {
		t.Fatal("system prompt missing judge framing")
	}
	if !strings.Contains(user, "attempt #2") {
		t.Fatalf("user prompt missing attempt marker: %s", user[:80])
	}
	if !strings.Contains(user, "truncated") {
		t.Fatal("expected long transcript to be truncated")
	}
	if len([]rune(user)) > maxGoalTranscriptRunes+600 {
		t.Fatalf("user prompt not bounded: %d runes", len([]rune(user)))
	}
}
