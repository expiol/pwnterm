package tools

import (
	"context"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

// The headless fallback comment path must give the same close-out warning as
// the CLI controller: a completed/in_review milestone comment alone does not
// move the board or generate a report artifact.
func TestFallbackCommentMilestoneWarnsBoardNotMoved(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "fallback close-out UX"})
	if err != nil {
		t.Fatal(err)
	}
	inProgress := platform.BoardInProgress
	if _, err := service.Store().UpdateTask(ctx, task.ID, platform.UpdateTaskInput{BoardStatus: &inProgress}); err != nil {
		t.Fatalf("UpdateTask: %v", err)
	}
	set := &platformToolset{service: service, sessionID: "sess_close", boundTaskID: task.ID}
	tool := NewConfigureEngagementTool(nil, set)
	if tool == nil {
		t.Fatal("NewConfigureEngagementTool fallback returned nil")
	}
	out := mustInvokeV2Tool(t, tool, map[string]any{
		"action": "comment", "milestone": "completed", "comment": "Assessment finished.",
	})
	if !strings.HasPrefix(out, "Engagement ") || !strings.Contains(out, "updated · scope:") {
		t.Fatalf("existing fallback output prefix changed: %s", out)
	}
	for _, want := range []string{
		"Warning:",
		"board status was not changed",
		"still in_progress",
		"action=report",
		"in_review",
		"board_status",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("fallback warning missing %q:\n%s", want, out)
		}
	}
	updated, err := service.Store().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.BoardStatus != platform.BoardInProgress {
		t.Fatalf("comment alone must not move the board, got %q", updated.BoardStatus)
	}
	reports, err := service.Store().ListReports(ctx, task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 0 {
		t.Fatalf("comment alone must not create a report artifact, got %d", len(reports))
	}

	// Explicit board_status suppresses the warning and applies the move.
	out = mustInvokeV2Tool(t, tool, map[string]any{
		"action": "comment", "milestone": "completed", "comment": "Assessment finished.",
		"board_status": platform.BoardInReview,
	})
	if strings.Contains(out, "Warning:") {
		t.Fatalf("explicit board_status should not warn: %s", out)
	}
	updated, err = service.Store().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.BoardStatus != platform.BoardInReview {
		t.Fatalf("explicit board_status not applied: %q", updated.BoardStatus)
	}
}

// The agent-facing fallback must not let board_status=done bypass GoalGate.
func TestFallbackBoardDoneRequiresGoalGate(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "board done gate"})
	if err != nil {
		t.Fatal(err)
	}
	inProgress := platform.BoardInProgress
	if _, err := service.Store().UpdateTask(ctx, task.ID, platform.UpdateTaskInput{BoardStatus: &inProgress}); err != nil {
		t.Fatalf("UpdateTask: %v", err)
	}
	set := &platformToolset{service: service, sessionID: "sess_done_gate", boundTaskID: task.ID}
	tool := NewConfigureEngagementTool(nil, set)
	if tool == nil {
		t.Fatal("NewConfigureEngagementTool fallback returned nil")
	}
	_, err = invokeV2Tool(t, tool, map[string]any{
		"action": "start_or_update", "board_status": platform.BoardDone,
	})
	if err == nil || !strings.Contains(err.Error(), "GoalGate") {
		t.Fatalf("board_status=done without trusted evidence must be blocked, got %v", err)
	}
	updated, err := service.Store().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.BoardStatus != platform.BoardInProgress {
		t.Fatalf("blocked board_status=done must not change the board, got %q", updated.BoardStatus)
	}
}
