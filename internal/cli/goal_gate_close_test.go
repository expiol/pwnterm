package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
	"github.com/expiol/pwnterm/internal/tools"
)

func newGoalGateCLIApp(t *testing.T) *App {
	t.Helper()
	t.Setenv("PWNTERM_HOME", t.TempDir())
	t.Setenv("PWNTERM_BROWSER_RECORDING", "0")
	app := NewApp(&Config{
		Cwd:             t.TempDir(),
		RetryMax:        -1,
		RetryBaseMs:     -1,
		RetryMaxDelayMs: -1,
		ProviderRetries: -1,
	}, "test")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	t.Cleanup(app.Shutdown)
	return app
}

// finalizeTaskRun binds taskID, opens a durable main run, finalizes it as a
// successful model result, and returns the persisted run row.
func finalizeTaskRun(t *testing.T, app *App, taskID string) platform.Run {
	t.Helper()
	ctx := context.Background()
	if err := app.bindTask(taskID); err != nil {
		t.Fatalf("bindTask: %v", err)
	}
	runID, err := app.ensureActiveRun(ctx)
	if err != nil {
		t.Fatalf("ensureActiveRun: %v", err)
	}
	app.finalizeRunResult(&query.ResultMessage{Type: "result", Subtype: "success"})
	run, err := app.platform.Store().GetRun(ctx, runID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	return run
}

// The goal gate decides run completion even when zero criteria exist: without
// trusted-verified evidence the run must be recorded as partial, not verified.
func TestFinalizeRunResultZeroCriteriaWithoutTrustedEvidenceIsPartial(t *testing.T) {
	app := newGoalGateCLIApp(t)
	ctx := context.Background()
	task, err := app.platform.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "no criteria no evidence"})
	if err != nil {
		t.Fatal(err)
	}
	run := finalizeTaskRun(t, app, task.ID)
	if run.Status != platform.RunStatusPartial {
		t.Fatalf("run status = %q, want partial for zero criteria without trusted evidence", run.Status)
	}
	if run.ResultSubtype != platform.ResultSubtypePartial {
		t.Fatalf("run subtype = %q, want %q", run.ResultSubtype, platform.ResultSubtypePartial)
	}
}

// Zero criteria still allow a verified run when trusted-verified evidence is
// present, matching Store.EvaluateGoalGate.
func TestFinalizeRunResultZeroCriteriaWithTrustedEvidenceIsVerified(t *testing.T) {
	app := newGoalGateCLIApp(t)
	ctx := context.Background()
	task, err := app.platform.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "no criteria with trusted evidence"})
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := app.platform.Store().AddEvidence(ctx, platform.Evidence{
		TaskID: task.ID, Kind: platform.EvidenceHTTP, Title: "operator-verified proof",
		Content: `{"status":200,"proof":"reproducible"}`,
	})
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	if _, err := app.platform.Store().RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: task.ID, EvidenceID: evidence.ID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatalf("operator verify evidence: %v", err)
	}
	run := finalizeTaskRun(t, app, task.ID)
	if run.Status != platform.RunStatusCompleted {
		t.Fatalf("run status = %q, want completed for trusted-verified evidence", run.Status)
	}
	if run.ResultSubtype != platform.ResultSubtypeVerified {
		t.Fatalf("run subtype = %q, want %q", run.ResultSubtype, platform.ResultSubtypeVerified)
	}
}

// A partial required criterion keeps the run partial (existing behavior).
func TestFinalizeRunResultPartialCriteriaIsPartial(t *testing.T) {
	app := newGoalGateCLIApp(t)
	ctx := context.Background()
	task, err := app.platform.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "partial criteria"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.platform.Store().UpsertCriterion(ctx, platform.Criterion{
		ID: "crt_partial_run", TaskID: task.ID, Statement: "Confirm the finding end to end",
		Required: true, Status: platform.CriterionPartial,
	}, "model"); err != nil {
		t.Fatalf("UpsertCriterion: %v", err)
	}
	run := finalizeTaskRun(t, app, task.ID)
	if run.Status != platform.RunStatusPartial {
		t.Fatalf("run status = %q, want partial for partial criteria", run.Status)
	}
	if run.ResultSubtype != platform.ResultSubtypePartial {
		t.Fatalf("run subtype = %q, want %q", run.ResultSubtype, platform.ResultSubtypePartial)
	}
}

// A provider content_filter/refusal (or blocked/needs_operator) result is a
// terminal outcome. It must not be rewritten to plain "partial" by the goal
// gate: otherwise run history cannot distinguish a refused run from a run that
// merely lacks verified evidence. Live v3.15 concurrency traces hit exactly
// this: CLI subtype=refused while run_finished/DB subtype=partial.
func TestFinalizeRunResultTerminalSubtypeSurvivesGoalGate(t *testing.T) {
	cases := []struct {
		subtype string
		status  string
	}{
		{platform.ResultSubtypeRefused, platform.RunStatusRefused},
		{platform.ResultSubtypeBlocked, platform.RunStatusBlocked},
		{platform.ResultSubtypeNeedsOperator, platform.RunStatusNeedsOperator},
	}
	for _, tc := range cases {
		t.Run(tc.subtype, func(t *testing.T) {
			app := newGoalGateCLIApp(t)
			ctx := context.Background()
			task, err := app.platform.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "terminal subtype " + tc.subtype})
			if err != nil {
				t.Fatal(err)
			}
			if err := app.bindTask(task.ID); err != nil {
				t.Fatalf("bindTask: %v", err)
			}
			runID, err := app.ensureActiveRun(ctx)
			if err != nil {
				t.Fatalf("ensureActiveRun: %v", err)
			}
			app.finalizeRunResult(&query.ResultMessage{Type: "result", Subtype: tc.subtype})
			run, err := app.platform.Store().GetRun(ctx, runID)
			if err != nil {
				t.Fatalf("GetRun: %v", err)
			}
			if run.Status != tc.status {
				t.Fatalf("run status = %q, want %q", run.Status, tc.status)
			}
			if run.ResultSubtype != tc.subtype {
				t.Fatalf("run subtype = %q, want %q", run.ResultSubtype, tc.subtype)
			}
		})
	}
}

// All required criteria verified with trusted evidence still produces a
// verified run.
func TestFinalizeRunResultVerifiedCriteriaIsVerified(t *testing.T) {
	app := newGoalGateCLIApp(t)
	ctx := context.Background()
	task, err := app.platform.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "verified criteria"})
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := app.platform.Store().AddEvidence(ctx, platform.Evidence{
		TaskID: task.ID, Kind: platform.EvidenceHTTP, Title: "operator-verified proof",
		Content: `{"status":200,"proof":"reproducible"}`,
	})
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	if _, err := app.platform.Store().RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: task.ID, EvidenceID: evidence.ID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatalf("operator verify evidence: %v", err)
	}
	if _, err := app.platform.Store().UpsertCriterion(ctx, platform.Criterion{
		ID: "crt_verified_run", TaskID: task.ID, Statement: "Confirm the finding end to end",
		Required: true, Status: platform.CriterionVerified, EvidenceIDs: []string{evidence.ID},
	}, "operator"); err != nil {
		t.Fatalf("UpsertCriterion: %v", err)
	}
	run := finalizeTaskRun(t, app, task.ID)
	if run.Status != platform.RunStatusCompleted || run.ResultSubtype != platform.ResultSubtypeVerified {
		t.Fatalf("run = %s/%s, want completed/verified", run.Status, run.ResultSubtype)
	}
}

// A deliverable milestone comment must warn that the board did not move and no
// report artifact was generated, instead of looking like a completed close-out.
func TestCommentMilestoneWarnsBoardNotMoved(t *testing.T) {
	app := newGoalGateCLIApp(t)
	ctx := context.Background()
	task, err := app.platform.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "close-out UX"})
	if err != nil {
		t.Fatal(err)
	}
	inProgress := platform.BoardInProgress
	if _, err := app.platform.Store().UpdateTask(ctx, task.ID, platform.UpdateTaskInput{BoardStatus: &inProgress}); err != nil {
		t.Fatalf("UpdateTask: %v", err)
	}
	if err := app.bindTask(task.ID); err != nil {
		t.Fatal(err)
	}
	out, err := app.ConfigureEngagement(ctx, tools.EngagementConfigRequest{
		Action: "comment", Milestone: "completed", Comment: "Assessment finished.",
	}, nil)
	if err != nil {
		t.Fatalf("ConfigureEngagement comment: %v", err)
	}
	if !strings.HasPrefix(out, "Posted deliverable update") {
		t.Fatalf("existing output prefix changed: %s", out)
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
			t.Fatalf("comment warning missing %q:\n%s", want, out)
		}
	}
	updated, err := app.platform.Store().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.BoardStatus != platform.BoardInProgress {
		t.Fatalf("comment alone must not move the board, got %q", updated.BoardStatus)
	}
	reports, err := app.platform.Store().ListReports(ctx, task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 0 {
		t.Fatalf("comment alone must not create a report artifact, got %d", len(reports))
	}
}

// Passing board_status explicitly keeps the old behavior and suppresses the
// warning.
func TestCommentMilestoneExplicitBoardStatusDoesNotWarn(t *testing.T) {
	app := newGoalGateCLIApp(t)
	ctx := context.Background()
	task, err := app.platform.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "explicit board status"})
	if err != nil {
		t.Fatal(err)
	}
	if err := app.bindTask(task.ID); err != nil {
		t.Fatal(err)
	}
	out, err := app.ConfigureEngagement(ctx, tools.EngagementConfigRequest{
		Action: "comment", Milestone: "completed", Comment: "Assessment finished.",
		BoardStatus: platform.BoardInReview,
	}, nil)
	if err != nil {
		t.Fatalf("ConfigureEngagement comment: %v", err)
	}
	if !strings.HasPrefix(out, "Posted deliverable update") {
		t.Fatalf("existing output prefix changed: %s", out)
	}
	if strings.Contains(out, "Warning:") {
		t.Fatalf("explicit board_status should not warn: %s", out)
	}
	updated, err := app.platform.Store().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.BoardStatus != platform.BoardInReview {
		t.Fatalf("explicit board_status not applied: %q", updated.BoardStatus)
	}
}

// Non-deliverable milestones keep their old output with no warning.
func TestCommentNonDeliverableMilestoneDoesNotWarn(t *testing.T) {
	app := newGoalGateCLIApp(t)
	ctx := context.Background()
	task, err := app.platform.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "progress update"})
	if err != nil {
		t.Fatal(err)
	}
	if err := app.bindTask(task.ID); err != nil {
		t.Fatal(err)
	}
	out, err := app.ConfigureEngagement(ctx, tools.EngagementConfigRequest{
		Action: "comment", Milestone: "surface_mapped", Comment: "Mapped the attack surface.",
	}, nil)
	if err != nil {
		t.Fatalf("ConfigureEngagement comment: %v", err)
	}
	if strings.Contains(out, "Warning:") {
		t.Fatalf("non-deliverable milestone should not warn: %s", out)
	}
}

// The interactive CLI controller must not let an agent set board_status=done
// while GoalGate is blocked (PWN-44 live trace: task done, run partial).
func TestConfigureEngagementBoardDoneRequiresGoalGate(t *testing.T) {
	app := newGoalGateCLIApp(t)
	ctx := context.Background()
	task, err := app.platform.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "cli board done gate"})
	if err != nil {
		t.Fatal(err)
	}
	inProgress := platform.BoardInProgress
	if _, err := app.platform.Store().UpdateTask(ctx, task.ID, platform.UpdateTaskInput{BoardStatus: &inProgress}); err != nil {
		t.Fatalf("UpdateTask: %v", err)
	}
	if err := app.bindTask(task.ID); err != nil {
		t.Fatalf("bindTask: %v", err)
	}
	_, err = app.ConfigureEngagement(ctx, tools.EngagementConfigRequest{
		Action: "start_or_update", TaskID: task.ID, BoardStatus: platform.BoardDone,
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "GoalGate") {
		t.Fatalf("board_status=done without trusted evidence must be blocked, got %v", err)
	}
	updated, err := app.platform.Store().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.BoardStatus != platform.BoardInProgress {
		t.Fatalf("blocked board_status=done must not change the board, got %q", updated.BoardStatus)
	}
}
