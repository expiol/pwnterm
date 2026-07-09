package desktop

import (
	"context"
	"path/filepath"
	"testing"

	"autopentest-go/internal/state"
	"autopentest-go/internal/types"
)

func TestDesktopControlPlanGoalAndCron(t *testing.T) {
	app := newTestService(t)
	app.settings.Cwd = t.TempDir()
	app.configurePermissionManagerLocked()

	plan, err := app.SetPlanModeEnabled(true)
	if err != nil {
		t.Fatalf("SetPlanModeEnabled(true) error = %v", err)
	}
	if !plan.Active || plan.Mode != "plan" {
		t.Fatalf("plan state = %+v, want active plan", plan)
	}
	plan, err = app.SetPlanModeEnabled(false)
	if err != nil {
		t.Fatalf("SetPlanModeEnabled(false) error = %v", err)
	}
	if plan.Active {
		t.Fatalf("plan state = %+v, want inactive", plan)
	}

	goal, err := app.SetGoal(GoalInput{Text: "all checks pass"})
	if err != nil {
		t.Fatalf("SetGoal error = %v", err)
	}
	if !goal.Active || goal.Text != "all checks pass" {
		t.Fatalf("goal state = %+v, want active goal", goal)
	}
	if cleared := app.ClearGoal(); cleared.Active {
		t.Fatalf("ClearGoal() = %+v, want inactive", cleared)
	}

	task, err := app.CreateCronTask(CronTaskInput{
		Name:     "smoke",
		Schedule: "0 * * * *",
		Command:  "echo smoke",
	})
	if err != nil {
		t.Fatalf("CreateCronTask error = %v", err)
	}
	if task.Cwd != app.settings.Cwd {
		t.Fatalf("task cwd = %q, want %q", task.Cwd, app.settings.Cwd)
	}
	if got := app.ListCronTasks(); len(got) != 1 || got[0].ID != task.ID {
		t.Fatalf("ListCronTasks() = %+v, want task %s", got, task.ID)
	}
	if err := app.DeleteCronTask(task.ID); err != nil {
		t.Fatalf("DeleteCronTask error = %v", err)
	}
	if got := app.ListCronTasks(); len(got) != 0 {
		t.Fatalf("ListCronTasks() after delete = %+v, want empty", got)
	}
}

func TestDesktopControlCronUsesConfiguredPath(t *testing.T) {
	tmp := t.TempDir()
	app := NewServiceWithConfig(ServiceConfig{
		SettingsPath: filepath.Join(tmp, "settings.json"),
	})
	task, err := app.CreateCronTask(CronTaskInput{
		Schedule: "0 * * * *",
		Command:  "echo persisted",
	})
	if err != nil {
		t.Fatalf("CreateCronTask error = %v", err)
	}

	reloaded := NewServiceWithConfig(ServiceConfig{
		SettingsPath: filepath.Join(tmp, "settings.json"),
	})
	if err := reloaded.cronScheduler.Start(); err != nil {
		t.Fatalf("Start reload error = %v", err)
	}
	defer reloaded.cronScheduler.Stop()
	if got := reloaded.ListCronTasks(); len(got) != 1 || got[0].ID != task.ID {
		t.Fatalf("reloaded cron tasks = %+v, want %s", got, task.ID)
	}
}

func TestExitPlanModePermissionRequestIsSessionScopedAndNotPersistable(t *testing.T) {
	app := newTestService(t)
	requests := make(chan DesktopPermissionRequest, 1)
	app.SetEventSink(EventSink{
		EmitPermissionRequest: func(request DesktopPermissionRequest) {
			requests <- request
		},
	})
	ctx := contextWithPermissionSessionID(context.Background(), "session-plan")
	done := make(chan error, 1)
	go func() {
		approved, err := app.ExitPlanMode(ctx, "review plan")
		if err == nil && !approved {
			err = context.Canceled
		}
		done <- err
	}()

	request := <-requests
	if request.SessionID != "session-plan" {
		t.Fatalf("request.SessionID = %q, want session-plan", request.SessionID)
	}
	if request.Persistable {
		t.Fatal("ExitPlanMode request is persistable, want false")
	}
	if err := app.RespondPermission(DesktopPermissionDecision{RequestID: request.ID, Decision: "allow", Scope: "project"}); err != nil {
		t.Fatalf("RespondPermission() error = %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("ExitPlanMode() error = %v", err)
	}
	for _, rule := range app.settings.PermissionRules {
		if rule.ToolName == "ExitPlanMode" {
			t.Fatalf("permission rules = %#v, want no persisted plan approval rule", app.settings.PermissionRules)
		}
	}
}

// TestDesktopAgentGoalUsesEvaluator verifies the desktop accepts agent-mode
// goals and that the goal manager drives completion through the injected
// evaluator (here a deterministic fake standing in for the LLM call).
func TestDesktopAgentGoalUsesEvaluator(t *testing.T) {
	app := newTestService(t)

	complete := false
	app.goalManager.SetEvaluator(func(ctx context.Context, req state.GoalAssessmentRequest) (state.GoalAssessment, error) {
		if req.Goal != "find and confirm a CVE" {
			t.Fatalf("evaluator goal = %q", req.Goal)
		}
		if complete {
			return state.GoalAssessment{Complete: true, Confidence: 0.95}, nil
		}
		return state.GoalAssessment{Complete: false, Reason: "no confirmed CVE yet", NextStep: "run nuclei"}, nil
	})

	goalState, err := app.SetGoal(GoalInput{Text: "find and confirm a CVE", Mode: "agent"})
	if err != nil {
		t.Fatalf("SetGoal(agent) error = %v", err)
	}
	if !goalState.Active || goalState.Mode != state.GoalModeAgent {
		t.Fatalf("goal state = %+v, want active agent goal", goalState)
	}

	eval := app.goalManager.ShouldBlockStop(context.Background(), "s1", "recon output only")
	if !eval.Block {
		t.Fatal("expected stop to be blocked while the agent reports incomplete")
	}
	if eval.NextStep != "run nuclei" {
		t.Fatalf("next step = %q, want 'run nuclei'", eval.NextStep)
	}

	complete = true
	if eval := app.goalManager.ShouldBlockStop(context.Background(), "s1", "confirmed CVE-2024-1234"); eval.Block {
		t.Fatal("expected completion once the agent reports done")
	}
}

// TestExitPlanModeNeverRestoresToPlan guards the restoration edge case where the
// captured pre-plan mode is itself "plan": exiting must still land on a real,
// non-plan mode rather than leaving the manager stuck in plan mode.
func TestExitPlanModeNeverRestoresToPlan(t *testing.T) {
	app := newTestService(t)
	app.settings.Cwd = t.TempDir()
	app.configurePermissionManagerLocked()

	app.mu.Lock()
	app.planMode = true
	app.prePlanMode = types.PermissionModePlan
	app.permissionManager.SetMode(types.PermissionModePlan)
	app.mu.Unlock()

	requests := make(chan DesktopPermissionRequest, 1)
	app.SetEventSink(EventSink{
		EmitPermissionRequest: func(request DesktopPermissionRequest) { requests <- request },
	})
	done := make(chan error, 1)
	go func() {
		_, err := app.ExitPlanMode(context.Background(), "final plan")
		done <- err
	}()

	request := <-requests
	if err := app.RespondPermission(DesktopPermissionDecision{RequestID: request.ID, Decision: "allow"}); err != nil {
		t.Fatalf("RespondPermission() error = %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("ExitPlanMode() error = %v", err)
	}
	if got := app.permissionManager.GetMode(); got == types.PermissionModePlan {
		t.Fatalf("mode after ExitPlanMode = %q, want a non-plan mode", got)
	}
	if app.GetPlanModeState().Active {
		t.Fatal("plan mode still active after ExitPlanMode")
	}
}
