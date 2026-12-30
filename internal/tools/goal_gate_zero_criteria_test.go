package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

func goalMetToolForTest(t *testing.T, service *platform.Service, sessionID string) types.Tool {
	t.Helper()
	for _, candidate := range NewPlatformTools(service, sessionID) {
		if candidate.Name() == toolGoalMet {
			return candidate
		}
	}
	t.Fatal("goal_met not registered")
	return nil
}

// A task with zero acceptance criteria must not bypass the goal gate: without
// any trusted-verified evidence, goal_met is rejected with the gate blockers
// and an actionable next step.
func TestGoalMetToolRejectsZeroCriteriaWithoutTrustedEvidence(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "finish without criteria", AutoRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-zero-deny"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Store().SetTaskStatus(ctx, task.ID, platform.TaskRunning); err != nil {
		t.Fatal(err)
	}
	goalTool := goalMetToolForTest(t, service, "session-zero-deny")
	payload, _ := json.Marshal(map[string]any{"summary": "nothing recorded"})
	_, err = goalTool.Call(ctx, payload, &types.ToolContext{ToolUseId: "tu-goal-zero"}, nil, nil, nil)
	if err == nil {
		t.Fatal("goal_met succeeded with zero criteria and no trusted-verified evidence")
	}
	for _, want := range []string{
		"goal_met blocked",
		"no acceptance criteria or trusted-verified supporting evidence recorded",
		"deterministic_rule or operator",
		"Action:",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("goal_met rejection missing %q: %v", want, err)
		}
	}
	updated, err := service.Store().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status == platform.TaskDone || updated.CompletedAt != nil {
		t.Fatalf("rejected goal_met must not mark task done: %+v", updated)
	}
}

// Zero criteria are still completable when a trusted authority has verified
// real evidence, matching Store.EvaluateGoalGate.
func TestGoalMetToolAllowsZeroCriteriaWithTrustedEvidence(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "finish with verified evidence", AutoRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-zero-allow"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Store().SetTaskStatus(ctx, task.ID, platform.TaskRunning); err != nil {
		t.Fatal(err)
	}
	evidence, err := service.Store().AddEvidence(ctx, platform.Evidence{
		TaskID: task.ID, Kind: platform.EvidenceHTTP, Title: "operator-verified proof",
		Content: `{"status":200,"proof":"reproducible"}`,
	})
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	if _, err := service.Store().RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: task.ID, EvidenceID: evidence.ID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatalf("operator verify evidence: %v", err)
	}
	goalTool := goalMetToolForTest(t, service, "session-zero-allow")
	payload, _ := json.Marshal(map[string]any{"summary": "verified with trusted evidence"})
	if _, err := goalTool.Call(ctx, payload, &types.ToolContext{ToolUseId: "tu-goal-zero-ok"}, nil, nil, nil); err != nil {
		t.Fatalf("goal_met with trusted-verified evidence: %v", err)
	}
	updated, err := service.Store().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != platform.TaskDone || updated.AutoRun {
		t.Fatalf("task should be done with auto-run off: %+v", updated)
	}
}

// Existing criteria behavior is preserved: a partial required criterion still
// blocks goal_met.
func TestGoalMetToolRejectsPartialCriteria(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "partial criteria", AutoRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-partial"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Store().SetTaskStatus(ctx, task.ID, platform.TaskRunning); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Store().UpsertCriterion(ctx, platform.Criterion{
		ID: "crt_partial", TaskID: task.ID, Statement: "Confirm the finding end to end",
		Required: true, Status: platform.CriterionPartial,
	}, "model"); err != nil {
		t.Fatalf("UpsertCriterion: %v", err)
	}
	goalTool := goalMetToolForTest(t, service, "session-partial")
	payload, _ := json.Marshal(map[string]any{"summary": "partial only"})
	_, err = goalTool.Call(ctx, payload, &types.ToolContext{ToolUseId: "tu-goal-partial"}, nil, nil, nil)
	if err == nil {
		t.Fatal("goal_met succeeded with a partial required criterion")
	}
	for _, want := range []string{"goal_met blocked by unverified criteria", "crt_partial", "partial"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("partial-criteria rejection missing %q: %v", want, err)
		}
	}
	updated, err := service.Store().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status == platform.TaskDone {
		t.Fatalf("rejected goal_met must not mark task done: %+v", updated)
	}
}
