package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"autopentest-go/internal/tasks"
	"autopentest-go/internal/types"
)

type fakePlanController struct {
	enteredGoal string
	exitSummary string
	approved    bool
}

func TestTeamCreateToolStartsBackgroundTeammates(t *testing.T) {
	manager := tasks.NewManager(types.NewAppStateStore())
	teamManager := tasks.NewTeamManager()
	bus := tasks.NewTeammateBus()
	started := make(chan string, 2)
	tool := NewTeamCreateTool(manager, teamManager, bus, func(ctx context.Context, agentType, prompt string) (string, error) {
		started <- fmt.Sprintf("%s:%s", agentType, prompt)
		return "ok", nil
	})

	result, err := tool.Call(context.Background(), mustControlToolJSON(t, map[string]any{
		"team_name": "alpha",
		"teammates": []map[string]string{
			{"name": "reviewer", "prompt": "review auth"},
			{"name": "tester", "prompt": "test api"},
		},
	}), &types.ToolContext{ToolUseId: "u1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call error: %v", err)
	}
	if result.Error != nil {
		t.Fatalf("result error: %v", result.Error)
	}
	if !strings.Contains(result.Output.(string), "Team \"alpha\" created") {
		t.Fatalf("output = %v", result.Output)
	}
	if got := teamManager.List()["alpha"]; len(got) != 2 {
		t.Fatalf("team tasks = %#v, want 2", got)
	}
	<-started
	<-started
	if _, err := bus.Send("reviewer", "lead", "hello"); err != nil {
		t.Fatalf("registered teammate was not addressable: %v", err)
	}
}

func (c *fakePlanController) EnterPlanMode(ctx context.Context, goal string) error {
	c.enteredGoal = goal
	return nil
}

func (c *fakePlanController) ExitPlanMode(ctx context.Context, planSummary string) (bool, error) {
	c.exitSummary = planSummary
	return c.approved, nil
}

func TestPlanModeToolsCallController(t *testing.T) {
	controller := &fakePlanController{approved: true}
	enter := NewEnterPlanModeTool(controller)
	result, err := enter.Call(context.Background(), mustControlToolJSON(t, map[string]string{"goal": "plan this"}), &types.ToolContext{ToolUseId: "u1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Enter Call error: %v", err)
	}
	if result.Error != nil {
		t.Fatalf("Enter result error: %v", result.Error)
	}
	if controller.enteredGoal != "plan this" {
		t.Fatalf("entered goal = %q", controller.enteredGoal)
	}

	exit := NewExitPlanModeTool(controller)
	result, err = exit.Call(context.Background(), mustControlToolJSON(t, map[string]string{"plan_summary": "do it"}), &types.ToolContext{ToolUseId: "u2"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Exit Call error: %v", err)
	}
	if !strings.Contains(result.Output.(string), "Plan approved") {
		t.Fatalf("exit output = %v", result.Output)
	}
	if controller.exitSummary != "do it" {
		t.Fatalf("exit summary = %q", controller.exitSummary)
	}
}

func TestExitPlanModeRequiresPlanSummary(t *testing.T) {
	controller := &fakePlanController{approved: true}
	exit := NewExitPlanModeTool(controller)
	result, err := exit.Call(context.Background(), mustControlToolJSON(t, map[string]string{"plan_summary": "  "}), &types.ToolContext{ToolUseId: "u1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Exit Call error: %v", err)
	}
	if result.Error == nil || !strings.Contains(result.Error.Error(), "plan_summary is required") {
		t.Fatalf("result error = %v, want required plan_summary", result.Error)
	}
	if controller.exitSummary != "" {
		t.Fatalf("controller should not be called, got summary %q", controller.exitSummary)
	}
}

func TestSendMessageToolDeliversToBus(t *testing.T) {
	bus := tasks.NewTeammateBus()
	id := bus.Register("reviewer")
	tool := NewSendMessageTool(bus)

	result, err := tool.Call(context.Background(), mustControlToolJSON(t, map[string]string{
		"to":      "reviewer",
		"from":    "lead",
		"message": "check auth",
	}), &types.ToolContext{ToolUseId: "u1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call error: %v", err)
	}
	if result.Error != nil {
		t.Fatalf("result error: %v", result.Error)
	}
	if got := bus.Drain(id); len(got) != 1 || got[0] != "Message from lead: check auth" {
		t.Fatalf("drained messages = %#v", got)
	}
}

func mustControlToolJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return data
}
