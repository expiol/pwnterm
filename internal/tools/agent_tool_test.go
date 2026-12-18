package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/tasks"
	"github.com/expiol/pwnterm/internal/types"
)

func outputString(t *testing.T, output any) string {
	t.Helper()
	s, ok := output.(string)
	if !ok {
		t.Fatalf("output is not a string: %T", output)
	}
	return s
}

func TestAgentToolForegroundReturnsRunnerOutput(t *testing.T) {
	var gotRun AgentRunRequest
	var gotPrompt string
	tool := NewAgentTool(nil, func(ctx context.Context, run AgentRunRequest, prompt string) (string, error) {
		gotRun = run
		gotPrompt = prompt
		return "sub-agent result", nil
	})

	args, _ := json.Marshal(map[string]any{
		"description": "investigate auth",
		"prompt":      "Find the login handler",
	})

	result, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "tu-1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call returned error: %v", err)
	}
	if result.Error != nil {
		t.Fatalf("result carried error: %v", result.Error)
	}
	if result.Output != "sub-agent result" {
		t.Fatalf("output = %v, want %q", result.Output, "sub-agent result")
	}
	if gotRun.ID == "" {
		t.Fatal("run ID should be populated")
	}
	if gotRun.Description != "investigate auth" || gotRun.Background {
		t.Fatalf("unexpected run request: %+v", gotRun)
	}
	if !strings.Contains(gotPrompt, "Find the login handler") {
		t.Fatalf("prompt missing original request: %q", gotPrompt)
	}
	if !strings.Contains(gotPrompt, "Final report requirements") {
		t.Fatalf("prompt missing final report requirements: %q", gotPrompt)
	}
}

func TestAgentToolRejectsNonSubstantiveOutput(t *testing.T) {
	tool := NewAgentTool(nil, func(ctx context.Context, run AgentRunRequest, prompt string) (string, error) {
		return "代码审查已完成。如需针对某个具体问题深入讨论或需要我提供修复代码示例，请告诉我。", nil
	})

	args, _ := json.Marshal(map[string]any{
		"description": "review services",
		"prompt":      "审查 internal/services 目录下的所有Go源文件。",
	})

	result, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "tu-2"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call returned error: %v", err)
	}
	if result.Error == nil {
		t.Fatal("expected an error result for non-substantive output")
	}
	if !strings.Contains(result.Error.Error(), "non-substantive") {
		t.Fatalf("error = %v, want non-substantive marker", result.Error)
	}
	if result.ToolUseID != "tu-2" {
		t.Fatalf("ToolUseID = %q, want %q", result.ToolUseID, "tu-2")
	}
}

func TestAgentToolHasNoAgentTypeParameter(t *testing.T) {
	tool := NewAgentTool(nil, nil)
	schema := tool.InputSchema()
	if _, ok := schema.Properties["subagent_type"]; ok {
		t.Fatal("subagent_type should not be exposed; there is one general-purpose sub-agent")
	}
	prompt := buildSubAgentPrompt(agentToolInput{Description: "task", Prompt: "do something"})
	if strings.Contains(prompt, "Agent type:") {
		t.Fatalf("sub-agent prompt should not advertise an agent type: %q", prompt)
	}
}

func TestAgentToolRequiresPrompt(t *testing.T) {
	tool := NewAgentTool(nil, func(ctx context.Context, run AgentRunRequest, prompt string) (string, error) {
		return "should not run", nil
	})

	args, _ := json.Marshal(map[string]any{"description": "task", "prompt": "   "})
	result, err := tool.Call(context.Background(), args, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call returned error: %v", err)
	}
	if result.Error == nil {
		t.Fatal("expected an error result for empty prompt")
	}
}

func TestAgentToolNilRunnerErrors(t *testing.T) {
	tool := NewAgentTool(nil, nil)
	args, _ := json.Marshal(map[string]any{"description": "task", "prompt": "do it"})
	result, err := tool.Call(context.Background(), args, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call returned error: %v", err)
	}
	if result.Error == nil {
		t.Fatal("expected an error result when runner is not configured")
	}
}

func TestAgentToolBackgroundReturnsTaskID(t *testing.T) {
	manager := tasks.NewManager(types.NewAppStateStore())
	done := make(chan struct{})
	tool := NewAgentTool(manager, func(ctx context.Context, run AgentRunRequest, prompt string) (string, error) {
		close(done)
		return "background result with internal/services/auth.go:42 evidence", nil
	})

	args, _ := json.Marshal(map[string]any{
		"description":       "bg task",
		"prompt":            "run in background",
		"run_in_background": true,
	})

	result, err := tool.Call(context.Background(), args, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call returned error: %v", err)
	}
	if result.Error != nil {
		t.Fatalf("result carried error: %v", result.Error)
	}
	if !strings.Contains(outputString(t, result.Output), "Task ID:") {
		t.Fatalf("background output missing task ID: %v", result.Output)
	}

	// The background handler should run via the executor goroutine.
	<-done
}

func TestAgentToolBackgroundNotificationIncludesResultAndToolUseID(t *testing.T) {
	manager := tasks.NewManager(types.NewAppStateStore())
	expected := "Finding: internal/services/auth.go:42 has duplicated error handling."
	tool := NewAgentTool(manager, func(ctx context.Context, run AgentRunRequest, prompt string) (string, error) {
		return expected, nil
	})

	args, _ := json.Marshal(map[string]any{
		"description":       "bg review",
		"prompt":            "review auth service",
		"run_in_background": true,
	})

	result, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "agent-tu"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call returned error: %v", err)
	}
	if result.Error != nil {
		t.Fatalf("result carried error: %v", result.Error)
	}

	deadline := time.After(2 * time.Second)
	for {
		select {
		case notification := <-manager.Notifications():
			if notification.Status != string(types.TaskStatusCompleted) {
				continue
			}
			if notification.ToolUseID != "agent-tu" {
				t.Fatalf("ToolUseID = %q, want %q", notification.ToolUseID, "agent-tu")
			}
			if notification.Result != expected {
				t.Fatalf("Result = %q, want %q", notification.Result, expected)
			}
			return
		case <-deadline:
			t.Fatal("timed out waiting for completion notification")
		}
	}
}

func TestAgentToolUserFacingName(t *testing.T) {
	tool := NewAgentTool(nil, func(ctx context.Context, run AgentRunRequest, prompt string) (string, error) {
		return "", nil
	})
	args, _ := json.Marshal(map[string]any{"description": "scan ports", "prompt": "p"})
	if name := tool.UserFacingName(args); name != "scan ports" {
		t.Fatalf("UserFacingName = %q, want %q", name, "scan ports")
	}
	if name := tool.UserFacingName(json.RawMessage(`{}`)); name != "Agent" {
		t.Fatalf("UserFacingName fallback = %q, want %q", name, "Agent")
	}
}

func TestTaskGetToolReportsRunningAndCompletedStates(t *testing.T) {
	manager := tasks.NewManager(types.NewAppStateStore())
	task, err := manager.SpawnLocalAgent(context.Background(), "inspect service", "general-agent", "background review", true)
	if err != nil {
		t.Fatalf("SpawnLocalAgent() error = %v", err)
	}
	tool := NewTaskGetTool(manager)

	runningArgs, _ := json.Marshal(map[string]any{"task_id": task.ID})
	runningResult, err := tool.Call(context.Background(), runningArgs, &types.ToolContext{ToolUseId: "taskget-1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call(running) returned error: %v", err)
	}
	if runningResult.Error != nil {
		t.Fatalf("running result carried error: %v", runningResult.Error)
	}
	if !strings.Contains(outputString(t, runningResult.Output), "still running") {
		t.Fatalf("running output = %q, want still running", outputString(t, runningResult.Output))
	}

	if err := manager.StartExecution(context.Background(), task.ID, func(ctx context.Context, task *tasks.LocalAgentTaskState) (any, error) {
		return "final answer with evidence", nil
	}); err != nil {
		t.Fatalf("StartExecution() error = %v", err)
	}
	deadline := time.After(2 * time.Second)
	for {
		current := manager.PeekTask(task.ID)
		if current != nil && current.GetBase().Status == tasks.TaskStatusCompleted {
			break
		}
		select {
		case <-time.After(10 * time.Millisecond):
		case <-deadline:
			t.Fatal("timed out waiting for task completion")
		}
	}

	completedResult, err := tool.Call(context.Background(), runningArgs, &types.ToolContext{ToolUseId: "taskget-2"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call(completed) returned error: %v", err)
	}
	if completedResult.Error != nil {
		t.Fatalf("completed result carried error: %v", completedResult.Error)
	}
	if !strings.Contains(outputString(t, completedResult.Output), "final answer with evidence") {
		t.Fatalf("completed output = %q, want task result", outputString(t, completedResult.Output))
	}
	if task := manager.PeekTask(task.ID); task == nil {
		t.Fatal("task disappeared after retrieval")
	} else if agentTask, ok := task.(*tasks.LocalAgentTaskState); !ok || !agentTask.Retrieved {
		t.Fatalf("task retrieval flag = %#v, want retrieved", task)
	}
}

func TestAgentToolCtrlBBackgroundsForegroundRun(t *testing.T) {
	backgroundTestEnv(t)
	manager := tasks.NewManager(types.NewAppStateStore())
	started := make(chan struct{})
	release := make(chan struct{})
	tool := NewAgentTool(manager, func(ctx context.Context, run AgentRunRequest, prompt string) (string, error) {
		close(started)
		select {
		case <-release:
			return "background agent final result", nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	})
	control := types.NewBackgroundControl()
	args, _ := json.Marshal(map[string]any{
		"description": "ctrlb agent",
		"prompt":      "investigate in the background",
	})
	done := make(chan *types.ToolResult, 1)
	go func() {
		res, _ := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "tu-agent-bg", Background: control}, nil, nil, nil)
		done <- res
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("foreground agent did not start")
	}
	waitFor(t, 2*time.Second, "agent background armed", func() bool {
		return control.RequestBackground()
	})
	var result *types.ToolResult
	select {
	case result = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Ctrl+B did not return the foreground agent promptly")
	}
	if result == nil || result.Error != nil {
		t.Fatalf("backgrounded agent result = %#v", result)
	}
	output, _ := result.Output.(string)
	if !strings.Contains(output, "moved to background") {
		t.Fatalf("agent background output = %q", output)
	}
	taskID := extractTaskID(t, output)
	close(release)
	final := waitTaskTerminal(t, manager, taskID, 5*time.Second)
	if final.GetBase().Status != tasks.TaskStatusCompleted {
		t.Fatalf("background agent status = %s, want completed", final.GetBase().Status)
	}
	notification := nextTerminalNotification(t, manager, 5*time.Second)
	if notification.TaskID != taskID || notification.Result != "background agent final result" {
		t.Fatalf("notification = %+v", notification)
	}
	agentTask, ok := final.(*tasks.LocalAgentTaskState)
	if !ok || agentTask.Result != "background agent final result" {
		t.Fatalf("background agent result = %#v", final)
	}
}
