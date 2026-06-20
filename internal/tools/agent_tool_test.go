package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"autopentest-go/internal/tasks"
	"autopentest-go/internal/types"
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
	var gotAgentType, gotPrompt string
	tool := NewAgentTool(nil, func(ctx context.Context, agentType, prompt string) (string, error) {
		gotAgentType = agentType
		gotPrompt = prompt
		return "sub-agent result", nil
	})

	args, _ := json.Marshal(map[string]any{
		"description":   "investigate auth",
		"prompt":        "Find the login handler",
		"subagent_type": "explorer",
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
	if gotAgentType != "explorer" {
		t.Fatalf("agentType = %q, want %q", gotAgentType, "explorer")
	}
	if !strings.Contains(gotPrompt, "Find the login handler") {
		t.Fatalf("prompt missing original request: %q", gotPrompt)
	}
	if !strings.Contains(gotPrompt, "Final report requirements") {
		t.Fatalf("prompt missing final report requirements: %q", gotPrompt)
	}
}

func TestAgentToolRejectsNonSubstantiveOutput(t *testing.T) {
	tool := NewAgentTool(nil, func(ctx context.Context, agentType, prompt string) (string, error) {
		return "代码审查已完成。如需针对某个具体问题深入讨论或需要我提供修复代码示例，请告诉我。", nil
	})

	args, _ := json.Marshal(map[string]any{
		"description":   "review services",
		"prompt":        "审查 internal/services 目录下的所有Go源文件。",
		"subagent_type": "explore",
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

func TestAgentToolDefaultsAgentType(t *testing.T) {
	var gotAgentType string
	tool := NewAgentTool(nil, func(ctx context.Context, agentType, prompt string) (string, error) {
		gotAgentType = agentType
		return "ok", nil
	})

	args, _ := json.Marshal(map[string]any{
		"description": "task",
		"prompt":      "do something",
	})

	if _, err := tool.Call(context.Background(), args, nil, nil, nil, nil); err != nil {
		t.Fatalf("Call returned error: %v", err)
	}
	if gotAgentType != "general-agent" {
		t.Fatalf("default agentType = %q, want %q", gotAgentType, "general-agent")
	}
}

func TestAgentToolRequiresPrompt(t *testing.T) {
	tool := NewAgentTool(nil, func(ctx context.Context, agentType, prompt string) (string, error) {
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
	tool := NewAgentTool(manager, func(ctx context.Context, agentType, prompt string) (string, error) {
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
	tool := NewAgentTool(manager, func(ctx context.Context, agentType, prompt string) (string, error) {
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
	tool := NewAgentTool(nil, func(ctx context.Context, agentType, prompt string) (string, error) {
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
