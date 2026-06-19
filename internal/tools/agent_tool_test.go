package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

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
	if gotPrompt != "Find the login handler" {
		t.Fatalf("prompt = %q, want %q", gotPrompt, "Find the login handler")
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
		return "background result", nil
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
