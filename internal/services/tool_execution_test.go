package services

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"claude-code-go/internal/constants"
	"claude-code-go/internal/types"
)

type serviceFakeTool struct {
	name     string
	output   interface{}
	err      error
	maxChars int
}

func (t serviceFakeTool) Name() string { return t.name }
func (t serviceFakeTool) Aliases() []string {
	return nil
}
func (t serviceFakeTool) Description(context.Context, json.RawMessage, types.ToolOptions) (string, error) {
	return t.name, nil
}
func (t serviceFakeTool) InputSchema() types.ToolInputJSONSchema {
	return types.ToolInputJSONSchema{Type: "object"}
}
func (t serviceFakeTool) Call(context.Context, json.RawMessage, *types.ToolContext, types.CanUseToolFunc, *types.Message, func(interface{})) (*types.ToolResult, error) {
	if t.err != nil {
		return nil, t.err
	}
	return &types.ToolResult{Output: t.output}, nil
}
func (t serviceFakeTool) IsEnabled() bool                        { return true }
func (t serviceFakeTool) IsConcurrencySafe(json.RawMessage) bool { return false }
func (t serviceFakeTool) IsReadOnly(json.RawMessage) bool        { return true }
func (t serviceFakeTool) IsDestructive(json.RawMessage) bool     { return false }
func (t serviceFakeTool) CheckPermissions(context.Context, json.RawMessage, *types.ToolContext) (*types.PermissionResult, error) {
	return &types.PermissionResult{Behavior: types.PermissionBehaviorAllow}, nil
}
func (t serviceFakeTool) UserFacingName(json.RawMessage) string { return t.name }
func (t serviceFakeTool) MapToolResultToAPI(content interface{}, toolUseID string) (interface{}, error) {
	return map[string]interface{}{"type": "tool_result", "tool_use_id": toolUseID, "content": content}, nil
}
func (t serviceFakeTool) RenderToolUseMessage(json.RawMessage, types.ToolRenderOptions) string {
	return t.name
}
func (t serviceFakeTool) MaxResultSizeChars() int { return t.maxChars }

func TestToolExecutionServiceTruncatesLargeToolResult(t *testing.T) {
	service := NewToolExecutionService()
	tool := serviceFakeTool{
		name:     "LargeTool",
		output:   strings.Repeat("x", constants.DefaultMaxResultSizeChars+1000),
		maxChars: constants.DefaultMaxResultSizeChars,
	}
	var emitted ToolExecutionResult

	messages := service.RunToolUseBatch(context.Background(), []ToolUseBlock{{
		ID:    "call_1",
		Name:  "LargeTool",
		Input: json.RawMessage(`{}`),
	}}, ToolExecutionOptions{
		Tools: []types.Tool{tool},
		CanUseTool: func(context.Context, string, json.RawMessage) (*types.PermissionDecision, error) {
			return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
		},
		OnResult: func(result ToolExecutionResult) {
			emitted = result
		},
	})

	if len(messages) != 1 {
		t.Fatalf("messages len = %d, want 1", len(messages))
	}
	content := messages[0].Content
	if len([]rune(content)) > constants.DefaultMaxResultSizeChars {
		t.Fatalf("content length = %d, want <= %d", len([]rune(content)), constants.DefaultMaxResultSizeChars)
	}
	if !strings.Contains(content, "tool result truncated") {
		t.Fatalf("content missing truncation notice")
	}
	if emitted.Content != content {
		t.Fatalf("emitted content differs from API message")
	}
}

func TestToolExecutionServiceUsesToolSpecificLimit(t *testing.T) {
	service := NewToolExecutionService()
	tool := serviceFakeTool{
		name:     "SmallLimit",
		output:   strings.Repeat("x", 200),
		maxChars: 80,
	}

	messages := service.RunToolUseBatch(context.Background(), []ToolUseBlock{{
		ID:    "call_1",
		Name:  "SmallLimit",
		Input: json.RawMessage(`{}`),
	}}, ToolExecutionOptions{Tools: []types.Tool{tool}})

	content := messages[0].Content
	if len([]rune(content)) > 80 {
		t.Fatalf("content length = %d, want <= 80", len([]rune(content)))
	}
	if !strings.Contains(content, "tool result truncated") {
		t.Fatalf("content missing truncation notice")
	}
}

func TestToolExecutionServiceStringifiesNonStringOutput(t *testing.T) {
	service := NewToolExecutionService()
	tool := serviceFakeTool{name: "MapTool", output: map[string]int{"count": 3}}

	messages := service.RunToolUseBatch(context.Background(), []ToolUseBlock{{
		ID:    "call_1",
		Name:  "MapTool",
		Input: json.RawMessage(`{}`),
	}}, ToolExecutionOptions{Tools: []types.Tool{tool}})

	content := messages[0].Content
	if content != "map[count:3]" {
		t.Fatalf("content = %q, want stringified map", content)
	}
}
