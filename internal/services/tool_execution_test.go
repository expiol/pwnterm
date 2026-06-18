package services

import (
	"context"
	"strings"
	"testing"

	"claude-code-go/internal/constants"
)

type serviceFakeTool struct {
	output   string
	maxChars int
}

func (t serviceFakeTool) Name() string { return "LargeTool" }
func (t serviceFakeTool) Description() string {
	return "large tool"
}
func (t serviceFakeTool) InputSchema() interface{} { return map[string]interface{}{"type": "object"} }
func (t serviceFakeTool) Call(context.Context, map[string]interface{}, *ToolExecutionContext) (*ToolResult, error) {
	return &ToolResult{Data: t.output}, nil
}
func (t serviceFakeTool) ValidateInput(map[string]interface{}) (*ValidationResult, error) {
	return &ValidationResult{Result: true}, nil
}
func (t serviceFakeTool) MapToolResultToToolResultBlockParam(result interface{}, toolUseID string) *ToolResultBlockParam {
	return &ToolResultBlockParam{Type: "tool_result", Content: result, ToolUseID: toolUseID}
}
func (t serviceFakeTool) IsMcp() bool       { return false }
func (t serviceFakeTool) Aliases() []string { return nil }
func (t serviceFakeTool) MaxResultSizeChars() int {
	return t.maxChars
}
func (t serviceFakeTool) GetToolUseSummary(map[string]interface{}) string { return "" }
func (t serviceFakeTool) BackfillObservableInput(map[string]interface{})  {}

type noopAnalyticsLogger struct{}

func (noopAnalyticsLogger) LogEvent(string, map[string]interface{}) {}

func TestToolExecutionServiceTruncatesLargeToolResult(t *testing.T) {
	service := NewToolExecutionService()
	service.SetAnalyticsLogger(noopAnalyticsLogger{})
	tool := serviceFakeTool{
		output:   strings.Repeat("x", constants.DefaultMaxResultSizeChars+1000),
		maxChars: constants.DefaultMaxResultSizeChars,
	}
	toolCtx := &ToolExecutionContext{
		AbortController: NewAbortController(),
		Options:         &ToolExecutionOptions{Tools: []Tool{tool}},
	}
	canUseTool := func(Tool, map[string]interface{}, *ToolExecutionContext, *AssistantMessage, string) (*PermissionDecision, error) {
		return &PermissionDecision{Behavior: "allow"}, nil
	}

	ch, err := service.RunToolUse(context.Background(), &ToolUseBlock{
		ID:    "call_1",
		Type:  "tool_use",
		Name:  "LargeTool",
		Input: map[string]interface{}{},
	}, &AssistantMessage{UUID: "assistant_1"}, canUseTool, toolCtx)
	if err != nil {
		t.Fatalf("RunToolUse() error = %v", err)
	}

	var updates []MessageUpdateLazy
	for update := range ch {
		updates = append(updates, update)
	}
	if len(updates) != 1 {
		t.Fatalf("updates len = %d, want 1", len(updates))
	}
	message, ok := updates[0].Message.(map[string]interface{})
	if !ok {
		t.Fatalf("message = %T, want map", updates[0].Message)
	}
	blocks, ok := message["content"].([]interface{})
	if !ok || len(blocks) != 1 {
		t.Fatalf("content = %#v, want one block", message["content"])
	}
	block, ok := blocks[0].(*ToolResultBlockParam)
	if !ok {
		t.Fatalf("block = %T, want *ToolResultBlockParam", blocks[0])
	}
	content, _ := block.Content.(string)
	if len([]rune(content)) > constants.DefaultMaxResultSizeChars {
		t.Fatalf("content length = %d, want <= %d", len([]rune(content)), constants.DefaultMaxResultSizeChars)
	}
	if !strings.Contains(content, "tool result truncated") {
		t.Fatalf("content missing truncation notice")
	}
}
