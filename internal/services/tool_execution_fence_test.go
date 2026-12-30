package services

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/expiol/pwnterm/internal/types"
)

func TestRunToolUseBatchFencesOnlyModelFacingContent(t *testing.T) {
	tool := serviceFakeTool{name: "http_request", output: "target body"}
	var observed string
	messages := NewToolExecutionService().RunToolUseBatch(context.Background(), []ToolUseBlock{{ID: "tu1", Name: "http_request", Input: json.RawMessage(`{}`)}}, ToolExecutionOptions{
		Tools: []types.Tool{tool},
		OnResult: func(result ToolExecutionResult) {
			observed = result.Content
		},
		FenceTargetOutput: func(toolName, content string) string {
			return "FENCED(" + toolName + "):" + content
		},
	})
	if len(messages) != 1 || messages[0].Content != "FENCED(http_request):target body" {
		t.Fatalf("model-facing content = %+v", messages)
	}
	if observed != "target body" {
		t.Fatalf("OnResult content = %q, want raw target body", observed)
	}
}
