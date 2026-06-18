package services

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBuildCompactPromptFromMessagesRendersToolBlocks(t *testing.T) {
	content, err := json.Marshal([]map[string]interface{}{
		{"type": "text", "text": "inspect this"},
		{"type": "tool_use", "name": "Bash", "input": map[string]string{"command": "ls"}},
		{"type": "tool_result", "tool_use_id": "call_1", "content": "file list"},
	})
	if err != nil {
		t.Fatalf("marshal content: %v", err)
	}

	got := BuildCompactPromptFromMessages([]*CompactMessage{
		{Role: "user", Content: content},
	}, "custom instruction")

	for _, want := range []string{
		"custom instruction",
		"Conversation to summarize:",
		"inspect this",
		`[tool_use Bash {"command":"ls"}]`,
		"[tool_result call_1] file list",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("prompt missing %q:\n%s", want, got)
		}
	}
}
