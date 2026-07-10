package desktop

import (
	"strings"
	"testing"

	"autopentest-go/internal/api"
)

// TestShouldCompactByToolHistoryIgnoresImageBase64 guards the tool-history
// compaction trigger: a single screenshot tool_result carries a large base64
// payload, but its raw length must not count toward the char threshold. Before
// the fix, one screenshot tripped the threshold and forced compaction on every
// turn.
func TestShouldCompactByToolHistoryIgnoresImageBase64(t *testing.T) {
	base64Payload := strings.Repeat("A", compactToolResultCharsThreshold*2)
	messages := []api.Message{
		{
			Role: "user",
			Content: []api.ContentBlock{
				{
					Type:      "tool_result",
					ToolUseID: "toolu_1",
					Content: []map[string]any{
						{"type": "text", "text": "screenshot captured"},
						{
							"type": "image",
							"source": map[string]any{
								"type":       "base64",
								"media_type": "image/png",
								"data":       base64Payload,
							},
						},
					},
				},
			},
		},
	}

	if shouldCompactByToolHistory(messages) {
		t.Fatal("a single screenshot tool_result must not trigger tool-history compaction")
	}
}

// TestShouldCompactByToolHistoryTriggersOnLargeText confirms genuinely large
// textual tool output still triggers compaction.
func TestShouldCompactByToolHistoryTriggersOnLargeText(t *testing.T) {
	largeText := strings.Repeat("x", compactToolResultCharsThreshold+1)
	messages := []api.Message{
		{
			Role: "user",
			Content: []api.ContentBlock{
				{
					Type:      "tool_result",
					ToolUseID: "toolu_1",
					Content:   largeText,
				},
			},
		},
	}

	if !shouldCompactByToolHistory(messages) {
		t.Fatal("large textual tool output should trigger tool-history compaction")
	}
}

// TestShouldCompactByToolHistoryTriggersOnCount confirms the count-based
// heuristic still fires once enough tool results accumulate.
func TestShouldCompactByToolHistoryTriggersOnCount(t *testing.T) {
	messages := make([]api.Message, 0, compactToolResultCountThreshold)
	for i := 0; i < compactToolResultCountThreshold; i++ {
		messages = append(messages, api.Message{
			Role: "user",
			Content: []api.ContentBlock{
				{Type: "tool_result", ToolUseID: "toolu", Content: "ok"},
			},
		})
	}

	if !shouldCompactByToolHistory(messages) {
		t.Fatal("reaching the tool-result count threshold should trigger compaction")
	}
}
