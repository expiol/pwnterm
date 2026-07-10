package services

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestEstimateCompactMessagesCapsImageBase64 guards the auto-compact trigger:
// desktop builds CompactMessages without a Type, so an image block must be
// priced at its real API cost rather than the length of its base64 payload.
// Counting the raw base64 would inflate the estimate ~100x and force constant
// re-compaction whenever a screenshot is in context.
func TestEstimateCompactMessagesCapsImageBase64(t *testing.T) {
	base64Payload := strings.Repeat("A", 2_000_000) // ~2MB screenshot
	content, err := json.Marshal([]map[string]any{
		{
			"type": "image",
			"source": map[string]any{
				"type":       "base64",
				"media_type": "image/png",
				"data":       base64Payload,
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal content: %v", err)
	}

	// Type left empty, exactly as apiMessagesToCompactMessages builds it.
	messages := []*CompactMessage{{Role: "user", Content: content}}

	got := EstimateCompactMessages(messages)
	if got > ImageMaxTokenSize+100 {
		t.Fatalf("image message estimated at %d tokens, want <= %d (base64 must not be counted raw)", got, ImageMaxTokenSize+100)
	}
	if got < ImageMaxTokenSize {
		t.Fatalf("image message estimated at %d tokens, want >= %d", got, ImageMaxTokenSize)
	}
}

// TestEstimateCompactMessagesCapsToolResultImage covers screenshots returned by
// tools: the image lives inside a tool_result content-block array and must also
// be capped instead of counted by base64 length.
func TestEstimateCompactMessagesCapsToolResultImage(t *testing.T) {
	base64Payload := strings.Repeat("A", 2_000_000)
	content, err := json.Marshal([]map[string]any{
		{
			"type":        "tool_result",
			"tool_use_id": "toolu_1",
			"content": []map[string]any{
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
	})
	if err != nil {
		t.Fatalf("marshal content: %v", err)
	}

	messages := []*CompactMessage{{Role: "user", Content: content}}

	got := EstimateCompactMessages(messages)
	if got > ImageMaxTokenSize+100 {
		t.Fatalf("tool_result image estimated at %d tokens, want <= %d", got, ImageMaxTokenSize+100)
	}
}

// TestEstimateCompactMessagesCountsText confirms the fix does not change
// estimation for ordinary text content.
func TestEstimateCompactMessagesCountsText(t *testing.T) {
	text := strings.Repeat("word ", 400) // 2000 chars -> ~500 tokens
	content, err := json.Marshal([]map[string]any{
		{"type": "text", "text": text},
	})
	if err != nil {
		t.Fatalf("marshal content: %v", err)
	}

	messages := []*CompactMessage{{Role: "user", Content: content}}

	got := EstimateCompactMessages(messages)
	want := RoughTokenCountEstimation(text)
	if got != want {
		t.Fatalf("text message estimated at %d tokens, want %d", got, want)
	}
}
