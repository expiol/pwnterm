package api

import (
	"encoding/json"
	"strings"
	"testing"
)

// imageToolResultMessage builds a user message containing a tool_result whose
// content is an Anthropic-style block array (text + image), matching what the
// shared tool executor emits for image-producing tools.
func imageToolResultMessage() Message {
	return Message{
		Role: "user",
		Content: []ContentBlock{
			{
				Type:      "tool_result",
				ToolUseID: "call_img",
				Content: []map[string]any{
					{"type": "text", "text": "[image output]"},
					{"type": "image", "source": map[string]any{
						"type":       "base64",
						"media_type": "image/png",
						"data":       "AAAABBBBCCCC",
					}},
				},
			},
		},
	}
}

func TestOpenAIHoistsToolResultImageToUserMessage(t *testing.T) {
	req := MessageRequest{Model: "gpt-4o", Messages: []Message{
		{
			Role: "assistant",
			Content: []ContentBlock{{
				Type:  "tool_use",
				ID:    "call_img",
				Name:  "generate_image",
				Input: json.RawMessage(`{"prompt":"diagram"}`),
			}},
		},
		imageToolResultMessage(),
	}}
	got := convertToOpenAIRequest(req)

	// Expect: a tool message (text only) + a hoisted user message with image_url.
	var toolMsg, userImgMsg *openAIMessage
	for i := range got.Messages {
		m := &got.Messages[i]
		if m.Role == "tool" {
			toolMsg = m
		}
		if m.Role == "user" {
			userImgMsg = m
		}
	}
	if toolMsg == nil {
		t.Fatal("expected a tool-role message")
	}
	if _, ok := toolMsg.Content.(string); !ok {
		t.Fatalf("tool message content must be a string, got %T", toolMsg.Content)
	}
	if strings.Contains(toolMsg.Content.(string), "AAAABBBBCCCC") {
		t.Fatal("tool message must NOT embed raw base64 image data")
	}
	if userImgMsg == nil {
		t.Fatal("expected a hoisted user message carrying the image")
	}
	parts, ok := userImgMsg.Content.([]openAIContentPart)
	if !ok {
		t.Fatalf("hoisted user content = %T, want []openAIContentPart", userImgMsg.Content)
	}
	foundImage := false
	for _, p := range parts {
		if p.Type == "image_url" && p.ImageURL != nil && strings.HasPrefix(p.ImageURL.URL, "data:image/png;base64,") {
			foundImage = true
		}
	}
	if !foundImage {
		t.Fatal("hoisted user message missing image_url part")
	}
}

func TestAnthropicSerializesToolResultImageBlocks(t *testing.T) {
	// Anthropic path: the block array must survive sanitize + JSON marshal
	// intact (not flattened to a Go-printed string).
	msgs := sanitizeToolResultsForProvider([]Message{imageToolResultMessage()})
	body, err := json.Marshal(MessageRequest{Model: "claude", Messages: msgs})
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	s := string(body)
	if !strings.Contains(s, `"media_type":"image/png"`) || !strings.Contains(s, `"data":"AAAABBBBCCCC"`) {
		t.Fatalf("anthropic body missing structured image block: %s", s)
	}
	if strings.Contains(s, "map[") {
		t.Fatalf("anthropic body contains Go-printed map garbage: %s", s)
	}
}

func TestSanitizePreservesStructuredContent(t *testing.T) {
	msgs := sanitizeToolResultsForProvider([]Message{imageToolResultMessage()})
	tr := msgs[0].Content[0]
	if tr.Type != "tool_result" {
		t.Fatalf("expected tool_result, got %s", tr.Type)
	}
	if _, ok := tr.Content.([]map[string]any); !ok {
		t.Fatalf("structured content was flattened: %T", tr.Content)
	}
}

func TestOpenAIPlainToolResultStillString(t *testing.T) {
	req := MessageRequest{
		Model: "gpt-4o",
		Messages: []Message{
			{
				Role: "assistant",
				Content: []ContentBlock{{
					Type:  "tool_use",
					ID:    "c1",
					Name:  "read_file",
					Input: json.RawMessage(`{"path":"main.go"}`),
				}},
			},
			{
				Role:    "user",
				Content: []ContentBlock{{Type: "tool_result", ToolUseID: "c1", Content: "plain text"}},
			},
		},
	}
	got := convertToOpenAIRequest(req)
	for _, m := range got.Messages {
		if m.Role == "tool" {
			if m.Content.(string) != "plain text" {
				t.Fatalf("plain tool content = %v", m.Content)
			}
		}
	}
}
