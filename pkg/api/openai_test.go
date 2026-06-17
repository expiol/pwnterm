package api

import (
	"encoding/json"
	"testing"
)

func TestConvertToOpenAIRequest(t *testing.T) {
	req := MessageRequest{
		Model:     "gpt-4o-mini",
		MaxTokens: 1024,
		System:    "system prompt",
		Messages: []Message{
			{
				Role: "user",
				Content: []ContentBlock{
					{Type: "text", Text: "hello"},
				},
			},
			{
				Role: "assistant",
				Content: []ContentBlock{
					{
						Type:  "tool_use",
						ID:    "call_1",
						Name:  "read_file",
						Input: json.RawMessage(`{"path":"main.go"}`),
					},
				},
			},
			{
				Role: "user",
				Content: []ContentBlock{
					{
						Type:      "tool_result",
						ToolUseID: "call_1",
						Content:   "file content",
					},
				},
			},
		},
		Tools: []ToolDefinition{
			{
				Name:        "read_file",
				Description: "Read a file",
				InputSchema: map[string]interface{}{
					"type": "object",
				},
			},
		},
	}

	got := convertToOpenAIRequest(req)
	if got.Model != req.Model {
		t.Fatalf("model = %q, want %q", got.Model, req.Model)
	}
	if len(got.Messages) != 4 {
		t.Fatalf("message count = %d, want 4", len(got.Messages))
	}
	if got.Messages[0].Role != "system" || got.Messages[0].Content != "system prompt" {
		t.Fatalf("system message = %#v", got.Messages[0])
	}
	if len(got.Messages[2].ToolCalls) != 1 {
		t.Fatalf("assistant tool calls = %d, want 1", len(got.Messages[2].ToolCalls))
	}
	toolCall := got.Messages[2].ToolCalls[0]
	if toolCall.Function.Name != "read_file" || toolCall.Function.Arguments != `{"path":"main.go"}` {
		t.Fatalf("tool call = %#v", toolCall)
	}
	if got.Messages[3].Role != "tool" || got.Messages[3].ToolCallID != "call_1" {
		t.Fatalf("tool result message = %#v", got.Messages[3])
	}
	if len(got.Tools) != 1 || got.Tools[0].Type != "function" {
		t.Fatalf("tools = %#v", got.Tools)
	}
}

func TestConvertFromOpenAIResponse(t *testing.T) {
	resp := openAIChatResponse{
		ID:     "chatcmpl_1",
		Object: "chat.completion",
		Model:  "gpt-4o-mini",
		Usage: openAIUsage{
			PromptTokens:     12,
			CompletionTokens: 5,
		},
		Choices: []struct {
			Index        int           `json:"index"`
			Message      openAIMessage `json:"message"`
			FinishReason string        `json:"finish_reason"`
		}{
			{
				Message: openAIMessage{
					Role:    "assistant",
					Content: "done",
					ToolCalls: []openAIToolCall{
						{
							ID:   "call_1",
							Type: "function",
							Function: openAIToolFunction{
								Name:      "write_file",
								Arguments: `{"path":"main.go"}`,
							},
						},
					},
				},
				FinishReason: "tool_calls",
			},
		},
	}

	got := convertFromOpenAIResponse(resp)
	if got.StopReason != "tool_use" {
		t.Fatalf("stop reason = %q, want tool_use", got.StopReason)
	}
	if got.Usage.InputTokens != 12 || got.Usage.OutputTokens != 5 {
		t.Fatalf("usage = %#v", got.Usage)
	}
	if len(got.Content) != 2 {
		t.Fatalf("content blocks = %d, want 2", len(got.Content))
	}
	if got.Content[0].Type != "text" || got.Content[0].Text != "done" {
		t.Fatalf("text block = %#v", got.Content[0])
	}
	if got.Content[1].Type != "tool_use" || got.Content[1].Name != "write_file" {
		t.Fatalf("tool block = %#v", got.Content[1])
	}
	if string(got.Content[1].Input) != `{"path":"main.go"}` {
		t.Fatalf("tool input = %s", got.Content[1].Input)
	}
}

func TestDefaultJSON(t *testing.T) {
	if got := defaultJSON(`{"ok":true}`); got != `{"ok":true}` {
		t.Fatalf("valid json = %q", got)
	}
	if got := defaultJSON(`not-json`); got != `{}` {
		t.Fatalf("invalid json = %q", got)
	}
}
