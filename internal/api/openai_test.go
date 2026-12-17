package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/constants"
)

func TestCountTokensIncludesSystemAndTools(t *testing.T) {
	client := NewClient(Config{Provider: ProviderOpenAI, BaseURL: "http://unused", Timeout: time.Second})
	base := MessageRequest{
		Model:    "test-model",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}},
	}
	withExtras := base
	withExtras.System = strings.Repeat("system context ", 40)
	withExtras.Tools = []ToolDefinition{{
		Name:        "Bash",
		Description: strings.Repeat("run a shell command ", 20),
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"command": map[string]any{"type": "string"}}},
	}}

	baseCount, _ := client.CountTokens(context.Background(), base)
	extrasCount, _ := client.CountTokens(context.Background(), withExtras)
	if extrasCount <= baseCount {
		t.Fatalf("CountTokens with system+tools = %d, want > messages-only %d", extrasCount, baseCount)
	}
}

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
				InputSchema: map[string]any{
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
	if got.MaxTokens != 1024 || got.MaxCompletionTokens != 0 {
		t.Fatalf("token fields = max_tokens:%d max_completion_tokens:%d", got.MaxTokens, got.MaxCompletionTokens)
	}
}

func TestOpenAIProviderMiMoCompatibility(t *testing.T) {
	provider := NewOpenAIProvider(Config{
		BaseURL: "https://api.xiaomimimo.com/v1",
	}, nil, nil)
	req := MessageRequest{
		Model:     "Mimo-v2.5-pro",
		MaxTokens: 1024,
		Messages: []Message{
			{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hello"}}},
		},
	}

	got := convertToOpenAIRequest(req)
	provider.applyCompatibility(&got, req)
	if got.Model != "mimo-v2.5-pro" {
		t.Fatalf("model = %q, want lower-case MiMo model", got.Model)
	}
	if got.MaxTokens != 0 {
		t.Fatalf("max_tokens = %d, want omitted", got.MaxTokens)
	}
	if got.MaxCompletionTokens != 1024 {
		t.Fatalf("max_completion_tokens = %d, want 1024", got.MaxCompletionTokens)
	}
	thinking, ok := got.Thinking.(openAIThinking)
	if !ok {
		t.Fatalf("thinking = %T, want openAIThinking", got.Thinking)
	}
	if thinking.Type != "disabled" {
		t.Fatalf("thinking.type = %q, want disabled", thinking.Type)
	}
}

func TestRequestOptionsUsesConfiguredQuerySource(t *testing.T) {
	opts := requestOptions(nil, Config{QuerySource: "compact", MaxRetries: 3}, "test-model")
	if opts.QuerySource != "compact" {
		t.Fatalf("query source = %q, want compact", opts.QuerySource)
	}
	if opts.MaxRetries != 3 {
		t.Fatalf("max retries = %d, want 3", opts.MaxRetries)
	}
}

func TestRequestOptionsDefaultsQuerySource(t *testing.T) {
	opts := requestOptions(nil, Config{}, "test-model")
	if opts.QuerySource != "repl_main_thread" {
		t.Fatalf("query source = %q, want repl_main_thread", opts.QuerySource)
	}
}

func TestConvertToOpenAIRequestTruncatesLargeToolResult(t *testing.T) {
	large := strings.Repeat("x", constants.DefaultMaxResultSizeChars+1000)
	req := MessageRequest{
		Model:     "gpt-4o-mini",
		MaxTokens: 1024,
		Messages: []Message{
			{
				Role: "user",
				Content: []ContentBlock{
					{
						Type:      "tool_result",
						ToolUseID: "call_1",
						Content:   large,
					},
				},
			},
		},
	}

	got := convertToOpenAIRequest(req)
	if len(got.Messages) != 1 {
		t.Fatalf("message count = %d, want 1", len(got.Messages))
	}
	content, ok := got.Messages[0].Content.(string)
	if !ok {
		t.Fatalf("tool content = %T, want string", got.Messages[0].Content)
	}
	if len([]rune(content)) > constants.DefaultMaxResultSizeChars {
		t.Fatalf("tool content length = %d, want <= %d", len([]rune(content)), constants.DefaultMaxResultSizeChars)
	}
	if !strings.Contains(content, "tool result truncated") {
		t.Fatalf("tool content missing truncation notice")
	}
	if strings.Contains(content, strings.Repeat("x", constants.DefaultMaxResultSizeChars)) {
		t.Fatalf("tool content appears to include full unbounded output")
	}
}

func TestConvertToOpenAIRequestDowngradesOrphanToolResult(t *testing.T) {
	req := MessageRequest{
		Model: "gpt-4o-mini",
		Messages: []Message{
			{
				Role: "user",
				Content: []ContentBlock{
					{
						Type:      "tool_result",
						ToolUseID: "call_missing",
						Content:   "orphan output",
					},
				},
			},
		},
	}

	got := convertToOpenAIRequest(req)
	if len(got.Messages) != 1 {
		t.Fatalf("message count = %d, want 1", len(got.Messages))
	}
	if got.Messages[0].Role == "tool" {
		t.Fatalf("orphan tool result was sent as role=tool: %#v", got.Messages[0])
	}
	content, ok := got.Messages[0].Content.(string)
	if !ok {
		t.Fatalf("orphan content = %T, want string", got.Messages[0].Content)
	}
	if !strings.Contains(content, "orphan output") || !strings.Contains(content, "call_missing") {
		t.Fatalf("orphan content = %q, want tool id and output", content)
	}
}

func TestConvertToOpenAIRequestPlacesToolResultsBeforeUserContent(t *testing.T) {
	req := MessageRequest{
		Model: "gpt-4o-mini",
		Messages: []Message{
			{
				Role:    "user",
				Content: []ContentBlock{{Type: "text", Text: "read a file"}},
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
					{Type: "text", Text: "please continue"},
				},
			},
		},
	}

	got := convertToOpenAIRequest(req)
	if len(got.Messages) != 4 {
		t.Fatalf("message count = %d, want 4", len(got.Messages))
	}
	if got.Messages[1].Role != "assistant" || len(got.Messages[1].ToolCalls) != 1 {
		t.Fatalf("assistant message = %#v", got.Messages[1])
	}
	if got.Messages[2].Role != "tool" || got.Messages[2].ToolCallID != "call_1" {
		t.Fatalf("tool result message = %#v", got.Messages[2])
	}
	if got.Messages[3].Role != "user" || got.Messages[3].Content != "please continue" {
		t.Fatalf("post-tool user message = %#v", got.Messages[3])
	}
}

func TestConvertToOpenAIRequestClosesToolCallsMissingResults(t *testing.T) {
	req := MessageRequest{
		Model: "gpt-4o-mini",
		Messages: []Message{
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
					{Type: "text", Text: "continue without that output"},
				},
			},
		},
	}

	got := convertToOpenAIRequest(req)
	if len(got.Messages) != 3 {
		t.Fatalf("message count = %d, want 3", len(got.Messages))
	}
	if got.Messages[0].Role != "assistant" || len(got.Messages[0].ToolCalls) != 1 {
		t.Fatalf("assistant message = %#v", got.Messages[0])
	}
	if got.Messages[1].Role != "tool" || got.Messages[1].ToolCallID != "call_1" {
		t.Fatalf("omitted tool result message = %#v", got.Messages[1])
	}
	content, ok := got.Messages[1].Content.(string)
	if !ok || !strings.Contains(content, "omitted") {
		t.Fatalf("omitted tool result content = %#v", got.Messages[1].Content)
	}
	if got.Messages[2].Role != "user" || got.Messages[2].Content != "continue without that output" {
		t.Fatalf("user message = %#v", got.Messages[2])
	}
}

func TestConvertToOpenAIRequestWithAttachments(t *testing.T) {
	req := MessageRequest{
		Model: "gpt-4o-mini",
		Messages: []Message{
			{
				Role: "user",
				Content: []ContentBlock{
					{Type: "text", Text: "analyze these"},
					{
						Type:     "image",
						ImageURL: &ContentBlockURL{URL: "data:image/png;base64,abc"},
					},
					{
						Type: "file",
						File: &ContentBlockFile{
							Filename: "report.pdf",
							FileData: "data:application/pdf;base64,xyz",
						},
					},
				},
			},
		},
	}

	got := convertToOpenAIRequest(req)
	if len(got.Messages) != 1 {
		t.Fatalf("message count = %d, want 1", len(got.Messages))
	}
	parts, ok := got.Messages[0].Content.([]openAIContentPart)
	if !ok {
		t.Fatalf("content type = %T, want []openAIContentPart", got.Messages[0].Content)
	}
	if len(parts) != 3 {
		t.Fatalf("parts = %d, want 3", len(parts))
	}
	if parts[0].Type != "text" || parts[0].Text != "analyze these" {
		t.Fatalf("text part = %#v", parts[0])
	}
	if parts[1].Type != "image_url" || parts[1].ImageURL == nil || parts[1].ImageURL.URL == "" {
		t.Fatalf("image part = %#v", parts[1])
	}
	if parts[2].Type != "file" || parts[2].File == nil || parts[2].File.Filename != "report.pdf" {
		t.Fatalf("file part = %#v", parts[2])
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
	if _, err := streamedToolJSON(""); err == nil {
		t.Fatal("streamedToolJSON(empty) should reject missing streamed arguments")
	}
}

func TestOpenAICreateMessageRetriesRateLimitThroughInternalTransport(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts <= 2 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"error":{"type":"limitation","message":"Too many requests"}}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"chatcmpl_1","object":"chat.completion","model":"test-model","choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`)
	}))
	defer server.Close()

	client := NewClient(Config{
		Provider:   ProviderOpenAI,
		BaseURL:    server.URL,
		Timeout:    time.Second,
		MaxRetries: 5,
	})

	response, err := client.CreateMessage(context.Background(), MessageRequest{
		Model: "test-model",
		Messages: []Message{
			{Role: "user", Content: []ContentBlock{{Type: "text", Text: "ping"}}},
		},
	})
	if err != nil {
		t.Fatalf("CreateMessage() error = %v", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
	if len(response.Content) != 1 || response.Content[0].Text != "ok" {
		t.Fatalf("response content = %#v, want ok", response.Content)
	}
}

func TestOpenAICreateMessageStopsAfterConfiguredRateLimitRetries(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"error":{"type":"limitation","message":"Too many requests"}}`)
	}))
	defer server.Close()

	client := NewClient(Config{
		Provider:   ProviderOpenAI,
		BaseURL:    server.URL,
		Timeout:    time.Second,
		MaxRetries: 5,
	})

	_, err := client.CreateMessage(context.Background(), MessageRequest{
		Model: "test-model",
		Messages: []Message{
			{Role: "user", Content: []ContentBlock{{Type: "text", Text: "ping"}}},
		},
	})
	if err == nil {
		t.Fatal("CreateMessage() error = nil, want rate limit error")
	}
	if attempts != 6 {
		t.Fatalf("attempts = %d, want initial + 5 retries", attempts)
	}
	if !strings.Contains(err.Error(), "Too many requests") {
		t.Fatalf("error = %q, want Too many requests", err.Error())
	}
}

func TestOpenAIStreamChunksRetriesRateLimitBeforeStreamStarts(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts <= 2 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"error":{"type":"limitation","message":"Too many requests"}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{"content":"ok"}}]}`+"\n\n")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`+"\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	client := NewClient(Config{
		Provider:      ProviderOpenAI,
		BaseURL:       server.URL,
		Timeout:       time.Second,
		StreamTimeout: time.Second,
		MaxRetries:    5,
	})

	var text string
	err := client.StreamChunks(context.Background(), MessageRequest{
		Model: "test-model",
		Messages: []Message{
			{Role: "user", Content: []ContentBlock{{Type: "text", Text: "ping"}}},
		},
	}, func(chunk StreamChunk) error {
		if chunk.Type == "text_delta" {
			text += chunk.Text
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamChunks() error = %v", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
	if text != "ok" {
		t.Fatalf("streamed text = %q, want ok", text)
	}
}
