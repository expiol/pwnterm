package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOpenAIStreamChunksText(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			t.Fatalf("path = %s, want /chat/completions", r.URL.Path)
		}
		var req openAIChatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if !req.Stream {
			t.Fatal("stream flag was false")
		}

		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{"role":"assistant"}}]}`+"\n\n")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{"content":"po"}}]}`+"\n\n")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{"content":"ng"}}]}`+"\n\n")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`+"\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	client := NewClient(Config{
		Provider: ProviderOpenAI,
		BaseURL:  server.URL,
		Timeout:  time.Second,
	})

	var text string
	var stopped bool
	err := client.StreamChunks(context.Background(), MessageRequest{
		Model: "test-model",
		Messages: []Message{
			{Role: "user", Content: []ContentBlock{{Type: "text", Text: "ping"}}},
		},
	}, func(chunk StreamChunk) error {
		if chunk.Type == "text_delta" {
			text += chunk.Text
		}
		if chunk.Type == "stop" {
			stopped = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamChunks() error = %v", err)
	}
	if text != "pong" {
		t.Fatalf("streamed text = %q, want pong", text)
	}
	if !stopped {
		t.Fatal("stop chunk was not emitted")
	}
}

func TestOpenAIStreamChunksToolCall(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"Read","arguments":"{\"target_"}}]}}]}`+"\n\n")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"file\":\"main.go\"}"}}]}}]}`+"\n\n")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`+"\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	client := NewClient(Config{
		Provider: ProviderOpenAI,
		BaseURL:  server.URL,
		Timeout:  time.Second,
	})

	var tool StreamChunk
	err := client.StreamChunks(context.Background(), MessageRequest{
		Model: "test-model",
		Messages: []Message{
			{Role: "user", Content: []ContentBlock{{Type: "text", Text: "read main.go"}}},
		},
	}, func(chunk StreamChunk) error {
		if chunk.Type == "tool_use" {
			tool = chunk
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamChunks() error = %v", err)
	}
	if tool.ToolID != "call_1" || tool.ToolName != "Read" {
		t.Fatalf("tool chunk = %#v", tool)
	}
	if string(tool.ToolInput) != `{"target_file":"main.go"}` {
		t.Fatalf("tool input = %s", tool.ToolInput)
	}
}

func TestOpenAIStreamFlushesToolCallWithoutFinishReason(t *testing.T) {
	// A provider that streams tool_calls then closes with [DONE] but never
	// sends a finish_reason must still yield the tool_use chunk.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_9","type":"function","function":{"name":"Grep","arguments":"{\"pattern\":\"todo\"}"}}]}}]}`+"\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	client := NewClient(Config{
		Provider: ProviderOpenAI,
		BaseURL:  server.URL,
		Timeout:  time.Second,
	})

	var tool StreamChunk
	var sawStop bool
	err := client.StreamChunks(context.Background(), MessageRequest{
		Model:    "test-model",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "find todos"}}}},
	}, func(chunk StreamChunk) error {
		switch chunk.Type {
		case "tool_use":
			tool = chunk
		case "stop":
			sawStop = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamChunks() error = %v", err)
	}
	if tool.ToolID != "call_9" || tool.ToolName != "Grep" {
		t.Fatalf("tool chunk = %#v, want call_9/Grep flushed without finish_reason", tool)
	}
	if string(tool.ToolInput) != `{"pattern":"todo"}` {
		t.Fatalf("tool input = %s", tool.ToolInput)
	}
	if !sawStop {
		t.Fatal("stop chunk was not emitted after flushing tool calls")
	}
}

func TestOpenAIStreamConvertsIncompleteToolArgumentsToRecoverableToolCall(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_bad","type":"function","function":{"name":"Write","arguments":"{\"file_path\":\"out.txt\",\"contents\":"}}]}}]}`+"\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	client := NewClient(Config{Provider: ProviderOpenAI, BaseURL: server.URL, Timeout: time.Second})
	var tool StreamChunk
	err := client.StreamChunks(context.Background(), MessageRequest{
		Model:    "test-model",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "write"}}}},
	}, func(chunk StreamChunk) error {
		if chunk.Type == "tool_use" {
			tool = chunk
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamChunks() error = %v, want recoverable tool call", err)
	}
	if tool.ToolID != "call_bad" || tool.ToolName != "Write" {
		t.Fatalf("tool chunk = %#v, want call_bad/Write", tool)
	}
	if string(tool.ToolInput) != `{}` {
		t.Fatalf("tool input = %s, want safe empty object", tool.ToolInput)
	}
	if !strings.Contains(tool.ToolInputError, "invalid streamed input for tool \"Write\"") {
		t.Fatalf("tool input error = %q, want recoverable parse error", tool.ToolInputError)
	}
}

func TestAnthropicStreamConvertsIncompleteToolArgumentsToRecoverableToolCall(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tool_bad","name":"Read"}}`+"\n\n")
		fmt.Fprint(w, `data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"target_file\":"}}`+"\n\n")
		fmt.Fprint(w, `data: {"type":"message_stop"}`+"\n\n")
	}))
	defer server.Close()

	client := NewClient(Config{Provider: ProviderAnthropic, BaseURL: server.URL, APIKey: "test", Timeout: time.Second})
	var tool StreamChunk
	err := client.StreamChunks(context.Background(), MessageRequest{
		Model:    "test-model",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "read"}}}},
	}, func(chunk StreamChunk) error {
		if chunk.Type == "tool_use" {
			tool = chunk
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamChunks() error = %v, want recoverable tool call", err)
	}
	if tool.ToolID != "tool_bad" || tool.ToolName != "Read" {
		t.Fatalf("tool chunk = %#v, want tool_bad/Read", tool)
	}
	if string(tool.ToolInput) != `{}` {
		t.Fatalf("tool input = %s, want safe empty object", tool.ToolInput)
	}
	if !strings.Contains(tool.ToolInputError, "invalid streamed input for tool \"Read\"") {
		t.Fatalf("tool input error = %q, want recoverable parse error", tool.ToolInputError)
	}
}

func TestOpenAIStreamSurfacesMidStreamError(t *testing.T) {
	// A provider that reports failure as a `data:` error payload (HTTP 200)
	// must fail the stream, not look like a clean empty completion.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{"content":"par"}}]}`+"\n\n")
		fmt.Fprint(w, `data: {"error":{"message":"model is overloaded","type":"server_error"}}`+"\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	client := NewClient(Config{Provider: ProviderOpenAI, BaseURL: server.URL, Timeout: time.Second})
	err := client.StreamChunks(context.Background(), MessageRequest{
		Model:    "test-model",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}},
	}, func(chunk StreamChunk) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "model is overloaded") {
		t.Fatalf("StreamChunks() error = %v, want mid-stream error surfaced", err)
	}
}

func TestAnthropicStreamSurfacesErrorEvent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `event: error`+"\n")
		fmt.Fprint(w, `data: {"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`+"\n\n")
	}))
	defer server.Close()

	client := NewClient(Config{Provider: ProviderAnthropic, BaseURL: server.URL, APIKey: "test", Timeout: time.Second})
	err := client.StreamChunks(context.Background(), MessageRequest{
		Model:    "test-model",
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}},
	}, func(chunk StreamChunk) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "Overloaded") {
		t.Fatalf("StreamChunks() error = %v, want stream error surfaced", err)
	}
}

func TestOpenAIStreamUsesStreamTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(75 * time.Millisecond)

		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{"content":"ok"}}]}`+"\n\n")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`+"\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	client := NewClient(Config{
		Provider:      ProviderOpenAI,
		BaseURL:       server.URL,
		Timeout:       20 * time.Millisecond,
		StreamTimeout: 500 * time.Millisecond,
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
	if text != "ok" {
		t.Fatalf("streamed text = %q, want ok", text)
	}
}

func TestOpenAIStreamBodyTimeoutIsInterrupted(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}

		time.Sleep(120 * time.Millisecond)
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	client := NewClient(Config{
		Provider:      ProviderOpenAI,
		BaseURL:       server.URL,
		Timeout:       time.Second,
		StreamTimeout: 30 * time.Millisecond,
	})

	err := client.StreamChunks(context.Background(), MessageRequest{
		Model: "test-model",
		Messages: []Message{
			{Role: "user", Content: []ContentBlock{{Type: "text", Text: "ping"}}},
		},
	}, func(chunk StreamChunk) error {
		return nil
	})
	if !errors.Is(err, ErrStreamInterrupted) {
		t.Fatalf("StreamChunks() error = %v, want ErrStreamInterrupted", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("StreamChunks() error = %v, want context deadline exceeded", err)
	}
}
