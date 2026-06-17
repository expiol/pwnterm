package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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
