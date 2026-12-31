package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/agentloop"
	"github.com/expiol/pwnterm/internal/api"
)

func TestDeepSeekHistoryOmitsReplayReasoningByDefault(t *testing.T) {
	var capturedBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&capturedBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`))
	}))
	defer srv.Close()

	history := []api.Message{
		{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "inspect"}}},
		{Role: "assistant", Content: []api.ContentBlock{
			{Type: "thinking", Thinking: "OLD-REASONING-MUST-NOT-REPLAY"},
			{Type: "text", Text: "call tool"},
			{Type: "tool_use", ID: "call_1", Name: "Bash", Input: json.RawMessage(`{"command":"ls"}`)},
		}},
		{Role: "user", Content: []api.ContentBlock{
			{Type: "tool_result", ToolUseID: "call_1", Content: "ok"},
		}},
	}
	client := api.NewClient(api.Config{Provider: "openai", BaseURL: srv.URL, APIKey: "sk-test"})
	if _, err := agentloop.RunModelTurn(context.Background(), client, api.MessageRequest{
		Model:     "deepseek-flash",
		MaxTokens: 1024,
		Messages:  history,
	}, true, agentloop.TurnSink{}); err != nil {
		t.Fatalf("RunModelTurn: %v", err)
	}
	raw, _ := json.Marshal(capturedBody)
	if strings.Contains(string(raw), "OLD-REASONING-MUST-NOT-REPLAY") {
		t.Fatalf("historical reasoning was replayed to DeepSeek endpoint: %s", raw)
	}
	msgs, _ := capturedBody["messages"].([]any)
	foundToolCall := false
	for _, item := range msgs {
		msg, _ := item.(map[string]any)
		if msg["role"] != "assistant" {
			continue
		}
		if rc, ok := msg["reasoning_content"]; ok {
			if s, _ := rc.(string); s != "" {
				t.Fatalf("assistant reasoning_content = %q, want empty protocol field", s)
			}
		}
		if _, ok := msg["tool_calls"]; ok {
			foundToolCall = true
		}
	}
	if !foundToolCall {
		t.Fatalf("historical tool call was lost: %s", raw)
	}
}

func TestOmitsHistoricalReasoningHelper(t *testing.T) {
	if !api.OmitsHistoricalReasoning("https://gateway.example/v1", "deepseek-flash") {
		t.Fatal("deepseek-flash should omit historical reasoning by default")
	}
	if api.OmitsHistoricalReasoning("https://api.openai.com/v1", "gpt-5") {
		t.Fatal("OpenAI gpt-5 should not use DeepSeek reasoning history semantics")
	}
	t.Setenv("PWNTERM_REPLAY_HISTORY_REASONING", "1")
	if api.OmitsHistoricalReasoning("https://gateway.example/v1", "deepseek-flash") {
		t.Fatal("replay env should disable omission")
	}
}
