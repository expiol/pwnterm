package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/agentloop"
	"github.com/expiol/pwnterm/internal/api"
)

// 1. Ollama / LM Studio / Groq inline <think>...</think> split across chunk boundaries + NDJSON / no-blank-line SSE.
func TestStreamCompatOllamaInlineThinkTagsAndSingleNewlineSSE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		// Consecutive `data:` lines WITHOUT blank lines (Nginx / OneAPI / proxy buffering)
		// AND `<think>` / `</think>` split right across chunk boundaries!
		lines := []string{
			`data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"<th"}}]}`,
			`data: {"choices":[{"index":0,"delta":{"content":"ink>check target "}}]}`,
			`data: {"choices":[{"index":0,"delta":{"content":"headers</th"}}]}`,
			`data: {"choices":[{"index":0,"delta":{"content":"ink>\n## Result\nOK"}}]}`,
			`data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":20,"completion_tokens":15}}`,
			`data: [DONE]`,
		}
		for _, l := range lines {
			fmt.Fprintln(w, l)
		}
	}))
	defer srv.Close()

	client := api.NewClient(api.Config{Provider: "openai", BaseURL: srv.URL, APIKey: "none"})
	var gotThink, gotText string
	res, err := agentloop.RunModelTurn(context.Background(), client, api.MessageRequest{
		Model:    "deepseek-r1",
		Messages: []api.Message{{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "hi"}}}},
	}, true, agentloop.TurnSink{
		OnThinking: func(s string) { gotThink += s },
		OnText:     func(s string) { gotText += s },
	})
	if err != nil {
		t.Fatalf("RunModelTurn error = %v", err)
	}
	if gotThink != "check target headers" {
		t.Fatalf("gotThink = %q, want %q", gotThink, "check target headers")
	}
	if gotText != "## Result\nOK" {
		t.Fatalf("gotText = %q, want %q", gotText, "## Result\nOK")
	}
	if res.Response == nil || res.Response.Usage.InputTokens != 20 || res.Response.Usage.OutputTokens != 15 {
		t.Fatalf("usage = %+v", res.Response)
	}
}

// 2. OpenRouter / xAI Grok `delta.reasoning`, Mistral Magistral array `delta.content`,
// Gemini parallel `index=0` tool_calls with distinct IDs, and Ollama tool_calls without ID.
func TestStreamCompatArrayDeltasAndParallelZeroIndexToolCalls(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		// Raw NDJSON lines (some local proxies omit `data:` prefix!)
		chunks := []string{
			`{"choices":[{"index":0,"delta":{"reasoning":"plan A; "}}]}`,
			`{"choices":[{"index":0,"delta":{"content":[{"type":"thinking","thinking":"plan B"},{"type":"text","text":"Running two probes."}]}}]}`,
			// Parallel tool calls BOTH carrying index: 0 (Gemini OpenAI-compat / Mistral quirk)
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_gemini_1","type":"function","function":{"name":"Read","arguments":"{\"file_path\":\"a.txt\"}"}}]}}]}`,
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_gemini_2","type":"function","function":{"name":"Read","arguments":"{\"file_path\":\"b.txt\"}"}}]}}]}`,
			// Plus a local Ollama-style tool call with empty id ("")!
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":2,"id":"","type":"function","function":{"name":"Glob","arguments":"{\"pattern\":\"*.go\"}"}}]}}]}`,
			`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
		}
		for _, c := range chunks {
			fmt.Fprintln(w, c)
		}
	}))
	defer srv.Close()

	client := api.NewClient(api.Config{Provider: "openai", BaseURL: srv.URL, APIKey: "sk-test"})
	res, err := agentloop.RunModelTurn(context.Background(), client, api.MessageRequest{
		Model:    "gemini-2.5-pro",
		Messages: []api.Message{{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "probe"}}}},
	}, true, agentloop.TurnSink{})
	if err != nil {
		t.Fatalf("RunModelTurn error = %v", err)
	}
	if res.Thinking != "plan A; plan B" {
		t.Fatalf("Thinking = %q, want %q", res.Thinking, "plan A; plan B")
	}
	if res.Text != "Running two probes." {
		t.Fatalf("Text = %q", res.Text)
	}
	if len(res.ToolBlocks) != 3 {
		t.Fatalf("ToolBlocks len = %d, want 3: %+v", len(res.ToolBlocks), res.ToolBlocks)
	}
	if res.ToolBlocks[0].ID != "call_gemini_1" || string(res.ToolBlocks[0].Input) != `{"file_path":"a.txt"}` {
		t.Fatalf("ToolBlocks[0] = %+v", res.ToolBlocks[0])
	}
	if res.ToolBlocks[1].ID != "call_gemini_2" || string(res.ToolBlocks[1].Input) != `{"file_path":"b.txt"}` {
		t.Fatalf("ToolBlocks[1] = %+v", res.ToolBlocks[1])
	}
	if res.ToolBlocks[2].ID == "" || res.ToolBlocks[2].Name != "Glob" {
		t.Fatalf("ToolBlocks[2] expected synthesized non-empty ID, got %+v", res.ToolBlocks[2])
	}
}

// 3. OpenAI o3-mini / gpt-5 parameter rewrite (`max_completion_tokens`, strip `temperature` & `reasoning_content`)
// vs DeepSeek `reasoning_content` preservation on tool-call turns.
func TestOpenAIReasoningModelParamsAndCrossProviderHistorySanitization(t *testing.T) {
	var capturedBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&capturedBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`))
	}))
	defer srv.Close()

	// Simulate history containing a DeepSeek thinking block without signature,
	// now switched mid-session to `openai/o3-mini` on a strict endpoint.
	history := []api.Message{
		{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "step 1"}}},
		{Role: "assistant", Content: []api.ContentBlock{
			{Type: "thinking", Thinking: "prior deepseek thoughts"},
			{Type: "text", Text: "done step 1"},
		}},
		{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "step 2"}}},
	}

	client := api.NewClient(api.Config{Provider: "openai", BaseURL: srv.URL, APIKey: "sk-test"})
	_, err := agentloop.RunModelTurn(context.Background(), client, api.MessageRequest{
		Model:       "openai/o3-mini",
		MaxTokens:   4096,
		Temperature: 0.7,
		Messages:    history,
	}, true, agentloop.TurnSink{})
	if err != nil {
		t.Fatalf("o3-mini turn failed: %v", err)
	}
	if _, hasMaxTokens := capturedBody["max_tokens"]; hasMaxTokens {
		t.Fatalf("o3-mini must not send max_tokens: %+v", capturedBody)
	}
	if got := capturedBody["max_completion_tokens"]; got != float64(4096) {
		t.Fatalf("max_completion_tokens = %v, want 4096", got)
	}
	if _, hasTemp := capturedBody["temperature"]; hasTemp {
		t.Fatalf("o3-mini must omit temperature: %+v", capturedBody)
	}
	// Non-reasoning host with model `openai/o3-mini` must NOT receive `reasoning_content` in messages!
	msgs, _ := capturedBody["messages"].([]any)
	for _, raw := range msgs {
		m, _ := raw.(map[string]any)
		if _, hasRC := m["reasoning_content"]; hasRC {
			t.Fatalf("strict OpenAI model received unexpected reasoning_content: %+v", m)
		}
	}
}

// 4. Anthropic Claude Extended Thinking `signature_delta` round-trip + stripping unsigned
// DeepSeek/Ollama thinking blocks when switching `/model` to Claude mid-conversation.
func TestAnthropicThinkingSignatureAndCrossProviderSwitchSafety(t *testing.T) {
	callNum := 0
	var secondReqBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callNum++
		if callNum == 1 {
			w.Header().Set("Content-Type", "text/event-stream")
			events := []string{
				`data: {"type":"message_start","message":{"id":"msg_1","role":"assistant","usage":{"input_tokens":50,"output_tokens":1}}}`,
				`data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}`,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"claude reasoning"}}`,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig_ cryptographic_123"}}`,
				`data: {"type":"content_block_stop","index":0}`,
				`data: {"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`,
				`data: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Claude reply"}}`,
				`data: {"type":"content_block_stop","index":1}`,
				`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":33}}`,
				`data: {"type":"message_stop"}`,
			}
			for _, e := range events {
				fmt.Fprintln(w, e+"\n")
			}
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&secondReqBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_2","role":"assistant","content":[{"type":"text","text":"turn 2 ok"}],"stop_reason":"end_turn"}`))
	}))
	defer srv.Close()

	client := api.NewClient(api.Config{Provider: "anthropic", BaseURL: srv.URL, APIKey: "sk-ant"})
	turn1, err := agentloop.RunModelTurn(context.Background(), client, api.MessageRequest{
		Model:    "claude-sonnet-4-20250514",
		Messages: []api.Message{{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "hi"}}}},
	}, true, agentloop.TurnSink{})
	if err != nil {
		t.Fatalf("Claude turn 1 error: %v", err)
	}
	if turn1.Response == nil || len(turn1.Response.Content) != 2 || turn1.Response.Content[0].Signature != "sig_ cryptographic_123" {
		t.Fatalf("Claude signature not preserved on TurnResult.Response: %+v", turn1.Response)
	}

	// Turn 2 includes BOTH an unsigned DeepSeek thinking block (must be stripped!)
	// AND Claude's signed thinking block (must be preserved with signature!).
	history := []api.Message{
		{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "earlier on deepseek"}}},
		{Role: "assistant", Content: []api.ContentBlock{
			{Type: "thinking", Thinking: "unsigned deepseek thought"},
			{Type: "text", Text: "deepseek answer"},
		}},
		{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "now on claude"}}},
		{Role: "assistant", Content: turn1.Response.Content},
		{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "follow up"}}},
	}
	_, err = agentloop.RunModelTurn(context.Background(), client, api.MessageRequest{
		Model:    "claude-sonnet-4-20250514",
		Messages: history,
	}, true, agentloop.TurnSink{})
	if err != nil {
		t.Fatalf("Claude turn 2 error: %v", err)
	}
	rawJSON, _ := json.Marshal(secondReqBody["messages"])
	bodyStr := string(rawJSON)
	if strings.Contains(bodyStr, "unsigned deepseek thought") {
		t.Fatalf("unsigned thinking block leaked to Anthropic API: %s", bodyStr)
	}
	if !strings.Contains(bodyStr, "sig_ cryptographic_123") {
		t.Fatalf("signed Claude thinking block was lost: %s", bodyStr)
	}
}

// 5. Graceful fallback to CreateMessage when an enterprise gateway explicitly
// rejects `stream: true` before emitting any chunks.
type noStreamCaller struct {
	blockingCalled bool
}

func (c *noStreamCaller) StreamChunks(context.Context, api.MessageRequest, func(api.StreamChunk) error) error {
	return errors.New("API Error 400: streaming is not supported for this deployment")
}

func (c *noStreamCaller) CreateMessage(context.Context, api.MessageRequest) (*api.MessageResponse, error) {
	c.blockingCalled = true
	return &api.MessageResponse{
		Role:       "assistant",
		StopReason: "end_turn",
		Content:    []api.ContentBlock{{Type: "text", Text: "fallback non-stream reply"}},
	}, nil
}

func TestStreamUnsupportedDegradesGracefullyToBlocking(t *testing.T) {
	caller := &noStreamCaller{}
	var streamed string
	res, err := agentloop.RunModelTurn(context.Background(), caller, api.MessageRequest{Model: "enterprise-proxy"}, true, agentloop.TurnSink{
		OnText: func(s string) { streamed += s },
	})
	if err != nil {
		t.Fatalf("expected graceful fallback, got err = %v", err)
	}
	if !caller.blockingCalled || res.Text != "fallback non-stream reply" || streamed != "fallback non-stream reply" {
		t.Fatalf("fallback result = %+v streamed=%q", res, streamed)
	}
}
