package query

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/types"
)

type recordingCaller struct {
	mu        sync.Mutex
	responses []*api.MessageResponse
	requests  []api.MessageRequest
}

func (c *recordingCaller) CreateMessage(_ context.Context, req api.MessageRequest) (*api.MessageResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requests = append(c.requests, req)
	idx := len(c.requests) - 1
	if idx < len(c.responses) {
		return c.responses[idx], nil
	}
	return &api.MessageResponse{StopReason: "end_turn"}, nil
}

func (c *recordingCaller) StreamChunks(context.Context, api.MessageRequest, func(api.StreamChunk) error) error {
	return nil
}

func messageTexts(msg api.Message) string {
	var b strings.Builder
	for _, block := range msg.Content {
		if block.Type == "text" {
			b.WriteString(block.Text)
			b.WriteString("\n")
		}
	}
	return b.String()
}

func TestAppendTailContext(t *testing.T) {
	// Normal user turn: context is appended to the same user message.
	in := []api.Message{{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "hi"}}}}
	out := appendTailContext(in, "BOARD")
	if len(out) != 1 || !strings.Contains(messageTexts(out[0]), "BOARD") || !strings.Contains(messageTexts(out[0]), "hi") {
		t.Fatalf("user tail context = %+v", out)
	}
	if strings.Contains(messageTexts(in[0]), "BOARD") {
		t.Fatal("appendTailContext mutated the input message")
	}

	// Tool-result turn: context trails the tool_result block in the same user
	// message so Anthropic/OpenAI keep valid tool pairing.
	toolTurn := []api.Message{
		{Role: "assistant", Content: []api.ContentBlock{{Type: "tool_use", ID: "c1", Name: "Echo"}}},
		{Role: "user", Content: []api.ContentBlock{{Type: "tool_result", ToolUseID: "c1", Content: "ok"}}},
	}
	out = appendTailContext(toolTurn, "BOARD")
	if len(out) != 2 || len(out[1].Content) != 2 || out[1].Content[0].Type != "tool_result" || out[1].Content[1].Type != "text" {
		t.Fatalf("tool_result tail context = %+v", out)
	}

	// Assistant-ended list gets a new user message rather than corrupting roles.
	assistantEnd := []api.Message{{Role: "assistant", Content: []api.ContentBlock{{Type: "text", Text: "done"}}}}
	out = appendTailContext(assistantEnd, "BOARD")
	if len(out) != 2 || out[1].Role != "user" || !strings.Contains(messageTexts(out[1]), "BOARD") {
		t.Fatalf("assistant-ended tail context = %+v", out)
	}
	if got := appendTailContext(in, "   "); len(got) != 1 {
		t.Fatalf("blank context appended: %+v", got)
	}
}

// Volatile runtime context must stay out of the system prompt and be placed at
// the tail of each request, so the system+tools prefix hash stays identical
// between turns while the board content changes (provider prompt-cache safety).
func TestDynamicContextKeepsSystemAndToolPrefixStable(t *testing.T) {
	caller := &recordingCaller{responses: []*api.MessageResponse{
		toolUseResponse("call_1", "Echo", `{}`),
		textResponse("finished"),
	}}
	var mu sync.Mutex
	boardVersion := 0
	var traces []TraceEvent
	engine := NewQueryEngine(QueryEngineConfig{
		Tools: []types.Tool{queryFakeTool{name: "Echo", output: "ok", maxChars: constants.DefaultMaxResultSizeChars}},
		ContextSections: func() []string {
			mu.Lock()
			defer mu.Unlock()
			boardVersion++
			// Mimic the live situation board changing after each tool call:
			// asset/hypothesis/finding counters differ every turn.
			return []string{fmt.Sprintf("# Live Situation Board\nAssets: %d\nHypotheses: %d\n%s", boardVersion, boardVersion*2, strings.Repeat("x", boardVersion*10))}
		},
		DynamicSections: func() []string { return []string{"# Static runtime status\npinned proxy: none"} },
		OnTrace: func(ev TraceEvent) {
			if ev.Phase == "request" {
				mu.Lock()
				traces = append(traces, ev)
				mu.Unlock()
			}
		},
	})
	engine.caller = caller

	output, err := engine.SubmitMessage(context.Background(), "run one tool")
	if err != nil {
		t.Fatalf("SubmitMessage: %v", err)
	}
	result := drainForResult(t, output)
	if result.IsError {
		t.Fatalf("unexpected error result: %+v", result)
	}
	if len(caller.requests) != 2 {
		t.Fatalf("model requests = %d, want 2", len(caller.requests))
	}
	mu.Lock()
	tracesCopy := append([]TraceEvent(nil), traces...)
	mu.Unlock()
	if len(tracesCopy) != 2 {
		t.Fatalf("request traces = %d, want 2", len(tracesCopy))
	}
	if tracesCopy[0].SystemSHA256 != tracesCopy[1].SystemSHA256 {
		t.Fatalf("system prompt changed between turns: %s vs %s (board leaked into system prompt)", tracesCopy[0].SystemSHA256, tracesCopy[1].SystemSHA256)
	}
	if tracesCopy[0].ToolsSHA256 != tracesCopy[1].ToolsSHA256 {
		t.Fatalf("tool prefix changed between turns: %s vs %s", tracesCopy[0].ToolsSHA256, tracesCopy[1].ToolsSHA256)
	}
	if tracesCopy[0].PrefixSHA256 != tracesCopy[1].PrefixSHA256 {
		t.Fatalf("cacheable prefix hash changed between turns: %s vs %s", tracesCopy[0].PrefixSHA256, tracesCopy[1].PrefixSHA256)
	}
	if tracesCopy[0].MessageChars == tracesCopy[1].MessageChars {
		t.Fatal("test setup expected the dynamic context message to change between turns")
	}

	for i, req := range caller.requests {
		system, _ := req.System.(string)
		if strings.Contains(system, "# Live Situation Board") || strings.Contains(system, "Assets: 1") {
			t.Fatalf("request %d system prompt contains volatile board:\n%s", i+1, system)
		}
		if !strings.Contains(system, "Static runtime status") {
			t.Fatalf("request %d system prompt lost static runtime section", i+1)
		}
		if len(req.Messages) == 0 || req.Messages[len(req.Messages)-1].Role != "user" {
			t.Fatalf("request %d tail message role = %+v, want user", i+1, req.Messages)
		}
		tail := messageTexts(req.Messages[len(req.Messages)-1])
		if !strings.Contains(tail, "Live Situation Board") || !strings.Contains(tail, fmt.Sprintf("Assets: %d", i+1)) {
			t.Fatalf("request %d tail missing current board:\n%s", i+1, tail)
		}
	}

	// Dynamic context is request-scoped; it must not be persisted into history.
	history := ""
	for _, msg := range engine.snapshotMessages() {
		history += string(msg.Content) + "\n"
	}
	if strings.Contains(history, "Live Situation Board") {
		t.Fatalf("volatile runtime context was persisted into conversation history:\n%s", history)
	}
}
