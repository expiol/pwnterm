package query

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/types"
)

func testTextMessage(role, text string) types.Message {
	return types.Message{Role: role, Content: mustMarshalJSON([]map[string]string{{"type": "text", "text": text}})}
}

func testToolUseMessage(id, name, args string) types.Message {
	return types.Message{Role: "assistant", Content: mustMarshalJSON([]map[string]any{
		{"type": "tool_use", "id": id, "name": name, "input": json.RawMessage(args)},
	})}
}

func testToolResultMessage(id, content string) types.Message {
	return types.Message{Role: "user", Content: mustMarshalJSON([]map[string]any{
		{"type": "tool_result", "tool_use_id": id, "content": content},
	})}
}

func TestCompactMessagesKeepsRecentToolPairAndSummarizesHistory(t *testing.T) {
	messages := []types.Message{
		testTextMessage("user", "Old reconnaissance request "+strings.Repeat("a", 2000)),
		testTextMessage("assistant", "Old answer "+strings.Repeat("b", 2000)),
		testToolUseMessage("call_old", "bash", `{"command":"old"}`),
		testToolResultMessage("call_old", strings.Repeat("c", 3000)),
		testTextMessage("user", "Current request"),
		testToolUseMessage("call_new", "FileRead", `{"target_file":"notes.txt"}`),
		testToolResultMessage("call_new", "fresh tool output"),
	}

	compacted, stats := compactMessages(messages, 4000)
	if !stats.Compacted {
		t.Fatalf("expected compaction, stats=%+v", stats)
	}
	if stats.AfterChars >= stats.BeforeChars {
		t.Fatalf("expected smaller context, before=%d after=%d", stats.BeforeChars, stats.AfterChars)
	}
	if len(compacted) >= len(messages) {
		t.Fatalf("expected fewer messages, got %d/%d", len(compacted), len(messages))
	}
	// The newest tool_use/tool_result pair must survive intact and in order.
	last := compacted[len(compacted)-1]
	if !messageContainsToolResult(last.Content) || !strings.Contains(string(last.Content), "fresh tool output") {
		t.Fatalf("recent tool_result missing: %s", last.Content)
	}
	prev := compacted[len(compacted)-2]
	if prev.Role != "assistant" || !strings.Contains(string(prev.Content), "call_new") {
		t.Fatalf("recent tool_use missing: %s", prev.Content)
	}
	var combined strings.Builder
	for _, msg := range compacted {
		combined.WriteString(string(msg.Content))
	}
	if !strings.Contains(combined.String(), "context compacted") {
		t.Fatal("compaction summary marker missing")
	}
	if !strings.Contains(combined.String(), "Old reconnaissance request") {
		t.Fatal("earlier context summary lost the user request heading")
	}
}

func TestCompactMessagesNoopWhenUnderBudget(t *testing.T) {
	messages := []types.Message{testTextMessage("user", "hi"), testTextMessage("assistant", "hello")}
	compacted, stats := compactMessages(messages, 5000)
	if stats.Compacted {
		t.Fatalf("unexpected compaction: %+v", stats)
	}
	if len(compacted) != len(messages) {
		t.Fatalf("messages changed: %d", len(compacted))
	}
}

func TestQueryEngineAutomaticCompactionEmitsSystemEvent(t *testing.T) {
	caller := &scriptedCaller{responses: []*api.MessageResponse{textResponse("done")}}
	engine := NewQueryEngine(QueryEngineConfig{
		ContextBudgetChars: 3000,
		SessionID:          "session_test",
	})
	engine.caller = caller
	engine.mutableMessages = []types.Message{
		testTextMessage("user", strings.Repeat("old-user ", 300)),
		testTextMessage("assistant", strings.Repeat("old-assistant ", 300)),
		testTextMessage("user", "latest question"),
	}

	output, err := engine.SubmitMessage(context.Background(), "next question")
	if err != nil {
		t.Fatal(err)
	}
	sawCompacted := false
	for event := range output {
		if msg, ok := event.(SDKMessage); ok && msg.Type == "system" {
			if payload, ok := msg.Message.(map[string]string); ok && payload["subtype"] == "compacted" {
				sawCompacted = true
			}
		}
	}
	if !sawCompacted {
		t.Fatal("expected a compacted system event")
	}
	status := engine.ContextStatus()
	if status.Compactions != 1 {
		t.Fatalf("compactions = %d, want 1", status.Compactions)
	}
	if status.Chars <= 0 || status.Percent <= 0 {
		t.Fatalf("unexpected context status: %+v", status)
	}
}

func TestQueryEngineCompactNow(t *testing.T) {
	engine := NewQueryEngine(QueryEngineConfig{ContextBudgetChars: 100000, SessionID: "s"})
	engine.mutableMessages = []types.Message{
		testTextMessage("user", strings.Repeat("x", 1000)),
		testTextMessage("assistant", strings.Repeat("y", 1000)),
		testTextMessage("user", strings.Repeat("z", 1000)),
	}
	stats := engine.CompactNow()
	if !stats.Compacted {
		t.Fatalf("CompactNow did not compact: %+v", stats)
	}
	if stats.AfterMessages >= stats.BeforeMessages {
		t.Fatalf("messages not reduced: %+v", stats)
	}
	status := engine.ContextStatus()
	if status.Compactions != 1 || status.LastCompaction.Compacted != true {
		t.Fatalf("status = %+v", status)
	}
}
