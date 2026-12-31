package query

import (
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/api"
)

func TestTraceRequestSeparatesEffectiveMessageChars(t *testing.T) {
	req := api.MessageRequest{
		Model: "deepseek-flash",
		Messages: []api.Message{{
			Role: "assistant",
			Content: []api.ContentBlock{
				{Type: "thinking", Thinking: strings.Repeat("thought ", 100)},
				{Type: "text", Text: "visible action"},
			},
		}},
	}
	ev := traceRequest(req, "system", true, traceTokenInfo{HistoryReasoningOmitted: true, RuntimeTailChars: 321})
	if ev.ThinkingChars <= 0 {
		t.Fatalf("thinking chars = %d, want > 0", ev.ThinkingChars)
	}
	if ev.EffectiveMessageChars <= 0 || ev.EffectiveMessageChars >= ev.MessageChars {
		t.Fatalf("effective message chars = %d, raw = %d, want 0 < effective < raw", ev.EffectiveMessageChars, ev.MessageChars)
	}
	if !ev.HistoryReasoningOmitted || ev.RuntimeTailChars != 321 {
		t.Fatalf("trace flags wrong: omitted=%v tail=%d", ev.HistoryReasoningOmitted, ev.RuntimeTailChars)
	}
	evFull := traceRequest(req, "system", true, traceTokenInfo{HistoryReasoningOmitted: false})
	if evFull.EffectiveMessageChars != evFull.MessageChars {
		t.Fatalf("replayed history effective=%d raw=%d, want equal", evFull.EffectiveMessageChars, evFull.MessageChars)
	}
}
